# winlabkit/core/operations/windows.py

"""Collect Windows events and Defender evidence over an existing session."""

from __future__ import annotations

# Built-in imports
import hashlib
import math
import re
import sys
import time
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any

# Local application/library specific imports
from ..config import AccountIdentity, integrity_from_rid
from ..utils.powershell import packaged_script, ps_options
from ..utils.validation import remote_path, write_json

if TYPE_CHECKING:
    from collections.abc import Iterator
    from pathlib import Path

    from ..transports.base import PowerShellSession

# Channel names are documented by Microsoft Event Log, Defender, and Sysmon:
# https://learn.microsoft.com/sysinternals/downloads/sysmon
# https://learn.microsoft.com/defender-endpoint/troubleshoot-microsoft-defender-antivirus
# https://learn.microsoft.com/windows/security/application-security/application-control/app-control-for-business/operations/event-id-explanations
CHANNELS = {
    "defender": "Microsoft-Windows-Windows Defender/Operational",
    "sysmon": "Microsoft-Windows-Sysmon/Operational",
    "powershell": "Microsoft-Windows-PowerShell/Operational",
    "codeintegrity": "Microsoft-Windows-CodeIntegrity/Operational",
    "applocker": "Microsoft-Windows-AppLocker/EXE and DLL",
    "security": "Security",
    "system": "System",
    "application": "Application",
}


def utc_since(value: str) -> str:
    """Normalize an ISO 8601 instant or a relative duration such as 30m."""
    if match := re.fullmatch(r"(\d+)([smhd])", value):
        seconds = int(match[1]) * {"s": 1, "m": 60, "h": 3600, "d": 86400}[match[2]]
        instant = datetime.now(UTC) - timedelta(seconds=seconds)
    else:
        instant = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if instant.tzinfo is None:
            raise ValueError("Timestamp Must Include A UTC Offset")
    return instant.astimezone(UTC).isoformat().replace("+00:00", "Z")


@dataclass(frozen=True, slots=True)
class EventQuery:
    """Describe bounded Event Log filtering without changing logging settings."""

    channels: tuple[str, ...] = tuple(CHANNELS)
    since: str = "30m"
    until: str = ""
    ids: tuple[int, ...] = ()
    contains: str = ""
    max_events: int = 1000
    include_xml: bool = False
    all_channels: bool = False

    def options(self) -> dict[str, Any]:
        """Validate and serialize the exact filter understood by the remote script."""
        if type(self.max_events) is not int or not 1 <= self.max_events <= 1_000_000:
            raise ValueError("Max Events Must Be Between 1 And 1000000")
        if any(type(value) is not int or not 0 <= value <= 65535 for value in self.ids):
            raise ValueError("Event IDs Must Be Between 0 And 65535")
        names = [CHANNELS.get(name.lower(), name) for name in self.channels]
        if not names and not self.all_channels:
            raise ValueError("At Least One Event Channel Is Required")
        if any(not name or any(character in name for character in ("\0", "\r", "\n")) for name in names):
            raise ValueError("Invalid Event Channel")
        since = utc_since(self.since) if self.since else ""
        until = utc_since(self.until) if self.until else ""
        if (
            since
            and until
            and datetime.fromisoformat(until.replace("Z", "+00:00"))
            < datetime.fromisoformat(since.replace("Z", "+00:00"))
        ):
            raise ValueError("Event End Time Precedes Start Time")
        return {
            "channels": names,
            "all": self.all_channels,
            "since": since,
            "until": until,
            "ids": list(self.ids),
            "contains": self.contains,
            "maxEvents": self.max_events,
            "xml": self.include_xml,
        }


@dataclass(frozen=True, slots=True)
class EventHistoryQuery:
    """Describe a finite, resumable read of one retained Windows event log.

    Args:
        query: One literal channel and optional filters. An empty ``since``
            includes all retained history. ``max_events`` is the page size.
        after_record: Exclusive record ID from a previous checkpoint.
        through_record: Inclusive upper record ID from that checkpoint, or
            None to capture the current newest record.
        timeout: Maximum collection duration in seconds. Individual calls
            also use the owning session's timeout and output limit.
    """

    query: EventQuery = EventQuery(channels=("sysmon",), since="", max_events=500)
    after_record: int = 0
    through_record: int | None = None
    timeout: float = 600

    def options(self) -> dict[str, Any]:
        """Validate and serialize one channel's record cursor.

        Raises:
            ValueError: The channel, bounds, page size, or timeout is invalid.
        """
        options = self.query.options()
        if options["all"] or len(options["channels"]) != 1 or self.query.max_events > 10000:
            raise ValueError("History Requires One Channel And At Most 10000 Events Per Page")
        for value in (self.after_record, self.through_record):
            if value is not None and (type(value) is not int or not 0 <= value <= 2**63 - 1):
                raise ValueError("Invalid Event Record ID")
        if self.through_record is not None and self.through_record < self.after_record:
            raise ValueError("Event Record Range Is Reversed")
        if not math.isfinite(self.timeout) or self.timeout <= 0:
            raise ValueError("Invalid History Timeout")
        return options | {"afterRecord": self.after_record, "throughRecord": self.through_record}


class WindowsOperations:
    """Run generic Windows inspection through an explicitly connected session."""

    def __init__(self, session: PowerShellSession) -> None:
        self.session = session

    def logs(self, pattern: str = "*") -> Any:
        """List matching Event Log channels and their current status."""
        if not pattern or "\0" in pattern:
            raise ValueError("Invalid Log Pattern")
        return self.session.powershell_json(
            ps_options({"match": pattern})
            + "$rows=@(Get-WinEvent -ListLog $q.match -ErrorAction SilentlyContinue | Sort-Object LogName | "
            "Select-Object LogName,IsEnabled,RecordCount,LogMode,LogFilePath,FileSize,MaximumSizeInBytes);"
            "ConvertTo-Json -InputObject $rows -Depth 5 -Compress"
        )

    def events(self, query: EventQuery) -> Any:
        """Read structured events and per-channel error/truncation states.

        https://learn.microsoft.com/powershell/module/microsoft.powershell.diagnostics/get-winevent
        """
        return self.session.powershell_json(
            ps_options(query.options()) + packaged_script("event_row") + packaged_script("events")
        )

    def event_pages(self, history: EventHistoryQuery = EventHistoryQuery()) -> Iterator[dict[str, Any]]:
        """Yield bounded event pages and stable record-ID checkpoints.

        Args:
            history: Channel, filters, cursor, and collection deadline.

        Yields:
            Page dictionaries containing events, nextAfter, throughRecordId,
            done, and channel retention information. Save a checkpoint only
            after consuming its events. Resume against the same host, channel,
            and filters. A live log is not an immutable snapshot.

        Raises:
            RuntimeError: The response is invalid or a log retention change
                prevents continuing the selected range.
            TimeoutError: The collection deadline expires.

        The caller owns the session. Each remote page closes its event readers.
        """
        options = history.options()
        deadline = time.monotonic() + history.timeout
        while True:
            if time.monotonic() >= deadline:
                raise TimeoutError("Event History Timed Out")
            page = self.session.powershell_json(
                ps_options(options) + packaged_script("event_row") + packaged_script("event_page")
            )
            if time.monotonic() >= deadline:
                raise TimeoutError("Event History Timed Out")
            if not isinstance(page, dict) or page.get("status") != "ok":
                raise RuntimeError("Event History Is Unavailable Or Its Retention Changed")
            after, through, done = page.get("nextAfter"), page.get("throughRecordId"), page.get("done")
            rows = page.get("events")
            if (
                type(after) is not int
                or type(through) is not int
                or type(done) is not bool
                or not options["afterRecord"] <= after <= through <= 2**63 - 1
                or (options["throughRecord"] is not None and through != options["throughRecord"])
                or (not done and after == options["afterRecord"])
                or not isinstance(rows, list)
                or len(rows) > options["maxEvents"]
            ):
                raise RuntimeError("Invalid Event History Response")
            previous = options["afterRecord"]
            for row in rows:
                record = row.get("recordId") if isinstance(row, dict) else None
                if type(record) is not int or not previous < record <= after:
                    raise RuntimeError("Invalid Event History Record Order")
                previous = record
            yield page
            if done:
                return
            options = options | {"afterRecord": after, "throughRecord": through}

    def defender_status(self) -> Any:
        """Read Defender health and effective preferences without changing them.

        https://learn.microsoft.com/powershell/module/defender/get-mpcomputerstatus
        https://learn.microsoft.com/powershell/module/defender/get-mppreference
        """
        return self.session.powershell_json(packaged_script("defender_status"))

    def defender_detections(self, since: str = "1h", contains: str = "") -> Any:
        """Read current and previous Defender detections.

        https://learn.microsoft.com/powershell/module/defender/get-mpthreatdetection
        """
        return self.session.powershell_json(
            ps_options({"since": utc_since(since), "contains": contains}) + packaged_script("defender_detections")
        )

    def defender_scan(self, path: str) -> Any:
        """Run a custom Defender scan against exactly the selected existing path.

        https://learn.microsoft.com/powershell/module/defender/start-mpscan
        """
        return self.session.powershell_json(ps_options({"path": remote_path(path)}) + packaged_script("defender_scan"))

    def export_events(self, channel: str, destination: Path) -> None:
        """Export an EVTX log, retrieve it, and remove the temporary remote copy.

        https://learn.microsoft.com/windows-server/administration/windows-commands/wevtutil
        """
        destination = destination.expanduser()
        if destination.exists():
            raise FileExistsError("Evidence Destination Already Exists")
        channel = CHANNELS.get(channel.lower(), channel)
        remote_path(channel)
        result = self.session.powershell_json(
            ps_options({"channel": channel})
            + "$path=Join-Path $env:TEMP ('event-'+[guid]::NewGuid().ToString('N')+'.evtx');"
            "& wevtutil.exe epl $q.channel $path;"
            "if($LASTEXITCODE -ne 0){throw 'Event Export Failed'};"
            "[pscustomobject]@{path=$path}|ConvertTo-Json -Compress"
        )
        remote = remote_path(result["path"])
        try:
            self.session.get(remote, destination)
        finally:
            earlier_error = sys.exception()
            try:
                cleanup = self.session.powershell(
                    ps_options({"path": remote}) + "Remove-Item -LiteralPath $q.path -Force"
                )
                if cleanup.exit_code:
                    raise RuntimeError("Remote Event Export Cleanup Failed")
            except Exception:
                if earlier_error is None:
                    raise

    def inventory(self, drivers: tuple[str, ...] = ()) -> dict[str, Any]:
        r"""Describe the machine for the lab database without changing it.

        Returns the computer name, OS build and UBR, architecture, last boot,
        Secure Boot, BitLocker, Defender versions, network interfaces and routes, installed hotfixes,
        and version plus SHA-256 of each named driver; see ``scripts/host_inventory.ps1``.

        Args:
            drivers: Driver file names below ``System32\drivers``, such as ``srv2.sys``.
        """
        if len(drivers) > 64 or any(
            not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}\.sys", d, re.I) for d in drivers
        ):
            raise ValueError("Drivers Must Be Up To 64 Binary Names Such As srv2.sys")
        value = self.session.powershell_json(
            ps_options({"drivers": list(drivers)})
            + packaged_script("network_helpers")
            + packaged_script("network_inventory")
            + packaged_script("host_inventory")
        )
        if not isinstance(value, dict) or not value.get("computerName"):
            raise RuntimeError("Invalid Host Inventory Response")
        return value

    def crash_history(self, since: str = "7d") -> dict[str, Any]:
        """Report bugchecks, unclean shutdowns, and dump files since a time or relative duration.

        Returns:
            ``lastBoot``, ``events`` (time, source, ``bugcheck`` code, and
            ``parameters`` when Windows recorded them), and ``dumps`` with size
            and write time; see ``scripts/crash_history.ps1``.
        """
        return self.session.powershell_json(ps_options({"since": utc_since(since)}) + packaged_script("crash_history"))

    def identity(self) -> AccountIdentity:
        """Describe the session account: name, integrity level, groups, and privileges.

        The integrity level comes from the ``S-1-16-<RID>`` label SID, which does
        not depend on the display language; see ``scripts/identity.ps1``.

        Raises:
            RuntimeError: The response is malformed.
        """
        value = self.session.powershell_json(packaged_script("identity"))
        if not isinstance(value, dict):
            raise RuntimeError("Invalid Account Identity Response")
        rid = value.get("integrityRid")
        try:
            return AccountIdentity(
                username=str(value.get("username") or ""),
                domain=str(value.get("domain") or ""),
                integrity_level=integrity_from_rid(rid) if type(rid) is int else None,
                groups=tuple(value.get("groups") or ()),
                privileges=tuple(value.get("privileges") or ()),
            )
        except ValueError:
            raise RuntimeError("Invalid Account Identity Response") from None

    def find_executable(self, name: str) -> Any:
        """Resolve an executable through the selected host's command lookup."""
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.+-]{0,127}", name):
            raise ValueError("Invalid Executable Name")
        return self.session.powershell_json(
            ps_options({"name": name})
            + "$rows=@(Get-Command $q.name -CommandType Application -All -ErrorAction SilentlyContinue | "
            "Select-Object Name,Source,Version);ConvertTo-Json -InputObject $rows -Depth 4 -Compress"
        )

    def evidence(self, query: EventQuery, directory: Path) -> dict[str, Any]:
        """Collect independent evidence files and a manifest without overwriting."""
        options = query.options()
        directory = directory.expanduser()
        directory.mkdir(parents=True, exist_ok=False, mode=0o700)
        results: dict[str, Any] = {}
        for name, collect in (
            ("defender-status", self.defender_status),
            ("defender-detections", lambda: self.defender_detections(options["since"], query.contains)),
            ("events", lambda: self.events(query)),
        ):
            try:
                value = collect()
                state = "collected"
            except (OSError, ValueError, RuntimeError) as error:
                state = "failed"
                value = {"status": state, "error": type(error).__name__}
            path = directory / (name + ".json")
            write_json(path, value)
            content = path.read_bytes()
            results[name] = {"status": state, "bytes": len(content), "sha256": hashlib.sha256(content).hexdigest()}
        manifest = {
            "host": self.session.config.host,
            "collectedAt": datetime.now(UTC).isoformat(),
            "query": options,
            "files": results,
        }
        write_json(directory / "manifest.json", manifest)
        return {"directory": str(directory.resolve()), "files": results}
