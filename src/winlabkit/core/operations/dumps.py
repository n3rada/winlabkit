# winlabkit/core/operations/dumps.py

"""Capture user-mode process dumps on the target and bring them back."""

from __future__ import annotations

# Built-in imports
import re
import sys
from typing import TYPE_CHECKING, Any

# Local application/library specific imports
from ..utils.powershell import packaged_script, ps_options
from ..utils.validation import file_sha256, remote_path

if TYPE_CHECKING:
    from pathlib import Path

    from ..transports.base import PowerShellSession

DUMP_TYPES = ("mini", "plus", "full")


class ProcessDumps:
    """Write a process dump with ProcDump on the target, retrieve it, and delete the remote copy.

    ProcDump must already be on the target (see ``tools push``) and is
    refused unless Microsoft signed it. Dumps of ``lsass.exe`` are refused
    because its memory holds credential material.

    Args:
        session: Open session on the target; owned by the caller.
    """

    def __init__(self, session: PowerShellSession) -> None:
        self.session = session

    def minidump(
        self,
        process: str,
        destination: Path,
        *,
        dump_type: str = "plus",
        procdump: str,
        max_bytes: int = 1024**3,
    ) -> dict[str, Any]:
        """Dump one process selected by PID or exact name into a new local file.

        Args:
            process: Process ID, or name without ``.exe`` matching exactly one process.
            destination: New local ``.dmp`` file.
            dump_type: ``mini`` (``-mm``), ``plus`` (``-mp``), or ``full`` (``-ma``).
            procdump: ProcDump path on the target.
            max_bytes: Largest dump to retrieve.

        Returns:
            Process, dump type, size, SHA-256, and the local path.
        """
        if dump_type not in DUMP_TYPES:
            raise ValueError("Dump Type Must Be mini, plus, Or full")
        if process.isdigit():
            selector: dict[str, Any] = {"pid": int(process), "name": None}
        elif re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", process):
            selector = {"pid": None, "name": process.removesuffix(".exe")}
        else:
            raise ValueError("Select The Process By PID Or Exact Name")
        destination = destination.expanduser()
        if destination.exists():
            raise FileExistsError("Dump Destination Already Exists")
        result = self.session.powershell_json(
            ps_options(selector | {"type": dump_type, "procdump": remote_path(procdump)})
            + packaged_script("process_dump")
        )
        remote = remote_path(result["path"])
        try:
            if int(result.get("bytes", 0)) > max_bytes:
                raise ValueError("Dump Exceeds The Transfer Limit")
            self.session.get(remote, destination, max_bytes=max_bytes)
        finally:
            self._remove(remote)
        return {
            "computerName": result.get("computerName"),
            "pid": result.get("pid"),
            "process": result.get("name"),
            "type": dump_type,
            "bytes": destination.stat().st_size,
            "sha256": file_sha256(destination),
            "path": str(destination.absolute()),
        }

    def _remove(self, path: str) -> None:
        """Delete the remote dump without hiding an earlier failure."""
        earlier_error = sys.exception()
        try:
            self.session.powershell(
                ps_options({"path": path}) + "Remove-Item -LiteralPath $q.path -Force -ErrorAction SilentlyContinue"
            )
        except (OSError, RuntimeError, TimeoutError):
            if earlier_error is None:
                raise
