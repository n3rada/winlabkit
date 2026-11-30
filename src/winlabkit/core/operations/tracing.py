# winlabkit/core/operations/tracing.py

"""Run Sysinternals console tools and Process Monitor captures on a target."""

from __future__ import annotations

# Built-in imports
import re
import sys
from typing import TYPE_CHECKING, Any

# Local application/library specific imports
from ..transports.base import CommandResult
from ..utils.powershell import check_status, decode_json, ps_options
from ..utils.validation import file_sha256, remote_path

if TYPE_CHECKING:
    from pathlib import Path

    from ..transports.base import PowerShellSession

# Console tools that only read state; GUI tools would wait forever in a remote session.
CONSOLE_TOOLS = frozenset(
    {
        "accesschk",
        "autorunsc",
        "handle",
        "listdlls",
        "logonsessions",
        "pipelist",
        "psfile",
        "psgetsid",
        "psinfo",
        "pslist",
        "psloggedon",
        "psloglist",
        "psservice",
        "sigcheck",
        "streams",
        "strings",
        "tcpvcon",
        "du",
        "coreinfo",
        "clockres",
        "ntfsinfo",
        "findlinks",
        "junction",
    }
)
_CAPTURE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,47}")


def run_program(
    session: PowerShellSession, executable: str, arguments: list[str], *, max_output: int | None = None
) -> CommandResult:
    """Run a console program with ``-accepteula`` and literal arguments, returning its text output.

    Arguments travel as JSON data and are passed to the program as an array, so
    they are never parsed as PowerShell code.
    """
    if len(arguments) > 64 or any("\0" in argument or len(argument) > 1024 for argument in arguments):
        raise ValueError("Invalid Program Arguments")
    # The output and status return as JSON data: PowerShell Direct only carries pipeline
    # output, so console writes and process exit codes would be lost on that transport.
    result = session.powershell(
        ps_options({"exe": remote_path(executable), "args": ["-accepteula", *arguments]})
        + "$o=& $q.exe @($q.args) 2>&1|Out-String -Width 4096;"
        "[pscustomobject]@{exitCode=[int]$LASTEXITCODE;output=$o}|ConvertTo-Json -Compress",
        max_output=max_output,
    )
    check_status(result.exit_code, result.stderr)
    value = decode_json(result.stdout)
    return CommandResult(int(value.get("exitCode") or 0), str(value.get("output") or "").encode("utf-8"), b"")


class ProcessMonitor:
    r"""Start and stop Process Monitor captures that outlive the remote session.

    The capture runs from a SYSTEM scheduled task, because remote sessions end
    their child processes when they close. The backing file lives in
    ``%SystemRoot%\Temp`` and is removed after retrieval.
    https://learn.microsoft.com/sysinternals/downloads/procmon

    Args:
        session: Open elevated session on the target; owned by the caller.
    """

    def __init__(self, session: PowerShellSession) -> None:
        self.session = session

    @staticmethod
    def _options(procmon: str, name: str) -> dict[str, str]:
        if not _CAPTURE.fullmatch(name):
            raise ValueError("Invalid Capture Name")
        if '"' in procmon:
            raise ValueError("Invalid Remote Path")
        return {"procmon": remote_path(procmon), "name": name}

    def start(self, procmon: str, name: str = "capture") -> dict[str, Any]:
        """Begin capturing all file, registry, process, and network events."""
        return self.session.powershell_json(
            ps_options(self._options(procmon, name))
            + "$task='winlabkit-procmon-'+$q.name;$pml=Join-Path $env:SystemRoot ('Temp\\winlabkit-'+$q.name+'.pml');"
            "if(Get-ScheduledTask -TaskName $task -ErrorAction SilentlyContinue){throw 'winlabkit: Capture Already Running'};"
            "if(Test-Path -LiteralPath $pml){throw 'winlabkit: Capture File Already Exists'};"
            "$a=New-ScheduledTaskAction -Execute $q.procmon -Argument ('/AcceptEula /Quiet /Minimized /BackingFile \"'+$pml+'\"');"
            "$p=New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest;"
            "Register-ScheduledTask -TaskName $task -Action $a -Principal $p -Force|Out-Null;Start-ScheduledTask -TaskName $task;"
            "$deadline=(Get-Date).AddSeconds(30);while(-not(Test-Path -LiteralPath $pml) -and (Get-Date) -lt $deadline)"
            "{Start-Sleep -Milliseconds 500};if(-not(Test-Path -LiteralPath $pml)){"
            "Unregister-ScheduledTask -TaskName $task -Confirm:$false;throw 'winlabkit: Process Monitor Did Not Start'};"
            "[pscustomobject]@{computerName=$env:COMPUTERNAME;capture=$q.name;path=$pml}|ConvertTo-Json -Compress"
        )

    def stop(
        self, procmon: str, destination: Path, name: str = "capture", *, max_bytes: int = 1024**3
    ) -> dict[str, Any]:
        """End the capture, retrieve the ``.pml`` into a new local file, and clean up the target."""
        destination = destination.expanduser()
        if destination.exists():
            raise FileExistsError("Capture Destination Already Exists")
        stopped = self.session.powershell_json(
            ps_options(self._options(procmon, name))
            + "$task='winlabkit-procmon-'+$q.name;$pml=Join-Path $env:SystemRoot ('Temp\\winlabkit-'+$q.name+'.pml');"
            "if(-not(Get-ScheduledTask -TaskName $task -ErrorAction SilentlyContinue)){throw 'winlabkit: No Capture Is Running'};"
            "& $q.procmon /AcceptEula /Terminate|Out-Null;$deadline=(Get-Date).AddSeconds(120);"
            "while((Get-ScheduledTask -TaskName $task).State -eq 'Running' -and (Get-Date) -lt $deadline){Start-Sleep 1};"
            "Unregister-ScheduledTask -TaskName $task -Confirm:$false;$ready=$false;"
            "while(-not $ready -and (Get-Date) -lt $deadline){try{[IO.File]::Open($pml,'Open','Read','None').Close();"
            "$ready=$true}catch{Start-Sleep 1}};if(-not $ready){throw 'winlabkit: Capture File Is Still In Use'};"
            "[pscustomobject]@{computerName=$env:COMPUTERNAME;path=$pml;bytes=(Get-Item -LiteralPath $pml).Length}"
            "|ConvertTo-Json -Compress"
        )
        remote = remote_path(stopped["path"])
        try:
            if int(stopped.get("bytes", 0)) > max_bytes:
                raise ValueError("Capture Exceeds The Transfer Limit")
            self.session.get(remote, destination, max_bytes=max_bytes)
        finally:
            earlier_error = sys.exception()
            try:
                self.session.powershell(
                    ps_options({"path": remote})
                    + "Remove-Item -LiteralPath $q.path -Force -ErrorAction SilentlyContinue"
                )
            except (OSError, RuntimeError, TimeoutError):
                if earlier_error is None:
                    raise
        digest = file_sha256(destination)
        return {
            "computerName": stopped.get("computerName"),
            "capture": name,
            "bytes": destination.stat().st_size,
            "sha256": digest,
            "path": str(destination.absolute()),
        }
