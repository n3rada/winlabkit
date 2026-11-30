# winlabkit/core/transports/direct.py

"""Reach a Hyper-V guest through PowerShell Direct on its host session."""

from __future__ import annotations

# Built-in imports
import json
import sys
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Self

# Local application/library specific imports
from ..utils.powershell import SECRET_VARIABLE, check_status, decode_json, ps_options
from ..utils.validation import remote_path, validate_vm_name

if TYPE_CHECKING:
    from pathlib import Path

    from .base import CommandResult, PowerShellSession

# Requirements and syntax follow Microsoft's PowerShell Direct guide: the VM runs on the
# host that executes Invoke-Command, the caller is a Hyper-V administrator there, and
# credentials are passed explicitly with -Credential.
# https://learn.microsoft.com/windows-server/virtualization/hyper-v/powershell-direct
_CREDENTIAL = (
    f"$winlabkitSecrets={SECRET_VARIABLE}|ConvertFrom-Json;"
    "$winlabkitCredential=[pscredential]::new($q.user,"
    "(ConvertTo-SecureString $winlabkitSecrets.password -AsPlainText -Force));"
)
_INVOKE = (
    "$r=Invoke-Command -VMName $q.vm -Credential $winlabkitCredential -ErrorAction Stop "
    "-ArgumentList $q.script,$winlabkitSecrets.secret -ScriptBlock {"
    "param($source,$winlabkitSecret);$ProgressPreference='SilentlyContinue';$ErrorActionPreference='Stop';"
    "try{$out=& ([scriptblock]::Create($source))|Out-String -Width 32767;"
    "[pscustomobject]@{exit=0;out=$out;err=''}}"
    "catch{[pscustomobject]@{exit=1;out='';err=$_.Exception.Message}}};"
    "[Console]::Out.Write([string]$r.out);if($r.err){[Console]::Error.WriteLine([string]$r.err)};"
    "exit [int]$r.exit"
)
_SESSION = "$p=New-PSSession -VMName $q.vm -Credential $winlabkitCredential -ErrorAction Stop;"
_STAGE = "Join-Path ([IO.Path]::GetTempPath()) ('winlabkit-'+[guid]::NewGuid().ToString('N'))"
_INLINE_THRESHOLD = 10 * 1024**2


@dataclass(frozen=True, slots=True)
class DirectConfig:
    r"""Describe one Hyper-V guest and the guest account used to reach it.

    Args:
        vm_name: Exact Hyper-V virtual machine name on the host session.
        username: Guest account, optionally ``DOMAIN\\user`` or ``.\\user``.
        password: Guest account password; hidden from ``repr``.
    """

    vm_name: str
    username: str
    password: str = field(repr=False)

    def __post_init__(self) -> None:
        """Reject malformed names and credentials before contacting the host."""
        validate_vm_name(self.vm_name)
        if not self.username or any(character in self.username for character in ("\0", "\r", "\n")):
            raise ValueError("Invalid Guest Credentials")
        if not self.password or "\0" in self.password:
            raise ValueError("PowerShell Direct Requires A Guest Password")

    @property
    def host(self) -> str:
        """Return the guest name used in evidence manifests."""
        return self.vm_name


class PowerShellDirectSession:
    """Run PowerShell inside a guest through its Hyper-V host session.

    The session satisfies :class:`~winlabkit.core.transports.base.PowerShellSession`.
    It does not own the host session: the caller opens and closes it. Program
    output crosses the VMBus as text, so binary process output is not preserved.
    File transfers stage one temporary file on the host and remove it in all cases.

    Args:
        host: Open session on the Hyper-V host that runs the VM.
        config: Guest name and credentials.
    """

    def __init__(self, host: PowerShellSession, config: DirectConfig) -> None:
        self.host = host
        self.config = config

    def __enter__(self) -> Self:
        """Return the session; the host session is already open."""
        return self

    def __exit__(self, *_: object) -> None:
        """Leave the caller-owned host session open."""

    def _secrets(self, secret: str | None = None) -> str:
        return json.dumps({"password": self.config.password, "secret": secret}, ensure_ascii=True)

    def _options(self, **values: Any) -> str:
        return ps_options({"vm": self.config.vm_name, "user": self.config.username, **values})

    def powershell(self, script: str, *, max_output: int | None = None, secret: str | None = None) -> CommandResult:
        """Run one program in the guest and return its status and text output.

        Args:
            script: Guest program text, delivered as data rather than code.
            max_output: Maximum combined captured output in bytes.
            secret: Value exposed in the guest as ``$winlabkitSecret``.

        Raises:
            ValueError: The program is empty or contains NUL.
        """
        if not script or "\0" in script:
            raise ValueError("Invalid PowerShell Program")
        return self.host.powershell(
            self._options(script=script) + _CREDENTIAL + _INVOKE, max_output=max_output, secret=self._secrets(secret)
        )

    def powershell_json(self, script: str, *, secret: str | None = None) -> Any:
        """Decode one successful guest JSON result without logging content."""
        result = self.powershell(script, secret=secret)
        check_status(result.exit_code, result.stderr)
        return decode_json(result.stdout)

    def get(self, source: str, destination: Path, *, max_bytes: int = 1024**3) -> None:
        """Copy a guest file to a new local file through a host staging file.

        Raises:
            ValueError: The path is invalid or the file exceeds ``max_bytes``.
        """
        if max_bytes < 1:
            raise ValueError("Invalid Download Limit")
        staged = self.host.powershell_json(
            self._options(source=remote_path(source), max=max_bytes)
            + _CREDENTIAL
            + _SESSION
            + "try{$len=Invoke-Command -Session $p -ArgumentList $q.source -ScriptBlock "
            "{param($x)(Get-Item -LiteralPath $x -ErrorAction Stop).Length};"
            "if($len -gt $q.max){throw 'Remote File Limit Exceeded'};"
            f"$stage={_STAGE};"
            "Copy-Item -FromSession $p -LiteralPath $q.source -Destination $stage -ErrorAction Stop;"
            "[pscustomobject]@{path=$stage}|ConvertTo-Json -Compress}finally{Remove-PSSession $p}",
            secret=self._secrets(),
        )
        stage = remote_path(staged["path"])
        try:
            self.host.get(stage, destination, max_bytes=max_bytes)
        finally:
            self._remove_stage(stage)

    def put(self, source: Path, destination: str, *, max_bytes: int = 1024**3) -> None:
        """Copy a local file to exactly the specified guest path through the host.

        Files up to 10 MB are sent inline as base64 through the VMBus session,
        avoiding the two-hop staging path through a host temporary file.
        """
        source = source.expanduser()
        if max_bytes < 1 or not source.is_file() or source.stat().st_size > max_bytes:
            raise ValueError("Invalid Upload Size Or Source")
        target = remote_path(destination)
        if source.stat().st_size <= _INLINE_THRESHOLD:
            self._put_inline(source, target)
        else:
            self._put_staged(source, target, max_bytes)

    def _put_inline(self, source: Path, destination: str) -> None:
        """Transfer a small file as base64 through the guest secret channel."""
        import base64

        encoded = base64.b64encode(source.read_bytes()).decode("ascii")
        script = (
            "$d=[IO.Path]::GetDirectoryName($q.destination);"
            "if($d -and -not (Test-Path $d)){[IO.Directory]::CreateDirectory($d)|Out-Null};"
            "[IO.File]::WriteAllBytes($q.destination,[Convert]::FromBase64String($winlabkitSecret))"
        )
        result = self.powershell(
            ps_options({"destination": destination}) + script,
            secret=encoded,
        )
        check_status(result.exit_code, result.stderr)

    def _put_staged(self, source: Path, destination: str, max_bytes: int) -> None:
        """Transfer a large file through a host staging temporary."""
        stage = remote_path(
            self.host.powershell_json(f"[pscustomobject]@{{path={_STAGE}}}|ConvertTo-Json -Compress")["path"]
        )
        try:
            self.host.put(source, stage, max_bytes=max_bytes)
            result = self.host.powershell(
                self._options(stage=stage, destination=destination)
                + _CREDENTIAL
                + _SESSION
                + "try{Copy-Item -ToSession $p -LiteralPath $q.stage -Destination $q.destination -ErrorAction Stop}"
                "finally{Remove-PSSession $p}",
                secret=self._secrets(),
            )
            check_status(result.exit_code, result.stderr)
        finally:
            self._remove_stage(stage)

    def _remove_stage(self, stage: str) -> None:
        """Remove a host staging file without hiding an earlier failure."""
        earlier_error = sys.exception()
        try:
            cleanup = self.host.powershell(
                ps_options({"path": stage}) + "Remove-Item -LiteralPath $q.path -Force -ErrorAction SilentlyContinue"
            )
            if cleanup.exit_code:
                raise RuntimeError("Host Staging Cleanup Failed")
        except (OSError, RuntimeError, TimeoutError):
            if earlier_error is None:
                raise
