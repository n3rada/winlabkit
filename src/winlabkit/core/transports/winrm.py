# winlabkit/core/transports/winrm.py

"""Execute PowerShell on a Windows target via WinRM (HTTP/HTTPS on 5985/5986).

A lightweight alternative to SSH when WinRM is already enabled on the target.
Uses pywinrm for NTLM authentication over HTTP or HTTPS.
"""

from __future__ import annotations

# Built-in imports
import base64
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Self

# External library imports
import winrm

# Local application/library specific imports
from ..utils.powershell import check_status, decode_json, program
from ..utils.validation import new_private_file, remote_path, validate_endpoint
from .base import CommandResult

if TYPE_CHECKING:
    from pathlib import Path


@dataclass(frozen=True, slots=True)
class WinRmConfig:
    r"""Describe one explicitly selected WinRM endpoint and identity.

    Args:
        host: Target hostname or IP address.
        username: Account name (``DOMAIN\\user`` or plain ``user``).
        password: Account password.
        domain: Optional NTLM domain, prepended to username when present.
        port: WinRM port (5985 for HTTP, 5986 for HTTPS).
        use_ssl: Connect over HTTPS instead of HTTP.
        timeout: Whole-operation deadline in seconds.
        max_output: Maximum captured command bytes.
        server_cert_validation: Certificate validation mode for HTTPS.
    """

    host: str
    username: str
    password: str = field(repr=False)
    domain: str = ""
    port: int = 5985
    use_ssl: bool = False
    timeout: float = 60
    max_output: int = 128 * 1024**2
    server_cert_validation: str = "validate"

    def __post_init__(self) -> None:
        validate_endpoint(self.host, self.port, self.timeout)
        if not self.username:
            raise ValueError("WinRM Requires A Username")
        if not self.password:
            raise ValueError("WinRM Requires A Password")
        if type(self.max_output) is not int or self.max_output < 1:
            raise ValueError("Invalid Output Limit")


class WinRmSession:
    """Own a WinRM session to exactly one Windows host.

    Runs PowerShell via the WinRM protocol (WS-Management) and captures
    output directly. Requires WinRM to be enabled on the target
    (``Enable-PSRemoting -Force`` or via Group Policy).

    Args:
        config: Endpoint, authentication, and timeout settings.
    """

    def __init__(self, config: WinRmConfig) -> None:
        self.config = config
        self._session: winrm.Session | None = None

    def __enter__(self) -> Self:
        """Open a WinRM session with NTLM authentication."""
        scheme = "https" if self.config.use_ssl else "http"
        endpoint = f"{scheme}://{self.config.host}:{self.config.port}/wsman"
        username = f"{self.config.domain}\\{self.config.username}" if self.config.domain else self.config.username
        self._session = winrm.Session(
            endpoint,
            auth=(username, self.config.password),
            transport="ntlm",
            server_cert_validation=self.config.server_cert_validation,
            operation_timeout_sec=max(1, int(self.config.timeout)),
            read_timeout_sec=max(2, int(self.config.timeout) + 1),
        )
        return self

    def __exit__(self, *_: object) -> None:
        """Release the WinRM session."""
        self._session = None

    def _connected(self) -> winrm.Session:
        if self._session is None:
            raise RuntimeError("WinRM Session Is Not Connected")
        return self._session

    def powershell(self, script: str, *, max_output: int | None = None, secret: str | None = None) -> CommandResult:
        """Run UTF-8 PowerShell source via WinRM, preserving its exit status.

        Args:
            script: Program text.
            max_output: Maximum combined captured output in bytes.
            secret: Value exposed as ``$winlabkitSecret``; never part
                of the program text or process arguments.
        """
        max_output = self.config.max_output if max_output is None else max_output
        session = self._connected()
        payload = program(script, secret)
        encoded = base64.b64encode(payload).decode("ascii")
        wrapper = (
            "$b=[Convert]::FromBase64String('" + encoded + "');"
            "$t=[Text.Encoding]::UTF8.GetString($b);"
            "$winlabkitSecret=$null;"
            "$s=$t.IndexOf([char]0);"
            "if($s -ge 0){$winlabkitSecret=$t.Substring($s+1);$t=$t.Substring(0,$s)};"
            "& ([scriptblock]::Create($t))"
        )
        result = session.run_ps(wrapper)
        stdout = result.std_out
        stderr = result.std_err
        if len(stdout) + len(stderr) > max_output:
            raise ValueError("Remote Output Limit Exceeded")
        return CommandResult(result.status_code, stdout, stderr)

    def powershell_json(self, script: str, *, secret: str | None = None) -> Any:
        """Decode one successful PowerShell JSON result without logging content."""
        result = self.powershell(script, secret=secret)
        check_status(result.exit_code, result.stderr)
        return decode_json(result.stdout)

    def get(self, source: str, destination: Path, *, max_bytes: int = 1024**3) -> None:
        """Retrieve a file from the target via WinRM Base64 transfer.

        Args:
            source: Full Windows path on the target.
            destination: New local file path.
            max_bytes: Maximum file size in bytes.
        """
        remote_path(source)
        session = self._connected()
        script = (
            "$p = '" + source.replace("'", "''") + "';"
            "$b = [IO.File]::ReadAllBytes($p);"
            "if ($b.Length -gt " + str(max_bytes) + ") { throw 'winlabkit: Remote File Limit Exceeded' };"
            "[Convert]::ToBase64String($b)"
        )
        result = session.run_ps(script)
        if result.status_code != 0:
            raise RuntimeError(f"Remote File Read Failed: Exit {result.status_code}")
        raw = base64.b64decode(result.std_out.strip())
        if len(raw) > max_bytes:
            raise ValueError("Remote File Limit Exceeded")
        output = new_private_file(destination)
        try:
            with output:
                output.write(raw)
        except BaseException:
            destination.expanduser().unlink(missing_ok=True)
            raise

    def put(self, source: Path, destination: str, *, max_bytes: int = 1024**3) -> None:
        """Upload a local file to the target via WinRM Base64 transfer.

        Args:
            source: Local file path.
            destination: Full Windows path on the target.
            max_bytes: Maximum file size in bytes.
        """
        remote_path(destination)
        source = source.expanduser()
        if max_bytes < 1 or not source.is_file() or source.stat().st_size > max_bytes:
            raise ValueError("Invalid Upload Size Or Source")
        raw = source.read_bytes()
        encoded = base64.b64encode(raw).decode("ascii")
        script = (
            "$b = [Convert]::FromBase64String('" + encoded + "');"
            "[IO.File]::WriteAllBytes('" + destination.replace("'", "''") + "', $b)"
        )
        result = self._connected().run_ps(script)
        if result.status_code != 0:
            raise RuntimeError(f"Remote File Write Failed: Exit {result.status_code}")
