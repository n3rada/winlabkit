# winlabkit/core/transports/winrm.py

"""Execute PowerShell on a Windows target via WinRM (HTTP/HTTPS on 5985/5986).

A lightweight alternative to SSH when WinRM is already enabled on the target.
Uses pywinrm for NTLM authentication over HTTP or HTTPS.
"""

from __future__ import annotations

# Built-in imports
import base64
import math
import time
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Self

# External library imports
import requests
import winrm
from loguru import logger
from winrm.exceptions import WinRMError, WinRMOperationTimeoutError, WinRMTransportError

# Local application/library specific imports
from ..utils.powershell import POWERSHELL_ARGUMENTS, SECRET_VARIABLE, check_status, decode_json, program, ps_options
from ..utils.validation import new_private_file, remote_path, validate_endpoint
from .base import CommandResult

if TYPE_CHECKING:
    from pathlib import Path

# Each WS-Management Send carries base64 input inside one envelope; the default
# MaxEnvelopeSizekb is 500, so 128 KiB of raw input per message stays well inside it.
# https://learn.microsoft.com/windows/win32/winrm/installation-and-configuration-for-windows-remote-management
_STDIN_CHUNK = 128 * 1024
# Longest one WS-Management Receive may block, in seconds.
_RECEIVE_WAIT = 20
# Failures pywinrm can raise while releasing a command or shell: WS-Management faults,
# transport errors, its RelatesTo response assertions, and HTTP errors.
_CLEANUP_ERRORS = (
    WinRMError,
    WinRMTransportError,
    WinRMOperationTimeoutError,
    AssertionError,
    requests.RequestException,
    OSError,
)


def _remaining(deadline: float) -> float:
    """Return the seconds left before ``deadline``.

    Raises:
        TimeoutError: The deadline has passed.
    """
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError("Remote Command Timed Out")
    return remaining


def _release(protocol: Any, shell: str, command: str | None) -> None:
    """Release a command and its shell without masking the operation's own error.

    A release failure is logged by type only; the remote shell then expires on
    the server's idle timeout.
    """
    steps = [] if command is None else [lambda: protocol.cleanup_command(shell, command)]
    for step in [*steps, lambda: protocol.close_shell(shell)]:
        try:
            step()
        except _CLEANUP_ERRORS as error:
            logger.debug("WinRM Cleanup Failed: {}", type(error).__name__)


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
            # One Receive blocks up to the operation timeout, so a short cap keeps the
            # whole-operation deadline accurate; pywinrm requires the read timeout above it.
            operation_timeout_sec=_RECEIVE_WAIT,
            read_timeout_sec=_RECEIVE_WAIT + 10,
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

        Like the SSH and local transports, the remote command line holds only
        the fixed launcher from :data:`POWERSHELL_ARGUMENTS`; the program and
        secret travel on standard input. Embedding them in ``-EncodedCommand``
        would exceed the 32,767-character Windows command line limit for large
        programs and expose the secret in process arguments.

        Args:
            script: Program text.
            max_output: Maximum combined captured output in bytes.
            secret: Value exposed as ``$opSecret``; never part
                of the program text or process arguments.

        Raises:
            TimeoutError: The program exceeded the configured deadline.
            ValueError: The output exceeded its bound.
        """
        max_output = self.config.max_output if max_output is None else max_output
        if type(max_output) is not int or max_output < 1:
            raise ValueError("Invalid Output Limit")
        payload = program(script, secret)
        deadline = time.monotonic() + self.config.timeout
        protocol = self._connected().protocol
        shell = protocol.open_shell()
        command: str | None = None
        try:
            command = protocol.run_command(
                shell, "powershell.exe", POWERSHELL_ARGUMENTS, console_mode_stdin=False, skip_cmd_shell=True
            )
            for offset in range(0, len(payload), _STDIN_CHUNK):
                _remaining(deadline)
                end = offset + _STDIN_CHUNK >= len(payload)
                protocol.send_command_input(shell, command, payload[offset : offset + _STDIN_CHUNK], end=end)
            return self._collect(protocol, shell, command, deadline, max_output)
        finally:
            _release(protocol, shell, command)

    @staticmethod
    def _collect(protocol: Any, shell: str, command: str, deadline: float, max_output: int) -> CommandResult:
        """Poll command output until it finishes, enforcing the deadline and output bound."""
        stdout, stderr = bytearray(), bytearray()
        while True:
            # Each Receive blocks at most until the deadline, rounded up to whole seconds.
            protocol.operation_timeout_sec = max(1, min(_RECEIVE_WAIT, math.ceil(_remaining(deadline))))
            try:
                out, err, status, done = protocol.get_command_output_raw(shell, command)
            except WinRMOperationTimeoutError:
                # WS-Management reports an idle receive this way; the command is still running.
                continue
            stdout.extend(out)
            stderr.extend(err)
            if len(stdout) + len(stderr) > max_output:
                raise ValueError("Remote Output Limit Exceeded")
            if done:
                return CommandResult(status, bytes(stdout), bytes(stderr))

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
            "if ($b.Length -gt " + str(max_bytes) + ") { throw 'operation: Remote File Limit Exceeded' };"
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
        # The content rides in the standard-input secret slot, so no command line limit applies.
        encoded = base64.b64encode(source.read_bytes()).decode("ascii")
        result = self.powershell(
            ps_options({"path": destination})
            + f"[IO.File]::WriteAllBytes($q.path,[Convert]::FromBase64String({SECRET_VARIABLE}))",
            secret=encoded,
        )
        if result.exit_code != 0:
            raise RuntimeError(f"Remote File Write Failed: Exit {result.exit_code}")
