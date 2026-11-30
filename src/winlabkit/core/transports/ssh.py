# winlabkit/core/transports/ssh.py

"""Provide bounded SSH execution and file transfer for reusable harnesses."""

from __future__ import annotations

# Built-in imports
import os
import threading
import time
from contextlib import contextmanager, suppress
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any, Self

# External library imports
import paramiko

# Local application/library specific imports
from ..utils.powershell import POWERSHELL_ARGUMENTS, check_status, decode_json, program
from ..utils.validation import new_private_file, remote_path, validate_endpoint
from .base import CommandResult

if TYPE_CHECKING:
    from collections.abc import Iterator


class UnknownHostKeyError(paramiko.SSHException):
    """Require explicit acceptance of an unknown SSH host key."""


class _RejectUnknownHostKey(paramiko.MissingHostKeyPolicy):
    def missing_host_key(self, client: paramiko.SSHClient, hostname: str, key: paramiko.PKey) -> None:
        """Reject an unrecognized server without including its response in errors."""
        raise UnknownHostKeyError("Unknown SSH Host Key; Select --accept-new To Trust A New Key")


@dataclass(frozen=True, slots=True)
class SshConfig:
    """Describe one explicitly selected SSH endpoint and its credentials."""

    host: str
    username: str
    port: int = 22
    password: str | None = field(default=None, repr=False)
    identity: Path | None = None
    known_hosts: Path = field(default_factory=lambda: Path.home() / ".ssh" / "known_hosts")
    accept_new: bool = False
    timeout: float = 30
    max_output: int = 128 * 1024**2

    def __post_init__(self) -> None:
        """Reject invalid connection options before opening a socket."""
        validate_endpoint(self.host, self.port, self.timeout)
        if type(self.max_output) is not int or self.max_output < 1:
            raise ValueError("Invalid Output Limit")
        if not self.username or any(value in self.username for value in ("\r", "\n", "\0")):
            raise ValueError("Invalid Connection Options")


class WindowsSession:
    """Own an authenticated SSH connection and release it as a context manager.

    Args:
        config: Endpoint, authentication, and host-key verification settings
    """

    def __init__(self, config: SshConfig) -> None:
        self.config = config
        self._client: paramiko.SSHClient | None = None

    def __enter__(self) -> Self:
        """Verify the host key and authenticate the selected endpoint."""
        client = paramiko.SSHClient()
        client.set_missing_host_key_policy(_RejectUnknownHostKey())
        client.load_system_host_keys()
        known = self.config.known_hosts.expanduser()
        if known.exists():
            client.load_host_keys(str(known))
        elif self.config.accept_new:
            known.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            descriptor = os.open(known, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            os.close(descriptor)
            client.load_host_keys(str(known))
        if self.config.accept_new:
            client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        try:
            client.connect(
                self.config.host,
                port=self.config.port,
                username=self.config.username,
                password=self.config.password,
                key_filename=str(self.config.identity.expanduser()) if self.config.identity else None,
                timeout=self.config.timeout,
                auth_timeout=self.config.timeout,
                banner_timeout=self.config.timeout,
                channel_timeout=self.config.timeout,
                allow_agent=self.config.identity is None and self.config.password is None,
                look_for_keys=self.config.identity is None and self.config.password is None,
            )
        except BaseException:
            client.close()
            raise
        self._client = client
        return self

    def __exit__(self, *_: object) -> None:
        """Release the SSH connection and every channel it owns."""
        if self._client is not None:
            self._client.close()
            self._client = None

    def _connected(self) -> paramiko.SSHClient:
        """Require an open context before any network operation."""
        if self._client is None:
            raise RuntimeError("SSH Session Is Not Connected")
        return self._client

    def execute(self, command: str, input_data: bytes = b"", *, max_output: int | None = None) -> CommandResult:
        """Run a remote command while draining both output streams.

        Args:
            command: Command interpreted by the selected host's SSH server
            input_data: Bytes supplied on standard input
            max_output: Maximum combined captured output in bytes

        Returns:
            Remote exit status and both output streams

        Raises:
            TimeoutError: The operation exceeded the configured deadline
            ValueError: The output exceeded its explicit bound
        """
        max_output = self.config.max_output if max_output is None else max_output
        if not command or "\0" in command or max_output < 1:
            raise ValueError("Invalid Output Limit")
        transport = self._connected().get_transport()
        if transport is None:
            raise RuntimeError("SSH Transport Is Closed")
        channel = transport.open_session(timeout=self.config.timeout)
        channel.settimeout(self.config.timeout)
        sender_error: list[Exception] = []

        def send() -> None:
            """Feed stdin independently so a verbose command cannot deadlock."""
            try:
                if input_data:
                    channel.sendall(input_data)
                channel.shutdown_write()
            except (OSError, paramiko.SSHException) as error:
                sender_error.append(error)

        stdout, stderr = bytearray(), bytearray()
        deadline = time.monotonic() + self.config.timeout
        sender: threading.Thread | None = None
        try:
            channel.exec_command(command)
            sender = threading.Thread(target=send, daemon=True)
            sender.start()
            while True:
                if time.monotonic() >= deadline:
                    raise TimeoutError("Remote Command Timed Out")
                received = False
                if channel.recv_ready():
                    stdout.extend(channel.recv(65536))
                    received = True
                if channel.recv_stderr_ready():
                    stderr.extend(channel.recv_stderr(65536))
                    received = True
                if len(stdout) + len(stderr) > max_output:
                    raise ValueError("Remote Output Limit Exceeded")
                if channel.exit_status_ready() and not channel.recv_ready() and not channel.recv_stderr_ready():
                    break
                if not received:
                    time.sleep(0.005)
            if sender_error:
                raise OSError("Remote Standard Input Failed") from sender_error[0]
            return CommandResult(channel.recv_exit_status(), bytes(stdout), bytes(stderr))
        finally:
            # A server may drop the transport right after the exit status; closing
            # an already-dead channel must not replace the result or original error.
            with suppress(EOFError, OSError, paramiko.SSHException):
                channel.close()
            if sender is not None:
                sender.join(timeout=1)

    def powershell(self, script: str, *, max_output: int | None = None, secret: str | None = None) -> CommandResult:
        """Run UTF-8 PowerShell source through stdin, preserving its exit status.

        Args:
            script: Program text, delivered on standard input rather than argv.
            max_output: Maximum combined captured output in bytes.
            secret: Value exposed as ``$opSecret``; sent after the
                program on standard input and never part of its text.
        """
        command = " ".join(("powershell.exe", *POWERSHELL_ARGUMENTS))
        return self.execute(command, program(script, secret), max_output=max_output)

    def powershell_json(self, script: str, *, secret: str | None = None) -> Any:
        """Decode one successful PowerShell JSON result without logging content."""
        result = self.powershell(script, secret=secret)
        check_status(result.exit_code, result.stderr)
        return decode_json(result.stdout)

    @contextmanager
    def _sftp(self) -> Iterator[paramiko.SFTPClient]:
        """Close the SFTP channel when its whole-operation deadline expires."""
        with self._connected().open_sftp() as sftp:
            channel = sftp.get_channel()
            channel.settimeout(self.config.timeout)
            expired = threading.Event()

            def expire() -> None:
                expired.set()
                channel.close()

            timer = threading.Timer(self.config.timeout, expire)
            timer.daemon = True
            timer.start()
            try:
                yield sftp
                if expired.is_set():
                    raise TimeoutError("File Transfer Timed Out")
            except (OSError, EOFError, paramiko.SSHException):
                if expired.is_set():
                    raise TimeoutError("File Transfer Timed Out") from None
                raise
            finally:
                timer.cancel()

    def put(self, source: Path, destination: str, *, max_bytes: int = 1024**3) -> None:
        """Upload a local file to exactly the specified remote path.

        Backslashes become forward slashes for SFTP. Windows file names cannot
        contain either separator, so the target path is unchanged.
        """
        destination = remote_path(destination).replace("\\", "/")
        source = source.expanduser()
        if max_bytes < 1 or not source.is_file() or source.stat().st_size > max_bytes:
            raise ValueError("Invalid Upload Size Or Source")
        with self._sftp() as sftp:
            sftp.put(str(source), destination, confirm=True)

    def get(self, source: str, destination: Path, *, max_bytes: int = 1024**3) -> None:
        """Download into a new owner-only file without overwriting evidence.

        Backslashes become forward slashes for SFTP, as in :meth:`put`.
        """
        source = remote_path(source).replace("\\", "/")
        if max_bytes < 1:
            raise ValueError("Invalid Download Limit")
        destination = destination.expanduser()
        output = new_private_file(destination)
        try:
            with output, self._sftp() as sftp:
                if (sftp.stat(source).st_size or 0) > max_bytes:
                    raise ValueError("Remote File Limit Exceeded")

                def progress(transferred: int, _: int) -> None:
                    if transferred > max_bytes:
                        raise ValueError("Remote File Limit Exceeded")

                sftp.getfo(source, output, callback=progress, prefetch=False)
        except BaseException:
            destination.unlink(missing_ok=True)
            raise
