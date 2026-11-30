# winlabkit/core/transports/local.py

"""Run bounded PowerShell programs on this Windows machine without a shell."""

from __future__ import annotations

# Built-in imports
import math
import os
import shutil
import subprocess
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import IO, TYPE_CHECKING, Any, Self

# Local application/library specific imports
from ..utils.powershell import POWERSHELL_ARGUMENTS, check_status, decode_json, program
from ..utils.system import system_binary
from ..utils.validation import new_private_file, remote_path
from .base import CommandResult

if TYPE_CHECKING:
    import io

_CHUNK = 65536


def _is_elevated() -> bool:
    """Return whether the current process holds an Administrator token."""
    import ctypes

    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except (AttributeError, OSError):
        return False


@dataclass(frozen=True, slots=True)
class LocalConfig:
    """Describe local execution limits. ``host`` is a display name only.

    Args:
        host: Display name for the local endpoint.
        timeout: Whole-operation deadline in seconds.
        max_output: Maximum combined captured output in bytes.
    """

    host: str = "localhost"
    timeout: float = 60
    max_output: int = 128 * 1024**2

    def __post_init__(self) -> None:
        """Reject invalid deadlines and output bounds."""
        if not math.isfinite(self.timeout) or self.timeout <= 0:
            raise ValueError("Invalid Connection Options")
        if type(self.max_output) is not int or self.max_output < 1:
            raise ValueError("Invalid Output Limit")


class LocalPowerShellSession:
    """Run PowerShell on the current Windows machine as the current user.

    The session satisfies :class:`~winlabkit.core.transports.base.PowerShellSession`.
    Each program runs in its own ``powershell.exe`` process started from an
    argument list without a shell. Programs that exceed the deadline or the
    output bound are terminated together with their child processes.

    Args:
        config: Execution limits. Defaults to :class:`LocalConfig`.
    """

    def __init__(self, config: LocalConfig | None = None) -> None:
        self.config = config or LocalConfig()
        self._powershell: Path | None = None
        self._sudo: Path | None = None

    def __enter__(self) -> Self:
        """Locate Windows PowerShell and auto-detect inline sudo.

        When the current process is not already elevated and Windows native
        ``sudo`` is configured in inline mode, every command is transparently
        prefixed with ``sudo``.

        Raises:
            ValueError: Local sessions require Windows.
            FileNotFoundError: ``powershell.exe`` is missing.
        """
        if os.name != "nt":
            raise ValueError("Local Sessions Require Windows")
        executable = system_binary("WindowsPowerShell", "v1.0", "powershell.exe")
        if not executable.is_file():
            raise FileNotFoundError("Windows PowerShell Is Unavailable")
        self._powershell = executable
        if not _is_elevated():
            from ..platform import _detect_sudo

            installed, mode = _detect_sudo()
            if installed and mode == 3:
                self._sudo = system_binary("sudo.exe")
        return self

    def __exit__(self, *_: object) -> None:
        """Forget the located executables."""
        self._powershell = None
        self._sudo = None

    def powershell(self, script: str, *, max_output: int | None = None, secret: str | None = None) -> CommandResult:
        """Run one program and return its exit status and both output streams.

        Args:
            script: Program text, delivered on standard input rather than argv.
            max_output: Maximum combined captured output in bytes.
            secret: Value exposed as ``$winlabkitSecret`` and never part of the
                program text.

        Raises:
            TimeoutError: The program exceeded the configured deadline.
            ValueError: The output exceeded its bound.
        """
        if self._powershell is None:
            raise RuntimeError("Local Session Is Not Open")
        limit = self.config.max_output if max_output is None else max_output
        if limit < 1:
            raise ValueError("Invalid Output Limit")
        argv = [str(self._powershell), *POWERSHELL_ARGUMENTS]
        if self._sudo is not None:
            argv = [str(self._sudo), *argv]
        return self._run(argv, program(script, secret), limit)

    def powershell_json(self, script: str, *, secret: str | None = None) -> Any:
        """Decode one successful PowerShell JSON result without logging content."""
        result = self.powershell(script, secret=secret)
        check_status(result.exit_code, result.stderr)
        return decode_json(result.stdout)

    def get(self, source: str, destination: Path, *, max_bytes: int = 1024**3) -> None:
        """Copy a local file into a new owner-only file without overwriting evidence."""
        origin = Path(remote_path(source))
        if max_bytes < 1:
            raise ValueError("Invalid Download Limit")
        destination = destination.expanduser()
        with origin.open("rb") as reader:
            if os.fstat(reader.fileno()).st_size > max_bytes:
                raise ValueError("Remote File Limit Exceeded")
            output = new_private_file(destination)
            try:
                with output:
                    copied = 0
                    while chunk := reader.read(_CHUNK):
                        copied += len(chunk)
                        if copied > max_bytes:
                            raise ValueError("Remote File Limit Exceeded")
                        output.write(chunk)
            except BaseException:
                destination.unlink(missing_ok=True)
                raise

    def put(self, source: Path, destination: str, *, max_bytes: int = 1024**3) -> None:
        """Copy a local file to exactly the specified path, like an SFTP upload."""
        target = Path(remote_path(destination))
        source = source.expanduser()
        if max_bytes < 1 or not source.is_file() or source.stat().st_size > max_bytes:
            raise ValueError("Invalid Upload Size Or Source")
        shutil.copyfile(source, target)

    def _run(self, argv: list[str], stdin: bytes, limit: int) -> CommandResult:
        """Drive one process to completion within the deadline and output bound.

        ``PSModulePath`` is dropped from the child environment: a value inherited
        from PowerShell 7 makes Windows PowerShell 5.1 load incompatible core
        modules. Without it, Windows PowerShell rebuilds its default module path.
        """
        environment = {key: value for key, value in os.environ.items() if key.upper() != "PSMODULEPATH"}
        process = subprocess.Popen(
            argv,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=environment,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        streams = (bytearray(), bytearray())
        lock = threading.Lock()
        exceeded = threading.Event()

        def drain(pipe: io.BufferedReader, buffer: bytearray) -> None:
            while chunk := pipe.read1(_CHUNK):
                with lock:
                    buffer.extend(chunk)
                    if len(streams[0]) + len(streams[1]) > limit:
                        exceeded.set()
                        return

        def feed(pipe: IO[bytes]) -> None:
            try:
                pipe.write(stdin)
                pipe.close()
            except OSError:
                # The process exited before reading all input; its status reports why.
                return

        workers = [
            threading.Thread(target=drain, args=(process.stdout, streams[0]), daemon=True),
            threading.Thread(target=drain, args=(process.stderr, streams[1]), daemon=True),
            threading.Thread(target=feed, args=(process.stdin,), daemon=True),
        ]
        for worker in workers:
            worker.start()
        deadline = time.monotonic() + self.config.timeout
        try:
            while process.poll() is None:
                if exceeded.is_set():
                    raise ValueError("Remote Output Limit Exceeded")
                if time.monotonic() >= deadline:
                    raise TimeoutError("Local Command Timed Out")
                time.sleep(0.01)
            for worker in workers[:2]:
                worker.join(timeout=max(0.0, deadline - time.monotonic()))
            if exceeded.is_set():
                raise ValueError("Remote Output Limit Exceeded")
            return CommandResult(process.returncode, bytes(streams[0]), bytes(streams[1]))
        finally:
            if process.poll() is None:
                _terminate_tree(process)
            for pipe in (process.stdin, process.stdout, process.stderr):
                if pipe is not None:
                    pipe.close()


def _terminate_tree(process: subprocess.Popen[bytes]) -> None:
    """Stop a process and every descendant it started.

    ``taskkill /T`` terminates the whole tree, as documented in
    https://learn.microsoft.com/windows-server/administration/windows-commands/taskkill
    """
    taskkill = system_binary("taskkill.exe")
    try:
        subprocess.run(
            [str(taskkill), "/T", "/F", "/PID", str(process.pid)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=10,
            check=False,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except (OSError, subprocess.TimeoutExpired):
        process.kill()
    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait(timeout=5)
