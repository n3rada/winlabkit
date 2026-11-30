"""WinRM transport tests with a fake WS-Management protocol."""

from __future__ import annotations

# Built-in imports
import base64
from typing import TYPE_CHECKING, Any
from unittest.mock import patch

# External library imports
import pytest
import requests
from winrm.exceptions import WinRMOperationTimeoutError

# Local application/library specific imports
from winlabkit.core.transports.winrm import _STDIN_CHUNK, WinRmConfig, WinRmSession
from winlabkit.core.utils.powershell import POWERSHELL_ARGUMENTS, program

if TYPE_CHECKING:
    from pathlib import Path


class FakeProtocol:
    def __init__(self, outputs: list[Any]) -> None:
        self.outputs = outputs
        self.commands: list[tuple[str, tuple[str, ...], dict[str, Any]]] = []
        self.stdin: list[tuple[bytes, bool]] = []
        self.cleaned = False
        self.closed = False

    def open_shell(self) -> str:
        return "shell"

    def run_command(self, shell: str, command: str, arguments: Any = (), **options: Any) -> str:
        self.commands.append((command, tuple(arguments), options))
        return "command"

    def send_command_input(self, shell: str, command: str, data: bytes, end: bool = False) -> None:
        self.stdin.append((data, end))

    def get_command_output_raw(self, shell: str, command: str) -> tuple[bytes, bytes, int, bool]:
        value = self.outputs.pop(0)
        if isinstance(value, Exception):
            raise value
        return value

    def cleanup_command(self, shell: str, command: str) -> None:
        self.cleaned = True

    def close_shell(self, shell: str) -> None:
        self.closed = True


def _session(protocol: FakeProtocol, **config: Any) -> WinRmSession:
    session = WinRmSession(WinRmConfig("192.0.2.1", "user", "test-secret", **config))
    session._session = type("Session", (), {"protocol": protocol})()
    return session


def test_program_and_secret_travel_on_stdin_not_the_command_line() -> None:
    script = "Write-Output 'x';" * 20000  # Far beyond the 32,767-character command line limit.
    protocol = FakeProtocol([WinRMOperationTimeoutError(), (b"out", b"", 0, False), (b"put", b"err", 3, True)])
    result = _session(protocol).powershell(script, secret="hidden-value")
    command, arguments, options = protocol.commands[0]
    assert (command, arguments) == ("powershell.exe", POWERSHELL_ARGUMENTS)
    assert options == {"console_mode_stdin": False, "skip_cmd_shell": True}
    assert "hidden-value" not in " ".join(arguments)
    sent = b"".join(data for data, _ in protocol.stdin)
    assert sent == program(script, "hidden-value")
    assert all(len(data) <= _STDIN_CHUNK for data, _ in protocol.stdin)
    assert [end for _, end in protocol.stdin] == [False] * (len(protocol.stdin) - 1) + [True]
    assert (result.exit_code, result.stdout, result.stderr) == (3, b"output", b"err")
    assert protocol.cleaned and protocol.closed


def test_output_bound_is_enforced_while_polling() -> None:
    protocol = FakeProtocol([(b"x" * 10, b"", 0, False), (b"y" * 10, b"", 0, True)])
    with pytest.raises(ValueError, match="Output Limit"):
        _session(protocol).powershell("1", max_output=15)
    assert protocol.cleaned and protocol.closed


class Clock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


class BlockingProtocol(FakeProtocol):
    """Simulate a server that never finishes: every Receive blocks for the full operation timeout."""

    def __init__(self, clock: Clock, *, send_cost: float = 0.0) -> None:
        super().__init__([])
        self.clock = clock
        self.send_cost = send_cost
        self.operation_timeout_sec = 20

    def send_command_input(self, shell: str, command: str, data: bytes, end: bool = False) -> None:
        self.clock.now += self.send_cost
        super().send_command_input(shell, command, data, end)

    def get_command_output_raw(self, shell: str, command: str) -> tuple[bytes, bytes, int, bool]:
        self.clock.now += self.operation_timeout_sec
        raise WinRMOperationTimeoutError()


def test_receives_never_block_past_the_deadline() -> None:
    clock = Clock()
    protocol = BlockingProtocol(clock)
    start = clock.now
    with patch("winlabkit.core.transports.winrm.time.monotonic", clock), pytest.raises(TimeoutError):
        _session(protocol, timeout=45).powershell("1")
    # Without capping each Receive, the last one could block a whole operation timeout past the deadline.
    assert clock.now - start <= 45 + 1
    assert protocol.cleaned and protocol.closed


def test_stdin_stops_at_the_deadline() -> None:
    clock = Clock()
    protocol = BlockingProtocol(clock, send_cost=4.0)
    with patch("winlabkit.core.transports.winrm.time.monotonic", clock), pytest.raises(TimeoutError):
        _session(protocol, timeout=10).powershell("x" * (_STDIN_CHUNK * 10))
    assert len(protocol.stdin) == 3
    assert protocol.cleaned and protocol.closed


class FailingCleanup(FakeProtocol):
    def cleanup_command(self, shell: str, command: str) -> None:
        raise AssertionError("RelatesTo mismatch")

    def close_shell(self, shell: str) -> None:
        raise requests.ConnectionError("Transport Closed")


def test_cleanup_failures_never_mask_the_primary_error() -> None:
    protocol = FailingCleanup([(b"x" * 10, b"", 0, True)])
    with pytest.raises(ValueError, match="Output Limit"):
        _session(protocol).powershell("1", max_output=5)


def test_cleanup_failures_do_not_discard_a_result() -> None:
    protocol = FailingCleanup([(b"ok", b"", 0, True)])
    assert _session(protocol).powershell("1").stdout == b"ok"


def test_put_sends_content_through_the_secret_slot(tmp_path: Path) -> None:
    source = tmp_path / "data.bin"
    source.write_bytes(bytes(range(256)) * 400)  # 100 KiB, which no longer fits in -EncodedCommand.
    protocol = FakeProtocol([(b"", b"", 0, True)])
    _session(protocol).put(source, "C:\\Temp\\data.bin")
    sent = b"".join(data for data, _ in protocol.stdin)
    program_text, secret = sent.split(b"\0", 1)
    assert base64.b64decode(secret) == source.read_bytes()
    assert b"WriteAllBytes" in program_text and source.read_bytes()[:64] not in program_text
