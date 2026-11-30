"""Check remote command results without connecting to a host."""

from __future__ import annotations

# Built-in imports
from unittest.mock import Mock

# External library imports
import pytest

# Local application/library specific imports
from winlabkit.cli.arguments import parse_arguments
from winlabkit.cli.remote import run_reboot
from winlabkit.cli.targets import Target
from winlabkit.core.transports.base import CommandResult, PowerShellSession
from winlabkit.core.utils.powershell import RemoteError


def test_failed_reboot_is_not_reported_as_success() -> None:
    args = parse_arguments(["192.0.2.1", "reboot"])
    session = Mock(spec=PowerShellSession)
    session.powershell.return_value = CommandResult(1, b"", b"private command output")
    out = Mock()
    with pytest.raises(RemoteError, match=r"^PowerShell Exited With Status 1$"):
        run_reboot(args, Target("ssh", session), out)
    out.result.assert_not_called()


def test_force_reboot_requires_explicit_flag() -> None:
    args = parse_arguments(["192.0.2.1", "reboot", "--force"])
    session = Mock(spec=PowerShellSession)
    session.powershell.return_value = CommandResult(0, b"", b"")
    out = Mock()
    assert run_reboot(args, Target("ssh", session), out) == 0
    session.powershell.assert_called_once_with("Restart-Computer -Force -ErrorAction Stop")
    out.result.assert_called_once_with({"rebooted": True})
