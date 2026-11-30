"""Command-specific deadline defaults and early credential checks."""

from __future__ import annotations

# Built-in imports
from unittest.mock import patch

# External library imports
import pytest

# Local application/library specific imports
from winlabkit.cli import main
from winlabkit.cli.arguments import parse_arguments
from winlabkit.cli.hyperv import _run_lab
from winlabkit.cli.profiles import _profile_values
from winlabkit.core.store import ProfileStore, store_path


@pytest.mark.parametrize(
    ("argv", "expected"),
    [
        (["--local", "vm", "checkpoint", "lab", "clean"], 600),
        (["--local", "vm", "restore", "lab", "clean"], 600),
        (["--local", "vm", "checkpoint-remove", "lab", "clean"], 600),
        (["--local", "vm", "list"], 60),
        (["--local", "--timeout", "30", "vm", "checkpoint", "lab", "clean"], 30),
        (["--local", "--time", "300", "vm", "checkpoint", "lab", "clean"], 300),
        (["--local", "--timeout", "60", "vm", "checkpoint", "lab", "clean"], 60),
        (["--local", "vm", "lab", "--edition", "windows-11"], 2400),
        (["--local", "vm", "provision", "lab", "--provision-timeout", "900"], 900),
        (["--local", "--timeout=45", "vm", "provision", "lab"], 45),
        (["doctor"], 60),
    ],
)
def test_timeout_defaults_follow_the_command(argv: list[str], expected: float) -> None:
    assert parse_arguments(argv).timeout == expected


def test_profile_timeout_wins_over_command_defaults() -> None:
    with ProfileStore(store_path(None)) as store:
        store.save("hv", {"host": "192.0.2.4", "username": "admin", "timeout": 45})
    assert parse_arguments(["--profile", "hv", "vm", "checkpoint", "lab", "clean"]).timeout == 45


def test_profile_add_does_not_pin_the_default_timeout() -> None:
    implicit = parse_arguments(["--host", "192.0.2.4", "--username", "admin", "profile", "add", "lab"])
    explicit = parse_arguments(
        ["--host", "192.0.2.4", "--username", "admin", "--timeout", "90", "profile", "add", "lab"]
    )
    assert "timeout" not in _profile_values(implicit)
    assert _profile_values(explicit)["timeout"] == 90


def test_defaults_init_rejects_an_unset_variable_by_name(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("WLK_ADMIN_PW", "Adm1n-Pw!")
    monkeypatch.delenv("WLK_UNSET_PW", raising=False)
    argv = ["vm", "defaults", "init", "--admin-password-env", "WLK_ADMIN_PW", "--lowpriv-password-env", "WLK_UNSET_PW"]
    with patch("winlabkit.cli.logger") as log:
        assert main(argv) == 2
    message = log.error.call_args.args[1]
    assert message == "Environment Variable WLK_UNSET_PW Is Not Set"
    assert "Adm1n-Pw!" not in message


def test_lab_checks_password_variables_before_downloading(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("WLK_UNSET_PW", raising=False)
    args = parse_arguments(["--local", "vm", "lab", "--edition", "windows-11", "--admin-password-env", "WLK_UNSET_PW"])
    with (
        patch("winlabkit.cli.hyperv.acquire_iso", side_effect=AssertionError("Downloaded")) as acquire,
        pytest.raises(ValueError, match="WLK_UNSET_PW Is Not Set"),
    ):
        _run_lab(args, out=None)
    acquire.assert_not_called()
