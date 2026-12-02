"""Check positional host parsing without opening transports."""

from __future__ import annotations

# External library imports
import pytest

# Local application/library specific imports
from winlabkit.cli.arguments import parse_arguments, resolve_credentials
from winlabkit.cli.targets import selected_target


@pytest.mark.parametrize("host", ["192.0.2.1", "server.example.test", "2001:db8::1"])
def test_host_can_be_first_argument(host: str) -> None:
    args = parse_arguments([host, "--username", "user", "--password", "test-secret", "host", "collect"])
    assert args.host == host
    assert selected_target(args) == "host"
    assert resolve_credentials(args, protocol=True).password == "test-secret"


@pytest.mark.parametrize("argv", [["doctor"], ["profile", "list"], ["host", "list"], ["--local", "host", "collect"]])
def test_existing_commands_are_not_interpreted_as_hostnames(argv: list[str]) -> None:
    assert parse_arguments(argv).host is None


def test_positional_host_cannot_be_replaced() -> None:
    with pytest.raises(ValueError, match="Positional Host Cannot Be Overridden"):
        parse_arguments(["192.0.2.1", "--host", "192.0.2.2", "connect"])


def test_positional_host_cannot_be_combined_with_local() -> None:
    args = parse_arguments(["192.0.2.1", "--local", "host", "collect"])
    with pytest.raises(ValueError, match="Select Exactly One Target"):
        selected_target(args)
