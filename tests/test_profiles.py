"""Exercise stored profiles through the public CLI argument boundary."""

from __future__ import annotations

# Built-in imports
from pathlib import Path
from unittest.mock import Mock

# External library imports
import pytest

# Local application/library specific imports
from winlabkit.cli.arguments import parse_arguments, password_selected, resolve_credentials
from winlabkit.cli.mssql import _build_config
from winlabkit.cli.profiles import _profile_values
from winlabkit.core.store import ProfileStore


@pytest.fixture
def saved_profile(tmp_path: Path) -> list[str]:
    path = tmp_path / "profiles.db"
    with ProfileStore(path) as store:
        store.save(
            "target",
            {
                "host": "192.0.2.1",
                "username": "example-user",
                "transport": "ssh",
                "port": 2222,
                "identity": str(tmp_path / "identity"),
                "password": "stored-secret",
            },
        )
    assert b"stored-secret" not in path.read_bytes()
    return ["--store", str(path), "--profile", "target"]


def test_saved_profile_reuses_selected_credentials(saved_profile: list[str]) -> None:
    args = parse_arguments([*saved_profile, "host", "collect"])
    assert args.port == 2222
    assert resolve_credentials(args, protocol=True).password == "stored-secret"


def test_positional_host_must_match_saved_profile(saved_profile: list[str]) -> None:
    assert parse_arguments(["192.0.2.1", *saved_profile, "host", "collect"]).host == "192.0.2.1"
    with pytest.raises(ValueError, match="Profile Host Cannot Be Overridden"):
        parse_arguments(["192.0.2.2", *saved_profile, "host", "collect"])


@pytest.mark.parametrize("target", [["192.0.2.1"], ["--host", "192.0.2.1"]])
def test_exact_host_autodetects_saved_profile(saved_profile: list[str], target: list[str]) -> None:
    args = parse_arguments([*target, *saved_profile[:2], "host", "collect"])
    assert args.profile == "target"
    assert args.username == "example-user"
    assert args.port == 2222
    assert resolve_credentials(args, protocol=True).password == "stored-secret"


def test_autodetected_profile_still_obeys_explicit_credentials(saved_profile: list[str]) -> None:
    args = parse_arguments(["192.0.2.1", *saved_profile[:2], "--password", "replacement", "host", "collect"])
    assert args.profile == "target"
    assert resolve_credentials(args, protocol=True).password == "replacement"
    assert not args.profile_credentials


def test_sql_uses_credentials_without_inheriting_ssh_port(saved_profile: list[str]) -> None:
    args = parse_arguments(["192.0.2.1", *saved_profile[:2], "mssql", "--windows-auth", "info"])
    config = _build_config(args)
    assert config.port == 1433
    assert config.password == "stored-secret"
    args = parse_arguments(["192.0.2.1", *saved_profile[:2], "--port", "1444", "mssql", "info"])
    assert _build_config(args).port == 1444


def test_another_endpoint_does_not_reuse_profile(saved_profile: list[str]) -> None:
    args = parse_arguments(["192.0.2.2", *saved_profile[:2], "connect"])
    assert args.profile is None
    assert args.username is None
    assert not args.profile_credentials


def test_profile_matching_does_not_decrypt_secrets(saved_profile: list[str]) -> None:
    box = Mock()
    with ProfileStore(Path(saved_profile[1]), box=box) as store:
        assert store.matching_profiles("192.0.2.1") == ["target"]
    box.open.assert_not_called()


def test_ambiguous_profiles_require_identity_or_explicit_selection(
    saved_profile: list[str], capsys: pytest.CaptureFixture[str]
) -> None:
    with ProfileStore(Path(saved_profile[1])) as store:
        store.save("other", {"host": "192.0.2.1", "username": "other-user", "password": "other-secret"})
    with pytest.raises(SystemExit) as error:
        parse_arguments(["192.0.2.1", *saved_profile[:2], "connect"])
    assert error.value.code == 2
    assert "Several Profiles Match This Host" in capsys.readouterr().err
    args = parse_arguments(["192.0.2.1", *saved_profile[:2], "--username", "other-user", "connect"])
    assert args.profile == "other"
    assert resolve_credentials(args, protocol=True).password == "other-secret"


def test_unmatched_explicit_username_does_not_select_other_account(saved_profile: list[str]) -> None:
    args = parse_arguments(["192.0.2.1", *saved_profile[:2], "--username", "new-user", "connect"])
    assert args.profile is None
    assert not args.profile_credentials


@pytest.mark.parametrize("transport", ["wmi", "winrm"])
def test_changing_transport_clears_inherited_ssh_options(saved_profile: list[str], transport: str) -> None:
    args = parse_arguments([*saved_profile, "--transport", transport, "host", "collect"])
    assert args.port is None
    assert args.identity is None
    assert resolve_credentials(args, protocol=True).password == "stored-secret"


def test_explicit_port_survives_transport_override(saved_profile: list[str]) -> None:
    args = parse_arguments([*saved_profile, "--transport", "winrm", "--port", "8443", "host", "collect"])
    assert args.port == 8443


def test_explicit_hash_disables_stored_password(saved_profile: list[str], monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TEST_HASH", "a" * 32)
    args = parse_arguments([*saved_profile, "--nt-hash-env", "TEST_HASH", "host", "collect"])
    credentials = resolve_credentials(args, protocol=True)
    assert not credentials.password
    assert credentials.nt_hash == "a" * 32
    assert args.identity is None


@pytest.mark.parametrize("password", ["replacement-secret", ""])
def test_direct_password_overrides_saved_credentials(saved_profile: list[str], password: str) -> None:
    args = parse_arguments([*saved_profile, "--password", password, "host", "collect"])
    assert resolve_credentials(args, protocol=True).password == password
    assert password_selected(args)
    assert args.identity is None
    assert args.profile_credentials == {}


@pytest.mark.parametrize("flag", ["--hashes", "-hashes"])
@pytest.mark.parametrize("value", ["a" * 32, "b" * 32 + ":" + "a" * 32])
def test_direct_ntlm_hashes_override_saved_credentials(saved_profile: list[str], flag: str, value: str) -> None:
    args = parse_arguments([*saved_profile, flag, value, "host", "collect"])
    credentials = resolve_credentials(args, protocol=True)
    assert credentials.nt_hash == "a" * 32
    assert credentials.lm_hash == ("b" * 32 if ":" in value else "")
    assert not credentials.password
    assert not password_selected(args)
    assert args.identity is None


@pytest.mark.parametrize("flag", ["--aes-key", "-aesKey"])
def test_direct_kerberos_key_reaches_mssql(saved_profile: list[str], flag: str) -> None:
    args = parse_arguments(
        [*saved_profile, flag, "c" * 64, "-k", "-dc-ip", "kdc.example.test", "mssql", "--windows-auth", "info"]
    )
    config = _build_config(args)
    assert config.kerberos
    assert config.kdc_host == "kdc.example.test"
    assert config.aes_key == "c" * 64
    assert not config.password
    assert config.aes_key not in repr(config)


def test_direct_password_is_stored_only_when_requested(saved_profile: list[str]) -> None:
    argv = [*saved_profile, "--password", "replacement-secret", "profile", "add", "copy"]
    assert "password" not in _profile_values(parse_arguments(argv))
    values = _profile_values(parse_arguments([*argv, "--store-credentials"]))
    assert values["password"] == "replacement-secret"
    assert "password_env" not in values


@pytest.mark.parametrize(
    "flags",
    [
        ["--password", "secret", "--ask-password"],
        ["--hashes", "a" * 32, "--nt-hash-env", "TEST_HASH"],
        ["--aes-key", "b" * 64, "--aes-key-env", "TEST_AES"],
    ],
)
def test_direct_and_indirect_sources_of_same_secret_conflict(flags: list[str]) -> None:
    with pytest.raises(SystemExit) as error:
        parse_arguments(["--host", "192.0.2.1", "--username", "user", *flags, "host", "collect"])
    assert error.value.code == 2


@pytest.mark.parametrize(
    ("override", "error"),
    [
        (["--host", "192.0.2.2"], "Profile Host Cannot Be Overridden"),
        (["--username", "another-user"], "Profile Identity Override Requires Explicit Credentials"),
    ],
)
def test_profile_cannot_silently_change_identity_or_host(
    saved_profile: list[str], override: list[str], error: str
) -> None:
    with pytest.raises(ValueError, match=error):
        parse_arguments([*saved_profile, *override, "host", "collect"])
