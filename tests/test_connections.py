"""Test host-limited discovery and transport selection."""

from __future__ import annotations

# Built-in imports
import base64
import json
import subprocess
from contextlib import ExitStack
from types import SimpleNamespace
from unittest.mock import Mock, patch

# External library imports
import pytest
from requests.exceptions import SSLError

# Local application/library specific imports
from winlabkit.cli.arguments import parse_arguments, resolve_credentials
from winlabkit.cli.connections import run_connect
from winlabkit.core.config import validate_profile
from winlabkit.core.credentials import Credentials
from winlabkit.core.transports.automatic import automatic_session
from winlabkit.core.transports.discovery import SERVICE_PORTS, ServiceStatus, probe_services
from winlabkit.core.transports.ssh import SshConfig, UnknownHostKeyError
from winlabkit.core.transports.winrm import WinRmConfig
from winlabkit.core.transports.wmi import WmiConfig, WmiSession
from winlabkit.core.transports.wmi_worker import _Backend, _drive_path


def test_discovery_connects_only_to_requested_endpoints() -> None:
    with patch("winlabkit.core.transports.discovery.socket.create_connection") as connect:
        connect.return_value.__enter__.return_value = object()
        result = probe_services("192.0.2.1", services=(("ssh", 22), ("mssql", 1433)))
    assert all(item.reachable for item in result)
    assert {call.args[0] for call in connect.call_args_list} == {("192.0.2.1", 22), ("192.0.2.1", 1433)}


@pytest.mark.parametrize("explicit", [False, True])
def test_connection_check_distinguishes_saved_and_explicit_ports(explicit: bool) -> None:
    argv = ["192.0.2.1"] + (["--port", "2222"] if explicit else []) + ["connect"]
    args = parse_arguments(argv)
    if not explicit:
        args.port = 2222
    with patch("winlabkit.cli.connections.probe_services", return_value=[ServiceStatus("ssh", 22, True)]) as probe:
        assert run_connect(args, Mock()) == 0
    assert probe.call_args.kwargs["services"] == ((("ssh", 2222),) if explicit else SERVICE_PORTS)


def _available(*args: object, **kwargs: object) -> list[ServiceStatus]:
    return [ServiceStatus("test", 22, True)]


def test_automatic_selection_does_not_bypass_unknown_ssh_key() -> None:
    with (
        patch("winlabkit.core.transports.automatic.probe_services", side_effect=_available),
        patch("winlabkit.core.transports.automatic.WindowsSession") as ssh,
        patch("winlabkit.core.transports.automatic.WinRmSession") as winrm,
    ):
        ssh.return_value.__enter__.side_effect = UnknownHostKeyError("Unknown Key")
        with (
            pytest.raises(UnknownHostKeyError),
            automatic_session(
                host="192.0.2.1",
                timeout=5,
                ssh=SshConfig("192.0.2.1", "user"),
                winrm=WinRmConfig("192.0.2.1", "user", "test-secret"),
            ),
        ):
            pytest.fail("Unexpected Connection")
        winrm.assert_not_called()


def test_operation_failure_is_not_retried() -> None:
    with (
        patch("winlabkit.core.transports.automatic.probe_services", side_effect=_available),
        patch("winlabkit.core.transports.automatic.WindowsSession") as ssh,
        patch("winlabkit.core.transports.automatic.WinRmSession") as winrm,
    ):
        ssh.return_value.__enter__.return_value.powershell_json.return_value = "ready"
        with (
            pytest.raises(RuntimeError, match="Actual Operation"),
            automatic_session(
                host="192.0.2.1",
                timeout=5,
                ssh=SshConfig("192.0.2.1", "user"),
                winrm=WinRmConfig("192.0.2.1", "user", "test-secret"),
            ),
        ):
            raise RuntimeError("Actual Operation")
        winrm.assert_not_called()


def test_automatic_selection_stops_on_certificate_error() -> None:
    with (
        patch("winlabkit.core.transports.automatic.probe_services", side_effect=_available),
        patch("winlabkit.core.transports.automatic.WinRmSession") as winrm,
        patch("winlabkit.core.transports.automatic.WmiSession") as wmi,
    ):
        winrm.return_value.__enter__.side_effect = SSLError("Invalid Certificate")
        with (
            pytest.raises(SSLError),
            automatic_session(
                host="192.0.2.1",
                timeout=5,
                winrm=WinRmConfig("192.0.2.1", "user", "test-secret"),
                wmi=WmiConfig("192.0.2.1", Credentials("user", password="test-secret")),
            ),
        ):
            pytest.fail("Unexpected Connection")
        assert winrm.call_count == 1
        assert winrm.call_args.args[0].use_ssl
        wmi.assert_not_called()


def test_automatic_selection_falls_back_and_closes_failed_sessions() -> None:
    with (
        patch("winlabkit.core.transports.automatic.probe_services", side_effect=_available) as probe,
        patch("winlabkit.core.transports.automatic.WindowsSession") as ssh,
        patch("winlabkit.core.transports.automatic.WinRmSession") as winrm,
        patch("winlabkit.core.transports.automatic.WmiSession") as wmi,
    ):
        ssh.return_value.__enter__.return_value.powershell_json.side_effect = OSError("Unavailable")
        winrm.return_value.__enter__.side_effect = OSError("Unavailable")
        wmi.return_value.__enter__.return_value.powershell_json.return_value = "ready"
        with automatic_session(
            host="192.0.2.1",
            timeout=5,
            ssh=SshConfig("192.0.2.1", "user"),
            winrm=WinRmConfig("192.0.2.1", "user", "test-secret"),
            wmi=WmiConfig("192.0.2.1", Credentials("user", password="test-secret")),
        ) as (kind, session):
            assert kind == "wmi"
            assert session is wmi.return_value.__enter__.return_value
            ssh.return_value.__exit__.assert_called_once()
        assert [call.kwargs["services"] for call in probe.call_args_list] == [
            (("ssh", 22),),
            (("winrm-https", 5986),),
            (("winrm", 5985),),
            (("rpc", 135), ("smb", 445)),
        ]
        wmi.return_value.__exit__.assert_called_once()


def test_automatic_selection_rejects_mismatched_targets() -> None:
    with (
        patch("winlabkit.core.transports.automatic.probe_services") as probe,
        pytest.raises(ValueError, match="Selected Host"),
        automatic_session(host="192.0.2.1", timeout=5, ssh=SshConfig("192.0.2.2", "user")),
    ):
        pytest.fail("Unexpected Connection")
    probe.assert_not_called()


def test_automatic_selection_enforces_deadline_before_connecting() -> None:
    with (
        patch("winlabkit.core.transports.automatic.time.monotonic", side_effect=[0, 6]),
        patch("winlabkit.core.transports.automatic.probe_services") as probe,
        pytest.raises(TimeoutError, match="Timed Out"),
        automatic_session(host="192.0.2.1", timeout=5, ssh=SshConfig("192.0.2.1", "user")),
    ):
        pytest.fail("Unexpected Connection")
    probe.assert_not_called()


def test_wmi_profile_and_explicit_kerberos_sources(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("TEST_NT_HASH", "a" * 32)
    args = parse_arguments(
        [
            "--host",
            "192.0.2.1",
            "--username",
            "user",
            "--transport",
            "wmi",
            "--nt-hash-env",
            "TEST_NT_HASH",
            "--kerberos",
            "--kdc-host",
            "kdc.example.test",
            "host",
            "collect",
        ]
    )
    credentials = resolve_credentials(args, protocol=True)
    assert credentials.nt_hash == "a" * 32
    assert credentials.kerberos
    validate_profile({"host": args.host, "transport": "wmi"})


def test_wmi_worker_receives_secrets_over_stdin_only() -> None:
    config = WmiConfig("192.0.2.1", Credentials("user", password="test-secret"))
    responses = [
        SimpleNamespace(returncode=0, stdout=b'{"authenticated":true}'),
        SimpleNamespace(
            returncode=0,
            stdout=json.dumps({"exitCode": 7, "stdout": "", "stderr": base64.b64encode(b"error").decode()}).encode(),
        ),
    ]
    with (
        patch("winlabkit.core.transports.wmi.subprocess.run", side_effect=responses) as run,
        WmiSession(config) as session,
    ):
        result = session.powershell("Write-Output 1", secret="payload-secret")
    assert result.exit_code == 7
    assert result.stderr == b"error"
    assert "test-secret" not in repr(config)
    assert all("test-secret" not in repr(call.args) for call in run.call_args_list)
    request = json.loads(run.call_args.kwargs["input"])
    assert request["config"]["credentials"]["password"] == "test-secret"
    assert base64.b64decode(request["arguments"]["payload"]).endswith(b"\0payload-secret")


def test_wmi_timeout_discards_worker_output() -> None:
    error = subprocess.TimeoutExpired(["worker"], 1, output=b"sensitive-output", stderr=b"sensitive-error")
    with (
        patch("winlabkit.core.transports.wmi.subprocess.run", side_effect=error),
        pytest.raises(TimeoutError, match=r"^WMI Operation Timed Out$") as caught,
        WmiSession(WmiConfig("192.0.2.1", Credentials("user", password="test-secret"), timeout=1)),
    ):
        pytest.fail("Unexpected Connection")
    assert caught.value.__suppress_context__


def test_wmi_cancellation_propagates() -> None:
    with (
        patch("winlabkit.core.transports.wmi.subprocess.run", side_effect=KeyboardInterrupt),
        pytest.raises(KeyboardInterrupt),
        WmiSession(WmiConfig("192.0.2.1", Credentials("user", password="test-secret"))),
    ):
        pytest.fail("Unexpected Connection")


def test_wmi_transfer_paths_cannot_select_another_host() -> None:
    assert _drive_path(r"C:\Windows\Temp\file") == ("C$", r"Windows\Temp\file")
    with pytest.raises(ValueError):
        _drive_path(r"\\other-host\share\file")


def test_wmi_output_limit_is_enforced_before_completion() -> None:
    backend = object.__new__(_Backend)
    backend.deadline = float("inf")
    backend.smb = Mock()
    item = Mock()
    item.get_longname.return_value = "out"
    item.get_filesize.return_value = 11
    backend.smb.listPath.return_value = [item]
    with pytest.raises(ValueError, match="Output Limit"):
        backend._wait_completion("Temp\\run", 10)
    backend.smb.getFile.assert_not_called()


def test_wmi_bootstrap_uses_pinned_impacket_interfaces() -> None:
    config = WmiConfig("192.0.2.1", Credentials("user", password="test-secret"))
    with (
        patch("winlabkit.core.transports.wmi_worker.SMBConnection") as smb,
        patch("winlabkit.core.transports.wmi_worker.DCOMConnection") as dcom,
        patch("winlabkit.core.transports.wmi_worker.wmi.IWbemLevel1Login") as login,
        ExitStack() as resources,
    ):
        login.return_value.NTLMLogin.return_value.GetObject.return_value = (Mock(), None)
        backend = _Backend(config, resources)
        assert backend.check()["authenticated"]
        smb.assert_called_once_with("192.0.2.1", "192.0.2.1", sess_port=445, timeout=60)
        assert dcom.call_args.kwargs["remoteHost"] == "192.0.2.1"
        login.return_value.RemRelease.assert_called_once()
