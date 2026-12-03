"""Regress target-initiated KDNET and key-preserving configuration."""

from __future__ import annotations

# Built-in imports
import base64
import json
import subprocess
from typing import TYPE_CHECKING, Any
from unittest.mock import Mock

# External library imports
import pytest

# Local application/library specific imports
from winlabkit.cli import hosts, remote
from winlabkit.cli.arguments import parse_arguments
from winlabkit.cli.targets import Target
from winlabkit.core.operations.debugging import KernelDebugNet, KernelDebugOperations
from winlabkit.core.store import ProfileStore
from winlabkit.core.transports.base import PowerShellSession
from winlabkit.core.utils.powershell import packaged_script, ps_options

if TYPE_CHECKING:
    from pathlib import Path


_BCD = r"""
$ErrorActionPreference='Stop'
$env:SystemRoot='/system'
$script:bcd=[ordered]@{debugtype='NET';port='50001';busparams='0.1.0';dhcp='No';hostipv6='2001:db8::1'}
if($q.existingKey){$script:bcd['key']=$q.existingKey}
$script:current=[ordered]@{debug='Yes';targethostip='192.0.2.99'}
$script:events=[Collections.Generic.List[string]]::new()
function Join-Path { param($Path,$ChildPath) 'Test-Bcdedit' }
function Test-Bcdedit { param([Parameter(ValueFromRemainingArguments)][string[]]$Arguments)
    $global:LASTEXITCODE=0
    if($Arguments[0] -eq '/dbgsettings' -and $Arguments.Count -eq 1){
        foreach($entry in $script:bcd.GetEnumerator()){ "$($entry.Key)  $($entry.Value)" };return
    }
    if($Arguments[0] -eq '/enum'){
        foreach($entry in $script:current.GetEnumerator()){ "$($entry.Key)  $($entry.Value)" };return
    }
    $script:events.Add(($Arguments -join ' '))
    switch($Arguments[0]){
        '/dbgsettings' {
            $script:bcd['debugtype']='NET'
            $hasKey=$false
            foreach($part in $Arguments[2..($Arguments.Count-1)]){
                if($part -eq 'nodhcp'){$script:bcd['dhcp']='No';continue}
                $pair=$part -split ':',2
                if($pair[0] -eq 'key'){$hasKey=$true}
                if($pair[0] -ne $q.reject){$script:bcd[$pair[0]]=$pair[1]}
            }
            if(-not $hasKey){$script:bcd['key']='5.6.7.8'}
        }
        '/set' {if($Arguments[2] -ne $q.reject){$script:bcd[$Arguments[2]]=$Arguments[3]}}
        '/deletevalue' {if($Arguments[2] -ne $q.reject){if($Arguments[1] -eq '{current}'){$script:current.Remove($Arguments[2])}else{$script:bcd.Remove($Arguments[2])}}}
    }
}
function Confirm-SecureBootUEFI {$false}
function Get-TargetDebugNetwork {[pscustomobject]@{busParams='0.27.0';routes=@()}}
function Assert-TargetDebugNetworkSupported {param($Network)}
function Get-TargetDebugAddressPlan {param($Network) [pscustomobject]@{mode='static';address='192.0.2.11'}}
function Set-TargetDebugAddressing {param($Network,$Plan) $script:events.Add('windows-address')}
function Write-TargetNetworkRepair {$script:events.Add('repair');'repair.ps1'}
"""


def _run_bcd(pwsh: str, options: dict[str, Any]) -> dict[str, Any]:
    """Execute the production BCD program against a stateful command substitute."""
    script = (
        ps_options(options)
        + _BCD
        + "$failure=$null;$value=$null;try{$value=& {"
        + packaged_script("kernel_debug")
        + "}|ConvertFrom-Json}catch{$failure=$_.Exception.Message};"
        + "@{value=$value;failure=$failure;bcd=$script:bcd;current=$script:current;events=@($script:events.ToArray())}|ConvertTo-Json -Depth 9 -Compress"
    )
    encoded = base64.b64encode(script.encode("utf-16le")).decode("ascii")
    result = subprocess.run(
        [pwsh, "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded],
        capture_output=True,
        text=True,
        timeout=15,
        check=True,
    )
    return json.loads(result.stdout)


@pytest.mark.parametrize("dhcp", [True, False])
def test_enable_replaces_listen_settings_and_reuses_current_key(pwsh: str, dhcp: bool) -> None:
    result = _run_bcd(
        pwsh, KernelDebugNet("192.0.2.3", bus_params="0.27.0", dhcp=dhcp).options() | {"existingKey": "1.2.3.4"}
    )
    assert result["failure"] is None
    assert result["bcd"] == {
        "debugtype": "NET",
        "hostip": "192.0.2.3",
        "port": "50000",
        "busparams": "0.27.0",
        "dhcp": "yes" if dhcp else "no",
        "key": "1.2.3.4",
    }
    assert "targethostip" not in result["current"]
    assert result["value"]["key"] == "1.2.3.4"
    assert result["value"]["settings"].get("key") is None


@pytest.mark.parametrize("field", ["hostip", "dhcp", "busparams", "key"])
def test_successful_bcd_exit_with_wrong_settings_is_rejected(pwsh: str, field: str) -> None:
    result = _run_bcd(
        pwsh,
        KernelDebugNet("192.0.2.3", key="9.a.b.c", bus_params="0.27.0").options()
        | {"existingKey": "1.2.3.4", "reject": field},
    )
    assert result["failure"] == "operation: KDNET Settings Did Not Match The Requested Configuration"


def test_first_enable_generates_key_only_when_absent(pwsh: str) -> None:
    result = _run_bcd(pwsh, KernelDebugNet("192.0.2.3", bus_params="0.27.0").options())
    assert result["failure"] is None
    assert result["value"]["key"] == "5.6.7.8"


def test_configure_network_leaves_bcd_unchanged(pwsh: str) -> None:
    result = _run_bcd(
        pwsh, KernelDebugNet("192.0.2.3").options() | {"mode": "configure-network", "existingKey": "1.2.3.4"}
    )
    assert result["failure"] is None
    assert result["bcd"]["dhcp"] == "No"
    assert result["bcd"]["hostipv6"] == "2001:db8::1"
    assert result["events"] == ["repair", "windows-address", "repair"]


@pytest.mark.parametrize("dhcp,expected", [(None, "No"), (True, "yes"), (False, "no")])
def test_listen_preserves_transport_and_applies_only_explicit_dhcp(pwsh: str, dhcp: bool | None, expected: str) -> None:
    result = _run_bcd(pwsh, {"mode": "listen", "dhcp": dhcp, "existingKey": "1.2.3.4"})
    assert result["failure"] is None
    assert result["bcd"] == {
        "debugtype": "NET",
        "port": "50001",
        "busparams": "0.1.0",
        "dhcp": expected,
        "key": "1.2.3.4",
    }
    assert result["current"] == {"debug": "Yes"}
    assert result["value"]["key"] is None
    assert "windows-address" not in result["events"]


@pytest.mark.parametrize("field", ["hostipv6", "targethostip", "dhcp"])
def test_listen_rejects_incomplete_bcd_changes(pwsh: str, field: str) -> None:
    result = _run_bcd(pwsh, {"mode": "listen", "dhcp": True, "existingKey": "1.2.3.4", "reject": field})
    assert result["failure"] == "operation: KDNET Listen Settings Did Not Match The Requested Configuration"


def test_listen_dhcp_requires_an_explicit_boolean() -> None:
    session = Mock(spec=PowerShellSession)
    with pytest.raises(ValueError, match="Invalid KDNET DHCP Option"):
        KernelDebugOperations(session).listen(dhcp="no")  # type: ignore[arg-type]
    assert not session.mock_calls
    assert parse_arguments(["192.0.2.10", "kernel-debug", "listen"]).dhcp is None
    assert parse_arguments(["192.0.2.10", "kernel-debug", "listen", "--no-dhcp"]).dhcp is False


def test_cli_reuses_selected_host_key_and_attach_needs_no_target_ip(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "lab.db"
    with ProfileStore(path) as store:
        store.record_debug("LAB", {"enabled": True, "transport": "net", "debuggerIp": "", "port": 50000}, "1.2.3.4")
        store.record_debug("OTHER", {"enabled": True, "transport": "net"}, "9.a.b.c")
    operations = Mock()
    operations.status.return_value = {"computerName": "LAB"}
    operations.enable.return_value = {
        "computerName": "LAB",
        "debug": "Yes",
        "key": "1.2.3.4",
        "keyConfigured": True,
        "settings": {"debugtype": "NET", "hostip": "192.0.2.3", "port": "50000", "busparams": "0.27.0", "dhcp": "Yes"},
    }
    monkeypatch.setattr(remote, "KernelDebugOperations", Mock(return_value=operations))
    args = parse_arguments(
        [
            "192.0.2.10",
            "--store",
            str(path),
            "kernel-debug",
            "enable",
            "--host-ip",
            "192.0.2.3",
            "--bus-params",
            "0.27.0",
        ]
    )
    out = Mock()
    assert remote.run_kernel_debug(args, Target("ssh", Mock(spec=PowerShellSession)), out) == 0
    selected = operations.enable.call_args.args[0]
    assert selected.key == "1.2.3.4" and selected.dhcp is True
    assert out.result.call_args.args[0]["key"] is None
    assert "1.2.3.4" not in repr(out.mock_calls)
    monkeypatch.setattr(hosts, "require", Mock())
    launch = Mock(return_value=["WinDbgX.exe", "-k", "net:port=50000,key=<stored>"])
    monkeypatch.setattr(hosts, "launch_windbg", launch)
    attach = parse_arguments(["--store", str(path), "kernel-debug", "attach", "--computer", "LAB"])
    assert hosts.run_attach(attach, Mock()) == 0
    launch.assert_called_once_with(port=50000, key="1.2.3.4", target_ip=None)


def test_no_dhcp_is_an_explicit_cli_choice() -> None:
    args = parse_arguments(["192.0.2.10", "kernel-debug", "enable", "--host-ip", "192.0.2.3", "--no-dhcp"])
    assert args.dhcp is False
