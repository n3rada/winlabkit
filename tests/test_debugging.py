"""Regression tests for KDNET network preservation."""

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
from winlabkit.core.operations.debugging import KernelDebugNet, KernelDebugOperations, KernelDebugSerial
from winlabkit.core.store import ProfileStore
from winlabkit.core.transports.base import PowerShellSession
from winlabkit.core.utils.powershell import packaged_script, ps_options

if TYPE_CHECKING:
    from pathlib import Path


def test_invalid_settings_never_contact_target() -> None:
    session = Mock(spec=PowerShellSession)
    with pytest.raises(ValueError, match="Bus Parameters"):
        KernelDebugOperations(session).enable(KernelDebugNet("192.0.2.1", bus_params="bad"))
    assert not session.mock_calls


@pytest.mark.parametrize("settings", [KernelDebugNet("192.0.2.1"), KernelDebugSerial()])
def test_debug_enable_carries_manual_repair_program(settings: KernelDebugNet | KernelDebugSerial) -> None:
    session = Mock(spec=PowerShellSession)
    KernelDebugOperations(session).enable(settings)
    script = session.powershell_json.call_args.args[0]
    options = json.loads(base64.b64decode(script.split("'", 2)[1]))
    assert options["repairScript"] == packaged_script("network_restore")


def test_network_inspection_does_not_enable_debugging() -> None:
    session = Mock(spec=PowerShellSession)
    KernelDebugOperations(session).network("192.0.2.1")
    script = session.powershell_json.call_args.args[0]
    options = json.loads(base64.b64decode(script.split("'", 2)[1]))
    assert options["mode"] == "network"
    assert "repairScript" not in options


def test_explicit_bus_prefers_active_replacement_adapter(pwsh: str) -> None:
    stubs = r"""
$ErrorActionPreference='Stop'
function Get-NetAdapter {
    [pscustomobject]@{ifIndex=3;Status='Not Present';PnPDeviceID='PCI\NIC'}
    [pscustomobject]@{ifIndex=9;Status='Up';PnPDeviceID='ROOT\KDNIC\0000'}
}
function Get-TargetAdapterBusParams { param($Adapter,[switch]$Required) '27.0.0' }
function Get-TargetDebugSettings { @{busparams='27.0.0'} }
function Get-TargetAdapterNetwork { param($Adapter) [pscustomobject]@{interfaceIndex=$Adapter.ifIndex;busParams=''} }
"""
    script = (
        ps_options({"busParams": "27.0.0"})
        + stubs
        + packaged_script("kernel_debug_network")
        + "Get-TargetDebugNetwork|ConvertTo-Json -Compress"
    )
    encoded = base64.b64encode(script.encode("utf-16le")).decode("ascii")
    result = subprocess.run(
        [pwsh, "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded],
        capture_output=True,
        text=True,
        timeout=15,
        check=True,
    )
    assert json.loads(result.stdout) == {"interfaceIndex": 9, "busParams": "27.0.0"}


def test_snapshot_survives_later_status_update(tmp_path: Path) -> None:
    snapshot = {"interfaceGuid": "original", "addresses": [{"address": "192.0.2.5", "prefix": 24}]}
    with ProfileStore(tmp_path / "lab.db") as store:
        store.record_debug("LAB", {"enabled": True, "transport": "net", "network": snapshot})
        store.record_debug("LAB", {"enabled": False})
        assert store.describe_host("LAB")["debugNetwork"] == snapshot


def _snapshot() -> dict[str, Any]:
    return {
        "interfaceGuid": "original",
        "macAddress": "00-11-22-33-44-55",
        "interfaces": [
            {"family": "IPv4", "dhcp": "Disabled", "automaticMetric": "Disabled", "metric": 15, "mtu": 1500}
        ],
        "addresses": [
            {"family": "IPv4", "address": "192.0.2.5", "prefix": 24, "origin": "Manual", "skipAsSource": False}
        ],
        "routes": [
            {"family": "IPv4", "destination": "0.0.0.0/0", "nextHop": "192.0.2.1", "metric": 7, "protocol": "NetMgmt"}
        ],
        "dns": [{"family": "IPv4", "servers": ["192.0.2.53"]}],
        "dnsSuffix": "example.test",
        "registerDns": True,
        "useSuffixWhenRegistering": False,
    }


_RESTORE_STUBS = r"""
$script:changes = [Collections.Generic.List[object]]::new()
function Get-NetAdapter { $test.adapters }
function Get-NetIPAddress { param($InterfaceIndex, $IPAddress, $ErrorAction) if (-not $InterfaceIndex) { $test.owners } }
function Get-NetRoute { param($InterfaceIndex, $DestinationPrefix, $ErrorAction) }
function Get-DnsClientServerAddress { param($InterfaceIndex, $AddressFamily) [pscustomobject]@{index=$InterfaceIndex} }
function Set-NetIPInterface { param($InterfaceIndex,$AddressFamily,$Dhcp,$AutomaticMetric,$NlMtuBytes,$InterfaceMetric) }
function New-NetIPAddress { param($InterfaceIndex,$IPAddress,$PrefixLength,$SkipAsSource)
    $script:changes.Add(@{kind='address';index=$InterfaceIndex;address=$IPAddress;prefix=$PrefixLength}) }
function New-NetRoute { param($InterfaceIndex,$DestinationPrefix,$NextHop,$RouteMetric)
    $script:changes.Add(@{kind='route';index=$InterfaceIndex;gateway=$NextHop;metric=$RouteMetric}) }
function Set-DnsClientServerAddress { param([Parameter(ValueFromPipeline)]$InputObject,$ServerAddresses)
    process { $script:changes.Add(@{kind='dns';servers=@($ServerAddresses)}) } }
function Set-DnsClient { param($InterfaceIndex,$ConnectionSpecificSuffix,$RegisterThisConnectionsAddress,$UseSuffixWhenRegistering) }
function Start-Sleep { param($Seconds) }
$script:clock=0
function Get-Date { $script:clock+=121; ([datetime]'2020-01-01').AddSeconds($script:clock) }
"""


def _run_restore(
    pwsh: str, adapters: list[dict[str, Any]], owners: list[dict[str, Any]]
) -> subprocess.CompletedProcess[str]:
    script = (
        ps_options({"adapters": adapters, "owners": owners})
        + "$test=$q;"
        + ps_options(_snapshot())
        + _RESTORE_STUBS
        + packaged_script("network_restore")
        + ";try{Restore-TargetNetwork $q}catch{exit 1};ConvertTo-Json -InputObject @($script:changes.ToArray()) -Compress"
    )
    encoded = base64.b64encode(script.encode("utf-16le")).decode("ascii")
    return subprocess.run(
        [pwsh, "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded], capture_output=True, text=True, timeout=15
    )


def _adapter(guid: str, index: int, pnp: str, status: str = "Up") -> dict[str, Any]:
    return {
        "InterfaceGuid": guid,
        "ifIndex": index,
        "PnPDeviceID": pnp,
        "Status": status,
        "MacAddress": "00-11-22-33-44-55",
    }


def test_replacement_adapter_receives_static_configuration(pwsh: str) -> None:
    result = _run_restore(
        pwsh, [_adapter("original", 3, r"PCI\NIC", "Down"), _adapter("replacement", 9, r"ROOT\KDNIC\0000")], []
    )
    assert result.returncode == 0, result.stderr
    changes = json.loads(result.stdout)
    assert {"kind": "address", "index": 9, "address": "192.0.2.5", "prefix": 24} in changes
    assert {"kind": "route", "index": 9, "gateway": "192.0.2.1", "metric": 7} in changes
    assert {"kind": "dns", "servers": ["192.0.2.53"]} in changes


def test_active_address_on_another_adapter_is_refused(pwsh: str) -> None:
    result = _run_restore(
        pwsh,
        [_adapter("replacement", 9, r"ROOT\KDNIC\0000"), _adapter("other", 12, r"PCI\OTHER")],
        [{"InterfaceIndex": 12}],
    )
    assert result.returncode == 1


def test_ambiguous_replacement_is_refused(pwsh: str) -> None:
    result = _run_restore(pwsh, [_adapter("one", 8, r"ROOT\KDNIC\0000"), _adapter("two", 9, r"ROOT\KDNIC\0001")], [])
    assert result.returncode == 1


def test_unrelated_debug_adapter_is_not_used_for_repair(pwsh: str) -> None:
    other = _adapter("unrelated", 9, r"ROOT\KDNIC\0000")
    other["MacAddress"] = "00-11-22-33-44-66"
    assert _run_restore(pwsh, [other], []).returncode == 1


def test_desktop_repair_contains_management_snapshot_and_preserves_existing(pwsh: str, tmp_path: Path) -> None:
    desktop = tmp_path / "Desktop"
    options = {"desktop": str(desktop), "repairScript": packaged_script("network_restore"), "saved": _snapshot()}
    stubs = r"""
$ErrorActionPreference='Stop'
function Get-TargetNetworkState { [pscustomobject]@{} }
function Get-NetAdapter { [pscustomobject]@{ifIndex=3;Status='Up'} }
function Get-TargetAdapterNetwork { param($Adapter,$State) $q.saved }
"""
    script = (
        ps_options(options)
        + stubs
        + packaged_script("kernel_debug_repair")
        + "$path=Write-TargetNetworkRepair -Desktop $q.desktop;"
        + "$original=[IO.File]::ReadAllText($path);$q.saved.addresses[0].address='192.0.2.99';"
        + "$again=Write-TargetNetworkRepair -Desktop $q.desktop -PreserveExisting;"
        + "$tokens=$null;$errors=$null;[Management.Automation.Language.Parser]::ParseFile($path,[ref]$tokens,[ref]$errors)|Out-Null;"
        + "@{path=$path;unchanged=($original -eq [IO.File]::ReadAllText($again));parseErrors=@($errors).Count}|ConvertTo-Json -Compress"
    )
    encoded = base64.b64encode(script.encode("utf-16le")).decode("ascii")
    result = subprocess.run(
        [pwsh, "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded],
        capture_output=True,
        text=True,
        timeout=15,
        check=True,
    )
    value = json.loads(result.stdout)
    assert value["unchanged"] and value["parseErrors"] == 0
    repair = (desktop / "Repair-KernelDebugNetwork.ps1").read_text(encoding="utf-8-sig")
    data = repair.split("$snapshots=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('", 1)[1].split("'", 1)[
        0
    ]
    assert json.loads(base64.b64decode(data)) == [_snapshot()]
    assert "#Requires -RunAsAdministrator" in repair
    assert "param([switch]$KeepDebugging)" in repair
    assert "/debug off" in repair
    assert "ScheduledTask" not in repair
    assert "winlabkit" not in repair.lower()


@pytest.mark.parametrize("allow_shared_nic", [False, True])
def test_enable_captures_static_nic_and_stages_before_bcd(pwsh: str, allow_shared_nic: bool) -> None:
    stubs = r"""
$env:SystemRoot='/system'
$script:events=[Collections.Generic.List[string]]::new()
function Join-Path { param($Path,$ChildPath)
    if($ChildPath -like '*bcdedit.exe'){'Test-Bcdedit'}else{$Path+'/'+$ChildPath} }
function Test-Bcdedit { param([Parameter(ValueFromRemainingArguments)][string[]]$Arguments)
    $global:LASTEXITCODE=0
    $script:events.Add(($Arguments -join ' '))
    if($Arguments[0] -eq '/dbgsettings' -and $Arguments.Count -eq 1){
        "debugtype  NET`nkey  1.2.3.4`nhostip  192.0.2.1`nbusparams  0.25.0`nport  50000`ndhcp  Yes"
    }elseif($Arguments[0] -eq '/enum'){ 'debug  Yes' } }
function Confirm-SecureBootUEFI { $false }
function Find-NetRoute { param($RemoteIPAddress) [pscustomobject]@{InterfaceIndex=3} }
function Get-NetAdapter { [pscustomobject]@{ifIndex=3;InterfaceGuid='original';Name='Ethernet';
    InterfaceDescription='Test NIC';PnPDeviceID='PCI\NIC';MacAddress='00-11-22-33-44-55'} }
function Get-NetAdapterHardwareInfo { param([Parameter(ValueFromPipeline)]$InputObject)
    process { [pscustomobject]@{BusNumber=0;DeviceNumber=25;FunctionNumber=0} } }
function Get-NetIPInterface { [pscustomobject]@{InterfaceIndex=3;AddressFamily='IPv4';Dhcp='Disabled';
    AutomaticMetric='Disabled';InterfaceMetric=15;NlMtu=1500} }
function Get-NetIPAddress { [pscustomobject]@{InterfaceIndex=3;AddressFamily='IPv4';IPAddress='192.0.2.5';
    PrefixLength=24;PrefixOrigin='Manual';SkipAsSource=$false} }
function Get-NetRoute { [pscustomobject]@{InterfaceIndex=3;AddressFamily='IPv4';DestinationPrefix='0.0.0.0/0';
    NextHop='192.0.2.1';RouteMetric=7;Protocol='NetMgmt'} }
function Get-DnsClientServerAddress { [pscustomobject]@{InterfaceIndex=3;AddressFamily=2;ServerAddresses=@('192.0.2.53')} }
function Get-DnsClient { [pscustomobject]@{InterfaceIndex=3;ConnectionSpecificSuffix='example.test';
    RegisterThisConnectionsAddress=$true;UseSuffixWhenRegistering=$false} }
function Write-TargetNetworkRepair { $script:events.Add('repair-written');'C:\Users\test\Desktop\Repair-KernelDebugNetwork.ps1' }
"""
    options = KernelDebugNet("192.0.2.1", allow_shared_nic=allow_shared_nic).options() | {
        "repairScript": packaged_script("network_restore")
    }
    script = (
        stubs
        + "$failure=$null;try{$value=& {"
        + ps_options(options)
        + packaged_script("network_helpers")
        + packaged_script("kernel_debug_network")
        + packaged_script("kernel_debug")
        + "}|ConvertFrom-Json}catch{$failure=$_.Exception.Message}; @{value=$value;failure=$failure;events=@($script:events.ToArray())}|ConvertTo-Json -Depth 10 -Compress"
    )
    encoded = base64.b64encode(script.encode("utf-16le")).decode("ascii")
    result = subprocess.run(
        [pwsh, "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded],
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert result.returncode == 0, result.stderr
    value = json.loads(result.stdout)
    if not allow_shared_nic:
        assert "Selected NIC Carries A Default Route" in value["failure"]
        assert value["events"] == []
        return
    assert value["value"]["network"]["addresses"][0]["address"] == "192.0.2.5"
    events = value["events"]
    assert events.index("repair-written") < events.index("/dbgsettings net hostip:192.0.2.1 port:50000 key:1.2.3.4")
    assert events.index("/set {dbgsettings} busparams 0.25.0") < events.index("/debug on")
    assert value["value"]["repairScript"].endswith("Repair-KernelDebugNetwork.ps1")
