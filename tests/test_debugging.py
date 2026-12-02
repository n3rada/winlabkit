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
def test_only_kdnet_carries_recovery_program(settings: KernelDebugNet | KernelDebugSerial) -> None:
    session = Mock(spec=PowerShellSession)
    KernelDebugOperations(session).enable(settings)
    script = session.powershell_json.call_args.args[0]
    options = json.loads(base64.b64decode(script.split("'", 2)[1]))
    assert ("restoreScript" in options) == isinstance(settings, KernelDebugNet)


def test_network_inspection_does_not_enable_debugging() -> None:
    session = Mock(spec=PowerShellSession)
    KernelDebugOperations(session).network("192.0.2.1")
    script = session.powershell_json.call_args.args[0]
    options = json.loads(base64.b64decode(script.split("'", 2)[1]))
    assert options["mode"] == "network"
    assert "restoreScript" not in options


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
function Disable-ScheduledTask { param($TaskName) $script:changes.Add(@{kind='disabled';task=$TaskName}) }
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
        + packaged_script("kernel_debug_restore")
        + ";ConvertTo-Json -InputObject @($script:changes.ToArray()) -Compress"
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
    assert changes[-1]["kind"] == "disabled"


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


def test_enable_captures_static_nic_and_stages_before_bcd(pwsh: str) -> None:
    stubs = r"""
$env:SystemRoot='/system'
$script:events=[Collections.Generic.List[string]]::new()
function Join-Path { param($Path,$ChildPath)
    if($ChildPath -like '*bcdedit.exe'){'Test-Bcdedit'}else{$Path+'/'+$ChildPath} }
function Test-Bcdedit { param([Parameter(ValueFromRemainingArguments)][string[]]$Arguments)
    $global:LASTEXITCODE=0
    $script:events.Add(($Arguments -join ' '))
    if($Arguments[0] -eq '/dbgsettings' -and $Arguments.Count -eq 1){
        "debugtype  NET`nkey  1.2.3.4`nhostip  192.0.2.1`nbusparams  0.25.0"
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
function Get-ScheduledTask { }
function New-ScheduledTaskAction { param($Execute,$Argument) [pscustomobject]@{argument=$Argument} }
function New-ScheduledTaskTrigger { }
function New-ScheduledTaskPrincipal { }
function New-ScheduledTaskSettingsSet { }
function Register-ScheduledTask { param($TaskName,$Description,$Action,$Trigger,$Principal,$Settings,[switch]$Force,$ErrorAction)
    $script:events.Add('registered');$script:registered=$Action.argument }
"""
    options = KernelDebugNet("192.0.2.1").options() | {"restoreScript": packaged_script("kernel_debug_restore")}
    script = (
        stubs
        + "$value=& {"
        + ps_options(options)
        + packaged_script("network_helpers")
        + packaged_script("kernel_debug_network")
        + packaged_script("kernel_debug")
        + "}|ConvertFrom-Json; @{value=$value;events=@($script:events.ToArray());registered=$script:registered}|ConvertTo-Json -Depth 10 -Compress"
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
    assert value["value"]["network"]["addresses"][0]["address"] == "192.0.2.5"
    events = value["events"]
    assert events.index("registered") < events.index("/dbgsettings net hostip:192.0.2.1 port:50000")
    assert events.index("/set {dbgsettings} busparams 0.25.0") < events.index("/debug on")
    command = value["registered"].split()[-1]
    recovery = base64.b64decode(command).decode("utf-16le")
    snapshot = json.loads(base64.b64decode(recovery.split("'", 2)[1]))
    assert snapshot["dns"][0]["servers"] == ["192.0.2.53"]
    assert snapshot["interfaces"][0]["mtu"] == 1500
    assert "winlabkit" not in recovery.lower()
