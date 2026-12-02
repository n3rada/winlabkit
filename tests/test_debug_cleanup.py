"""Exercise KDNET cleanup and debugger-initiated attachment offline."""

from __future__ import annotations

# Built-in imports
import base64
import json
import subprocess
from types import SimpleNamespace
from typing import Any
from unittest.mock import patch

# External library imports
import pytest

from winlabkit.core.operations.debugging import launch_windbg

# Local application/library specific imports
from winlabkit.core.utils.powershell import packaged_script, ps_options


def _run(pwsh: str, script: str) -> dict[str, Any]:
    encoded = base64.b64encode(script.encode("utf-16le")).decode("ascii")
    result = subprocess.run(
        [pwsh, "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded],
        capture_output=True,
        text=True,
        timeout=15,
        check=True,
    )
    return json.loads(result.stdout)


@pytest.mark.parametrize(
    ("debug", "present", "status", "has_address", "allowed"),
    [
        ("No", False, "Not Present", False, True),
        ("No", True, "Not Present", False, True),
        ("Yes", False, "Not Present", False, False),
        ("No", True, "Up", False, False),
        ("No", True, "Not Present", True, False),
    ],
)
def test_cleanup_removes_only_unused_debug_interface(
    pwsh: str, debug: str, present: bool, status: str, has_address: bool, allowed: bool
) -> None:
    stubs = r"""
$ErrorActionPreference='Stop'
$env:SystemRoot='/system'
$script:calls=[Collections.Generic.List[string]]::new()
function Invoke-TargetBcdedit { '' }
function ConvertFrom-TargetBcdList { @{debug=$q.debug} }
function Join-Path { 'Test-PnpUtil' }
function Get-PnpDevice { param($Class,[switch]$PresentOnly,$ErrorAction)
    if(-not $PresentOnly -or $q.present){[pscustomobject]@{InstanceId='ROOT\KDNIC\0000'}}
    [pscustomobject]@{InstanceId='PCI\OTHER'} }
function Get-NetAdapter { [pscustomobject]@{PnPDeviceID='ROOT\KDNIC\0000';ifIndex=10;Status=$q.status} }
function Get-NetIPAddress { param($InterfaceIndex,$ErrorAction) if($q.hasAddress){[pscustomobject]@{IPAddress='192.0.2.1'}} }
function Test-PnpUtil { param([Parameter(ValueFromRemainingArguments)][string[]]$Arguments)
    $script:calls.Add(($Arguments -join ' '));$global:LASTEXITCODE=0 }
"""
    result = _run(
        pwsh,
        ps_options({"debug": debug, "present": present, "status": status, "hasAddress": has_address})
        + stubs
        + packaged_script("kernel_debug_cleanup")
        + "try{$result=Remove-TargetStaleDebugAdapters;$ok=$true}catch{$ok=$false};"
        + "@{ok=$ok;calls=@($script:calls.ToArray());result=$result}|ConvertTo-Json -Depth 5 -Compress",
    )
    assert result["ok"] is allowed
    assert result["calls"] == ([r"/remove-device ROOT\KDNIC\0000"] if allowed else [])
    if allowed:
        assert result["result"]["removed"] == [r"ROOT\KDNIC\0000"]
        assert not result["result"]["rebootRequired"]


def test_listen_removes_destinations_and_preserves_transport(pwsh: str) -> None:
    stubs = r"""
$ErrorActionPreference='Stop'
$env:SystemRoot='/system'
$script:settings=[ordered]@{debugtype='NET';key='1.2.3.4';port='50000';busparams='11.0.0';hostip='192.0.2.1';hostipv6='2001:db8::1'}
$script:current=[ordered]@{debug='Yes';targethostip='192.0.2.2'}
function Join-Path { 'Test-Bcdedit' }
function Test-Bcdedit { param([Parameter(ValueFromRemainingArguments)][string[]]$Arguments)
    $global:LASTEXITCODE=0
    if($Arguments[0] -eq '/deletevalue'){
        if($Arguments[1] -eq '{current}'){$script:current.Remove($Arguments[2])}
        else{$script:settings.Remove($Arguments[2])}
    }elseif($Arguments[0] -eq '/enum'){
        $script:current.GetEnumerator()|ForEach-Object{$_.Key+'  '+$_.Value}
    }elseif($Arguments[0] -eq '/dbgsettings'){
        $script:settings.GetEnumerator()|ForEach-Object{$_.Key+'  '+$_.Value}
    }else{throw 'Unexpected BCD Change'} }
function Confirm-SecureBootUEFI { $false }
function Get-BitLockerVolume { [pscustomobject]@{ProtectionStatus='Off'} }
function Write-TargetNetworkRepair { 'C:\Users\test\Desktop\Repair-KernelDebugNetwork.ps1' }
"""
    result = _run(
        pwsh,
        stubs
        + ps_options({"mode": "listen"})
        + "$value=& {"
        + packaged_script("kernel_debug")
        + "}|ConvertFrom-Json;"
        + "@{value=$value;keyUnchanged=($script:settings['key'] -eq '1.2.3.4');overrideRemoved=(-not $script:current.Contains('targethostip'))}|ConvertTo-Json -Depth 5 -Compress",
    )
    assert result["keyUnchanged"] and result["overrideRemoved"]
    assert result["value"]["settings"] == {"debugtype": "NET", "port": "50000", "busparams": "11.0.0"}
    assert result["value"]["key"] is None


def test_debugger_initiates_connection_without_displaying_key() -> None:
    with (
        patch("winlabkit.core.operations.debugging.os", SimpleNamespace(name="nt")),
        patch("winlabkit.core.operations.debugging.windbg_executable", return_value="windbg.exe"),
        patch("winlabkit.core.operations.debugging.subprocess.Popen") as start,
    ):
        shown = launch_windbg(port=50000, key="1.2.3.4", target_ip="192.0.2.5")
    assert start.call_args.args[0][-1] == "net:port=50000,key=1.2.3.4,target=192.0.2.5"
    assert shown[-1] == "net:port=50000,key=<stored>,target=192.0.2.5"
