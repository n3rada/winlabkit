"""Exercise dedicated KDNET NIC address selection and conflict handling."""

from __future__ import annotations

# Built-in imports
import base64
import json
import subprocess
from typing import Any

# External library imports
import pytest

# Local application/library specific imports
from winlabkit.core.utils.powershell import packaged_script, ps_options


def _inputs(address: str = "192.0.2.10", prefix: int = 24, dhcp: str = "Disabled") -> dict[str, Any]:
    """Return management and dedicated-interface snapshots for a documentation subnet."""
    return {
        "inventory": {
            "outbound": {"ipv4": {"interfaceIndex": 3, "sourceAddress": address, "destination": "0.0.0.0/0"}},
            "interfaces": [
                {
                    "interfaceIndex": 3,
                    "interfaces": [{"family": "IPv4", "dhcp": dhcp, "metric": 25}],
                    "addresses": [{"family": "IPv4", "address": address, "prefix": prefix, "origin": "Manual"}],
                }
            ],
            "defaultRoutes": [{"gateway": "192.0.2.1"}],
        },
        "network": {
            "interfaceIndex": 9,
            "interfaces": [{"family": "IPv4", "dhcp": "Enabled"}],
            "addresses": [],
            "routes": [],
        },
        "ping": False,
        "arp": False,
        "dad": "Preferred",
    }


_STUBS = r"""
$ErrorActionPreference='Stop'
$env:SystemRoot='/system'
$script:events=[Collections.Generic.List[string]]::new()
function Get-TargetNetworkInventory { $q.inventory }
function Join-Path { param($Path,$ChildPath) 'Test-Ping' }
function Test-Ping { $global:LASTEXITCODE=1; $script:events.Add('ping'); if($q.ping){$global:LASTEXITCODE=0} }
function Get-NetNeighbor { param($InterfaceIndex,$AddressFamily) if($q.arp){[pscustomobject]@{IPAddress='192.0.2.11';State='Reachable';LinkLayerAddress='00-11-22-33-44-55'}} }
function Set-NetIPInterface { param($InterfaceIndex,$AddressFamily,$Dhcp,$IgnoreDefaultRoutes,$AutomaticMetric,$InterfaceMetric)
    $script:events.Add("interface:$InterfaceIndex`:$Dhcp`:$IgnoreDefaultRoutes") }
function New-NetIPAddress { param($InterfaceIndex,$IPAddress,$PrefixLength,$SkipAsSource)
    $script:events.Add("add:$InterfaceIndex`:$IPAddress/$PrefixLength`:$SkipAsSource") }
function Get-NetIPAddress { param($InterfaceIndex,$IPAddress) [pscustomobject]@{AddressState=$q.dad} }
function Remove-NetIPAddress { param($InterfaceIndex,$IPAddress,[switch]$Confirm) $script:events.Add('removed') }
function Set-DnsClient { param($InterfaceIndex,$RegisterThisConnectionsAddress) $script:events.Add('dns') }
function Start-Sleep { param($Milliseconds) }
"""


def _run(pwsh: str, inputs: dict[str, Any], *, apply: bool = False) -> dict[str, Any]:
    """Run the packaged planner with isolated PowerShell networking commands."""
    operation = "Set-TargetDebugAddressing $q.network $plan;" if apply else ""
    script = (
        ps_options(inputs)
        + _STUBS
        + packaged_script("kernel_debug_addressing")
        + "$failure=$null;$plan=$null;try{$plan=Get-TargetDebugAddressPlan $q.network;"
        + operation
        + "}catch{$failure=$_.Exception.Message};"
        + "@{plan=$plan;failure=$failure;events=@($script:events.ToArray())}|ConvertTo-Json -Depth 8 -Compress"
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


def test_static_management_uses_next_address(pwsh: str) -> None:
    result = _run(pwsh, _inputs(), apply=True)
    assert result["failure"] is None
    assert result["plan"]["address"] == "192.0.2.11"
    assert result["plan"]["kdnetAddressMode"] == "link-local"
    assert result["events"] == ["ping", "interface:9:Disabled:Enabled", "add:9:192.0.2.11/24:True", "dns"]


def test_dhcp_management_uses_dhcp_without_probe(pwsh: str) -> None:
    result = _run(pwsh, _inputs(dhcp="Enabled"), apply=True)
    assert result["failure"] is None
    assert result["plan"]["kdnetAddressMode"] == "dhcp"
    assert result["events"] == ["interface:9:Enabled:Enabled", "dns"]


@pytest.mark.parametrize("address,prefix", [("192.0.2.254", 24), ("192.0.2.11", 31), ("192.0.2.10", 32)])
def test_subnet_boundary_is_refused(pwsh: str, address: str, prefix: int) -> None:
    result = _run(pwsh, _inputs(address, prefix), apply=True)
    assert "No Usable Successor" in result["failure"]
    assert result["events"] == []


@pytest.mark.parametrize("conflict,message", [("ping", "Answers Ping"), ("arp", "ARP Owner")])
def test_remote_conflict_prevents_changes(pwsh: str, conflict: str, message: str) -> None:
    inputs = _inputs()
    inputs[conflict] = True
    result = _run(pwsh, inputs, apply=True)
    assert message in result["failure"]
    assert result["events"] == ["ping"]


def test_duplicate_address_is_removed(pwsh: str) -> None:
    inputs = _inputs()
    inputs["dad"] = "Duplicate"
    result = _run(pwsh, inputs, apply=True)
    assert "Could Not Confirm" in result["failure"]
    assert result["events"][-2:] == ["removed", "interface:9:Enabled:"]


def test_existing_matching_address_is_idempotent(pwsh: str) -> None:
    inputs = _inputs()
    inputs["network"]["addresses"] = [{"family": "IPv4", "address": "192.0.2.11", "prefix": 24, "origin": "Manual"}]
    result = _run(pwsh, inputs, apply=True)
    assert result["failure"] is None
    assert result["events"] == ["interface:9:Disabled:Enabled", "dns"]
