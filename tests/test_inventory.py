"""Tests for stored network reconnaissance."""

from __future__ import annotations

# Built-in imports
import base64
import json
import subprocess
from typing import TYPE_CHECKING
from unittest.mock import Mock

# Local application/library specific imports
from winlabkit.core.operations.windows import WindowsOperations
from winlabkit.core.store import ProfileStore
from winlabkit.core.transports.base import PowerShellSession
from winlabkit.core.utils.powershell import packaged_script

if TYPE_CHECKING:
    from pathlib import Path


def test_inventory_packages_network_collection() -> None:
    session = Mock(spec=PowerShellSession)
    session.powershell_json.return_value = {"computerName": "LAB", "network": {"interfaces": []}}
    result = WindowsOperations(session).inventory()
    assert result["network"] == {"interfaces": []}
    script = session.powershell_json.call_args.args[0]
    assert script.index("function Get-TargetAdapterNetwork") < script.index("function Get-TargetNetworkInventory")
    assert "network      = Get-TargetNetworkInventory" in script


def test_network_snapshot_is_updated_and_survives_older_collectors(tmp_path: Path) -> None:
    first = {"interfaces": [{"name": "Ethernet", "interfaces": [{"family": "IPv4", "dhcp": "Disabled"}]}]}
    latest = {"interfaces": [], "outbound": {"ipv4": None, "ipv6": None}}
    path = tmp_path / "lab.db"
    with ProfileStore(path) as store:
        store.record_inventory({"computerName": "LAB", "network": first})
        assert store.describe_host("LAB")["network"] == first
    with ProfileStore(path) as store:
        store.record_inventory({"computerName": "LAB"})
        assert store.describe_host("LAB")["network"] == first
        store.record_inventory({"computerName": "LAB", "network": latest})
        value = store.describe_host("LAB")
        assert value["network"] == latest
        assert value["networkCollectedAt"]


def test_network_inventory_retains_static_and_dhcp_interfaces(pwsh: str) -> None:
    stubs = r"""
$ErrorActionPreference='Stop'
function Get-NetAdapter {
    [pscustomobject]@{ifIndex=3;InterfaceGuid='static-guid';Name='Ethernet';Status='Up';InterfaceDescription='Wired';PnPDeviceID='VMBUS\NIC';MacAddress='00-11-22-33-44-55'}
    [pscustomobject]@{ifIndex=8;InterfaceGuid='dhcp-guid';Name='Wi-Fi';Status='Up';InterfaceDescription='Wireless';PnPDeviceID='VMBUS\WLAN';MacAddress='00-11-22-33-44-66'}
}
function Get-NetIPInterface {
    [pscustomobject]@{InterfaceIndex=3;AddressFamily='IPv4';Dhcp='Disabled';AutomaticMetric='Disabled';InterfaceMetric=10;NlMtu=1500}
    [pscustomobject]@{InterfaceIndex=8;AddressFamily='IPv4';Dhcp='Enabled';AutomaticMetric='Disabled';InterfaceMetric=30;NlMtu=1500}
}
function Get-NetIPAddress {
    [pscustomobject]@{InterfaceIndex=3;InterfaceAlias='Ethernet';AddressFamily='IPv4';IPAddress='192.0.2.5';PrefixLength=24;PrefixOrigin='Manual';SkipAsSource=$false}
    [pscustomobject]@{InterfaceIndex=8;InterfaceAlias='Wi-Fi';AddressFamily='IPv4';IPAddress='198.51.100.5';PrefixLength=24;PrefixOrigin='Dhcp';SkipAsSource=$false}
}
function Get-NetRoute {
    [pscustomobject]@{InterfaceIndex=3;InterfaceAlias='Ethernet';AddressFamily='IPv4';DestinationPrefix='0.0.0.0/0';NextHop='192.0.2.1';RouteMetric=20;Protocol='NetMgmt'}
    [pscustomobject]@{InterfaceIndex=8;InterfaceAlias='Wi-Fi';AddressFamily='IPv4';DestinationPrefix='0.0.0.0/0';NextHop='198.51.100.1';RouteMetric=1;Protocol='Dhcp'}
}
function Get-DnsClientServerAddress { [pscustomobject]@{InterfaceIndex=3;AddressFamily=2;ServerAddresses=@('192.0.2.53')} }
function Get-DnsClient { [pscustomobject]@{InterfaceIndex=3;ConnectionSpecificSuffix='example.test';RegisterThisConnectionsAddress=$true;UseSuffixWhenRegistering=$false} }
function Get-NetConnectionProfile { [pscustomobject]@{InterfaceIndex=3;Name='Wired Network';NetworkCategory='Private';IPv4Connectivity='Internet';IPv6Connectivity='NoTraffic'} }
function Find-NetRoute { param($RemoteIPAddress)
    if($RemoteIPAddress -eq '1.1.1.1') {
        Get-NetIPAddress | Where-Object InterfaceIndex -eq 3
        Get-NetRoute | Where-Object InterfaceIndex -eq 3
    }
}
"""
    script = (
        stubs
        + packaged_script("network_helpers")
        + packaged_script("network_inventory")
        + "Get-TargetNetworkInventory | ConvertTo-Json -Depth 10 -Compress"
    )
    encoded = base64.b64encode(script.encode("utf-16le")).decode("ascii")
    result = subprocess.run(
        [pwsh, "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded],
        capture_output=True,
        text=True,
        timeout=15,
        check=True,
    )
    network = json.loads(result.stdout)
    wired, wireless = network["interfaces"]
    assert wired["name"] == "Ethernet"
    assert wired["interfaces"][0]["dhcp"] == "Disabled"
    assert wired["interfaces"][0]["mtu"] == 1500
    assert wired["addresses"][0]["prefix"] == 24
    assert wired["dns"][0]["servers"] == ["192.0.2.53"]
    assert wireless["interfaces"][0]["dhcp"] == "Enabled"
    assert [route["totalMetric"] for route in network["defaultRoutes"]] == [30, 31]
    assert network["outbound"]["ipv4"]["sourceAddress"] == "192.0.2.5"
    assert network["outbound"]["ipv4"]["connectivity"] == "Internet"
    assert network["outbound"]["ipv6"] is None
