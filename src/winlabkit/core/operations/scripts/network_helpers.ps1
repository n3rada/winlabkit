# Read network state without changing settings or probing other hosts.
# https://learn.microsoft.com/powershell/module/nettcpip/get-netipinterface
# https://learn.microsoft.com/windows/win32/fwp/wmi/netadaptercimprov/msft-netadapterhardwareinfosettingdata
function Get-TargetNetworkState {
    [pscustomobject]@{
        interfaces = @(Get-NetIPInterface -ErrorAction Stop)
        addresses = @(Get-NetIPAddress -ErrorAction Stop)
        routes = @(Get-NetRoute -ErrorAction Stop)
        dns = @(Get-DnsClientServerAddress -ErrorAction Stop)
        clients = @(Get-DnsClient -ErrorAction Stop)
    }
}

function Get-TargetAdapterBusParams($Adapter, [switch]$Required) {
    if ($Adapter.PnPDeviceID -notlike 'PCI\*') { return '' }
    try { $hardware = @($Adapter | Get-NetAdapterHardwareInfo -ErrorAction Stop) }
    catch [Microsoft.Management.Infrastructure.CimException] {
        if ($Required) { throw }
        return ''
    }
    if ($hardware.Count -ne 1) {
        if ($Required) { throw 'operation: Cannot Identify The Debug NIC PCI Location' }
        return ''
    }
    '{0}.{1}.{2}' -f $hardware[0].BusNumber, $hardware[0].DeviceNumber, $hardware[0].FunctionNumber
}

function Get-TargetAdapterNetwork($Adapter, $State = $null) {
    if (-not $State) { $State = Get-TargetNetworkState }
    $index = [uint32]$Adapter.ifIndex
    $interfaces = @($State.interfaces | Where-Object { $_.InterfaceIndex -eq $index } | ForEach-Object {
        [pscustomobject]@{
            family = $_.AddressFamily.ToString(); dhcp = $_.Dhcp.ToString()
            automaticMetric = $_.AutomaticMetric.ToString(); metric = [int]$_.InterfaceMetric
            mtu = [uint32]$_.NlMtu
        }
    })
    $addresses = @($State.addresses | Where-Object { $_.InterfaceIndex -eq $index } | ForEach-Object {
        [pscustomobject]@{
            family = $_.AddressFamily.ToString(); address = $_.IPAddress; prefix = [int]$_.PrefixLength
            origin = $_.PrefixOrigin.ToString(); skipAsSource = [bool]$_.SkipAsSource
        }
    })
    $routes = @($State.routes | Where-Object { $_.InterfaceIndex -eq $index } | ForEach-Object {
        [pscustomobject]@{
            family = $_.AddressFamily.ToString(); destination = $_.DestinationPrefix
            nextHop = $_.NextHop; metric = [int]$_.RouteMetric; protocol = $_.Protocol.ToString()
        }
    })
    $dns = @($State.dns | Where-Object { $_.InterfaceIndex -eq $index } | ForEach-Object {
        [pscustomobject]@{
            family = if ($_.AddressFamily -eq 23) { 'IPv6' } else { 'IPv4' }
            servers = @($_.ServerAddresses)
        }
    })
    $client = $State.clients | Where-Object { $_.InterfaceIndex -eq $index } | Select-Object -First 1
    [pscustomobject]@{
        computerName = $env:COMPUTERNAME; interfaceIndex = $index
        interfaceGuid = $adapter.InterfaceGuid.ToString(); name = $adapter.Name
        status = [string]$adapter.Status; description = $adapter.InterfaceDescription; pnpDeviceId = $adapter.PnPDeviceID
        macAddress = $adapter.MacAddress; busParams = Get-TargetAdapterBusParams $adapter
        interfaces = $interfaces; addresses = $addresses; routes = $routes; dns = $dns
        dnsSuffix = $client.ConnectionSpecificSuffix
        registerDns = [bool]$client.RegisterThisConnectionsAddress
        useSuffixWhenRegistering = [bool]$client.UseSuffixWhenRegistering
    }
}
