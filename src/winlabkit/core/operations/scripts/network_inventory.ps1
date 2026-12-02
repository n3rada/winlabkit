# Inspect local routes only. Find-NetRoute sends no packets to the lookup addresses.
# https://learn.microsoft.com/powershell/module/nettcpip/find-netroute
# https://learn.microsoft.com/powershell/module/netconnection/get-netconnectionprofile
function Get-TargetOutboundRoute([string]$Family, [string]$Destination, $State, $Adapters, $Profiles) {
    try { $found = @(Find-NetRoute -RemoteIPAddress $Destination -ErrorAction Stop) }
    catch [Microsoft.Management.Infrastructure.CimException] { return $null }
    $source = @($found | Where-Object { $_.PSObject.Properties['IPAddress'] })
    $route = @($found | Where-Object { $_.PSObject.Properties['DestinationPrefix'] })
    if ($source.Count -ne 1 -or $route.Count -ne 1) { return $null }
    $index = [uint32]$source[0].InterfaceIndex
    $adapter = $Adapters | Where-Object { $_.ifIndex -eq $index } | Select-Object -First 1
    $ipInterface = $State.interfaces | Where-Object {
        $_.InterfaceIndex -eq $index -and $_.AddressFamily.ToString() -eq $Family
    } | Select-Object -First 1
    $profile = $Profiles | Where-Object { $_.InterfaceIndex -eq $index } | Select-Object -First 1
    [pscustomobject]@{
        lookupAddress = $Destination; sourceAddress = $source[0].IPAddress
        interfaceIndex = $index; interfaceName = $source[0].InterfaceAlias
        interfaceGuid = if ($adapter) { $adapter.InterfaceGuid.ToString() } else { $null }
        destination = $route[0].DestinationPrefix; gateway = $route[0].NextHop
        routeMetric = [int]$route[0].RouteMetric; interfaceMetric = [int]$ipInterface.InterfaceMetric
        totalMetric = [int64]$route[0].RouteMetric + [int64]$ipInterface.InterfaceMetric
        connectivity = if ($profile) { [string]$profile.($Family + 'Connectivity') } else { $null }
    }
}

function Get-TargetNetworkInventory {
    $state = Get-TargetNetworkState
    $adapters = @(Get-NetAdapter -IncludeHidden -ErrorAction Stop | Sort-Object ifIndex)
    $profiles = @(Get-NetConnectionProfile -ErrorAction Stop)
    $snapshots = @(foreach ($adapter in $adapters) {
        $snapshot = Get-TargetAdapterNetwork $adapter $state
        $connections = @($profiles | Where-Object { $_.InterfaceIndex -eq $adapter.ifIndex } | ForEach-Object {
            [pscustomobject]@{
                name = $_.Name; category = [string]$_.NetworkCategory
                ipv4Connectivity = [string]$_.IPv4Connectivity
                ipv6Connectivity = [string]$_.IPv6Connectivity
            }
        })
        $snapshot | Add-Member -NotePropertyName connectionProfiles -NotePropertyValue $connections -PassThru
    })
    $defaults = @($state.routes | Where-Object {
        $_.DestinationPrefix -in @('0.0.0.0/0', '::/0')
    } | ForEach-Object {
        $route = $_
        $family = $route.AddressFamily.ToString()
        $ipInterface = $state.interfaces | Where-Object {
            $_.InterfaceIndex -eq $route.InterfaceIndex -and $_.AddressFamily.ToString() -eq $family
        } | Select-Object -First 1
        [pscustomobject]@{
            family = $family; interfaceIndex = [uint32]$route.InterfaceIndex
            interfaceName = $route.InterfaceAlias; gateway = $route.NextHop
            routeMetric = [int]$route.RouteMetric; interfaceMetric = [int]$ipInterface.InterfaceMetric
            totalMetric = [int64]$route.RouteMetric + [int64]$ipInterface.InterfaceMetric
        }
    } | Sort-Object family, totalMetric, interfaceIndex)
    [pscustomobject]@{
        interfaces = $snapshots
        defaultRoutes = $defaults
        outbound = [pscustomobject]@{
            ipv4 = Get-TargetOutboundRoute 'IPv4' '1.1.1.1' $state $adapters $profiles
            ipv6 = Get-TargetOutboundRoute 'IPv6' '2606:4700:4700::1111' $state $adapters $profiles
        }
    }
}
