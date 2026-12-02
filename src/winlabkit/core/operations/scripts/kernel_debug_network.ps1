# Read one adapter's configuration before KDNET changes its driver.
# Find-NetRoute returns both an IP address and a route; it sends no network probes.
# https://learn.microsoft.com/powershell/module/nettcpip/find-netroute
# https://learn.microsoft.com/windows/win32/fwp/wmi/netadaptercimprov/msft-netadapterhardwareinfosettingdata
function Get-TargetBusParams($Adapter) {
    if ($Adapter.PnPDeviceID -like 'ROOT\KDNIC\*') {
        return [string](Get-TargetDebugSettings)['busparams']
    }
    Get-TargetAdapterBusParams $Adapter -Required
}
function Get-TargetDebugNetwork {
    $adapters = @(Get-NetAdapter -IncludeHidden -ErrorAction Stop)
    if ($q.busParams) {
        $selected = @($adapters | Where-Object { (Get-TargetBusParams $_) -eq $q.busParams })
        if ($selected.Count -gt 1) {
            $active = @($selected | Where-Object { $_.Status.ToString() -eq 'Up' })
            $physical = @($selected | Where-Object { $_.PnPDeviceID -like 'PCI\*' })
            if ($active.Count -eq 1) { $selected = $active }
            elseif ($active.Count -eq 0 -and $physical.Count -eq 1) { $selected = $physical }
        }
    } else {
        $route = @(Find-NetRoute -RemoteIPAddress $q.hostIp -ErrorAction Stop)
        $indexes = @($route | Select-Object -ExpandProperty InterfaceIndex -Unique)
        $selected = @($adapters | Where-Object { $_.ifIndex -in $indexes })
    }
    if ($selected.Count -ne 1) { throw 'operation: Cannot Identify One Debug Network Adapter' }
    $network = Get-TargetAdapterNetwork $selected[0]
    $network.busParams = Get-TargetBusParams $selected[0]
    $network
}

function Assert-TargetDebugNetworkSupported($Network) {
    if ($Network.pnpDeviceId -like 'ROOT\VMS_MP\*') {
        throw 'operation: A Hyper-V Host Switch Requires Separate Network Recovery'
    }
    if (Get-Command Get-VMSwitch -ErrorAction SilentlyContinue) {
        $switches = @(Get-VMSwitch -SwitchType External -ErrorAction Stop | Where-Object {
            $_.NetAdapterInterfaceDescription -eq $Network.description
        })
        if ($switches.Count) { throw 'operation: A Hyper-V Host Switch Requires Separate Network Recovery' }
    }
}
