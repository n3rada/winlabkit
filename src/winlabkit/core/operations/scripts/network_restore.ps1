# Restore saved static settings only to the original or uniquely matching NIC.
function Restore-TargetNetwork($Snapshot) {
    $q = $Snapshot
    $deadline = (Get-Date).AddSeconds(120)
    $target = $null
    do {
        $adapters = @(Get-NetAdapter -IncludeHidden)
        $source = @($adapters | Where-Object { $_.InterfaceGuid.ToString() -eq $q.interfaceGuid })
        # Prefer the original adapter if Windows retained it and it is connected.
        if ($source.Count -eq 1 -and $source[0].Status.ToString() -eq 'Up') {
            $target = $source[0]
        } else {
            $matching = @($adapters | Where-Object {
                $_.Status.ToString() -eq 'Up' -and $_.MacAddress -eq $q.macAddress -and
                ($_.PnPDeviceID -like 'ROOT\KDNIC\*' -or $_.PnPDeviceID -like 'PCI\*' -or $_.PnPDeviceID -like 'VMBUS\*')
            })
            if ($matching.Count -eq 1) { $target = $matching[0] }
        }
        if (-not $target) { Start-Sleep -Seconds 2 }
    } while (-not $target -and (Get-Date) -lt $deadline)
    if (-not $target) { throw 'No Unique Debug Network Adapter' }
    $index = [uint32]$target.ifIndex
    foreach ($interface in @($q.interfaces | Where-Object { $_.dhcp -eq 'Disabled' })) {
        $family = $interface.family
        $addresses = @($q.addresses | Where-Object {
            $_.family -eq $family -and $_.origin -eq 'Manual' -and $_.address -notlike 'fe80:*'
        })
        if (-not $addresses.Count) { continue }
        foreach ($address in $addresses) {
            $owners = @(Get-NetIPAddress -IPAddress $address.address -ErrorAction SilentlyContinue)
            foreach ($owner in $owners) {
                if ($owner.InterfaceIndex -eq $index) { continue }
                $other = @($adapters | Where-Object { $_.ifIndex -eq $owner.InterfaceIndex })
                if ($other.Count -ne 1 -or $other[0].InterfaceGuid.ToString() -ne $q.interfaceGuid -or
                    $other[0].Status.ToString() -eq 'Up') { throw 'Static Address Is Active On Another Adapter' }
            }
        }
        Set-NetIPInterface -InterfaceIndex $index -AddressFamily $family -Dhcp Disabled `
            -AutomaticMetric $interface.automaticMetric -NlMtuBytes $interface.mtu
        if ($interface.automaticMetric -eq 'Disabled') {
            Set-NetIPInterface -InterfaceIndex $index -AddressFamily $family -InterfaceMetric $interface.metric
        }
        foreach ($address in $addresses) {
            $current = @(Get-NetIPAddress -InterfaceIndex $index -IPAddress $address.address -ErrorAction SilentlyContinue)
            if ($current.Count) {
                Set-NetIPAddress -InterfaceIndex $index -IPAddress $address.address `
                    -PrefixLength $address.prefix -SkipAsSource $address.skipAsSource
            } else {
                New-NetIPAddress -InterfaceIndex $index -IPAddress $address.address `
                    -PrefixLength $address.prefix -SkipAsSource $address.skipAsSource | Out-Null
            }
        }
        foreach ($route in @($q.routes | Where-Object { $_.family -eq $family -and $_.protocol -eq 'NetMgmt' })) {
            $current = @(Get-NetRoute -InterfaceIndex $index -DestinationPrefix $route.destination `
                -ErrorAction SilentlyContinue | Where-Object { $_.NextHop -eq $route.nextHop })
            if ($current.Count) {
                $current | Set-NetRoute -RouteMetric $route.metric | Out-Null
            } else {
                New-NetRoute -InterfaceIndex $index -DestinationPrefix $route.destination `
                    -NextHop $route.nextHop -RouteMetric $route.metric | Out-Null
            }
        }
        $servers = @($q.dns | Where-Object { $_.family -eq $family } | ForEach-Object { $_.servers })
        $dns = Get-DnsClientServerAddress -InterfaceIndex $index -AddressFamily $family
        if ($servers.Count) { $dns | Set-DnsClientServerAddress -ServerAddresses $servers }
        else { $dns | Set-DnsClientServerAddress -ResetServerAddresses }
    }
    Set-DnsClient -InterfaceIndex $index -ConnectionSpecificSuffix $q.dnsSuffix `
        -RegisterThisConnectionsAddress $q.registerDns -UseSuffixWhenRegistering $q.useSuffixWhenRegistering
}
