# Match a dedicated Windows NIC to the management NIC's IPv4 address mode.
# KDNET itself supports DHCP or APIPA, not an arbitrary static target address.
function Get-TargetDebugAddressPlan($Network) {
    $inventory = Get-TargetNetworkInventory
    $outbound = $inventory.outbound.ipv4
    if (-not $outbound -or $outbound.destination -ne '0.0.0.0/0') {
        throw 'operation: Cannot Identify The IPv4 Management Route'
    }
    if ($outbound.interfaceIndex -eq $Network.interfaceIndex -or @($Network.routes | Where-Object {
        $_.destination -in @('0.0.0.0/0', '::/0')
    }).Count) { throw 'operation: Address Configuration Requires A Dedicated Debug NIC' }
    $management = @($inventory.interfaces | Where-Object interfaceIndex -eq $outbound.interfaceIndex)
    $ipv4 = @($management.interfaces | Where-Object family -eq 'IPv4')
    if ($management.Count -ne 1 -or $ipv4.Count -ne 1 -or $ipv4[0].dhcp -notin @('Enabled', 'Disabled')) {
        throw 'operation: Cannot Identify The Management DHCP Setting'
    }
    $plan = [pscustomobject]@{
        mode = if ($ipv4[0].dhcp -eq 'Enabled') { 'dhcp' } else { 'static' }
        managementIndex = $outbound.interfaceIndex; managementAddress = $outbound.sourceAddress
        address = $null; prefix = $null; metric = [Math]::Min(9999, $ipv4[0].metric + 100)
        kdnetAddressMode = if ($ipv4[0].dhcp -eq 'Enabled') { 'dhcp' } else { 'link-local' }
    }
    if ($plan.mode -eq 'static') {
        $source = @($management.addresses | Where-Object {
            $_.family -eq 'IPv4' -and $_.address -eq $outbound.sourceAddress -and $_.origin -eq 'Manual'
        })
        if ($source.Count -ne 1 -or $source[0].prefix -gt 31) {
            throw 'operation: Management Address Has No Usable Successor'
        }
        [uint64]$number = 0
        foreach ($octet in ([IPAddress]$source[0].address).GetAddressBytes()) { $number = $number * 256 + $octet }
        [uint64]$size = [Math]::Pow(2, 32 - $source[0].prefix)
        [uint64]$first = [Math]::Floor($number / $size) * $size
        [uint64]$next = $number + 1
        [uint64]$last = $first + $size - 1
        if ($next -gt $last -or ($source[0].prefix -lt 31 -and $next -eq $last)) {
            throw 'operation: Management Address Has No Usable Successor'
        }
        $plan.address = '{0}.{1}.{2}.{3}' -f (($next -shr 24) -band 255), (($next -shr 16) -band 255), (($next -shr 8) -band 255), ($next -band 255)
        $plan.prefix = $source[0].prefix
        foreach ($adapter in $inventory.interfaces) {
            if ($adapter.interfaceIndex -ne $Network.interfaceIndex -and @($adapter.addresses | Where-Object address -eq $plan.address).Count) {
                throw 'operation: The Next Address Is Already Assigned Locally'
            }
        }
        if (@($inventory.defaultRoutes | Where-Object gateway -eq $plan.address).Count) {
            throw 'operation: The Next Address Is A Gateway'
        }
    }
    $otherStatic = @($Network.addresses | Where-Object {
        $_.family -eq 'IPv4' -and $_.origin -eq 'Manual' -and
        ($_.address -ne $plan.address -or $_.prefix -ne $plan.prefix)
    })
    if ($otherStatic.Count) { throw 'operation: Dedicated NIC Already Has A Different Static Address' }
    $plan
}

function Set-TargetDebugAddressing($Network, $Plan) {
    $index = $Network.interfaceIndex
    $present = @($Network.addresses | Where-Object {
        $_.family -eq 'IPv4' -and $_.address -eq $Plan.address -and $_.prefix -eq $Plan.prefix
    }).Count -gt 0
    if ($Plan.mode -eq 'static' -and -not $present) {
        # Probe only the explicitly selected successor, not the surrounding subnet.
        & (Join-Path $env:SystemRoot 'System32\PING.EXE') -4 -n 1 -w 1000 $Plan.address | Out-Null
        if ($LASTEXITCODE -eq 0) { throw 'operation: The Next Address Answers Ping' }
        $neighbors = @(Get-NetNeighbor -InterfaceIndex $Plan.managementIndex -AddressFamily IPv4 -ErrorAction Stop | Where-Object {
            $_.IPAddress -eq $Plan.address -and $_.State.ToString() -in @('Reachable', 'Stale', 'Delay', 'Probe', 'Permanent') -and
            $_.LinkLayerAddress -and $_.LinkLayerAddress -notmatch '^(00[-:]?){6}$'
        })
        if ($neighbors.Count) { throw 'operation: The Next Address Has An ARP Owner' }
    }
    $previousDhcp = @($Network.interfaces | Where-Object family -eq 'IPv4')[0].dhcp
    $created = $false
    try {
        Set-NetIPInterface -InterfaceIndex $index -AddressFamily IPv4 -Dhcp $(if ($Plan.mode -eq 'dhcp') { 'Enabled' } else { 'Disabled' }) -IgnoreDefaultRoutes Enabled -AutomaticMetric Disabled -InterfaceMetric $Plan.metric -ErrorAction Stop
        if ($Plan.mode -eq 'static') {
            if (-not $present) {
                New-NetIPAddress -InterfaceIndex $index -IPAddress $Plan.address -PrefixLength $Plan.prefix -SkipAsSource $true -ErrorAction Stop | Out-Null
                $created = $true
            }
            $preferred = $false
            for ($attempt = 0; $attempt -lt 25; $attempt++) {
                $address = @(Get-NetIPAddress -InterfaceIndex $index -IPAddress $Plan.address -ErrorAction Stop)
                if ($address.Count -eq 1 -and $address[0].AddressState.ToString() -eq 'Preferred') { $preferred = $true; break }
                if (@($address | Where-Object { $_.AddressState.ToString() -in @('Duplicate', 'Invalid') }).Count) { break }
                Start-Sleep -Milliseconds 200
            }
            if (-not $preferred) { throw 'operation: Windows Could Not Confirm The Next Address Is Usable' }
        }
        Set-DnsClient -InterfaceIndex $index -RegisterThisConnectionsAddress $false -ErrorAction Stop
    } catch {
        if ($created) { Remove-NetIPAddress -InterfaceIndex $index -IPAddress $Plan.address -Confirm:$false -ErrorAction Stop }
        if ($previousDhcp -in @('Enabled', 'Disabled')) {
            Set-NetIPInterface -InterfaceIndex $index -AddressFamily IPv4 -Dhcp $previousDhcp -ErrorAction Stop
        }
        throw
    }
}
