# Read guest addresses reported by Hyper-V integration services for one named VM.
# Get-VMNetworkAdapter: https://learn.microsoft.com/powershell/module/hyper-v/get-vmnetworkadapter
# Waits up to $q.wait seconds for a routable IPv4 address; never probes the network.
$vm = Get-WinlabkitVM $q.name
$deadline = [DateTime]::UtcNow.AddSeconds([double]$q.wait)
while ($true) {
    $adapters = @(Get-VMNetworkAdapter -VM $vm | ForEach-Object {
        [pscustomobject]@{
            name       = $_.Name
            switch     = $_.SwitchName
            macAddress = $_.MacAddress
            status     = @($_.Status | ForEach-Object { $_.ToString() })
            addresses  = @($_.IPAddresses | Where-Object { $_ })
        }
    })
    $routable = @($adapters.addresses | Where-Object {
        $_ -match '^\d{1,3}(\.\d{1,3}){3}$' -and $_ -notlike '169.254.*'
    })
    if ($routable.Count -gt 0 -or [DateTime]::UtcNow -ge $deadline) { break }
    Start-Sleep -Seconds 2
}
[pscustomobject]@{
    name     = $vm.Name
    state    = (Get-VM -Id $vm.Id).State.ToString()
    adapters = $adapters
} | ConvertTo-Json -Depth 5 -Compress
