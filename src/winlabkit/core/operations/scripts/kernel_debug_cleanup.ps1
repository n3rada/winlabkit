# Remove only unused KDNET device instances after debugging is disabled.
# https://learn.microsoft.com/windows-hardware/drivers/devtest/pnputil-command-syntax
function Assert-TargetDebugAdapterUnused($Device) {
    $adapters = @(Get-NetAdapter -IncludeHidden -ErrorAction Stop | Where-Object { $_.PnPDeviceID -eq $Device.InstanceId })
    $present = @(Get-PnpDevice -Class Net -PresentOnly -ErrorAction Stop | Where-Object { $_.InstanceId -eq $Device.InstanceId })
    if ($present.Count -and $adapters.Count -ne 1) { throw 'operation: Cannot Identify The Kernel Debug Network Interface' }
    foreach ($adapter in $adapters) {
        if ($adapter.Status.ToString() -ne 'Not Present' -or
            @(Get-NetIPAddress -InterfaceIndex $adapter.ifIndex -ErrorAction SilentlyContinue).Count) {
            throw 'operation: The Kernel Debug Interface Is Still In Use; Restart With Debugging Disabled First'
        }
    }
}

function Remove-TargetStaleDebugAdapters {
    $current = ConvertFrom-TargetBcdList (Invoke-TargetBcdedit @('/enum', '{current}'))
    if ($current['debug'] -eq 'Yes') { throw 'operation: Disable Kernel Debugging Before Adapter Cleanup' }
    $devices = @(Get-PnpDevice -Class Net -ErrorAction Stop | Where-Object { $_.InstanceId -like 'ROOT\KDNIC\*' })
    foreach ($device in $devices) { Assert-TargetDebugAdapterUnused $device }
    $removed = [Collections.Generic.List[string]]::new()
    $restart = $false
    $pnputil = Join-Path $env:SystemRoot 'System32\pnputil.exe'
    foreach ($device in $devices) {
        Assert-TargetDebugAdapterUnused $device
        & $pnputil /remove-device $device.InstanceId 2>&1 | Out-Null
        if ($LASTEXITCODE -notin @(0, 3010)) { throw ('operation: PnPUtil Failed With Status ' + $LASTEXITCODE) }
        if ($LASTEXITCODE -eq 3010) { $restart = $true }
        $removed.Add([string]$device.InstanceId)
    }
    [pscustomobject]@{removed=@($removed.ToArray());rebootRequired=$restart}
}
