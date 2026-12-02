# Write a manual recovery program before modifying kernel debugging.
function Write-TargetNetworkRepair([switch]$PreserveExisting, [string]$Desktop = '') {
    if (-not $desktop) { $desktop = [Environment]::GetFolderPath('DesktopDirectory') }
    if (-not $desktop) { $desktop = [Environment]::GetFolderPath('CommonDesktopDirectory') }
    if (-not $desktop) { throw 'operation: Cannot Locate A Desktop For Network Repair' }
    [IO.Directory]::CreateDirectory($desktop) | Out-Null
    $path = Join-Path $desktop 'Repair-KernelDebugNetwork.ps1'
    $marker = '# Network Repair Snapshot v1'
    if (Test-Path -LiteralPath $path) {
        $item = Get-Item -LiteralPath $path -Force -ErrorAction Stop
        if ($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
            (Get-Content -LiteralPath $path -TotalCount 1 -ErrorAction Stop) -ne $marker) {
            throw 'operation: Desktop Repair Path Is Already Used By Another File'
        }
        if ($PreserveExisting) { return $path }
    }
    $state = Get-TargetNetworkState
    $snapshots = @(Get-NetAdapter -IncludeHidden -ErrorAction Stop | Where-Object {
        $_.Status.ToString() -eq 'Up'
    } | ForEach-Object { Get-TargetAdapterNetwork $_ $state } | Where-Object {
        $families = @($_.interfaces | Where-Object dhcp -eq 'Disabled' | ForEach-Object { $_.family })
        @($_.addresses | Where-Object {
            $_.family -in $families -and $_.origin -eq 'Manual' -and $_.address -notlike 'fe80:*'
        }).Count -gt 0
    })
    $json = ConvertTo-Json -InputObject $snapshots -Depth 8 -Compress
    $data = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($json))
    $header = @'
# Network Repair Snapshot v1
#Requires -RunAsAdministrator
[CmdletBinding()]
param([switch]$KeepDebugging)
$ErrorActionPreference = 'Stop'
if (-not $KeepDebugging) {
    & (Join-Path $env:SystemRoot 'System32\bcdedit.exe') /debug off | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Cannot Disable Kernel Debugging' }
    Write-Host 'Kernel debugging is disabled for the next boot.'
}
'@
    $program = $header + "`r`n" + $q.repairScript + "`r`n" +
        '$snapshots=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String(''' + $data + '''))|ConvertFrom-Json;' + "`r`n" +
        'foreach($snapshot in @($snapshots)){Restore-TargetNetwork $snapshot};' + "`r`n" +
        "Write-Host 'Saved static network settings restored. Restart Windows if a driver change is pending.'"
    $temporary = Join-Path $desktop ([Guid]::NewGuid().ToString('N') + '.tmp')
    try {
        [IO.File]::WriteAllText($temporary, $program, [Text.UTF8Encoding]::new($true))
        Move-Item -LiteralPath $temporary -Destination $path -Force -ErrorAction Stop
    } finally {
        if (Test-Path -LiteralPath $temporary) { Remove-Item -LiteralPath $temporary -Force -ErrorAction Stop }
    }
    $path
}
