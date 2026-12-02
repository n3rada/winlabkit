# Read one adapter's configuration before KDNET changes its driver.
# Find-NetRoute returns both an IP address and a route; it sends no network probes.
# https://learn.microsoft.com/powershell/module/nettcpip/find-netroute
# https://learn.microsoft.com/windows/win32/fwp/wmi/netadaptercimprov/msft-netadapterhardwareinfosettingdata
$opRestoreTask = 'KDNET-Network-Recovery'
$opRestoreDescription = 'KDNET Static Network Recovery v1'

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

function Remove-TargetNetworkRestore {
    $task = Get-ScheduledTask -TaskName $opRestoreTask -ErrorAction SilentlyContinue
    if ($task -and $task.Description -eq $opRestoreDescription) {
        Stop-ScheduledTask -InputObject $task -ErrorAction Stop
        Unregister-ScheduledTask -InputObject $task -Confirm:$false -ErrorAction Stop
    }
}

function Register-TargetNetworkRestore($Network) {
    if ($Network.pnpDeviceId -like 'ROOT\VMS_MP\*') {
        throw 'operation: A Hyper-V Host Switch Requires Separate Network Recovery'
    }
    if (Get-Command Get-VMSwitch -ErrorAction SilentlyContinue) {
        $switches = @(Get-VMSwitch -SwitchType External -ErrorAction Stop | Where-Object {
            $_.NetAdapterInterfaceDescription -eq $Network.description
        })
        if ($switches.Count) { throw 'operation: A Hyper-V Host Switch Requires Separate Network Recovery' }
    }
    $staticFamilies = @($Network.interfaces | Where-Object { $_.dhcp -eq 'Disabled' } | ForEach-Object { $_.family })
    $manual = @($Network.addresses | Where-Object {
        $_.family -in $staticFamilies -and $_.origin -eq 'Manual' -and $_.address -notlike 'fe80:*'
    })
    if ($manual.Count -eq 0) { return $null }
    $existing = Get-ScheduledTask -TaskName $opRestoreTask -ErrorAction SilentlyContinue
    if ($existing) {
        if ($existing.Description -ne $opRestoreDescription -or $existing.State.ToString() -ne 'Disabled') {
            throw 'operation: A Network Recovery Task Already Exists'
        }
    }
    $json = $Network | ConvertTo-Json -Depth 8 -Compress
    $data = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($json))
    $program = '$q=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String(''' + $data + '''))|ConvertFrom-Json;' + $q.restoreScript
    $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($program))
    if ($encoded.Length -gt 30000) { throw 'operation: Network Recovery Configuration Is Too Large' }
    $exe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $action = New-ScheduledTaskAction -Execute $exe -Argument ('-NoLogo -NoProfile -NonInteractive -EncodedCommand ' + $encoded)
    $trigger = New-ScheduledTaskTrigger -AtStartup
    $principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
    $settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Minutes 4) -StartWhenAvailable
    Register-ScheduledTask -TaskName $opRestoreTask -Description $opRestoreDescription `
        -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Force:$([bool]$existing) -ErrorAction Stop | Out-Null
    $opRestoreTask
}
