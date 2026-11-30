# Show detailed information about one Windows service.
# https://learn.microsoft.com/powershell/module/microsoft.powershell.management/get-service
# https://learn.microsoft.com/powershell/module/cimcmdlets/get-ciminstance
$svc = Get-Service -Name $q.name -ErrorAction Stop
$wmi = Get-CimInstance -ClassName Win32_Service -Filter "Name='$($q.name)'" -ErrorAction Stop
ConvertTo-Json -Compress -Depth 2 -InputObject @{
    name            = $svc.ServiceName
    displayName     = $svc.DisplayName
    status          = $svc.Status.ToString()
    startType       = $svc.StartType.ToString()
    canStop         = $svc.CanStop
    canPause        = $svc.CanPauseAndContinue
    dependentOn     = @($svc.ServicesDependedOn | ForEach-Object { $_.ServiceName })
    dependents      = @($svc.DependentServices | ForEach-Object { $_.ServiceName })
    binaryPath      = $wmi.PathName
    serviceAccount  = $wmi.StartName
    pid             = $wmi.ProcessId
    description     = $wmi.Description
}
