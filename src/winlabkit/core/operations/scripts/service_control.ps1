# Start, stop, or restart a Windows service.
# https://learn.microsoft.com/powershell/module/microsoft.powershell.management/start-service
# https://learn.microsoft.com/powershell/module/microsoft.powershell.management/stop-service
# https://learn.microsoft.com/powershell/module/microsoft.powershell.management/restart-service
$action = $q.action
$name = $q.name
switch ($action) {
    'start'   { Start-Service -Name $name -ErrorAction Stop }
    'stop'    { Stop-Service -Name $name -Force -ErrorAction Stop }
    'restart' { Restart-Service -Name $name -Force -ErrorAction Stop }
    default   { throw "winlabkit: Unknown Service Action $action" }
}
$svc = Get-Service -Name $name -ErrorAction Stop
ConvertTo-Json -Compress -InputObject @{
    name   = $svc.ServiceName
    status = $svc.Status.ToString()
    action = $action
}
