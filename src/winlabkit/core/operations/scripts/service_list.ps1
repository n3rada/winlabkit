# List Windows services on the target.
# https://learn.microsoft.com/powershell/module/microsoft.powershell.management/get-service
$out = [System.Collections.Generic.List[object]]::new()
$filter = $q.filter
$status = $q.status
foreach ($svc in (Get-Service -ErrorAction Stop)) {
    if ($filter -and $svc.DisplayName -notlike "*$filter*" -and $svc.ServiceName -notlike "*$filter*") { continue }
    if ($status -and $svc.Status.ToString() -ne $status) { continue }
    $out.Add([pscustomobject]@{
        name        = $svc.ServiceName
        displayName = $svc.DisplayName
        status      = $svc.Status.ToString()
        startType   = $svc.StartType.ToString()
    })
}
ConvertTo-Json -InputObject @($out) -Compress -Depth 2
