# List local user accounts on the target.
# https://learn.microsoft.com/powershell/module/microsoft.powershell.localaccounts/get-localuser
$out = [System.Collections.Generic.List[object]]::new()
foreach ($u in (Get-LocalUser -ErrorAction Stop)) {
    $groups = @(Get-LocalGroup -ErrorAction SilentlyContinue | Where-Object {
        try { (Get-LocalGroupMember $_.Name -ErrorAction SilentlyContinue).SID -contains $u.SID } catch { $false }
    } | ForEach-Object { $_.Name })
    $out.Add([pscustomobject]@{
        username    = $u.Name
        sid         = $u.SID.Value
        enabled     = $u.Enabled
        fullName    = $u.FullName
        description = $u.Description
        lastLogon   = if ($u.LastLogon) { $u.LastLogon.ToString('o') } else { $null }
        groups      = $groups
    })
}
ConvertTo-Json -InputObject @($out) -Compress -Depth 2
