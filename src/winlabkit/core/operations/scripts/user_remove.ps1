# Remove a local user account from the target.
# https://learn.microsoft.com/powershell/module/microsoft.powershell.localaccounts/remove-localuser
$user = Get-LocalUser -Name $q.username -ErrorAction Stop
$sid = $user.SID.Value
Remove-LocalUser -Name $q.username -ErrorAction Stop
ConvertTo-Json -Compress -InputObject @{
    username = $q.username
    sid      = $sid
    removed  = $true
}
