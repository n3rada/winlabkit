# Create a local user account on the target.
# https://learn.microsoft.com/powershell/module/microsoft.powershell.localaccounts/new-localuser
# https://learn.microsoft.com/powershell/module/microsoft.powershell.localaccounts/add-localgroupmember
$password = ConvertTo-SecureString $winlabkitSecret -AsPlainText -Force
$params = @{
    Name                 = $q.username
    Password             = $password
    FullName             = if ($q.fullName) { $q.fullName } else { '' }
    Description          = if ($q.description) { $q.description } else { '' }
    PasswordNeverExpires = [bool]$q.noExpiry
    AccountNeverExpires  = $true
    ErrorAction          = 'Stop'
}
$user = New-LocalUser @params
$groups = @()
if ($q.groups) {
    foreach ($g in $q.groups) {
        Add-LocalGroupMember -Group $g -Member $user.Name -ErrorAction Stop
        $groups += $g
    }
}
ConvertTo-Json -Compress -InputObject @{
    username = $user.Name
    sid      = $user.SID.Value
    enabled  = $user.Enabled
    groups   = $groups
}
