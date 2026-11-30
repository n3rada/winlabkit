# Create one SMB share and, optionally, grant matching NTFS permissions on its folder.
# New-SmbShare: https://learn.microsoft.com/powershell/module/smbshare/new-smbshare
# FileSystemAccessRule: https://learn.microsoft.com/dotnet/api/system.security.accesscontrol.filesystemaccessrule
# Effective SMB access is the stricter of the share and NTFS permissions, so both are set here.
if (Get-SmbShare -Name $q.name -ErrorAction SilentlyContinue) { throw 'winlabkit: Share Already Exists' }
if ($q.createPath) { New-Item -ItemType Directory -Path $q.path -Force | Out-Null }
$folder = Get-Item -LiteralPath $q.path -ErrorAction Stop
if (-not $folder.PSIsContainer) { throw 'winlabkit: Share Path Is Not A Directory' }
$arguments = @{ Name = $q.name; Path = $folder.FullName; ErrorAction = 'Stop' }
if (@($q.full).Count) { $arguments.FullAccess = @($q.full) }
if (@($q.change).Count) { $arguments.ChangeAccess = @($q.change) }
if (@($q.read).Count) { $arguments.ReadAccess = @($q.read) }
if ($q.description) { $arguments.Description = $q.description }
New-SmbShare @arguments | Out-Null
$rights = @{
    read   = [Security.AccessControl.FileSystemRights]::ReadAndExecute
    modify = [Security.AccessControl.FileSystemRights]::Modify
    full   = [Security.AccessControl.FileSystemRights]::FullControl
}
if (@($q.ntfs).Count) {
    $acl = Get-Acl -LiteralPath $folder.FullName
    foreach ($grant in @($q.ntfs)) {
        $rule = [Security.AccessControl.FileSystemAccessRule]::new(
            $grant.account, $rights[$grant.right], 'ContainerInherit,ObjectInherit', 'None', 'Allow')
        $acl.AddAccessRule($rule)
    }
    Set-Acl -LiteralPath $folder.FullName -AclObject $acl
}
[pscustomobject]@{
    computerName = $env:COMPUTERNAME
    name         = $q.name
    path         = $folder.FullName
    shareAccess  = @(Get-SmbShareAccess -Name $q.name | ForEach-Object {
        [pscustomobject]@{ account = $_.AccountName; type = $_.AccessControlType.ToString(); right = $_.AccessRight.ToString() }
    })
    ntfsAccess   = @((Get-Acl -LiteralPath $folder.FullName).Access | ForEach-Object {
        [pscustomobject]@{ account = $_.IdentityReference.Value; type = $_.AccessControlType.ToString(); rights = $_.FileSystemRights.ToString() }
    })
} | ConvertTo-Json -Depth 4 -Compress
