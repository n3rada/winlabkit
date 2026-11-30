# Describe the session account: name, SID, integrity label, groups, and privileges.
# whoami: https://learn.microsoft.com/windows-server/administration/windows-commands/whoami
# Mandatory labels are S-1-16-<RID>: https://learn.microsoft.com/windows/win32/secauthz/mandatory-integrity-control
# CSV columns are positional (/nh), so localized headers never matter; SIDs and privilege
# names are language-independent, while group names and privilege states are as displayed.
$whoami = Join-Path $env:SystemRoot 'System32\whoami.exe'
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$groupRows = @(& $whoami /groups /fo csv /nh | ConvertFrom-Csv -Header name, type, sid, attributes)
if ($LASTEXITCODE -ne 0) { throw 'winlabkit: Account Groups Are Unavailable' }
$privilegeRows = @(& $whoami /priv /fo csv /nh | ConvertFrom-Csv -Header name, description, state)
if ($LASTEXITCODE -ne 0) { throw 'winlabkit: Account Privileges Are Unavailable' }
$label = $groupRows | Where-Object { $_.sid -like 'S-1-16-*' } | Select-Object -First 1
$parts = $identity.Name.Split('\', 2)
[pscustomobject]@{
    computerName = $env:COMPUTERNAME
    domain       = if ($parts.Count -eq 2) { $parts[0] } else { '' }
    username     = $parts[-1]
    sid          = $identity.User.Value
    integrityRid = if ($label) { [int]($label.sid -replace '^S-1-16-', '') } else { $null }
    groups       = @($groupRows | Where-Object { $_.sid -notlike 'S-1-16-*' } |
                     ForEach-Object { [pscustomobject]@{ name = $_.name; sid = $_.sid } })
    privileges   = @($privilegeRows | ForEach-Object { [pscustomobject]@{ name = $_.name; state = $_.state } })
} | ConvertTo-Json -Depth 4 -Compress
