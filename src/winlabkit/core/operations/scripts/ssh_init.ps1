# Install and configure OpenSSH Server on the target.
# Prefers winget when available; falls back to Add-WindowsCapability.
# https://learn.microsoft.com/windows-server/administration/openssh/openssh_install_firstuse
# https://learn.microsoft.com/windows/package-manager/winget/
$alreadyInstalled = $false
$installMethod = $null

# Check whether sshd is already present.
$svc = Get-Service sshd -ErrorAction SilentlyContinue
if ($svc) {
    $alreadyInstalled = $true
    $installMethod = 'existing'
} else {
    # Try winget first (faster, works on more editions including Server 2025+).
    $hasWinget = $null -ne (Get-Command -Name winget -ErrorAction SilentlyContinue)
    if ($hasWinget) {
        winget install --id Microsoft.OpenSSH.Beta --exact --accept-source-agreements --accept-package-agreements --silent 2>&1 | Out-Null
        $svc = Get-Service sshd -ErrorAction SilentlyContinue
        if ($svc) { $installMethod = 'winget' }
    }
    # Fall back to the Windows capability (Windows 10/Server 2019+).
    if (-not $svc) {
        $cap = Get-WindowsCapability -Online -Name 'OpenSSH.Server*' -ErrorAction Stop
        if ($cap.State -eq 'Installed') {
            $alreadyInstalled = $true
            $installMethod = 'existing'
        } else {
            Add-WindowsCapability -Online -Name 'OpenSSH.Server~~~~0.0.1.0' -ErrorAction Stop | Out-Null
            $installMethod = 'capability'
        }
    }
}

# Determine whether the current user is an administrator.
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
    ).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

# Service management and configuration require administrator privileges.
# Non-admin users can still deploy their own authorized key when sshd is already running.
$configPath = Join-Path $env:ProgramData 'ssh\sshd_config'
$sshdPort = 22
$firewallRuleExists = $null -ne (Get-NetFirewallRule -Name '*OpenSSH-Server*' -ErrorAction SilentlyContinue)

if ($isAdmin) {
    Start-Service sshd -ErrorAction Stop
    Set-Service -Name sshd -StartupType Automatic -ErrorAction Stop

    # Apply a custom port when requested.
    $port = if ($q.port) { [int]$q.port } else { 22 }
    if ($port -ne 22 -and (Test-Path $configPath)) {
        $lines = Get-Content $configPath -ErrorAction Stop
        $found = $false
        $updated = foreach ($line in $lines) {
            if ($line -match '^\s*#?\s*Port\s') {
                "Port $port"
                $found = $true
            } else {
                $line
            }
        }
        if (-not $found) { $updated = @("Port $port") + $updated }
        Set-Content -Path $configPath -Value $updated -Encoding UTF8 -ErrorAction Stop
        Restart-Service sshd -ErrorAction Stop
    }

    if (-not $firewallRuleExists) {
        $sshdPort = $port
        New-NetFirewallRule -Name 'OpenSSH-Server-In-TCP' -DisplayName 'OpenSSH Server (sshd)' `
            -Enabled True -Direction Inbound -Protocol TCP -Action Allow -LocalPort $sshdPort -ErrorAction Stop | Out-Null
        $firewallRuleExists = $true
    }
} elseif (-not $svc -or $svc.Status -ne 'Running') {
    throw 'OpenSSH Server is not running and this account cannot start it; run ssh-init as an administrator first'
}

$svc = Get-Service sshd -ErrorAction Stop

# Read the effective port from sshd_config.
if (Test-Path $configPath) {
    foreach ($line in (Get-Content $configPath -ErrorAction SilentlyContinue)) {
        if ($line -match '^\s*Port\s+(\d+)') { $sshdPort = [int]$Matches[1]; break }
    }
}

# Deploy an authorized public key when one was provided.
$keyDeployed = $false
if ($q.publicKey) {
    $pubKey = [string]$q.publicKey

    # Administrators on Windows OpenSSH use a separate authorized_keys file.
    # https://learn.microsoft.com/windows-server/administration/openssh/openssh_keymanagement
    if ($isAdmin) {
        $authKeysPath = Join-Path $env:ProgramData 'ssh\administrators_authorized_keys'
    } else {
        $userSsh = Join-Path $env:USERPROFILE '.ssh'
        if (-not (Test-Path $userSsh)) { New-Item -ItemType Directory -Path $userSsh -Force | Out-Null }
        $authKeysPath = Join-Path $userSsh 'authorized_keys'
    }

    # Append only when the key is not already present.
    $existing = if (Test-Path $authKeysPath) { Get-Content $authKeysPath -ErrorAction SilentlyContinue } else { @() }
    $alreadyPresent = $existing | Where-Object { $_ -eq $pubKey }
    if (-not $alreadyPresent) {
        Add-Content -Path $authKeysPath -Value $pubKey -Encoding UTF8 -ErrorAction Stop
    }

    # Administrators file must be owned by SYSTEM/Administrators with no inherited ACLs.
    if ($isAdmin) {
        $acl = Get-Acl $authKeysPath
        $acl.SetAccessRuleProtection($true, $false)
        $acl.Access | ForEach-Object { $acl.RemoveAccessRule($_) } | Out-Null
        $adminRule = [System.Security.AccessControl.FileSystemAccessRule]::new(
            'BUILTIN\Administrators', 'FullControl', 'Allow')
        $systemRule = [System.Security.AccessControl.FileSystemAccessRule]::new(
            'NT AUTHORITY\SYSTEM', 'FullControl', 'Allow')
        $acl.AddAccessRule($adminRule)
        $acl.AddAccessRule($systemRule)
        Set-Acl -Path $authKeysPath -AclObject $acl -ErrorAction Stop
    }
    $keyDeployed = $true
}

ConvertTo-Json -Compress -InputObject @{
    installed          = $true
    alreadyInstalled   = $alreadyInstalled
    installMethod      = $installMethod
    serviceStatus      = $svc.Status.ToString()
    startupType        = 'Automatic'
    firewallRuleExists = $firewallRuleExists
    sshdPort           = $sshdPort
    keyDeployed        = $keyDeployed
}
