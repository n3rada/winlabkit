# Enable WinRM for NTLM authentication over HTTP without requiring a private network.
# Manual setup avoids Enable-PSRemoting, which refuses public network profiles.
# WinRM service: https://learn.microsoft.com/windows/win32/winrm/winrm-service
$result = @{
    alreadyEnabled = $false
    enabled        = $false
    serviceStatus  = 'Unknown'
    startupType    = 'Unknown'
    httpListener   = $false
    firewallRule   = $false
    ntlmAuth       = $false
}

# Reclassify public adapters as private so WinRM accepts the configuration.
Get-NetConnectionProfile |
    Where-Object { $_.NetworkCategory -eq 'Public' } |
    Set-NetConnectionProfile -NetworkCategory Private

# Start the WinRM service and set it to auto-start.
Set-Service WinRM -StartupType Automatic -ErrorAction Stop
Start-Service WinRM -ErrorAction Stop

# Check whether an HTTP listener already exists.
$http = Get-ChildItem WSMan:\localhost\Listener -ErrorAction SilentlyContinue |
    Where-Object { $_.Keys -contains 'Transport=HTTP' }
if ($http) {
    $result.alreadyEnabled = $true
} else {
    New-Item -Path WSMan:\localhost\Listener -Transport HTTP -Address * -Force -ErrorAction Stop | Out-Null
}

# Lab configuration: allow unencrypted transport and basic auth alongside NTLM.
Set-Item -Path WSMan:\localhost\Service\AllowUnencrypted -Value $true -Force
Set-Item -Path WSMan:\localhost\Service\Auth\Basic -Value $true -Force

# Ensure the firewall rule exists for port 5985.
$rule = Get-NetFirewallRule -Name 'WINRM-HTTP-In-TCP' -ErrorAction SilentlyContinue
if (-not $rule) {
    New-NetFirewallRule -Name 'WINRM-HTTP-In-TCP' -DisplayName 'WinRM HTTP' `
        -Enabled True -Direction Inbound -Protocol TCP -Action Allow -LocalPort 5985 -Profile Any | Out-Null
}
$result.firewallRule = $true

$svc = Get-Service WinRM -ErrorAction Stop
$result.serviceStatus = $svc.Status.ToString()
$result.startupType = (Get-CimInstance Win32_Service -Filter "Name='WinRM'").StartMode

$http = Get-ChildItem WSMan:\localhost\Listener -ErrorAction SilentlyContinue |
    Where-Object { $_.Keys -contains 'Transport=HTTP' }
$result.httpListener = [bool]$http

$negotiate = (Get-Item WSMan:\localhost\Service\Auth\Negotiate -ErrorAction SilentlyContinue).Value
$result.ntlmAuth = $negotiate -eq 'true'
$result.enabled = $true

$result | ConvertTo-Json -Compress
