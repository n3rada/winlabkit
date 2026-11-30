# Enable or configure Windows native sudo.
# Requires elevation. Available on Windows 11 build 26045+ (version 24H2).
# https://learn.microsoft.com/windows/sudo/
# https://devblogs.microsoft.com/commandline/introducing-sudo-for-windows/
$sudoExe = Join-Path $env:SystemRoot 'System32\sudo.exe'
if (-not (Test-Path $sudoExe)) {
    Write-Error 'operation: sudo.exe Is Not Installed; Requires Windows 11 Build 26045+'
    exit 1
}

# Mode mapping: forceNewWindow = 1, disableInput = 2, inline = 3.
$modeMap = @{ 'forceNewWindow' = 1; 'disableInput' = 2; 'inline' = 3 }
$modeName = if ($q.mode) { [string]$q.mode } else { 'inline' }
if (-not $modeMap.ContainsKey($modeName)) {
    Write-Error "operation: Invalid sudo Mode; Use forceNewWindow, disableInput, Or inline"
    exit 1
}
$modeValue = $modeMap[$modeName]

$regPath = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Sudo'

# Read the current state.
$currentMode = $null
try {
    $currentMode = (Get-ItemProperty -Path $regPath -Name Enabled -ErrorAction Stop).Enabled
} catch {}

$alreadyConfigured = $currentMode -eq $modeValue

if (-not $alreadyConfigured) {
    if (-not (Test-Path $regPath)) {
        New-Item -Path $regPath -Force | Out-Null
    }
    Set-ItemProperty -Path $regPath -Name 'Enabled' -Value $modeValue -Type DWord -ErrorAction Stop
}

# Read back the effective value.
$effective = (Get-ItemProperty -Path $regPath -Name Enabled -ErrorAction Stop).Enabled
$modeNames = @{ 0 = 'disabled'; 1 = 'forceNewWindow'; 2 = 'disableInput'; 3 = 'inline' }

ConvertTo-Json -Compress -InputObject @{
    enabled            = $effective -gt 0
    mode               = $modeNames[[int]$effective]
    modeValue          = [int]$effective
    alreadyConfigured  = [bool]$alreadyConfigured
    sudoPath           = $sudoExe
}
