# Read or change kernel debugging on the target with BCDEdit.
# KDNET: https://learn.microsoft.com/windows-hardware/drivers/debugger/setting-up-a-network-debugging-connection
# BCDEdit /dbgsettings: https://learn.microsoft.com/windows-hardware/drivers/devtest/bcdedit--dbgsettings
# Security features are never changed here: enabling refuses while Secure Boot is on or
# BitLocker protects the system volume, as either blocks or breaks the next boot.
# Status never returns the KDNET key; only enabling returns it to the caller.
$bcdedit = Join-Path $env:SystemRoot 'System32\bcdedit.exe'

function Invoke-WinlabkitBcdedit([string[]]$Arguments) {
    $text = & $bcdedit @Arguments 2>&1 | Out-String
    if ($LASTEXITCODE -ne 0) { throw ('winlabkit: BCDEdit Failed With Status ' + $LASTEXITCODE) }
    $text
}

function ConvertFrom-WinlabkitBcdList([string]$Text) {
    $values = [ordered]@{}
    foreach ($line in $Text -split "`r?`n") {
        if ($line -match '^([A-Za-z]\S*)\s{2,}(\S.*?)\s*$') { $values[$Matches[1]] = $Matches[2] }
    }
    $values
}

function Test-WinlabkitSecureBoot {
    # Confirm-SecureBootUEFI throws on BIOS firmware, where Secure Boot cannot be on.
    try { [bool](Confirm-SecureBootUEFI -ErrorAction Stop) } catch { $false }
}

function Test-WinlabkitBitLocker {
    if (-not (Get-Command -Name Get-BitLockerVolume -ErrorAction SilentlyContinue)) { return $false }
    try { (Get-BitLockerVolume -MountPoint $env:SystemDrive -ErrorAction Stop).ProtectionStatus.ToString() -eq 'On' }
    catch { $false }
}

function Get-WinlabkitDebugSettings {
    ConvertFrom-WinlabkitBcdList (Invoke-WinlabkitBcdedit @('/dbgsettings'))
}

function Get-WinlabkitDebugStatus {
    $current = ConvertFrom-WinlabkitBcdList (Invoke-WinlabkitBcdedit @('/enum', '{current}'))
    $settings = Get-WinlabkitDebugSettings
    $keyConfigured = $settings.Contains('key')
    $settings.Remove('key')
    [pscustomobject]@{
        debug         = $current['debug']
        settings      = $settings
        keyConfigured = $keyConfigured
        secureBoot    = Test-WinlabkitSecureBoot
        bitLocker     = Test-WinlabkitBitLocker
    }
}

$key = $null
switch ($q.mode) {
    'status' { }
    'off' { Invoke-WinlabkitBcdedit @('/debug', 'off') | Out-Null }
    default {
        if (Test-WinlabkitSecureBoot) { throw 'winlabkit: Secure Boot Must Be Disabled To Enable Kernel Debugging' }
        if (Test-WinlabkitBitLocker) { throw 'winlabkit: BitLocker Protection Must Be Suspended To Enable Kernel Debugging' }
        if ($q.mode -eq 'net') {
            $hostField = if ($q.hostIp.Contains(':')) { 'hostipv6:' } else { 'hostip:' }
            $arguments = @('/dbgsettings', 'net', ($hostField + $q.hostIp), ('port:' + $q.port))
            if ($q.key) { $arguments += ('key:' + $q.key) }
            Invoke-WinlabkitBcdedit $arguments | Out-Null
            if ($q.busParams) { Invoke-WinlabkitBcdedit @('/set', '{dbgsettings}', 'busparams', $q.busParams) | Out-Null }
            $key = (Get-WinlabkitDebugSettings)['key']
        } else {
            Invoke-WinlabkitBcdedit @('/dbgsettings', 'serial', ('debugport:' + $q.debugPort), ('baudrate:' + $q.baudRate)) |
                Out-Null
        }
        Invoke-WinlabkitBcdedit @('/debug', 'on') | Out-Null
    }
}
$status = Get-WinlabkitDebugStatus
[pscustomobject]@{
    computerName   = $env:COMPUTERNAME
    debug          = $status.debug
    settings       = $status.settings
    keyConfigured  = $status.keyConfigured
    key            = $key
    secureBoot     = $status.secureBoot
    bitLocker      = $status.bitLocker
    rebootRequired = $q.mode -ne 'status'
} | ConvertTo-Json -Depth 4 -Compress
