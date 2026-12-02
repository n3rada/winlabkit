# Read or change kernel debugging on the target with BCDEdit.
# KDNET: https://learn.microsoft.com/windows-hardware/drivers/debugger/setting-up-a-network-debugging-connection
# BCDEdit /dbgsettings: https://learn.microsoft.com/windows-hardware/drivers/devtest/bcdedit--dbgsettings
# Security features are never changed here: enabling refuses while Secure Boot is on or
# BitLocker protects the system volume, as either blocks or breaks the next boot.
# Status never returns the KDNET key; only enabling returns it to the caller.
$bcdedit = Join-Path $env:SystemRoot 'System32\bcdedit.exe'

function Invoke-TargetBcdedit([string[]]$Arguments) {
    $text = & $bcdedit @Arguments 2>&1 | Out-String
    if ($LASTEXITCODE -ne 0) { throw ('operation: BCDEdit Failed With Status ' + $LASTEXITCODE) }
    $text
}

function ConvertFrom-TargetBcdList([string]$Text) {
    $values = [ordered]@{}
    foreach ($line in $Text -split "`r?`n") {
        if ($line -match '^([A-Za-z]\S*)\s{2,}(\S.*?)\s*$') { $values[$Matches[1]] = $Matches[2] }
    }
    $values
}

function Test-TargetSecureBoot {
    # Confirm-SecureBootUEFI throws on BIOS firmware, where Secure Boot cannot be on.
    try { [bool](Confirm-SecureBootUEFI -ErrorAction Stop) } catch { $false }
}

function Test-TargetBitLocker {
    if (-not (Get-Command -Name Get-BitLockerVolume -ErrorAction SilentlyContinue)) { return $false }
    try { (Get-BitLockerVolume -MountPoint $env:SystemDrive -ErrorAction Stop).ProtectionStatus.ToString() -eq 'On' }
    catch { $false }
}

function Get-TargetDebugSettings {
    ConvertFrom-TargetBcdList (Invoke-TargetBcdedit @('/dbgsettings'))
}

function Get-TargetDebugStatus {
    $current = ConvertFrom-TargetBcdList (Invoke-TargetBcdedit @('/enum', '{current}'))
    $settings = Get-TargetDebugSettings
    $keyConfigured = $settings.Contains('key')
    $settings.Remove('key')
    [pscustomobject]@{
        debug         = $current['debug']
        settings      = $settings
        keyConfigured = $keyConfigured
        secureBoot    = Test-TargetSecureBoot
        bitLocker     = Test-TargetBitLocker
    }
}

if ($q.mode -eq 'network') {
    Get-TargetDebugNetwork | ConvertTo-Json -Depth 8 -Compress
    return
}
$key = $null
$network = $null
$addressing = $null
$repairPath = $null
$cleanup = $null
switch ($q.mode) {
    'status' { }
    'repair' { $repairPath = Write-TargetNetworkRepair }
    'configure-network' {
        $settings = Get-TargetDebugSettings
        if ($settings['debugtype'] -ne 'NET' -or -not $settings['busparams'] -or
            ($q.busParams -and $q.busParams -ne $settings['busparams'])) {
            throw 'operation: Select The Existing Dedicated KDNET NIC'
        }
        $q.busParams = $settings['busparams']
        $network = Get-TargetDebugNetwork
        Assert-TargetDebugNetworkSupported $network
        $addressing = Get-TargetDebugAddressPlan $network
        $repairPath = Write-TargetNetworkRepair
        Set-TargetDebugAddressing $network $addressing
        $repairPath = Write-TargetNetworkRepair
        Invoke-TargetBcdedit @('/set', '{dbgsettings}', 'dhcp', $(if ($addressing.mode -eq 'dhcp') { 'yes' } else { 'no' })) | Out-Null
    }
    'cleanup' {
        $repairPath = Write-TargetNetworkRepair -PreserveExisting
        $cleanup = Remove-TargetStaleDebugAdapters
    }
    'listen' {
        $settings = Get-TargetDebugSettings
        if ($settings['debugtype'] -ne 'NET' -or -not $settings.Contains('key')) {
            throw 'operation: Configure KDNET Before Selecting Listen Mode'
        }
        $repairPath = Write-TargetNetworkRepair -PreserveExisting
        foreach ($field in @('hostip', 'hostipv6')) {
            if ($settings.Contains($field)) {
                Invoke-TargetBcdedit @('/deletevalue', '{dbgsettings}', $field) | Out-Null
            }
        }
        $current = ConvertFrom-TargetBcdList (Invoke-TargetBcdedit @('/enum', '{current}'))
        foreach ($field in @('targethostip', 'targethostipv6')) {
            if ($current.Contains($field)) {
                Invoke-TargetBcdedit @('/deletevalue', '{current}', $field) | Out-Null
            }
        }
    }
    'off' {
        $repairPath = Write-TargetNetworkRepair -PreserveExisting
        Invoke-TargetBcdedit @('/debug', 'off') | Out-Null
    }
    default {
        if (Test-TargetSecureBoot) { throw 'operation: Secure Boot Must Be Disabled To Enable Kernel Debugging' }
        if (Test-TargetBitLocker) { throw 'operation: BitLocker Protection Must Be Suspended To Enable Kernel Debugging' }
        if ($q.mode -eq 'net') {
            $network = Get-TargetDebugNetwork
            Assert-TargetDebugNetworkSupported $network
            if (-not $q.allowSharedNic -and @($network.routes | Where-Object {
                $_.destination -in @('0.0.0.0/0', '::/0')
            }).Count) {
                throw 'operation: Selected NIC Carries A Default Route; Select A Dedicated Debug NIC Or Use --allow-shared-nic'
            }
            if (-not $q.allowSharedNic) { $addressing = Get-TargetDebugAddressPlan $network }
            $repairPath = Write-TargetNetworkRepair
            if ($addressing) {
                Set-TargetDebugAddressing $network $addressing
                $repairPath = Write-TargetNetworkRepair
            }
            $hostField = if ($q.hostIp.Contains(':')) { 'hostipv6:' } else { 'hostip:' }
            $arguments = @('/dbgsettings', 'net', ($hostField + $q.hostIp), ('port:' + $q.port))
            if ($q.key) { $arguments += ('key:' + $q.key) }
            if ($addressing -and $addressing.mode -eq 'static') { $arguments += 'nodhcp' }
            Invoke-TargetBcdedit $arguments | Out-Null
            if ($addressing -and $addressing.mode -eq 'dhcp') {
                Invoke-TargetBcdedit @('/set', '{dbgsettings}', 'dhcp', 'yes') | Out-Null
            }
            if ($network.busParams) {
                Invoke-TargetBcdedit @('/set', '{dbgsettings}', 'busparams', $network.busParams) | Out-Null
            } elseif ((Get-TargetDebugSettings).Contains('busparams')) {
                # A synthetic adapter must not inherit a stale PCI NIC selection.
                Invoke-TargetBcdedit @('/deletevalue', '{dbgsettings}', 'busparams') | Out-Null
            }
            Invoke-TargetBcdedit @('/debug', 'on') | Out-Null
            $key = (Get-TargetDebugSettings)['key']
        } else {
            $repairPath = Write-TargetNetworkRepair
            Invoke-TargetBcdedit @('/dbgsettings', 'serial', ('debugport:' + $q.debugPort), ('baudrate:' + $q.baudRate)) |
                Out-Null
            Invoke-TargetBcdedit @('/debug', 'on') | Out-Null
        }
    }
}
$status = Get-TargetDebugStatus
if ($network -and $addressing) { $network | Add-Member -NotePropertyName addressing -NotePropertyValue $addressing }
$removedInterfaces = @()
if ($cleanup) { $removedInterfaces = @($cleanup.removed) }
[pscustomobject]@{
    computerName   = $env:COMPUTERNAME
    debug          = $status.debug
    settings       = $status.settings
    keyConfigured  = $status.keyConfigured
    key            = $key
    secureBoot     = $status.secureBoot
    bitLocker      = $status.bitLocker
    network        = $network
    addressing     = $addressing
    repairScript = $repairPath
    removedInterfaces = $removedInterfaces
    rebootRequired = if ($cleanup) { $cleanup.rebootRequired } else { $q.mode -notin @('status', 'repair') }
} | ConvertTo-Json -Depth 8 -Compress
