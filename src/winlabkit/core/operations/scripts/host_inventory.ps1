# Describe the target machine for the lab database without changing it.
# Win32_OperatingSystem: https://learn.microsoft.com/windows/win32/cimwin32prov/win32-operatingsystem
# Get-NetIPAddress: https://learn.microsoft.com/powershell/module/nettcpip/get-netipaddress
# Get-HotFix: https://learn.microsoft.com/powershell/module/microsoft.powershell.management/get-hotfix
# Optional sources (Secure Boot, BitLocker, Defender) degrade to null instead of failing.
$os = Get-CimInstance -ClassName Win32_OperatingSystem
$computer = Get-CimInstance -ClassName Win32_ComputerSystem
$secureBoot = try { [bool](Confirm-SecureBootUEFI -ErrorAction Stop) } catch { $null }
$bitLocker = $null
if (Get-Command -Name Get-BitLockerVolume -ErrorAction SilentlyContinue) {
    $bitLocker = try { (Get-BitLockerVolume -MountPoint $env:SystemDrive -ErrorAction Stop).ProtectionStatus.ToString() -eq 'On' }
                 catch { $null }
}
$defender = $null
if (Get-Command -Name Get-MpComputerStatus -ErrorAction SilentlyContinue) {
    $defender = try {
        $status = Get-MpComputerStatus -ErrorAction Stop
        [pscustomobject]@{
            productVersion     = $status.AMProductVersion
            engineVersion      = $status.AMEngineVersion
            signatureVersion   = $status.AntivirusSignatureVersion
            realTimeProtection = $status.RealTimeProtectionEnabled
            tamperProtection   = $status.IsTamperProtected
        }
    } catch { $null }
}
$addresses = @(Get-NetIPAddress -ErrorAction SilentlyContinue | Where-Object {
    $_.IPAddress -notlike '127.*' -and $_.IPAddress -ne '::1'
} | ForEach-Object {
    [pscustomobject]@{
        interface = $_.InterfaceAlias
        address   = $_.IPAddress
        prefix    = [int]$_.PrefixLength
        family    = if ($_.AddressFamily -eq 23) { 'IPv6' } else { 'IPv4' }
    }
})
$hotfixes = @(Get-HotFix -ErrorAction SilentlyContinue | ForEach-Object {
    [pscustomobject]@{
        id          = $_.HotFixID
        installedOn = if ($_.InstalledOn) { $_.InstalledOn.ToString('yyyy-MM-dd') } else { $null }
    }
})
$drivers = @(foreach ($name in @($q.drivers)) {
    if (-not $name) { continue }
    $path = Join-Path $env:SystemRoot ('System32\drivers\' + $name)
    if (Test-Path -LiteralPath $path -PathType Leaf) {
        $item = Get-Item -LiteralPath $path
        [pscustomobject]@{
            name    = $name.ToLowerInvariant()
            version = $item.VersionInfo.FileVersion
            sha256  = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant()
            path    = $path
        }
    } else {
        [pscustomobject]@{ name = $name.ToLowerInvariant(); version = $null; sha256 = $null; path = $null }
    }
})
# Package manager availability.
$wingetInfo = $null
$wingetCmd = Get-Command -Name winget -ErrorAction SilentlyContinue
if ($wingetCmd) {
    $ver = $null
    try { $ver = (winget --version 2>$null) -replace '^v','' } catch {}
    $wingetInfo = [pscustomobject]@{
        available = $true
        version   = $ver
        path      = $wingetCmd.Source
    }
} else {
    $wingetInfo = [pscustomobject]@{ available = $false; version = $null; path = $null }
}
[pscustomobject]@{
    computerName = $env:COMPUTERNAME
    domain       = $computer.Domain
    partOfDomain = [bool]$computer.PartOfDomain
    model        = $computer.Model
    osCaption    = $os.Caption
    osVersion    = $os.Version
    osBuild      = [string]$os.BuildNumber
    ubr          = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction SilentlyContinue).UBR
    architecture = $os.OSArchitecture
    lastBoot     = $os.LastBootUpTime.ToUniversalTime().ToString('o')
    secureBoot   = $secureBoot
    bitLocker    = $bitLocker
    defender     = $defender
    addresses    = $addresses
    network      = Get-TargetNetworkInventory
    hotfixes     = $hotfixes
    drivers      = $drivers
    winget       = $wingetInfo
} | ConvertTo-Json -Depth 10 -Compress
