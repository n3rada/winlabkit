# Install winget (Windows Package Manager) on the target.
# Server editions and older Windows 10 may not ship it.
# https://learn.microsoft.com/windows/package-manager/winget/#install-winget
$alreadyInstalled = $false
$installMethod = $null

$wingetCmd = Get-Command -Name winget -ErrorAction SilentlyContinue
if ($wingetCmd) {
    $alreadyInstalled = $true
    $ver = $null
    try { $ver = (winget --version 2>$null) -replace '^v','' } catch {}
    ConvertTo-Json -Compress -InputObject @{
        installed        = $true
        alreadyInstalled = $true
        installMethod    = 'existing'
        version          = $ver
        path             = $wingetCmd.Source
    }
    return
}

# Try the Microsoft.WinGet.Client PowerShell module (Server 2025+, or manually installed).
$hasModule = $null -ne (Get-Module -Name Microsoft.WinGet.Client -ListAvailable -ErrorAction SilentlyContinue)
if (-not $hasModule) {
    Install-PackageProvider -Name NuGet -MinimumVersion 2.8.5.201 -Force -ErrorAction SilentlyContinue | Out-Null
    Install-Module -Name Microsoft.WinGet.Client -Force -AllowClobber -Repository PSGallery -ErrorAction Stop
    $installMethod = 'psmodule'
}

# Repair-WinGetPackageManager bootstraps winget from the PowerShell module.
# https://learn.microsoft.com/powershell/module/microsoft.winget.client/repair-wingetpackagemanager
try {
    Repair-WinGetPackageManager -Latest -ErrorAction Stop
    $installMethod = if ($installMethod) { $installMethod } else { 'repair' }
} catch {
    # Fall back to direct MSIX download from GitHub releases.
    $progressPreference = 'SilentlyContinue'
    $release = Invoke-RestMethod -Uri 'https://api.github.com/repos/microsoft/winget-cli/releases/latest' -ErrorAction Stop
    $msix = $release.assets | Where-Object { $_.name -like '*.msixbundle' } | Select-Object -First 1
    $license = $release.assets | Where-Object { $_.name -like '*License*.xml' } | Select-Object -First 1
    if (-not $msix) { throw 'Could Not Find winget Release Asset' }
    $tmpDir = Join-Path $env:TEMP 'winget_install'
    New-Item -ItemType Directory -Force -Path $tmpDir -ErrorAction Stop | Out-Null
    $msixPath = Join-Path $tmpDir $msix.name
    Invoke-WebRequest -Uri $msix.browser_download_url -OutFile $msixPath -ErrorAction Stop
    if ($license) {
        $licensePath = Join-Path $tmpDir $license.name
        Invoke-WebRequest -Uri $license.browser_download_url -OutFile $licensePath -ErrorAction Stop
        Add-AppxProvisionedPackage -Online -PackagePath $msixPath -LicensePath $licensePath -ErrorAction Stop | Out-Null
    } else {
        Add-AppxPackage -Path $msixPath -ErrorAction Stop
    }
    Remove-Item -Recurse -Force $tmpDir -ErrorAction SilentlyContinue
    $installMethod = 'github'
}

# Refresh PATH for the current session.
$env:Path = [System.Environment]::GetEnvironmentVariable('Path', 'Machine') + ';' + [System.Environment]::GetEnvironmentVariable('Path', 'User')

$wingetCmd = Get-Command -Name winget -ErrorAction SilentlyContinue
$ver = $null
if ($wingetCmd) {
    try { $ver = (winget --version 2>$null) -replace '^v','' } catch {}
}

ConvertTo-Json -Compress -InputObject @{
    installed        = $null -ne $wingetCmd
    alreadyInstalled = $alreadyInstalled
    installMethod    = $installMethod
    version          = $ver
    path             = if ($wingetCmd) { $wingetCmd.Source } else { $null }
}
