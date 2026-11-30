# Hyper-V cmdlets return no virtual machines to callers without Hyper-V rights instead of
# failing, so require the module and the rights explicitly before any query.
# Hyper-V Administrators is the well-known group S-1-5-32-578.
if (-not (Get-Command -Name Get-VM -Module Hyper-V -ErrorAction SilentlyContinue)) {
    throw 'winlabkit: Hyper-V PowerShell Module Is Not Installed'
}
$winlabkitPrincipal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
$winlabkitHyperVAdministrators = [Security.Principal.SecurityIdentifier]'S-1-5-32-578'
if (-not ($winlabkitPrincipal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) -or
          $winlabkitPrincipal.IsInRole($winlabkitHyperVAdministrators))) {
    throw 'winlabkit: Hyper-V Requires Administrator Rights Or Hyper-V Administrators Membership'
}

function Get-WinlabkitVM([string]$Name) {
    # Names are validated without wildcard characters, so -Name matches literally.
    $found = @(Get-VM -Name $Name -ErrorAction SilentlyContinue)
    if ($found.Count -eq 0) { throw 'winlabkit: Virtual Machine Not Found' }
    if ($found.Count -gt 1) { throw 'winlabkit: Virtual Machine Name Is Ambiguous' }
    $found[0]
}

function Get-WinlabkitCheckpoint($VM, [string]$Name) {
    $found = @(Get-VMSnapshot -VM $VM -Name $Name -ErrorAction SilentlyContinue)
    if ($found.Count -eq 0) { throw 'winlabkit: Checkpoint Not Found' }
    if ($found.Count -gt 1) { throw 'winlabkit: Checkpoint Name Is Ambiguous' }
    $found[0]
}

function ConvertTo-WinlabkitVM($VM) {
    [pscustomobject]@{
        name                = $VM.Name
        id                  = $VM.Id.ToString()
        state               = $VM.State.ToString()
        status              = [string]$VM.Status
        generation          = $VM.Generation
        processorCount      = $VM.ProcessorCount
        memoryStartupBytes  = $VM.MemoryStartup
        memoryAssignedBytes = $VM.MemoryAssigned
        uptimeSeconds       = [int64]$VM.Uptime.TotalSeconds
        path                = $VM.Path
    }
}
