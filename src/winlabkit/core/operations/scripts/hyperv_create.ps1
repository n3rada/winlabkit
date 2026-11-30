# Create one VM inside a new directory that winlabkit owns: <root>\<name>.
# New-VHD: https://learn.microsoft.com/powershell/module/hyper-v/new-vhd
# New-VM: https://learn.microsoft.com/powershell/module/hyper-v/new-vm
# The directory holds a .winlabkit-vm marker with the VM Id so removal can prove ownership.
# Switches are never created; the parent disk is only made read-only when requested.
if (@(Get-VM -Name $q.name -ErrorAction SilentlyContinue).Count -gt 0) {
    throw 'winlabkit: Virtual Machine Already Exists'
}
if (@(Get-VMSwitch -Name $q.switch -ErrorAction SilentlyContinue).Count -ne 1) {
    throw 'winlabkit: Virtual Switch Not Found'
}
$root = (Get-Item -LiteralPath $q.root -ErrorAction Stop)
if (-not $root.PSIsContainer) { throw 'winlabkit: VM Root Must Be A Directory' }
$directory = Join-Path $root.FullName $q.name
if (Test-Path -LiteralPath $directory) { throw 'winlabkit: Virtual Machine Directory Already Exists' }

$extension = '.vhdx'
if ($q.mode -ne 'blank') {
    $parent = Get-Item -LiteralPath $q.parent -ErrorAction Stop
    $extension = $parent.Extension.ToLowerInvariant()
    if ($extension -notin @('.vhd', '.vhdx')) { throw 'winlabkit: Parent Disk Must Be A VHD Or VHDX File' }
    if ($q.mode -eq 'differencing' -and -not $parent.IsReadOnly) {
        # Writing to a parent disk corrupts every differencing child built on it.
        if (-not $q.protectParent) { throw 'winlabkit: Parent Disk Must Be Read-Only' }
        $parent.IsReadOnly = $true
    }
}
$disks = Join-Path $directory 'Virtual Hard Disks'
$disk = Join-Path $disks ($q.name + $extension)
$marker = Join-Path $directory '.winlabkit-vm'

New-Item -ItemType Directory -Path $disks -ErrorAction Stop | Out-Null
$vm = $null
try {
    [IO.File]::WriteAllText($marker, 'pending')
    switch ($q.mode) {
        'differencing' { New-VHD -Path $disk -ParentPath $parent.FullName -Differencing -ErrorAction Stop | Out-Null }
        'copy' {
            Copy-Item -LiteralPath $parent.FullName -Destination $disk -ErrorAction Stop
            (Get-Item -LiteralPath $disk).IsReadOnly = $false
        }
        'blank' { New-VHD -Path $disk -SizeBytes $q.diskSize -Dynamic -ErrorAction Stop | Out-Null }
    }
    $vm = New-VM -Name $q.name -Path $directory -Generation $q.generation -MemoryStartupBytes $q.memory `
        -VHDPath $disk -SwitchName $q.switch -ErrorAction Stop
    Set-VMProcessor -VM $vm -Count $q.cpus -ErrorAction Stop
    Set-VM -VM $vm -Notes 'Created by winlabkit' -ErrorAction Stop
    if ($q.iso) {
        $dvd = Add-VMDvdDrive -VM $vm -Path $q.iso -Passthru -ErrorAction Stop
        if ($q.generation -eq 2) { Set-VMFirmware -VM $vm -FirstBootDevice $dvd -ErrorAction Stop }
    }
    if ($q.unattendIso) {
        Add-VMDvdDrive -VM $vm -Path $q.unattendIso -ErrorAction Stop
    }
    if ($q.generation -eq 2 -and -not $q.secureBoot) { Set-VMFirmware -VM $vm -EnableSecureBoot Off -ErrorAction Stop }
    if ($q.tpm) {
        # Set-VMKeyProtector: https://learn.microsoft.com/powershell/module/hyper-v/set-vmkeyprotector
        # Enable-VMTPM: https://learn.microsoft.com/powershell/module/hyper-v/enable-vmtpm
        Set-VMKeyProtector -VM $vm -NewLocalKeyProtector -ErrorAction Stop
        Enable-VMTPM -VM $vm -ErrorAction Stop
    }
    [IO.File]::WriteAllText($marker, $vm.Id.ToString())
} catch {
    # Roll back only what this run created: the VM and the directory that did not exist before.
    if ($vm) { Remove-VM -VM $vm -Force -ErrorAction SilentlyContinue }
    Remove-Item -LiteralPath $directory -Recurse -Force -ErrorAction SilentlyContinue
    throw
}
if ($q.start) {
    Start-VM -VM $vm -ErrorAction Stop
    if ($q.iso) {
        # Windows media waits for "Press any key to boot from CD or DVD"; answer it through the synthetic keyboard.
        # Msvm_Keyboard.TypeKey: https://learn.microsoft.com/windows/win32/hyperv_v2/typekey-msvm-keyboard
        $system = Get-CimInstance -Namespace root\virtualization\v2 -ClassName Msvm_ComputerSystem `
            -Filter "Name='$($vm.Id)'" -ErrorAction Stop
        $deadline = [DateTime]::UtcNow.AddSeconds(20)
        while ([DateTime]::UtcNow -lt $deadline) {
            $keyboard = Get-CimAssociatedInstance -InputObject $system -ResultClassName Msvm_Keyboard -ErrorAction SilentlyContinue
            if ($keyboard) { Invoke-CimMethod -InputObject $keyboard -MethodName TypeKey -Arguments @{ keyCode = 13 } | Out-Null }
            Start-Sleep -Milliseconds 500
        }
    }
}
[pscustomobject]@{
    vm        = ConvertTo-WinlabkitVM (Get-VM -Id $vm.Id)
    directory = $directory
    disk      = $disk
    mode      = $q.mode
} | ConvertTo-Json -Depth 4 -Compress
