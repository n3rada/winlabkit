# Attach a VM COM port to a host named pipe for serial kernel debugging.
# Set-VMComPort: https://learn.microsoft.com/powershell/module/hyper-v/set-vmcomport
# Secure Boot blocks boot debugging, so on generation 2 VMs it is turned off only when
# explicitly requested, and only while the VM is off.
$vm = Get-WinlabkitVM $q.name
$secureBoot = $null
if ($vm.Generation -eq 2) {
    $secureBoot = (Get-VMFirmware -VM $vm).SecureBoot.ToString()
    if ($secureBoot -eq 'On') {
        if (-not $q.disableSecureBoot) { throw 'winlabkit: Secure Boot Must Be Disabled For Kernel Debugging' }
        if ($vm.State -ne 'Off') { throw 'winlabkit: Virtual Machine Must Be Off To Change Secure Boot' }
        Set-VMFirmware -VM $vm -EnableSecureBoot Off -ErrorAction Stop
        $secureBoot = 'Off'
    }
}
$pipe = '\\.\pipe\' + $q.pipe
Set-VMComPort -VM $vm -Number $q.port -Path $pipe -ErrorAction Stop
[pscustomobject]@{
    name       = $vm.Name
    comPort    = $q.port
    pipe       = $pipe
    secureBoot = $secureBoot
} | ConvertTo-Json -Compress
