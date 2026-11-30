# Remove one VM, and optionally the directory winlabkit created for it.
# Remove-VM: https://learn.microsoft.com/powershell/module/hyper-v/remove-vm
# Files are deleted only when every check proves the directory belongs to this VM:
# the .winlabkit-vm marker holds this VM's Id, all VM files live inside the directory,
# and no reparse point could redirect the recursive delete elsewhere.
$vm = Get-WinlabkitVM $q.name
if ($vm.State -ne 'Off') { throw 'winlabkit: Virtual Machine Must Be Off' }
$directory = $null
if ($q.deleteFiles) {
    $drives = @(Get-VMHardDiskDrive -VM $vm | Where-Object { $_.Path })
    if ($drives.Count -eq 0) { throw 'winlabkit: Virtual Machine Has No Disk To Locate Its Directory' }
    $directory = Split-Path -Parent (Split-Path -Parent $drives[0].Path)
    $item = Get-Item -LiteralPath $directory -Force -ErrorAction Stop
    if (-not $item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'winlabkit: Virtual Machine Directory Is Not A Plain Directory'
    }
    $directory = $item.FullName.TrimEnd('\')
    if ([IO.Path]::GetPathRoot($directory).TrimEnd('\') -eq $directory) {
        throw 'winlabkit: Virtual Machine Directory Is A Volume Root'
    }
    $marker = Join-Path $directory '.winlabkit-vm'
    if (-not (Test-Path -LiteralPath $marker -PathType Leaf) -or
        [IO.File]::ReadAllText($marker).Trim() -ne $vm.Id.ToString()) {
        throw 'winlabkit: Virtual Machine Directory Was Not Created By winlabkit'
    }
    $prefix = $directory + '\'
    $owned = @($vm.ConfigurationLocation, $vm.SnapshotFileLocation, $vm.SmartPagingFilePath) + @($drives.Path)
    foreach ($path in $owned | Where-Object { $_ }) {
        $full = [IO.Path]::GetFullPath($path).TrimEnd('\') + '\'
        if (-not $full.StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase)) {
            throw 'winlabkit: Virtual Machine Files Live Outside Its Directory'
        }
    }
    if (@(Get-ChildItem -LiteralPath $directory -Recurse -Force -Attributes ReparsePoint -ErrorAction Stop).Count) {
        throw 'winlabkit: Virtual Machine Directory Contains Reparse Points'
    }
}
Remove-VM -VM $vm -Force -ErrorAction Stop
if ($directory) { Remove-Item -LiteralPath $directory -Recurse -Force -ErrorAction Stop }
[pscustomobject]@{ name = $vm.Name; id = $vm.Id.ToString(); deletedDirectory = $directory } |
    ConvertTo-Json -Compress
