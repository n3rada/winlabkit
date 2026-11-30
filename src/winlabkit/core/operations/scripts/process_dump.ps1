# Write a user-mode dump of one process with Microsoft-signed ProcDump.
# ProcDump: https://learn.microsoft.com/sysinternals/downloads/procdump
# -mm writes a mini dump, -mp adds private memory (MiniPlus), and -ma writes full memory.
# The executable must carry a valid Microsoft Authenticode signature, the process must be
# selected unambiguously, and credential processes are refused.
$procdump = $q.procdump
if (-not (Test-Path -LiteralPath $procdump -PathType Leaf)) { throw 'winlabkit: ProcDump Is Not Installed On The Target' }
$signature = Get-AuthenticodeSignature -LiteralPath $procdump
if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Subject -notmatch 'O=Microsoft Corporation') {
    throw 'winlabkit: ProcDump Does Not Carry A Valid Microsoft Signature'
}
if ($q.pid) {
    $process = Get-Process -Id $q.pid -ErrorAction SilentlyContinue
    if (-not $process) { throw 'winlabkit: Process Not Found' }
} else {
    $found = @(Get-Process -Name $q.name -ErrorAction SilentlyContinue)
    if ($found.Count -eq 0) { throw 'winlabkit: Process Not Found' }
    if ($found.Count -gt 1) { throw 'winlabkit: Several Processes Match; Select One By PID' }
    $process = $found[0]
}
if ($process.ProcessName -ieq 'lsass') { throw 'winlabkit: Credential Process Dumps Are Refused' }
$switch = @{ mini = '-mm'; plus = '-mp'; full = '-ma' }[$q.type]
$dump = Join-Path ([IO.Path]::GetTempPath()) ('winlabkit-' + $process.Id + '-' + [guid]::NewGuid().ToString('N') + '.dmp')
& $procdump -accepteula -nobanner $switch $process.Id $dump 2>&1 | Out-Null
if (-not (Test-Path -LiteralPath $dump -PathType Leaf)) { throw 'winlabkit: ProcDump Did Not Write A Dump' }
[pscustomobject]@{
    computerName = $env:COMPUTERNAME
    path         = $dump
    pid          = $process.Id
    name         = $process.ProcessName
    type         = $q.type
    bytes        = (Get-Item -LiteralPath $dump).Length
} | ConvertTo-Json -Compress
