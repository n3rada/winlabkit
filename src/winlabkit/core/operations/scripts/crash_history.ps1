# Report crash evidence on the target: bugchecks, unexpected shutdowns, and dump files.
# Event 1001 (Microsoft-Windows-WER-SystemErrorReporting) carries the bugcheck code and
# parameters; Kernel-Power 41 and EventLog 6008 mark unclean shutdowns.
# https://learn.microsoft.com/troubleshoot/windows-client/performance/stop-error-or-blue-screen-error-troubleshooting
$since = [DateTime]::Parse($q.since).ToUniversalTime()
$filters = @(
    @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-WER-SystemErrorReporting'; Id = 1001; StartTime = $since },
    @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-Kernel-Power'; Id = 41; StartTime = $since },
    @{ LogName = 'System'; ProviderName = 'EventLog'; Id = 6008; StartTime = $since }
)
$events = @(foreach ($filter in $filters) {
    Get-WinEvent -FilterHashtable $filter -MaxEvents 100 -ErrorAction SilentlyContinue | ForEach-Object {
        $code = $null; $parameters = @()
        if ($_.Id -eq 1001 -and $_.Properties.Count -gt 0) {
            $text = [string]$_.Properties[0].Value
            if ($text -match '(0x[0-9a-fA-F]{8,16})\s*\(([^)]*)\)') {
                $code = $Matches[1].ToLowerInvariant()
                $parameters = @($Matches[2] -split ',\s*' | ForEach-Object { $_.Trim().ToLowerInvariant() })
            }
        } elseif ($_.Id -eq 41 -and $_.Properties.Count -gt 1) {
            $value = [uint64]$_.Properties[0].Value
            if ($value) { $code = '0x{0:x8}' -f $value }
        }
        [pscustomobject]@{
            time       = $_.TimeCreated.ToUniversalTime().ToString('o')
            source     = '{0}/{1}' -f $_.ProviderName, $_.Id
            bugcheck   = $code
            parameters = $parameters
        }
    }
})
$dumps = @(@(Join-Path $env:SystemRoot 'MEMORY.DMP') + @(Get-ChildItem -LiteralPath (Join-Path $env:SystemRoot 'Minidump') -Filter *.dmp -File -ErrorAction SilentlyContinue | ForEach-Object FullName) |
    Where-Object { Test-Path -LiteralPath $_ -PathType Leaf } | ForEach-Object {
        $item = Get-Item -LiteralPath $_
        [pscustomobject]@{ path = $item.FullName; bytes = $item.Length; writtenAt = $item.LastWriteTimeUtc.ToString('o') }
    })
[pscustomobject]@{
    computerName = $env:COMPUTERNAME
    lastBoot     = (Get-CimInstance -ClassName Win32_OperatingSystem).LastBootUpTime.ToUniversalTime().ToString('o')
    events       = @($events | Sort-Object time)
    dumps        = $dumps
} | ConvertTo-Json -Depth 4 -Compress
