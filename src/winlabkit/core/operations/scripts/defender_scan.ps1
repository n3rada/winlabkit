$resolved=(Resolve-Path -LiteralPath $q.path -ErrorAction Stop).Path;$started=[datetime]::UtcNow.ToString('o')
Start-MpScan -ScanType CustomScan -ScanPath $resolved
[pscustomobject]@{path=$resolved;startedAt=$started;finishedAt=[datetime]::UtcNow.ToString('o');exists=Test-Path -LiteralPath $resolved}|ConvertTo-Json -Compress
