# Enumerate scheduled tasks with security-relevant fields.
# ScheduledTasks module: https://learn.microsoft.com/powershell/module/scheduledtasks/get-scheduledtask
# MSFT_ScheduledTask: https://learn.microsoft.com/windows/win32/taskschd/task-scheduler-reference
# State, RunLevel, and LogonType are Int32 on Windows PowerShell 5.1.
$stateNames = @{0='Unknown';1='Disabled';2='Queued';3='Ready';4='Running'}
$runLevelNames = @{0='Limited';1='Highest'}
$logonTypeNames = @{0='None';1='Password';2='S4U';3='InteractiveToken';4='Group';5='ServiceAccount';6='InteractiveTokenOrPassword'}

$tasks = Get-ScheduledTask -ErrorAction Stop
if ($q.path) { $tasks = @($tasks | Where-Object { $_.TaskPath -like $q.path }) }
if ($q.state) {
    $target = $q.state
    $tasks = @($tasks | Where-Object {
        $s = $_.State
        $name = if ($s -is [int] -and $stateNames.ContainsKey($s)) { $stateNames[$s] } else { "$s" }
        $name -eq $target
    })
}
$out = [System.Collections.Generic.List[object]]::new()
foreach ($t in $tasks) {
    $acts = @($t.Actions | ForEach-Object {
        if ($_.Execute) { "$($_.Execute) $($_.Arguments)".Trim() }
        elseif ($_.ClassId) { "COM:$($_.ClassId)" }
        else { $_.CimClass.CimClassName }
    })
    $s = [int]$t.State
    $rl = [int]$t.Principal.RunLevel
    $lt = [int]$t.Principal.LogonType
    $out.Add([pscustomobject]@{
        path      = $t.TaskPath + $t.TaskName
        state     = if ($stateNames.ContainsKey($s)) { $stateNames[$s] } else { "$s" }
        actions   = $acts -join '; '
        userId    = $t.Principal.UserId
        runLevel  = if ($runLevelNames.ContainsKey($rl)) { $runLevelNames[$rl] } else { "$rl" }
        logonType = if ($logonTypeNames.ContainsKey($lt)) { $logonTypeNames[$lt] } else { "$lt" }
        author    = $t.Author
        hidden    = [bool]$t.Settings.Hidden
    })
}
ConvertTo-Json -InputObject @($out) -Compress -Depth 2
