# Show full details of one scheduled task including triggers and runtime info.
# Get-ScheduledTaskInfo: https://learn.microsoft.com/powershell/module/scheduledtasks/get-scheduledtaskinfo
# Trigger CIM classes: https://learn.microsoft.com/windows/win32/taskschd/task-scheduler-reference
$stateNames = @{0='Unknown';1='Disabled';2='Queued';3='Ready';4='Running'}
$runLevelNames = @{0='Limited';1='Highest'}
$logonTypeNames = @{0='None';1='Password';2='S4U';3='InteractiveToken';4='Group';5='ServiceAccount';6='InteractiveTokenOrPassword'}

$task = Get-ScheduledTask -TaskPath $q.taskPath -TaskName $q.taskName -ErrorAction SilentlyContinue
if (-not $task) { throw 'operation: Scheduled Task Not Found' }

$s = [int]$task.State
$rl = [int]$task.Principal.RunLevel
$lt = [int]$task.Principal.LogonType

$actions = @($task.Actions | ForEach-Object {
    $a = [ordered]@{ type = ($_.CimClass.CimClassName -replace '^MSFT_Task','') }
    if ($_.Execute) { $a.execute = $_.Execute; $a.arguments = $_.Arguments; $a.workingDirectory = $_.WorkingDirectory }
    if ($_.ClassId) { $a.classId = $_.ClassId }
    [pscustomobject]$a
})

$triggers = @($task.Triggers | ForEach-Object {
    $tr = [ordered]@{
        type    = ($_.CimClass.CimClassName -replace '^MSFT_Task','')
        enabled = $_.Enabled
    }
    if ($_.StartBoundary) { $tr.start = $_.StartBoundary }
    if ($_.EndBoundary) { $tr.end = $_.EndBoundary }
    if ($_.Delay) { $tr.delay = $_.Delay }
    if ($_.Repetition -and $_.Repetition.Interval) {
        $tr.interval = $_.Repetition.Interval
        $tr.duration = $_.Repetition.Duration
        $tr.stopAtEnd = $_.Repetition.StopAtDurationEnd
    }
    if ($_.Subscription) { $tr.subscription = $_.Subscription }
    if ($_.UserId) { $tr.userId = $_.UserId }
    if ($_.StateChange) { $tr.stateChange = [int]$_.StateChange }
    [pscustomobject]$tr
})

$info = $task | Get-ScheduledTaskInfo -ErrorAction SilentlyContinue

[pscustomobject]@{
    computerName = $env:COMPUTERNAME
    path         = $task.TaskPath + $task.TaskName
    state        = if ($stateNames.ContainsKey($s)) { $stateNames[$s] } else { "$s" }
    description  = $task.Description
    author       = $task.Author
    date         = $task.Date
    userId       = $task.Principal.UserId
    groupId      = $task.Principal.GroupId
    runLevel     = if ($runLevelNames.ContainsKey($rl)) { $runLevelNames[$rl] } else { "$rl" }
    logonType    = if ($logonTypeNames.ContainsKey($lt)) { $logonTypeNames[$lt] } else { "$lt" }
    hidden       = [bool]$task.Settings.Hidden
    allowDemand  = [bool]$task.Settings.AllowDemandStart
    runOnBattery = -not [bool]$task.Settings.DisallowStartIfOnBatteries
    wakeToRun    = [bool]$task.Settings.WakeToRun
    actions      = $actions
    triggers     = $triggers
    lastRun      = if ($info -and $info.LastRunTime.Year -gt 1) { $info.LastRunTime.ToUniversalTime().ToString('o') } else { $null }
    lastResult   = if ($info) { '0x{0:X8}' -f $info.LastTaskResult } else { $null }
    nextRun      = if ($info -and $info.NextRunTime.Year -gt 1) { $info.NextRunTime.ToUniversalTime().ToString('o') } else { $null }
    missedRuns   = if ($info) { $info.NumberOfMissedRuns } else { $null }
} | ConvertTo-Json -Depth 4 -Compress
