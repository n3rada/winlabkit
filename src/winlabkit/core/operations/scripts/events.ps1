$records=[Collections.Generic.List[object]]::new();$states=[Collections.Generic.List[object]]::new()
if($q.all){$names=@(Get-WinEvent -ListLog * -ErrorAction SilentlyContinue | Where-Object IsEnabled | Select-Object -ExpandProperty LogName)}else{$names=@($q.channels)}
foreach($name in $names){
 $count=0;$matched=0;$state='ok';$problem=$null
 try{
  $log=Get-WinEvent -ListLog $name -ErrorAction Stop
  if(!$log.IsEnabled){$state='disabled'}else{
   $filter=@{LogName=$name}
   if($q.since){$filter.StartTime=[datetime]::Parse($q.since).ToUniversalTime()}
   if($q.until){$filter.EndTime=[datetime]::Parse($q.until).ToUniversalTime()}
   if(@($q.ids).Count){$filter.Id=[int[]]$q.ids}
   $parameters=@{FilterHashtable=$filter;MaxEvents=([long]$q.maxEvents+1);ErrorAction='Stop'}
   try{$events=@(Get-WinEvent @parameters)}catch{if($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*'){$events=@()}else{throw}}
   foreach($event in $events){
    $count++;if($count -gt $q.maxEvents){$state='truncated';break}
    $row=Convert-EventRecord $event
    if($null -ne $row){$records.Add($row);$matched++}
   }
  }
 }catch{$state='error';$problem=$_.Exception.Message}
 $states.Add([pscustomobject]@{logName=$name;status=$state;examined=[Math]::Min($count,[long]$q.maxEvents);matched=$matched;error=$problem})
}
[pscustomobject]@{collectedAt=[datetime]::UtcNow.ToString('o');since=$q.since;channels=@($states);events=@($records)}|ConvertTo-Json -Depth 14 -Compress
