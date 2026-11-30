$name=[string]$q.channels[0];$after=[long]$q.afterRecord;$through=$q.throughRecord
$next=$after;$oldest=$null;$newest=$null;$done=$false;$status='ok';$examined=0
$records=[Collections.Generic.List[object]]::new()
function Read-EdgeRecordId([bool]$reverse){
 $query=[Diagnostics.Eventing.Reader.EventLogQuery]::new($name,[Diagnostics.Eventing.Reader.PathType]::LogName,'*')
 $query.ReverseDirection=$reverse
 $reader=[Diagnostics.Eventing.Reader.EventLogReader]::new($query)
 try{$event=$reader.ReadEvent();if($null -ne $event){try{[long]$event.RecordId}finally{$event.Dispose()}}}finally{$reader.Dispose()}
}
try{
 $newest=Read-EdgeRecordId $true;$oldest=Read-EdgeRecordId $false
 if($null -eq $through){if($null -eq $newest){$through=[long]0}else{$through=[long]$newest}}
 $through=[long]$through
 if(($through -gt 0 -and ($null -eq $newest -or $newest -lt $through -or $oldest -gt $through)) -or ($after -gt $through) -or ($after -gt 0 -and $null -ne $oldest -and $oldest -gt ($after+1))){
  $status='retention_changed'
 }elseif($after -ge $through){$done=$true}else{
  $xpath="*[System[(EventRecordID > $after) and (EventRecordID <= $through)]]"
  $query=[Diagnostics.Eventing.Reader.EventLogQuery]::new($name,[Diagnostics.Eventing.Reader.PathType]::LogName,$xpath)
  $reader=[Diagnostics.Eventing.Reader.EventLogReader]::new($query)
  try{
   while($examined -lt [int]$q.maxEvents){
    $event=$reader.ReadEvent();if($null -eq $event){$done=$true;break}
    try{
     $next=[long]$event.RecordId;$examined++
     if(@($q.ids).Count -and [int]$event.Id -notin [int[]]$q.ids){continue}
     if($q.since -and $event.TimeCreated.ToUniversalTime() -lt [datetime]::Parse($q.since).ToUniversalTime()){continue}
     if($q.until -and $event.TimeCreated.ToUniversalTime() -gt [datetime]::Parse($q.until).ToUniversalTime()){continue}
     $row=Convert-EventRecord $event;if($null -ne $row){$records.Add($row)}
    }finally{$event.Dispose()}
   }
  }finally{$reader.Dispose()}
  if($next -ge $through){$done=$true}
 }
}catch{$status='error'}
[pscustomobject]@{status=$status;logName=$name;collectedAt=[datetime]::UtcNow.ToString('o');oldestAvailableRecordId=$oldest;newestAvailableRecordId=$newest;throughRecordId=$through;nextAfter=$next;examined=$examined;done=$done;events=@($records)}|ConvertTo-Json -Depth 14 -Compress
