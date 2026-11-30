function Convert-EventRecord($event){
 $raw=$event.ToXml();[xml]$xml=$raw;$data=[ordered]@{};$index=0
 foreach($node in @($xml.Event.EventData.Data)){
  if($null -eq $node){continue};$key=$node.GetAttribute('Name');if(!$key){$key="value$index"};$index++
  if($data.Contains($key)){$data[$key]=@($data[$key])+@($node.InnerText)}else{$data[$key]=$node.InnerText}
 }
 $message=$event.FormatDescription()
 if($q.contains -and $raw.IndexOf([string]$q.contains,[StringComparison]::OrdinalIgnoreCase) -lt 0 -and ([string]$message).IndexOf([string]$q.contains,[StringComparison]::OrdinalIgnoreCase) -lt 0){return}
 $created=$null;if($null -ne $event.TimeCreated){$created=$event.TimeCreated.ToUniversalTime().ToString('o')}
 $row=[ordered]@{timeCreated=$created;recordId=$event.RecordId;eventId=$event.Id;level=$event.LevelDisplayName;provider=$event.ProviderName;logName=$event.LogName;machineName=$event.MachineName;processId=$event.ProcessId;threadId=$event.ThreadId;data=$data;message=$message}
 if($q.xml){$row.xml=$raw};[pscustomobject]$row
}
