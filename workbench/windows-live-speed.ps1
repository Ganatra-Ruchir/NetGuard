param([ValidateRange(1,60)][int]$IntervalSeconds=2)
$ErrorActionPreference='Stop'
function Read-Counters {
 $s=@(Get-NetAdapterStatistics)
 return @{rx=[double](($s|Measure-Object ReceivedBytes -Sum).Sum);tx=[double](($s|Measure-Object SentBytes -Sum).Sum);count=$s.Count}
}
$previous=Read-Counters
$clock=[Diagnostics.Stopwatch]::StartNew()
while($true){
 Start-Sleep -Seconds $IntervalSeconds
 $current=Read-Counters
 $elapsed=$clock.Elapsed.TotalSeconds
 $clock.Restart()
 $rx=$null;$tx=$null
 if($current.count -eq $previous.count -and $elapsed -gt 0){
 if($current.rx -ge $previous.rx){$rx=[math]::Round(8*($current.rx-$previous.rx)/$elapsed)}
 if($current.tx -ge $previous.tx){$tx=[math]::Round(8*($current.tx-$previous.tx)/$elapsed)}
 }
 [ordered]@{observedAt=[DateTimeOffset]::UtcNow.ToString('o');downloadBitsPerSecond=$rx;uploadBitsPerSecond=$tx;source='local_interface_counters'}|ConvertTo-Json -Compress
 $previous=$current
}
