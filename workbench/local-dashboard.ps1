param([ValidateRange(1,60)][int]$IntervalSeconds=2)
$ErrorActionPreference='Stop'
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
$form=New-Object Windows.Forms.Form
$form.Text='NetGuard | Local laptop diagnostics'
$form.Size=New-Object Drawing.Size(620,320)
$label=New-Object Windows.Forms.Label
$label.Dock='Fill'
$label.Font=New-Object Drawing.Font('Segoe UI',14)
$label.Padding=New-Object Windows.Forms.Padding(20)
$form.Controls.Add($label)
function Read-Local {
 $result=@{}
 Get-NetAdapterStatistics | ForEach-Object { $result[$_.Name]=@{rx=[decimal]$_.ReceivedBytes;tx=[decimal]$_.SentBytes} }
 return $result
}
$script:previous=Read-Local
$clock=[Diagnostics.Stopwatch]::StartNew()
$timer=New-Object Windows.Forms.Timer
$timer.Interval=$IntervalSeconds*1000
$timer.Add_Tick({
 try {
 $current=Read-Local
 $elapsed=$clock.Elapsed.TotalSeconds
 $clock.Restart()
 $rx=0;$tx=0;$valid=$current.Count -gt 0 -and $current.Count -eq $script:previous.Count
 foreach($key in $current.Keys){
 if(!$script:previous.ContainsKey($key)){$valid=$false;continue}
 $a=$current[$key];$b=$script:previous[$key]
 if($a.rx -lt $b.rx -or $a.tx -lt $b.tx){$valid=$false;continue}
 $rx+=$a.rx-$b.rx;$tx+=$a.tx-$b.tx
 }
 $script:previous=$current
 $speed=if($valid -and $elapsed -gt 0){'Download: {0:N2} Mbps | Upload: {1:N2} Mbps' -f (8*$rx/$elapsed/1e6),(8*$tx/$elapsed/1e6)}else{'Speed: unavailable (counter change)'}
 $label.Text="LIVE LOCAL COUNTERS`r`n`r`n$speed`r`nAdapters: $($current.Count)`r`nUpdated: $([DateTime]::Now.ToString('HH:mm:ss'))`r`n`r`nNo packet capture, message content or remote identity collection."
 }catch{$label.Text='Diagnostics unavailable: '+$_.Exception.Message}
})
$label.Text='Waiting for first measurement...'
$form.Add_FormClosed({$timer.Stop();$timer.Dispose()})
$timer.Start()
[void]$form.ShowDialog()
