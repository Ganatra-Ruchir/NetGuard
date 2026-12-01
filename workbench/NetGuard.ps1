$ErrorActionPreference='Stop'
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
$form=New-Object Windows.Forms.Form
$form.Text='NetGuard - Connected network'
$form.Size=New-Object Drawing.Size(760,480)
$form.BackColor=[Drawing.Color]::FromArgb(11,17,29)
$label=New-Object Windows.Forms.Label
$label.Dock='Fill'
$label.Padding=New-Object Windows.Forms.Padding(24)
$label.ForeColor=[Drawing.Color]::White
$label.Font=New-Object Drawing.Font('Segoe UI',14)
$form.Controls.Add($label)
function Refresh-Network {
 try {
 $lines=@('NETGUARD | Connected Wi-Fi','')
 $profiles=@(Get-NetConnectionProfile)
 foreach($p in $profiles){
 $a=Get-NetAdapter -InterfaceIndex $p.InterfaceIndex -ErrorAction SilentlyContinue
 if(!$a -or $a.Status -ne 'Up' -or [int]$a.NdisPhysicalMedium -notin @(1,9)){continue}
 $c=Get-NetIPConfiguration -InterfaceIndex $p.InterfaceIndex
 $lines+=@("Network profile: $($p.Name)","Laptop IP: $($c.IPv4Address.IPAddress -join ', ')","Gateway IP: $($c.IPv4DefaultGateway.NextHop -join ', ')","Adapter: $($a.Name)",'Phone model: Unknown','')
 }
 if($lines.Count -eq 2){$lines+='No active Wi-Fi profile detected.'}
 $lines+=@('',"Updated: $([DateTime]::Now.ToString('HH:mm:ss'))",'Local diagnostics only. No message collection or uploads.')
 $label.Text=$lines -join [Environment]::NewLine
 }catch{$label.Text='Network diagnostics unavailable: '+$_.Exception.Message}
}
$timer=New-Object Windows.Forms.Timer
$timer.Interval=3000
$timer.Add_Tick({Refresh-Network})
$form.Add_FormClosed({$timer.Stop();$timer.Dispose()})
Refresh-Network
$timer.Start()
[void]$form.ShowDialog()
