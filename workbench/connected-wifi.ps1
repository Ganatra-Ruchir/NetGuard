$ErrorActionPreference='Stop'
$profiles=@(Get-NetConnectionProfile | Where-Object { $_.IPv4Connectivity -ne 'Disconnected' -or $_.IPv6Connectivity -ne 'Disconnected' })
$rows=@(foreach($p in $profiles){
 $a=Get-NetAdapter -InterfaceIndex $p.InterfaceIndex -ErrorAction SilentlyContinue
 if(!$a -or [int]$a.NdisPhysicalMedium -notin @(1,9)){continue}
 $c=Get-NetIPConfiguration -InterfaceIndex $p.InterfaceIndex
 [ordered]@{
 networkProfile=$p.Name
 adapter=$a.Name
 localIPv4=@($c.IPv4Address | ForEach-Object {$_.IPAddress})
 gatewayIPv4=@($c.IPv4DefaultGateway | ForEach-Object {$_.NextHop})
 status=[string]$a.Status
 phoneModel='Unknown'
 }
})
[ordered]@{observedAt=[DateTimeOffset]::UtcNow.ToString('o');source='local_windows_network_configuration';connectedWifi=$rows} | ConvertTo-Json -Depth 5
