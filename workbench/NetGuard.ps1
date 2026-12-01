[CmdletBinding()]
param([switch]$SelfTest)
$ErrorActionPreference='Stop'
$crlf=[string][char]13+[char]10
function Get-Route([string]$Request,[string]$ExpectedHost,[string]$Token) {
 $lines=$Request -split '\r\n'
 if($lines[0] -cnotmatch '^GET (/[0-9a-f]{64}/(?:live\.js|snapshot)?) HTTP/1\.[01]$'){return $null}
 $path=$Matches[1]
 $hosts=@($lines | Where-Object {$_ -match '^Host:'})
 if($hosts.Count -ne 1 -or $hosts[0].Substring(5).Trim() -cne $ExpectedHost){return $null}
 if(!$path.StartsWith("/$Token/",[StringComparison]::Ordinal)){return $null}
 return $path.Substring(66)
}
function Get-Field([string]$Text,[string]$Name) {
 $pattern='(?m)^[ \t]*'+[regex]::Escape($Name)+'[ \t]*:[ \t]*([^\r\n]+)'
 $m=[regex]::Match($Text,$pattern)
 if($m.Success){return $m.Groups[1].Value.Trim()}
 return $null
}
function Get-Reading {
 $d=[ordered]@{schema='netguard.live.v1';observedAt=[DateTimeOffset]::UtcNow.ToString('o');wifi=$null;apps=$null;error=$null}
 try {
 $raw=(& "$env:SystemRoot\System32\netsh.exe" wlan show interfaces | Out-String)
 if($LASTEXITCODE -ne 0){throw 'Wi-Fi query unavailable'}
 if($raw -notmatch '(?m)^[ \t]*State[ \t]*:' -and $raw -notmatch 'no wireless interface'){throw 'Wi-Fi details unavailable or unsupported language'}
 $blocks=[regex]::Split($raw,'(?m)(?=^[ \t]*Name[ \t]*:)')
 foreach($block in $blocks){
 if((Get-Field $block 'State') -ne 'connected'){continue}
 $name=Get-Field $block 'Name'
 if(!$name){continue}
 $a=Get-NetAdapter | Where-Object {$_.Name -ceq $name} | Select-Object -First 1
 if(!$a -or $a.Status -ne 'Up'){continue}
 $c=Get-NetIPConfiguration -InterfaceIndex $a.ifIndex
 $stats=$null
 try{$stats=Get-NetAdapterStatistics -Name ([WildcardPattern]::Escape($name)) -ErrorAction Stop}catch{}
 $signal=Get-Field $block 'Signal';$signalNumber=$null
 if($signal -match '^(\d{1,3})%$' -and [int]$Matches[1] -le 100){$signalNumber=[int]$Matches[1]}
 $d.wifi=[ordered]@{ssid=(Get-Field $block 'SSID');adapter=$a.InterfaceDescription;ip=(@($c.IPv4Address | ForEach-Object {$_.IPAddress}) -join ', ');gateway=(@($c.IPv4DefaultGateway | ForEach-Object {$_.NextHop}) -join ', ');security=(Get-Field $block 'Authentication');band=(Get-Field $block 'Band');channel=(Get-Field $block 'Channel');signal=$signalNumber;linkRate=(Get-Field $block 'Receive rate (Mbps)');received=$(if($null -ne $stats -and $null -ne $stats.ReceivedBytes){[string]$stats.ReceivedBytes}else{$null});sent=$(if($null -ne $stats -and $null -ne $stats.SentBytes){[string]$stats.SentBytes}else{$null})}
 try{
 $addresses=@(Get-NetIPAddress -InterfaceIndex $a.ifIndex | ForEach-Object {$_.IPAddress})
 $groups=@(Get-NetTCPConnection -State Established -ErrorAction Stop | Where-Object {$addresses -contains $_.LocalAddress} | Group-Object OwningProcess | Sort-Object Count -Descending | Select-Object -First 100)
 $d.apps=@(foreach($group in $groups){$p=Get-Process -Id ([int]$group.Name) -ErrorAction SilentlyContinue;[ordered]@{name=$(if($p){$p.ProcessName}else{'Unknown process'});count=$group.Count}})
 }catch{}
 break
 }
 }catch{$d.wifi=$null;$d.apps=$null;$d.error='Local Wi-Fi query unavailable. Check Windows Wi-Fi and location permissions.'}
 $d.observedAt=[DateTimeOffset]::UtcNow.ToString('o')
 return ($d | ConvertTo-Json -Depth 5 -Compress)
}
if($SelfTest){
 $t='a'*64;$h='127.0.0.1:12345'
 function New-TestRequest($method,$path,$hostname){return ("$method $path HTTP/1.1"+$crlf+"Host: $hostname"+$crlf+$crlf)}
 if((Get-Route (New-TestRequest 'GET' "/$t/snapshot" $h) $h $t) -ne 'snapshot'){throw 'Valid route rejected'}
 if((Get-Route (New-TestRequest 'GET' "/$t/" $h) $h $t) -cne ''){throw 'Dashboard route rejected'}
 if($null -ne (Get-Route (New-TestRequest 'GET' "/$t/snapshot" 'evil.test') $h $t)){throw 'Foreign host accepted'}
 if($null -ne (Get-Route (New-TestRequest 'POST' "/$t/snapshot" $h) $h $t)){throw 'POST accepted'}
 if($null -ne (Get-Route (New-TestRequest 'GET' "/$t/../snapshot" $h) $h $t)){throw 'Traversal accepted'}
 if($null -ne (Get-Route (New-TestRequest 'GET' "/$('b'*64)/snapshot" $h) $h $t)){throw 'Wrong token accepted'}
 if((Get-Field (' BSSID : wrong'+$crlf+' SSID : Test Wi-Fi'+$crlf) 'SSID') -ne 'Test Wi-Fi'){throw 'SSID parsing failed'}
 Write-Output 'Seven routing and parsing checks passed; no diagnostics collected.'
 return
}
Add-Type -AssemblyName System.Windows.Forms
$choice=[Windows.Forms.MessageBox]::Show('Allow NetGuard to read this PC''s connected Wi-Fi, IP configuration, adapter counters and local TCP connection counts by application? Data remains on this PC. No remote command execution, message access or cloud upload. Close this PowerShell window to stop.','NetGuard - allow local diagnostics?','YesNo','Question')
if($choice -ne [Windows.Forms.DialogResult]::Yes){return}
$listener=[Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback,0)
$listener.Start()
$port=([Net.IPEndPoint]$listener.LocalEndpoint).Port
$hostHeader="127.0.0.1:$port"
$random=New-Object byte[] 32
$rng=[Security.Cryptography.RandomNumberGenerator]::Create()
try{$rng.GetBytes($random)}finally{$rng.Dispose()}
$token=([BitConverter]::ToString($random)).Replace('-','').ToLowerInvariant()
$html=@'
<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="referrer" content="no-referrer"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'self'; style-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; form-action 'none'"><title>NetGuard | Network monitor</title><style>
*{box-sizing:border-box}body{margin:0;background:#0b111d;color:#e1edf5;font:15px/1.5 system-ui,sans-serif}header{padding:18px 24px;border-bottom:1px solid #24394b;display:flex;align-items:center;justify-content:space-between;gap:12px}h1{font-size:20px;letter-spacing:.12em;color:#54dce0;margin:0}h2{font-size:16px;margin:0 0 12px}main{max-width:1450px;margin:auto;padding:22px}.panel,.kpi{border:1px solid #263b4b;border-radius:12px;background:#111b29;padding:18px}.muted,small,dt{color:#a7bac9}.status{color:#f4c36a}.status.live{color:#54dce0}.kpis{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:12px}.kpi strong{display:block;font-size:clamp(19px,2.5vw,29px);margin:5px 0;font-variant-numeric:tabular-nums}.layout{display:grid;grid-template-columns:1.4fr 1fr;gap:16px}.topology{display:flex;align-items:center;justify-content:center;gap:14px;flex-wrap:wrap;min-height:160px;padding:24px 8px}.node{border:1px solid #3c7184;border-radius:12px;padding:14px;min-width:110px;text-align:center;overflow-wrap:anywhere;max-width:100%;background:#142638}.node strong{display:block}.arrow{color:#54dce0;font-size:24px}dl{display:grid;grid-template-columns:1fr 1fr;gap:8px 16px;margin:0}dd{margin:0;text-align:right;overflow-wrap:anywhere}a{color:#54dce0}.action{display:inline-block;background:#54dce0;color:#09212a;padding:12px 18px;border-radius:8px;text-decoration:none;font-weight:700}a:focus-visible{outline:3px solid #f4c36a;outline-offset:4px}#setup{max-width:560px;margin:8vh auto;width:100%}#setup p{color:#a7bac9}table{width:100%;border-collapse:collapse;text-align:left}th,td{padding:9px;border-bottom:1px solid #263b4b;overflow-wrap:anywhere}th:last-child,td:last-child{text-align:right}footer{color:#a7bac9;font-size:12px;padding:0 22px 20px;text-align:center}[hidden]{display:none!important}@media(max-width:800px){main{padding:12px}.kpis{grid-template-columns:1fr 1fr}.layout{grid-template-columns:1fr}header{padding:12px}.topology{min-height:0}.node{flex:1}.panel{padding:14px}}
</style></head><body><header><h1>NETGUARD</h1><span id="state" class="status" role="status">Not connected</span></header><main>
<section id="setup" class="panel"><h2>Connect your Windows PC</h2><p>Open the Windows companion and approve read-only diagnostics. Your live browser dashboard opens automatically. No uploads or repeated commands.</p><a class="action" href="NetGuard.ps1" download>Download Windows companion</a><p><small>Review the script, then right-click it and select Run with PowerShell. Live readings stay on your computer. Windows may restrict unsigned scripts.</small></p><p><a href="ms-settings:network-wifisettings">View saved Wi-Fi password in Windows</a></p><p><small>The local dashboard includes a credential recovery assessment for recording whether Windows permits recovery and prompts for authentication.</small></p></section>
<section id="monitor" hidden aria-label="Live network monitor"><div class="kpis"><div class="kpi"><small>Wi-Fi signal</small><strong id="signal">Unavailable</strong><small id="link">Link rate unavailable</small></div><div class="kpi"><small>Download rate</small><strong id="down">Unavailable</strong><small>Adapter throughput</small></div><div class="kpi"><small>Upload rate</small><strong id="up">Unavailable</strong><small>Adapter throughput</small></div><div class="kpi"><small>Received / sent</small><strong id="volume">Unavailable</strong><small>Adapter counters</small></div></div>
<div class="layout" style="margin-top:16px"><section class="panel"><h2>Connected network</h2><div class="topology"><div class="node"><small>Local computer</small><strong id="nodeLocal">Unknown</strong></div><span class="arrow" aria-hidden="true">↔</span><div class="node"><small>Connected Wi-Fi</small><strong id="nodeWifi">Unknown</strong></div><span class="arrow" aria-hidden="true">↔</span><div class="node"><small>Default gateway</small><strong id="nodeGateway">Unknown</strong></div></div><small id="stamp">Waiting for local readings</small></section><section class="panel"><h2>Connection details</h2><dl><dt>Wi-Fi name</dt><dd id="ssid">Unknown</dd><dt>Laptop IPv4</dt><dd id="ip">Unknown</dd><dt>Gateway IPv4</dt><dd id="gateway">Unknown</dd><dt>Security</dt><dd id="security">Unknown</dd><dt>Band / channel</dt><dd id="band">Unknown</dd><dt>Adapter</dt><dd id="adapter">Unknown</dd><dt>Phone model</dt><dd>Unverified</dd></dl><div style="margin-top:16px"><a class="action" href="ms-settings:network-wifisettings">View saved Wi-Fi password</a><p><small>Opens Windows Settings. Select your authorized saved network, then choose Show next to the Wi-Fi network password. NetGuard never reads or stores passwords.</small></p></div></section></div><section class="panel" style="margin-top:16px"><h2>Local application connections</h2><table><thead><tr><th>Process</th><th>Established TCP connections on Wi-Fi</th></tr></thead><tbody id="apps"><tr><td colspan="2">Unavailable</td></tr></tbody></table></section><section class="panel" style="margin-top:16px"><h2>Credential recovery assessment</h2><p class="muted">For your own authorized network, use Windows' password-viewing control and compare the result privately. Record only the outcome, not the password. This is a user-observed test, not an automated vulnerability scan.</p><label for="recoveryOutcome">Observed result</label><select id="recoveryOutcome" disabled style="display:block;width:100%;max-width:460px;margin:8px 0;padding:10px;color:#e1edf5;background:#142638;border:1px solid #52758b;border-radius:8px"><option value="">Not tested</option><option value="prompt">Correct password shown after authentication</option><option value="no-prompt">Correct password shown without extra authentication</option><option value="denied">Access denied</option><option value="unavailable">Unavailable or inconclusive</option></select><p id="recoveryResult" role="status">Not tested. Connect to your authorized Wi-Fi first.</p><small>Session only. Cleared when the connected network changes or monitoring stops. No passwords, logs or uploads.</small></section></section></main><footer>Read-only local diagnostics · No message content · No cloud upload · Close companion window to stop</footer><script src="live.js"></script></body></html>
'@
$javascript=@'
'use strict';
(function(){
const $=id=>document.getElementById(id);
if(location.hostname!=='127.0.0.1'||!/^\/[0-9a-f]{64}\/$/.test(location.pathname))return;
$('setup').hidden=true;$('monitor').hidden=false;
let previous=null;
const outcomes=Object.freeze({'prompt':'Recoverable after additional authentication.','no-prompt':'Recoverable in the current Windows session. This alone is not evidence of unauthorized access.','denied':'Access denied in the tested session. This does not establish protection against all software.','unavailable':'Inconclusive; no security conclusion can be drawn.'});
const assessment=$('recoveryOutcome');
function resetAssessment(){assessment.value='';assessment.disabled=true;$('recoveryResult').textContent='Not tested. Connect to your authorized Wi-Fi first.'}
assessment.addEventListener('change',()=>{const result=Object.hasOwn(outcomes,assessment.value)?outcomes[assessment.value]:null;if(!previous||!previous.ssid||!result){$('recoveryResult').textContent='Not tested.';return} $('recoveryResult').textContent='User-observed · '+previous.ssid+' · '+new Date().toLocaleString()+' — '+result;});
resetAssessment();
const write=(id,value)=>{$(id).textContent=value==null||value===''?'Unavailable':String(value)};
const mb=v=>typeof v==='string'&&/^\d{1,20}$/.test(v)?(Number(v)/1e6).toFixed(2)+' MB':'Unavailable';
const rate=(a,b,seconds)=>{if(!/^\d{1,20}$/.test(a??'')||!/^\d{1,20}$/.test(b??'')||seconds<.5||seconds>15)return 'Unavailable';const delta=BigInt(a)-BigInt(b);return delta<0n?'Unavailable':(Number(delta)*8/seconds/1e6).toFixed(2)+' Mbps'};
function emptyApps(message){$('apps').replaceChildren();const tr=document.createElement('tr'),td=document.createElement('td');td.colSpan=2;td.textContent=message;tr.append(td);$('apps').append(tr)}
function reset(message){previous=null;resetAssessment();$('state').className='status';write('state',message);for(const id of ['signal','link','down','up','volume','nodeLocal','nodeWifi','nodeGateway','ssid','ip','gateway','security','band','adapter','stamp'])write(id,null);emptyApps('Unavailable')}
function render(d){
if(!d||d.schema!=='netguard.live.v1'||!Number.isFinite(Date.parse(d.observedAt)))throw Error('Invalid reading');
if(!d.wifi){reset(d.error?'Diagnostics unavailable':'No connected Wi-Fi detected');return}
const n=d.wifi,now=Date.parse(d.observedAt);
$('state').className='status live';write('state','Local monitor active');write('ssid',n.ssid);write('nodeWifi',n.ssid);write('ip',n.ip);write('nodeLocal',n.ip);write('gateway',n.gateway);write('nodeGateway',n.gateway);write('adapter',n.adapter);write('security',n.security);write('band',[n.band,n.channel?'Ch '+n.channel:null].filter(Boolean).join(' / '));write('signal',n.signal==null?null:n.signal+'%');write('link',n.linkRate==null?null:n.linkRate+' Mbps receive link rate');write('stamp','Last reading '+new Date(now).toLocaleTimeString());write('volume',mb(n.received)+' / '+mb(n.sent));
const same=previous&&previous.adapter===n.adapter&&previous.ssid===n.ssid&&previous.ip===n.ip&&previous.gateway===n.gateway;
if(!same){resetAssessment();}assessment.disabled=!n.ssid;if(n.ssid&&!same)$('recoveryResult').textContent='Not tested for '+n.ssid+'.';
write('down',same?rate(n.received,previous.received,(now-previous.now)/1000):null);write('up',same?rate(n.sent,previous.sent,(now-previous.now)/1000):null);previous={...n,now};
$('apps').replaceChildren();const list=Array.isArray(d.apps)?d.apps.slice(0,100):[];for(const item of list){const tr=document.createElement('tr');for(const value of [item.name,item.count]){const td=document.createElement('td');td.textContent=String(value);tr.append(td)}$('apps').append(tr)}if(!list.length)emptyApps(Array.isArray(d.apps)?'No established TCP connections reported':'Unavailable')
}
async function poll(){try{const res=await fetch('snapshot',{cache:'no-store',credentials:'omit',signal:AbortSignal.timeout(8000)});if(!res.ok)throw Error('Local monitor unavailable');render(await res.json())}catch{reset('Local monitor disconnected')}finally{setTimeout(poll,3000)}}
poll();
})();
'@
try {
 Start-Process "http://$hostHeader/$token/"
 Write-Host 'NetGuard local monitor running. Close this window or press Ctrl+C to stop.'
 while($true){
 $client=$listener.AcceptTcpClient()
 try {
 $client.ReceiveTimeout=1500;$client.SendTimeout=1500
 $stream=$client.GetStream()
 $buffer=New-Object byte[] 8192;$size=0
 $watch=[Diagnostics.Stopwatch]::StartNew()
 while($size -lt $buffer.Length -and $watch.ElapsedMilliseconds -lt 1800){
 $n=$stream.Read($buffer,$size,1)
 if($n -le 0){break}
 $size+=$n
 if($size -ge 4 -and $buffer[$size-4] -eq 13 -and $buffer[$size-3] -eq 10 -and $buffer[$size-2] -eq 13 -and $buffer[$size-1] -eq 10){break}
 }
 if($size -lt 4 -or $buffer[$size-4] -ne 13 -or $buffer[$size-3] -ne 10 -or $buffer[$size-2] -ne 13 -or $buffer[$size-1] -ne 10){continue}
 $request=[Text.Encoding]::ASCII.GetString($buffer,0,$size)
 $route=Get-Route $request $hostHeader $token
 $status='200 OK';$type='text/plain';$body=''
 if($null -eq $route){$status='404 Not Found';$body='Not found'}
 elseif($route -eq ''){$type='text/html';$body=$html}
 elseif($route -eq 'live.js'){$type='text/javascript';$body=$javascript}
 elseif($route -eq 'snapshot'){$type='application/json';$body=Get-Reading}
 else{$status='404 Not Found';$body='Not found'}
 $payload=[Text.Encoding]::UTF8.GetBytes($body)
 $headers=@("HTTP/1.1 $status","Content-Type: $type; charset=utf-8","Content-Length: $($payload.Length)",'Cache-Control: no-store','X-Content-Type-Options: nosniff','X-Frame-Options: DENY','Referrer-Policy: no-referrer','Connection: close','','') -join $crlf
 $bytes=[Text.Encoding]::ASCII.GetBytes($headers)
 $stream.Write($bytes,0,$bytes.Length);$stream.Write($payload,0,$payload.Length)
 }catch{}finally{$client.Close()}
 }
}finally{$listener.Stop()}
