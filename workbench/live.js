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