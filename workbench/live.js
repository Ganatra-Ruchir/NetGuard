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

const ve=$('vaultEntry'),vp=$('vaultPhrase'),vf=$('vaultFile'),vs=$('vaultShow'),save=$('vaultSave'),display=$('vaultDisplay'),status=$('vaultStatus');
let vaultRecord=null,vaultIdentity=null,revision=0,hideTimer=null,revealed=false,busy=false;
const enc=new TextEncoder(),dec=new TextDecoder('utf-8',{fatal:true});
const to64=a=>btoa(String.fromCharCode(...a));
const from64=s=>Uint8Array.from(atob(s),x=>x.charCodeAt(0));
function vaultValid(v,ssid){return v&&v.version===1&&v.ssid===ssid&&typeof v.salt==='string'&&v.salt.length===24&&typeof v.iv==='string'&&v.iv.length===16&&typeof v.ciphertext==='string'&&v.ciphertext.length<=1024&&from64(v.salt).length===16&&from64(v.iv).length===12&&from64(v.ciphertext).length>=16}
async function vaultKey(phrase,salt){const base=await crypto.subtle.importKey('raw',enc.encode(phrase),'PBKDF2',false,['deriveKey']);return crypto.subtle.deriveKey({name:'PBKDF2',hash:'SHA-256',salt,iterations:600000},base,{name:'AES-GCM',length:256},false,['encrypt','decrypt'])}
async function seal(ssid,password,phrase){const salt=crypto.getRandomValues(new Uint8Array(16)),iv=crypto.getRandomValues(new Uint8Array(12)),key=await vaultKey(phrase,salt);const ciphertext=await crypto.subtle.encrypt({name:'AES-GCM',iv,additionalData:enc.encode(ssid)},key,enc.encode(password));return {version:1,ssid,salt:to64(salt),iv:to64(iv),ciphertext:to64(new Uint8Array(ciphertext))}}
async function unseal(v,phrase){const key=await vaultKey(phrase,from64(v.salt));return dec.decode(await crypto.subtle.decrypt({name:'AES-GCM',iv:from64(v.iv),additionalData:enc.encode(v.ssid)},key,from64(v.ciphertext)))}
function hideVault(){if(hideTimer!==null)clearTimeout(hideTimer);hideTimer=null;revealed=false;display.textContent=vaultRecord?'••••••••••••':'No password saved';vs.textContent='Show'}
function vaultControls(){vs.disabled=!vaultRecord||!vaultIdentity||busy;save.disabled=!vaultIdentity||busy;vf.disabled=!vaultIdentity||busy}
function changeVault(identity){revision++;vaultIdentity=identity;vaultRecord=null;ve.value='';vp.value='';vf.value='';hideVault();vaultControls();$('vaultNetwork').textContent=identity?'Current Wi-Fi: '+identity.ssid:'Connect to your own Wi-Fi first.';status.textContent='No password stored in this session.'}
function clearSecrets(){ve.value='';vp.value='';hideVault()}
function sameVaultIdentity(n){return vaultIdentity&&n&&vaultIdentity.ssid===n.ssid&&vaultIdentity.adapter===n.adapter&&vaultIdentity.gateway===n.gateway}
save.addEventListener('click',async()=>{if(!vaultIdentity||busy)return;const password=ve.value,phrase=vp.value,ssid=vaultIdentity.ssid,rev=revision;clearSecrets();if(!password||phrase.length<12||enc.encode(password).length>512){status.textContent='Enter your Wi-Fi password and a separate vault passphrase of at least 12 characters.';return}busy=true;vaultControls();try{const v=await seal(ssid,password,phrase);if(rev!==revision)return;vaultRecord=v;hideVault();const url=URL.createObjectURL(new Blob([JSON.stringify(v)],{type:'application/octet-stream'}));try{const a=document.createElement('a');a.href=url;a.download='netguard-wifi.ngvault';a.click()}finally{URL.revokeObjectURL(url)}status.textContent='Encrypted file generated. Keep it for later sessions.'}catch{if(rev===revision)status.textContent='Unable to encrypt the vault.'}finally{busy=false;vaultControls()}});
vf.addEventListener('change',async()=>{if(!vaultIdentity||busy)return;const f=vf.files?.[0],rev=revision;vf.value='';clearSecrets();if(!f)return;try{if(f.size>4096)throw Error();const v=JSON.parse(await f.text());if(rev!==revision)return;if(!vaultValid(v,vaultIdentity.ssid))throw Error();vaultRecord=v;hideVault();status.textContent='Encrypted vault loaded. Enter your vault passphrase to show it.'}catch{if(rev===revision)status.textContent='Invalid vault file or different Wi-Fi name.'}finally{vaultControls()}});
vs.addEventListener('click',async()=>{if(revealed){hideVault();return}if(!vaultIdentity||!vaultRecord||busy)return;const phrase=vp.value,rev=revision,record=vaultRecord;vp.value='';if(!phrase){status.textContent='Enter your vault passphrase under Save or open encrypted vault.';return}busy=true;vaultControls();try{const value=await unseal(record,phrase);if(rev!==revision||record!==vaultRecord||document.hidden)return;display.textContent=value;revealed=true;vs.textContent='Hide';status.textContent='Unlocked locally for 20 seconds.';hideTimer=setTimeout(hideVault,20000)}catch{if(rev===revision)status.textContent='Incorrect passphrase or damaged encrypted file.'}finally{busy=false;vaultControls()}});
document.addEventListener('visibilitychange',()=>{if(document.hidden){revision++;clearSecrets()}});
changeVault(null);

const write=(id,value)=>{$(id).textContent=value==null||value===''?'Unavailable':String(value)};
const mb=v=>typeof v==='string'&&/^\d{1,20}$/.test(v)?(Number(v)/1e6).toFixed(2)+' MB':'Unavailable';
const rate=(a,b,seconds)=>{if(!/^\d{1,20}$/.test(a??'')||!/^\d{1,20}$/.test(b??'')||seconds<.5||seconds>15)return 'Unavailable';const delta=BigInt(a)-BigInt(b);return delta<0n?'Unavailable':(Number(delta)*8/seconds/1e6).toFixed(2)+' Mbps'};
function emptyApps(message){$('apps').replaceChildren();const tr=document.createElement('tr'),td=document.createElement('td');td.colSpan=2;td.textContent=message;tr.append(td);$('apps').append(tr)}
function reset(message){previous=null;resetAssessment();if(vaultIdentity)changeVault(null);$('state').className='status';write('state',message);for(const id of ['signal','link','down','up','volume','nodeLocal','nodeWifi','nodeGateway','ssid','ip','gateway','security','band','adapter','stamp'])write(id,null);emptyApps('Unavailable')}
function render(d){
if(!d||d.schema!=='netguard.live.v1'||!Number.isFinite(Date.parse(d.observedAt)))throw Error('Invalid reading');
if(!d.wifi){reset(d.error?'Diagnostics unavailable':'No connected Wi-Fi detected');return}
const n=d.wifi,now=Date.parse(d.observedAt);if(n.ssid&&!sameVaultIdentity(n))changeVault({ssid:n.ssid,adapter:n.adapter,gateway:n.gateway});else if(!n.ssid&&vaultIdentity)changeVault(null);
$('state').className='status live';write('state','Local monitor active');write('ssid',n.ssid);write('nodeWifi',n.ssid);write('ip',n.ip);write('nodeLocal',n.ip);write('gateway',n.gateway);write('nodeGateway',n.gateway);write('adapter',n.adapter);write('security',n.security);write('band',[n.band,n.channel?'Ch '+n.channel:null].filter(Boolean).join(' / '));write('signal',n.signal==null?null:n.signal+'%');write('link',n.linkRate==null?null:n.linkRate+' Mbps receive link rate');write('stamp','Last reading '+new Date(now).toLocaleTimeString());write('volume',mb(n.received)+' / '+mb(n.sent));
const same=previous&&previous.adapter===n.adapter&&previous.ssid===n.ssid&&previous.ip===n.ip&&previous.gateway===n.gateway;
if(!same){resetAssessment();}assessment.disabled=!n.ssid;if(n.ssid&&!same)$('recoveryResult').textContent='Not tested for '+n.ssid+'.';
write('down',same?rate(n.received,previous.received,(now-previous.now)/1000):null);write('up',same?rate(n.sent,previous.sent,(now-previous.now)/1000):null);previous={...n,now};
$('apps').replaceChildren();const list=Array.isArray(d.apps)?d.apps.slice(0,100):[];for(const item of list){const tr=document.createElement('tr');for(const value of [item.name,item.count]){const td=document.createElement('td');td.textContent=String(value);tr.append(td)}$('apps').append(tr)}if(!list.length)emptyApps(Array.isArray(d.apps)?'No established TCP connections reported':'Unavailable')
}
async function poll(){try{const res=await fetch('snapshot',{cache:'no-store',credentials:'omit',signal:AbortSignal.timeout(8000)});if(!res.ok)throw Error('Local monitor unavailable');render(await res.json())}catch{reset('Local monitor disconnected')}finally{setTimeout(poll,3000)}}
poll();
})();