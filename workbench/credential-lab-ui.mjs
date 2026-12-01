import {createCredentialService} from './credential-service.mjs';
const $=id=>document.getElementById(id);
let service,session,timer,revision=0,busy=false;
function hide(){clearTimeout(timer);$('secret').textContent=service?.inspect().connected?'••••••••••••':'Not available';$('hide').disabled=true;$('approve').checked=false}
function render(){const state=service.inspect();$('current').textContent=state.connected||'No connection';$('store').textContent='Encrypted profiles: '+state.profileCount+' · '+state.encryptedProfiles.reduce((n,p)=>n+p.ciphertextBytes,0)+' ciphertext bytes';$('audit').replaceChildren();for(const row of [...state.audit].reverse()){const tr=document.createElement('tr');for(const value of [row.sequence,row.time,row.role,row.action,row.result,row.network||'—']){const td=document.createElement('td');td.textContent=String(value);tr.append(td)}$('audit').append(tr)}for(const id of ['connect','disconnect','show','reset','role','network','approve'])$(id).disabled=busy}
async function run(action){if(busy)return;busy=true;render();try{await action()}catch(e){$('state').textContent=e.message}finally{busy=false;render()}}
async function reset(){revision++;hide();service?.destroy();service=await createCredentialService();session=service.login($('role').value);$('state').textContent='Lab ready. Connect as Owner.';hide()}
$('connect').addEventListener('click',()=>run(async()=>{revision++;hide();await service.connect(session,$('network').value);$('state').textContent='Connected. Profile saved automatically.';hide()}));
$('disconnect').addEventListener('click',()=>run(()=>{revision++;hide();service.disconnect(session);$('state').textContent='Disconnected.';hide()}));
$('role').addEventListener('change',()=>run(()=>{revision++;hide();service.logout(session);session=service.login($('role').value);$('state').textContent='Switched simulated role.'}));
$('network').addEventListener('change',()=>{revision++;hide()});
$('show').addEventListener('click',()=>run(async()=>{const approved=$('approve').checked;revision++;hide();const rev=revision;const grant=service.approveReveal(session,approved);const value=await service.reveal(session,grant);if(document.hidden||rev!==revision)return;$('secret').textContent=value;$('hide').disabled=false;$('state').textContent='Synthetic credential revealed for 15 seconds.';timer=setTimeout(hide,15000)}));
$('hide').addEventListener('click',()=>{revision++;hide()});
document.addEventListener('visibilitychange',()=>{if(document.hidden){revision++;hide()}});
$('reset').addEventListener('click',()=>run(reset));
try{await reset();render()}catch{$('state').textContent='Lab unavailable: Web Crypto requires a secure context.'}
