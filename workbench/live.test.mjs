import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import vm from 'node:vm';
const html=readFileSync(new URL('./index.html',import.meta.url),'utf8');
const js=readFileSync(new URL('./live.js',import.meta.url),'utf8');
const ps=readFileSync(new URL('./NetGuard.ps1',import.meta.url),'utf8');
function harness(readings,local=true){
 const nodes=new Map(), timers=[];
 function element(){return {textContent:'',hidden:false,className:'',children:[],value:'',disabled:false,handlers:{},addEventListener(type,fn){this.handlers[type]=fn},append(...x){this.children.push(...x)},replaceChildren(...x){this.children=x}}}
 const $=id=>{if(!nodes.has(id))nodes.set(id,element());return nodes.get(id)};
 let calls=0;
 vm.runInNewContext(js,{location:{hostname:local?'127.0.0.1':'netguard-workbench.vercel.app',pathname:local?'/'+ 'a'.repeat(64)+'/':'/'},document:{getElementById:$,createElement:element},AbortSignal,fetch:async url=>{assert.equal(url,'snapshot');const d=readings[calls++];if(d instanceof Error)throw d;return {ok:true,json:async()=>d}},setTimeout:(fn,ms)=>{assert.equal(ms,3000);timers.push(fn)}});
 return {$,timers,calls:()=>calls};
}
const settle=()=>new Promise(resolve=>setImmediate(resolve));
const reading=(time,received,sent,ssid='Example S26')=>({schema:'netguard.live.v1',observedAt:new Date(time).toISOString(),wifi:{ssid,adapter:'Test adapter',ip:'192.0.2.132',gateway:'192.0.2.9',signal:92,linkRate:144.4,security:'WPA2-Personal',band:'2.4 GHz',channel:1,received,sent},apps:[{name:'Example app',count:2}]});
test('public landing never polls local data and no manual uploads or demo buttons',async()=>{const h=harness([],false);await settle();assert.equal(h.calls(),0);assert.doesNotMatch(html,/type=["']file|Load synthetic lab|Clear workspace/i);assert.match(html,/Download Windows companion/)});
test('local readings render and throughput is measured from successive counters',async()=>{const h=harness([reading(1000,'1000000','1000000'),reading(4000,'4000000','2500000')]);await settle();assert.equal(h.$('ssid').textContent,'Example S26');assert.equal(h.$('signal').textContent,'92%');assert.equal(h.$('down').textContent,'Unavailable');await h.timers.shift()();assert.equal(h.$('down').textContent,'8.00 Mbps');assert.equal(h.$('up').textContent,'4.00 Mbps');assert.equal(h.$('apps').children.length,1)});
test('counter reset or network change cannot produce fabricated rates',async()=>{const h=harness([reading(1000,'1000000','1000000'),reading(4000,'1','2'),reading(7000,'5000000','5000000','Other')]);await settle();await h.timers.shift()();assert.equal(h.$('down').textContent,'Unavailable');await h.timers.shift()();assert.equal(h.$('up').textContent,'Unavailable')});
test('disconnect clears old data and counts',async()=>{const h=harness([reading(1000,'1000000','1000000'),new Error('offline')]);await settle();await h.timers.shift()();assert.equal(h.$('state').textContent,'Local monitor disconnected');assert.equal(h.$('ssid').textContent,'Unavailable');assert.equal(h.$('down').textContent,'Unavailable')});
test('companion contains the exact deployed UI and script and requires consent',()=>{assert.ok(ps.includes(html));assert.ok(ps.includes(js));assert.match(ps,/MessageBox\]::Show/);assert.match(ps,/DialogResult\]::Yes\)\{return\}/);assert.match(ps,/IPAddress\]::Loopback/);assert.doesNotMatch(ps,/Invoke-Expression|ExecutionPolicy Bypass|Access-Control-Allow-Origin/)});

test('password shortcut only opens the documented Windows settings URI',()=>{assert.match(html,/href="ms-settings:network-wifisettings">View saved Wi-Fi password/);assert.match(html,/NetGuard never reads or stores passwords/);assert.ok(ps.includes(html));assert.doesNotMatch(ps,/key\s*=\s*clear|WlanGetProfile|keyMaterial|export\s+profile/i);assert.doesNotMatch(js,/keyMaterial|WlanGetProfile/i)});

test('credential assessment records only user-observed outcomes and resets on network change',async()=>{const h=harness([reading(1000,'1','2'),reading(4000,'2','3','Different network'),new Error('offline')]);await settle();const select=h.$('recoveryOutcome');assert.equal(select.disabled,false);select.value='no-prompt';select.handlers.change();assert.match(h.$('recoveryResult').textContent,/User-observed.*Example S26.*not evidence of unauthorized access/);select.value='invalid';select.handlers.change();assert.equal(h.$('recoveryResult').textContent,'Not tested.');select.value='prompt';select.handlers.change();assert.match(h.$('recoveryResult').textContent,/after additional authentication/);await h.timers.shift()();assert.equal(select.value,'');assert.match(h.$('recoveryResult').textContent,/Not tested for Different network/);await h.timers.shift()();assert.equal(select.disabled,true);assert.equal(select.value,'');});
test('assessment has only enumerated selections and no credential entry or storage',()=>{assert.match(html,/id="recoveryOutcome" disabled/);assert.doesNotMatch(html,/type=["']password/);assert.doesNotMatch(js,/localStorage|sessionStorage|sendBeacon/);assert.ok(ps.includes(html));assert.ok(ps.includes(js));});
