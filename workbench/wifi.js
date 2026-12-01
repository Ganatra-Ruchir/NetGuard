'use strict';
const wifiInput=document.getElementById('wifiReport'), wifiOutput=document.getElementById('wifiStats');
wifiInput.addEventListener('change',async()=>{
 try{
 const f=wifiInput.files[0];if(!f||f.size>32768)throw Error('Invalid file size');
 const d=JSON.parse((await f.text()).replace(/^\uFEFF/,''));
 if(d.source!=='local_windows_network_configuration'||!Number.isFinite(Date.parse(d.observedAt))||!Array.isArray(d.connectedWifi)||d.connectedWifi.length>32)throw Error('Invalid report');
 const rows=d.connectedWifi.map(n=>{
 if(!n||!['networkProfile','adapter','status'].every(k=>typeof n[k]==='string'&&n[k].length<=256)||!['localIPv4','gatewayIPv4'].every(k=>Array.isArray(n[k])&&n[k].length<=32&&n[k].every(v=>typeof v==='string'&&/^\d{1,3}(\.\d{1,3}){3}$/.test(v)&&v.split('.').every(x=>Number(x)<=255))))throw Error('Invalid network record');
 const p=document.createElement('p');p.textContent='Network: '+n.networkProfile+' | Adapter: '+n.adapter+' | Laptop IP: '+(n.localIPv4.join(', ')||'Unknown')+' | Gateway IP: '+(n.gatewayIPv4.join(', ')||'Unknown')+' | Status: '+n.status+' | Phone model: Unknown';return p;
 });
 wifiOutput.replaceChildren(document.createTextNode('Imported snapshot (not independently verified): '+new Date(d.observedAt).toISOString()),...rows);
 if(!rows.length)wifiOutput.append(document.createTextNode(' No connected Wi-Fi reported.'));
 }catch(e){wifiOutput.textContent='Import rejected: '+e.message;}finally{wifiInput.value='';}
});
