'use strict';
const reportInput=document.getElementById('report'), output=document.getElementById('localStats');
reportInput.addEventListener('change',async()=>{
 output.textContent='';
 try{
 const f=reportInput.files[0];if(!f||f.size>8192)throw Error('Select a report under 8 KB');
 const d=JSON.parse((await f.text()).replace(/^\uFEFF/,''));
 const keys=['schema','source','observedAt','receivedBytes','sentBytes','adapterCount'];
 if(!d||Object.keys(d).length!==keys.length||!keys.every(k=>Object.hasOwn(d,k))||d.schema!=='netguard.local.v1'||d.source!=='windows_local_interface_counters'||!Number.isFinite(Date.parse(d.observedAt))||!Number.isSafeInteger(d.adapterCount)||d.adapterCount<0||d.adapterCount>10000||!['receivedBytes','sentBytes'].every(k=>typeof d[k]==='string'&&/^\d{1,20}$/.test(d[k])))throw Error('Invalid diagnostics report');
 document.getElementById('clear').click();
 document.getElementById('state').textContent='Imported snapshot';
 document.getElementById('notice').textContent='Local interface counters, not live packets. Report provenance is not independently verified.';
 output.textContent=['Observed: '+new Date(d.observedAt).toISOString(),'Received bytes: '+d.receivedBytes,'Sent bytes: '+d.sentBytes,'Adapters: '+d.adapterCount].join('\n');
 }catch(e){output.textContent='Import rejected: '+e.message;}finally{reportInput.value='';}
});
for(const id of ['clear','demo'])document.getElementById(id).addEventListener('click',()=>{output.textContent='';});
