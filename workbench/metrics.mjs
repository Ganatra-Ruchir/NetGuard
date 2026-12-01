// Offline analysis of authorized, aggregate-only sensor summaries.
export function summarize(samples){
 if(!Array.isArray(samples)||samples.length>10000)throw new Error('Invalid sample batch');
 let bytes=0,packets=0,failures=0;
 for(const s of samples){
  if(!s||Object.keys(s).some(k=>!['bytes','packets','failures'].includes(k)))throw new Error('Unexpected field');
  for(const k of ['bytes','packets','failures'])if(!Number.isSafeInteger(s[k])||s[k]<0||s[k]>1e12)throw new Error('Invalid counter');
  if(s.failures>s.packets)throw new Error('Inconsistent counters');
  bytes+=s.bytes;packets+=s.packets;failures+=s.failures;
  if(![bytes,packets,failures].every(Number.isSafeInteger))throw new Error('Counter overflow');
 }
 return {samples:samples.length,bytes,packets,failures,failureRate:packets?failures/packets:null,source:'unverified_imported_aggregates',coverage:null,encryption:null};
}
