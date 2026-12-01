// Educational in-process OS model. No host OS, WLAN, network or filesystem access.
export const NETWORKS=Object.freeze(['Lab-Alpha','Lab-Beta']);
export async function createCredentialService({crypto=globalThis.crypto,clock=()=>Date.now()}={}){
  const encoder=new TextEncoder(),decoder=new TextDecoder('utf-8',{fatal:true});
  const key=await crypto.subtle.generateKey({name:'AES-GCM',length:256},false,['encrypt','decrypt']);
  const profiles=new Map(),sessions=new Map(),grants=new Map(),audit=[];
  let connected=null,epoch=0,closed=false,sequence=0;
  function record(action,result,role='unknown',network=connected){
    audit.push(Object.freeze({sequence:++sequence,time:new Date(clock()).toISOString(),action,result,role,network}));
    if(audit.length>100)audit.shift();
  }
  function roleOf(session){return sessions.get(session)||'unknown'}
  function allowed(session,role,action){
    if(closed||roleOf(session)!==role){record(action,'denied',roleOf(session));throw Error('Access denied')}
  }
  function invalidate(){epoch++;grants.clear()}
  function login(role){
    if(closed||!['owner','observer'].includes(role))throw Error('Invalid lab role');
    // Role selection models a trusted OS login. It is not real identity verification.
    const session=Object.freeze({});sessions.set(session,role);record('login','allowed',role);return session;
  }
  function logout(session){const role=roleOf(session);sessions.delete(session);for(const [g,v] of grants)if(v.session===session)grants.delete(g);record('logout','allowed',role)}
  async function connect(session,network){
    allowed(session,'owner','connect');
    if(!NETWORKS.includes(network)){record('connect','denied','owner',null);throw Error('Only synthetic lab networks are supported')}
    invalidate();const requestEpoch=epoch;
    if(!profiles.has(network)){
      // The simulated driver supplies its own random lab credential at first connection.
      const bytes=crypto.getRandomValues(new Uint8Array(16));
      const secret='LAB-'+Array.from(bytes,v=>v.toString(16).padStart(2,'0')).join('');
      const iv=crypto.getRandomValues(new Uint8Array(12));
      const ciphertext=await crypto.subtle.encrypt({name:'AES-GCM',iv,additionalData:encoder.encode(network)},key,encoder.encode(secret));
      if(closed||requestEpoch!==epoch||roleOf(session)!=='owner')throw Error('Connection cancelled');
      profiles.set(network,{iv,ciphertext});record('profile_created','allowed','owner',network);
    }
    if(closed||requestEpoch!==epoch||roleOf(session)!=='owner')throw Error('Connection cancelled');
    connected=network;record('connect','allowed','owner');return {network,stored:true};
  }
  function approveReveal(session,approved){
    allowed(session,'owner','authorize_reveal');
    if(approved!==true||!connected||!profiles.has(connected)){record('authorize_reveal','denied','owner');throw Error('Approval and connected lab profile required')}
    grants.clear();const grant=Object.freeze({});grants.set(grant,{session,network:connected,epoch,expires:clock()+15000});
    record('authorize_reveal','allowed','owner');return grant;
  }
  async function reveal(session,grant){
    allowed(session,'owner','reveal');
    const g=grants.get(grant);grants.delete(grant);
    if(!g||g.session!==session||g.network!==connected||g.epoch!==epoch||g.expires<=clock()){
      record('reveal','denied','owner');throw Error('Missing, expired or invalid one-time authorization')
    }
    const p=profiles.get(g.network);
    const result=await crypto.subtle.decrypt({name:'AES-GCM',iv:p.iv,additionalData:encoder.encode(g.network)},key,p.ciphertext);
    if(closed||roleOf(session)!=='owner'||epoch!==g.epoch||g.expires<=clock()){record('reveal','denied','owner');throw Error('Authorization revoked')}
    record('reveal','allowed','owner');return decoder.decode(result);
  }
  function disconnect(session){allowed(session,'owner','disconnect');invalidate();connected=null;record('disconnect','allowed','owner')}
  function inspect(){return {connected,profileCount:profiles.size,encryptedProfiles:[...profiles].map(([network,p])=>({network,ciphertextBytes:p.ciphertext.byteLength})),audit:audit.map(e=>({...e}))}}
  function destroy(){invalidate();profiles.clear();sessions.clear();connected=null;closed=true;record('destroy','allowed')}
  return Object.freeze({login,logout,connect,approveReveal,reveal,disconnect,inspect,destroy});
}
