//! Read-only Linux interface metadata. No shell, packet capture or credentials.
use super::Adapter;
use std::{fs,io,io::Read,path::Path};
fn read(p:&Path)->Option<String>{
    let mut bytes=Vec::new();
    fs::File::open(p).ok()?.take(4097).read_to_end(&mut bytes).ok()?;
    if bytes.len()>4096{return None}
    Some(String::from_utf8(bytes).ok()?.trim().to_owned())
}
fn number(p:&Path)->Option<u64>{read(p)?.parse().ok()}
fn counter(p:&Path)->u64{number(p).unwrap_or(u64::MAX)}
fn state(s:&str)->i32{match s{"up"=>1,"down"=>2,"testing"=>3,"dormant"=>5,"notpresent"=>6,"lowerlayerdown"=>7,_=>4}}
fn adapter(p:&Path,name:String)->Option<Adapter>{
    let index=u32::try_from(number(&p.join("ifindex"))?).ok()?;
    let kind=if p.join("wireless").is_dir()||p.join("phy80211").exists(){71}else{match number(&p.join("type")){Some(772)=>24,Some(1)=>6,Some(768|769|776|778|823)=>131,_=>0}};
    let status=state(&read(&p.join("operstate")).unwrap_or_default());
    // Linux sysfs speed does not independently establish receive/transmit link rates.
    let stats=p.join("statistics");
    Some(Adapter{index,name,kind,status,rx_speed:u64::MAX,tx_speed:u64::MAX,received:counter(&stats.join("rx_bytes")),sent:counter(&stats.join("tx_bytes")),rx_errors:counter(&stats.join("rx_errors")),tx_errors:counter(&stats.join("tx_errors"))})
}
pub fn adapters()->io::Result<Vec<Adapter>>{
    let mut rows=Vec::new();
    let mut seen=0;
    for entry in fs::read_dir("/sys/class/net")?{
        seen+=1;
        if seen>4096{return Err(io::Error::other("Interface limit exceeded"))}
        let e=entry?;
        if let Some(a)=adapter(&e.path(),e.file_name().to_string_lossy().into_owned()){rows.push(a)}
    }
    rows.sort_by_key(|a|a.index);
    if seen!=0&&rows.is_empty(){return Err(io::Error::other("No readable interface indices"))}
    Ok(rows)
}
pub fn token()->io::Result<String>{
    let mut bytes=[0u8;32];
    fs::File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    Ok(bytes.iter().map(|b|format!("{b:02x}")).collect::<Vec<_>>().join(""))
}
#[cfg(test)]
mod tests{
    use super::*;
    #[test] fn own_interfaces_and_entropy(){
        let rows=adapters().unwrap();
        assert!(!rows.is_empty());
        assert!(rows.iter().any(|r|r.kind==24));
        let a=token().unwrap();let b=token().unwrap();
        assert_eq!(a.len(),64);assert!(a.bytes().all(|x|x.is_ascii_hexdigit()));assert_ne!(a,b);
    }
    #[test] fn state_mapping(){
        assert_eq!(state("up"),1);assert_eq!(state("lowerlayerdown"),7);assert_eq!(state("unexpected"),4);
    }
}
