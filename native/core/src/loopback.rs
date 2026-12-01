//! Bounded in-memory datagram transport for testing our own network abstractions.
//! No hardware, raw sockets, packet capture, remote connections or OS calls.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error { InvalidEndpoint, EmptyPayload, TooLarge, QueueFull, Unbound }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Datagram<const MTU: usize> {
    pub source: u16,
    pub destination: u16,
    len: usize,
    data: [u8; MTU],
}
impl<const MTU: usize> Datagram<MTU> {
    pub fn payload(&self) -> &[u8] { &self.data[..self.len] }
}
/// Two explicitly bound local endpoints, fixed capacity, FIFO per destination.
pub struct Loopback<const CAP: usize,const MTU: usize> {
    endpoints: [u16; 2],
    slots: [Option<Datagram<MTU>>; CAP],
    len: usize,
}
impl<const CAP: usize,const MTU: usize> Loopback<CAP,MTU> {
    pub fn new(a:u16,b:u16)->Result<Self,Error>{
        if a==0||b==0||a==b{return Err(Error::InvalidEndpoint)}
        Ok(Self{endpoints:[a,b],slots:[None;CAP],len:0})
    }
    pub fn pending(&self)->usize{self.len}
    pub fn send(&mut self,source:u16,destination:u16,payload:&[u8])->Result<(),Error>{
        if !self.endpoints.contains(&source)||!self.endpoints.contains(&destination){return Err(Error::Unbound)}
        if payload.is_empty(){return Err(Error::EmptyPayload)}
        if payload.len()>MTU{return Err(Error::TooLarge)}
        if self.len==CAP{return Err(Error::QueueFull)}
        let mut data=[0;MTU];data[..payload.len()].copy_from_slice(payload);
        self.slots[self.len]=Some(Datagram{source,destination,len:payload.len(),data});self.len+=1;Ok(())
    }
    pub fn receive(&mut self,destination:u16)->Result<Option<Datagram<MTU>>,Error>{
        if !self.endpoints.contains(&destination){return Err(Error::Unbound)}
        let index=(0..self.len).find(|&i|self.slots[i].is_some_and(|d|d.destination==destination));
        let Some(i)=index else{return Ok(None)};
        let packet=self.slots[i].take();
        for j in i..self.len-1{self.slots[j]=self.slots[j+1].take();}
        self.len-=1;self.slots[self.len]=None;Ok(packet)
    }
}
#[cfg(test)]
mod tests{
    use super::*;
    #[test] fn ordered_bidirectional_delivery(){
        let mut l=Loopback::<3,16>::new(1,2).unwrap();
        l.send(1,2,b"first").unwrap();l.send(2,1,b"reply").unwrap();l.send(1,2,b"second").unwrap();
        let r=l.receive(1).unwrap().unwrap();assert_eq!(r.source,2);assert_eq!(r.destination,1);assert_eq!(r.payload(),b"reply");
        assert_eq!(l.receive(2).unwrap().unwrap().payload(),b"first");
        assert_eq!(l.receive(2).unwrap().unwrap().payload(),b"second");
        assert_eq!(l.pending(),0);assert!(l.receive(2).unwrap().is_none());
    }
    #[test] fn rejects_unbound_invalid_and_oversized(){
        assert!(matches!(Loopback::<1,4>::new(0,2),Err(Error::InvalidEndpoint)));
        assert!(matches!(Loopback::<1,4>::new(1,1),Err(Error::InvalidEndpoint)));
        let mut l=Loopback::<1,4>::new(1,2).unwrap();
        assert_eq!(l.send(3,2,b"x"),Err(Error::Unbound));
        assert_eq!(l.send(1,3,b"x"),Err(Error::Unbound));
        assert_eq!(l.receive(3),Err(Error::Unbound));
        assert_eq!(l.send(1,2,b""),Err(Error::EmptyPayload));
        assert_eq!(l.send(1,2,b"12345"),Err(Error::TooLarge));
        assert_eq!(l.pending(),0);
    }
    #[test] fn bounded_queue_and_reuse(){
        let mut l=Loopback::<1,4>::new(1,2).unwrap();
        l.send(1,2,b"1234").unwrap();assert_eq!(l.send(2,1,b"x"),Err(Error::QueueFull));
        assert_eq!(l.receive(1).unwrap(),None);assert_eq!(l.pending(),1);
        assert_eq!(l.receive(2).unwrap().unwrap().payload(),b"1234");
        l.send(2,1,b"x").unwrap();assert_eq!(l.receive(1).unwrap().unwrap().payload(),b"x");
        let mut zero=Loopback::<0,4>::new(1,2).unwrap();
        assert_eq!(zero.send(1,2,b"x"),Err(Error::QueueFull));assert_eq!(zero.receive(2),Ok(None));
    }
}
