#![no_std]
#![forbid(unsafe_code)]
//! Portable, allocation-free interface telemetry and driver boundary.
//! No operating-system calls, sockets, credentials, raw packets or dependencies.

pub mod loopback;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LinkKind { Ethernet, Wifi, Loopback, Tunnel, Other }
impl LinkKind {
    pub const fn label(self) -> &'static str {
        match self { Self::Ethernet => "Ethernet", Self::Wifi => "Wi-Fi",
            Self::Loopback => "Loopback", Self::Tunnel => "Tunnel", Self::Other => "Other" }
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LinkState { Up, Down, Testing, Unknown, Dormant, NotPresent, LowerLayerDown }
impl LinkState {
    pub const fn label(self) -> &'static str {
        match self { Self::Up => "Up", Self::Down => "Down", Self::Testing => "Testing",
            Self::Unknown => "Unknown", Self::Dormant => "Dormant", Self::NotPresent => "Not present",
            Self::LowerLayerDown => "Lower layer down" }
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Counters { pub received: u64, pub sent: u64 }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Sample {
    pub interface: u32,
    /// Source-provided generation. Change it after a reset or device replacement.
    pub generation: u64,
    pub time_ms: u64,
    pub state: LinkState,
    pub counters: Counters,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Rates { pub receive_bps: u64, pub transmit_bps: u64 }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Unavailable { DifferentInterface, DifferentGeneration, Inactive, InvalidInterval, CounterReset, Overflow }
/// Integer bit/s, rounded down. Only comparable active samples are eligible.
pub fn rates(previous: Sample, current: Sample) -> Result<Rates, Unavailable> {
    if previous.interface != current.interface { return Err(Unavailable::DifferentInterface); }
    if previous.generation != current.generation { return Err(Unavailable::DifferentGeneration); }
    if previous.state != LinkState::Up || current.state != LinkState::Up { return Err(Unavailable::Inactive); }
    let elapsed = current.time_ms.checked_sub(previous.time_ms).ok_or(Unavailable::InvalidInterval)?;
    if !(500..=15_000).contains(&elapsed) { return Err(Unavailable::InvalidInterval); }
    fn bps(old: u64, new: u64, ms: u64) -> Result<u64, Unavailable> {
        let delta = new.checked_sub(old).ok_or(Unavailable::CounterReset)?;
        let result = u128::from(delta) * 8000 / u128::from(ms);
        u64::try_from(result).map_err(|_| Unavailable::Overflow)
    }
    Ok(Rates { receive_bps: bps(previous.counters.received,current.counters.received,elapsed)?,
        transmit_bps: bps(previous.counters.sent,current.counters.sent,elapsed)? })
}
/// Contract for a read-only adapter. Implementations supply local counters, not secrets.
pub trait InterfaceSource {
    type Error;
    fn sample(&self, monotonic_ms: u64) -> Result<Sample, Self::Error>;
}
/// In-memory virtual interface: explicit simulation, never a physical radio.
pub mod virtual_driver {
    use super::*;
    #[derive(Debug, Eq, PartialEq)]
    pub enum Error { Offline, Overflow }
    pub struct VirtualInterface { id: u32, generation: u64, state: LinkState, counters: Counters }
    impl VirtualInterface {
        pub const fn new(id: u32) -> Self {
            Self { id, generation: 0, state: LinkState::Down, counters: Counters{received:0,sent:0} }
        }
        pub fn connect(&mut self) -> Result<(),Error> {
            let next = self.generation.checked_add(1).ok_or(Error::Overflow)?;
            self.generation=next; self.state=LinkState::Up; self.counters=Counters{received:0,sent:0}; Ok(())
        }
        pub fn disconnect(&mut self) { self.state=LinkState::Down; }
        /// Inject synthetic aggregate byte counts. No packets are sent.
        pub fn advance(&mut self, received: u64, sent: u64) -> Result<(),Error> {
            if self.state!=LinkState::Up { return Err(Error::Offline); }
            let r=self.counters.received.checked_add(received).ok_or(Error::Overflow)?;
            let s=self.counters.sent.checked_add(sent).ok_or(Error::Overflow)?;
            self.counters=Counters{received:r,sent:s}; Ok(())
        }
    }
    impl InterfaceSource for VirtualInterface {
        type Error=Error;
        fn sample(&self, monotonic_ms:u64)->Result<Sample,Error>{
            Ok(Sample{interface:self.id,generation:self.generation,time_ms:monotonic_ms,state:self.state,counters:self.counters})
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use virtual_driver::{VirtualInterface,Error};
    #[test] fn measured_rates_and_zero(){
        let mut v=VirtualInterface::new(1);v.connect().unwrap();
        let a=v.sample(1000).unwrap();v.advance(3_000_000,1_500_000).unwrap();
        let b=v.sample(4000).unwrap();
        assert_eq!(rates(a,b),Ok(Rates{receive_bps:8_000_000,transmit_bps:4_000_000}));
        assert_eq!(rates(b,v.sample(7000).unwrap()),Ok(Rates{receive_bps:0,transmit_bps:0}));
    }
    #[test] fn reconnect_and_down_invalidates(){
        let mut v=VirtualInterface::new(1);v.connect().unwrap();let a=v.sample(0).unwrap();
        v.disconnect();assert_eq!(v.advance(1,1),Err(Error::Offline));
        assert_eq!(rates(a,v.sample(1000).unwrap()),Err(Unavailable::Inactive));
        v.connect().unwrap();assert_eq!(rates(a,v.sample(2000).unwrap()),Err(Unavailable::DifferentGeneration));
    }
    #[test] fn interval_identity_and_counter_guards(){
        let mut v=VirtualInterface::new(1);v.connect().unwrap();v.advance(100,200).unwrap();
        let a=v.sample(1000).unwrap();let mut b=v.sample(2000).unwrap();
        b.interface=2;assert_eq!(rates(a,b),Err(Unavailable::DifferentInterface));
        b.interface=1;b.time_ms=999;assert_eq!(rates(a,b),Err(Unavailable::InvalidInterval));
        b.time_ms=1499;assert_eq!(rates(a,b),Err(Unavailable::InvalidInterval));
        b.time_ms=16001;assert_eq!(rates(a,b),Err(Unavailable::InvalidInterval));
        b.time_ms=2000;b.counters.sent=199;assert_eq!(rates(a,b),Err(Unavailable::CounterReset));
    }
    #[test] fn arithmetic_overflow_does_not_wrap(){
        let mut v=VirtualInterface::new(1);v.connect().unwrap();let a=v.sample(0).unwrap();
        v.advance(u64::MAX,0).unwrap();assert_eq!(v.advance(1,1),Err(Error::Overflow));
        let b=v.sample(500).unwrap();assert_eq!(b.counters.sent,0);assert_eq!(rates(a,b),Err(Unavailable::Overflow));
    }
}
