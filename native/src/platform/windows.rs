use super::Adapter;
use std::{ffi::c_void, ptr, io};
use windows_sys::Win32::NetworkManagement::IpHelper::{GetIfTable2, FreeMibTable, MIB_IF_TABLE2, MIB_IF_ROW2};
use windows_sys::Win32::Security::Cryptography::{BCryptGenRandom, BCRYPT_USE_SYSTEM_PREFERRED_RNG};
struct Table(*mut MIB_IF_TABLE2);
impl Drop for Table {
    fn drop(&mut self) { unsafe { FreeMibTable(self.0.cast::<c_void>()) } }
}
pub fn adapters() -> io::Result<Vec<Adapter>> {
    let mut raw = ptr::null_mut();
    // The OS allocates the table; ownership transfers only on success.
    let code = unsafe { GetIfTable2(&mut raw) };
    if code != 0 { return Err(io::Error::from_raw_os_error(code as i32)); }
    if raw.is_null() { return Err(io::Error::other("No interface table returned")); }
    let table = Table(raw);
    // Windows returns NumEntries followed by a variable-length array of rows.
    let count = unsafe { (*table.0).NumEntries as usize };
    if count > 4096 { return Err(io::Error::other("Interface table exceeds safety bound")); }
    let first = unsafe { ptr::addr_of!((*table.0).Table).cast::<MIB_IF_ROW2>() };
    let rows = unsafe { std::slice::from_raw_parts(first, count) };
    Ok(rows.iter().map(|r| {
        let end = r.Alias.iter().position(|c| *c == 0).unwrap_or(r.Alias.len());
        Adapter {
            index: r.InterfaceIndex, name: String::from_utf16_lossy(&r.Alias[..end]),
            kind: r.Type, status: r.OperStatus, rx_speed: r.ReceiveLinkSpeed,
            tx_speed: r.TransmitLinkSpeed, received: r.InOctets, sent: r.OutOctets,
            rx_errors: r.InErrors, tx_errors: r.OutErrors,
        }
    }).collect())
}
pub fn token() -> io::Result<String> {
    let mut bytes = [0u8; 32];
    let result = unsafe { BCryptGenRandom(ptr::null_mut(), bytes.as_mut_ptr(),
        bytes.len() as u32, BCRYPT_USE_SYSTEM_PREFERRED_RNG) };
    if result != 0 { return Err(io::Error::other("System random generator unavailable")); }
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(""))
}
