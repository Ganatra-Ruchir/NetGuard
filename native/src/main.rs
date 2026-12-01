//! Local interface diagnostics only; no packet capture or credential access.
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

#[derive(Debug)]
struct Adapter {
    index: u32,
    name: String,
    kind: u32,
    status: i32,
    rx_speed: u64,
    tx_speed: u64,
    received: u64,
    sent: u64,
    rx_errors: u64,
    tx_errors: u64,
}
fn escape(value: &str) -> String {
    value.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
        .replace('"', "&quot;").replace('\'', "&#39;")
}
fn kind(value: u32) -> &'static str {
    match value { 6 => "Ethernet", 71 => "Wi-Fi", 24 => "Loopback", 131 => "Tunnel", _ => "Other" }
}
fn status(value: i32) -> &'static str {
    match value { 1 => "Up", 2 => "Down", 3 => "Testing", 4 => "Unknown",
        5 => "Dormant", 6 => "Not present", 7 => "Lower layer down", _ => "Unknown" }
}
fn speed(value: u64) -> String {
    if value == 0 || value == u64::MAX { "Unavailable".into() }
    else { format!("{:.2}", value as f64 / 1_000_000.0) }
}
#[cfg(windows)]
mod platform {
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
}
#[cfg(not(windows))]
mod platform {
    use super::Adapter;
    use std::io;
    pub fn adapters() -> io::Result<Vec<Adapter>> { Err(io::Error::other("Windows backend required")) }
    pub fn token() -> io::Result<String> { Err(io::Error::other("Windows backend required")) }
}

fn render(result: io::Result<Vec<Adapter>>) -> String {
    let mut body = String::new();
    match result {
        Ok(rows) => {
            let wifi_up = rows.iter().filter(|a| a.kind == 71 && a.status == 1).count();
            body.push_str(&format!("<p class=\"summary\">{} interfaces · {} Wi-Fi interfaces up</p>", rows.len(), wifi_up));
            if rows.is_empty() { body.push_str("<p>No interfaces returned by the OS.</p>"); }
            else {
                body.push_str("<div class=\"scroll\"><table><thead><tr><th>Adapter</th><th>Type</th><th>State</th><th>Receive link (Mbps)</th><th>Transmit link (Mbps)</th><th>Received bytes</th><th>Sent bytes</th><th>RX errors</th><th>TX errors</th></tr></thead><tbody>");
                for a in rows {
                    body.push_str(&format!("<tr><td>{} <small>#{}</small></td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                        escape(&a.name),a.index,kind(a.kind),status(a.status),speed(a.rx_speed),speed(a.tx_speed),
                        a.received,a.sent,a.rx_errors,a.tx_errors));
                }
                body.push_str("</tbody></table></div>");
            }
        }
        Err(_) => body.push_str("<p role=\"status\">Interface diagnostics unavailable. No readings are shown.</p>"),
    }
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map(|v| v.as_secs()).unwrap_or(0);
    format!(r#"<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta http-equiv="refresh" content="3"><title>NetGuard Native</title><style> *{{box-sizing:border-box}}body{{margin:0;background:#0b111d;color:#e1edf5;font:15px/1.5 system-ui,sans-serif}}main{{max-width:1400px;margin:auto;padding:24px}}h1{{color:#54dce0;font-size:28px}}small,p{{color:#a7bac9}}.summary{{color:#54dce0;font-weight:700}}.scroll{{overflow-x:auto;border:1px solid #263b4b;border-radius:12px;background:#111b29}}table{{border-collapse:collapse;width:100%;text-align:left}}td,th{{padding:12px;border-bottom:1px solid #263b4b}}td{{font-variant-numeric:tabular-nums}}th{{color:#a7bac9}}@media(max-width:700px){{main{{padding:14px}}}}</style></head><body><main><small>NETGUARD / RUST ENGINE</small><h1>Native network interfaces</h1><p>Live OS-reported interface diagnostics · refresh every 3 seconds · local only</p>{body}<p>Sample time (Unix UTC seconds): {now}. Link rates are not measured internet throughput. Byte counters are cumulative, not session totals. An up Wi-Fi interface alone does not identify the hotspot or prove internet access.</p><p>No password access, packet capture or cloud upload. Close the native engine to stop.</p></main></body></html>"#)
}
fn valid_request(request: &str, host: &str, token: &str) -> bool {
    let Some(headers) = request.strip_suffix("\r\n\r\n") else { return false };
    let mut lines = headers.split("\r\n");
    let path = format!("/{token}/");
    let Some(first) = lines.next() else { return false };
    if first != format!("GET {path} HTTP/1.1") { return false; }
    let mut hosts = 0;
    for line in lines {
        let Some((name, value)) = line.split_once(':') else { return false };
        if name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') { return false; }
        let value = value.trim();
        if name.eq_ignore_ascii_case("host") {
            hosts += 1;
            if value != host { return false; }
        }
        if name.eq_ignore_ascii_case("transfer-encoding") { return false; }
        if name.eq_ignore_ascii_case("content-length") && value != "0" { return false; }
    }
    hosts == 1
}
fn serve(mut stream: TcpStream, host: &str, token: &str) -> io::Result<()> {
    stream.set_write_timeout(Some(Duration::from_secs(2)))?;
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut request = Vec::new();
    while request.len() < 8192 && !request.ends_with(b"\r\n\r\n") {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() { return Ok(()); }
        stream.set_read_timeout(Some(remaining))?;
        let mut b = [0u8; 1];
        if stream.read(&mut b)? == 0 { return Ok(()); }
        request.push(b[0]);
    }
    let allowed = std::str::from_utf8(&request).is_ok_and(|r| valid_request(r,host,token));
    let (code,body) = if allowed { ("200 OK",render(platform::adapters())) }
        else { ("404 Not Found","Not found".into()) };
    write!(stream,"HTTP/1.1 {code}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nCache-Control: no-store\r\nContent-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; form-action 'none'; base-uri 'none'\r\nX-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\nReferrer-Policy: no-referrer\r\nConnection: close\r\n\r\n{body}",body.len())
}
fn main() -> io::Result<()> {
    if !cfg!(windows) { return Err(io::Error::other("Windows backend required")); }
    if std::env::args().nth(1).as_deref() == Some("--self-test") {
        let adapters = platform::adapters()?;
        println!("Native interface query succeeded: {} interfaces. No private identifiers printed.", adapters.len());
        return Ok(());
    }
    println!("Allow read-only local interface diagnostics? No credentials or traffic content collected. Type YES to continue:");
    let mut answer = String::new();
    io::stdin().read_line(&mut answer)?;
    if answer.trim() != "YES" { return Ok(()); }
    let token = platform::token()?;
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST,0))?;
    let host = listener.local_addr()?.to_string();
    println!("Open in your browser: http://{host}/{token}/\nClose this program to stop.");
    for stream in listener.incoming().flatten() { let _ = serve(stream,&host,&token); }
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    const H: &str = "127.0.0.1:12345";
    const T: &str = "test-token";
    fn req(method: &str,path: &str,host: &str) -> String { format!("{method} {path} HTTP/1.1\r\nHost: {host}\r\n\r\n") }
    #[test] fn route_is_exact() {
        assert!(valid_request(&req("GET","/test-token/",H),H,T));
        for path in ["/","/wrong/","/test-token/../","/test-token/?x=1","/test-token/snapshot"] {
            assert!(!valid_request(&req("GET",path,H),H,T));
        }
        assert!(!valid_request(&req("POST","/test-token/",H),H,T));
        assert!(!valid_request(&req("GET","/test-token/","other.example"),H,T));
    }
    #[test] fn duplicate_host_and_body_rejected() {
        for extra in ["Host: 127.0.0.1:12345","Content-Length: 1","Transfer-Encoding: chunked"," Host: bad","invalid"] {
            assert!(!valid_request(&format!("GET /test-token/ HTTP/1.1\r\nHost: {H}\r\n{extra}\r\n\r\n"),H,T));
        }
    }
    #[test] fn untrusted_alias_escaped() {
        let a = Adapter{index:1,name:"<script>&\"".into(),kind:71,status:1,rx_speed:144_400_000,tx_speed:0,received:123,sent:456,rx_errors:0,tx_errors:0};
        let h = render(Ok(vec![a]));
        assert!(h.contains("&lt;script&gt;&amp;&quot;"));
        assert!(!h.contains("<script>"));
        assert!(h.contains("144.40"));
        assert!(h.contains("1 Wi-Fi interfaces up"));
        assert!(h.contains("Unavailable"));
    }
    #[test] fn missing_data_is_not_zero() {
        let h = render(Err(io::Error::other("failed")));
        assert!(h.contains("diagnostics unavailable"));
        assert!(!h.contains("<tbody>"));
        assert_eq!(speed(u64::MAX),"Unavailable");
        assert_eq!(status(999),"Unknown");
    }
}
