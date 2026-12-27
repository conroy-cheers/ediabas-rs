//! Wire level of the Ethernet interface: receiver for HSFZ and DoIP telegrams and vehicle detection.

use super::tls::{self, TlsStream};
use crate::dotnet::{eq_ignore_case, is_white, starts_with_ignore_case};
use crate::format::string_to_value;
use std::collections::{HashMap, VecDeque};
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant};

/// Size of the receive buffer (`TransBufferSize`)
const BUFFER_SIZE: usize = 0x10010;
pub(super) const DOIP_VERSION: u8 = 0x03;

/// `EnetConnection.InterfaceType` in sort order
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum ConnType {
    DirectHsfz,
    DirectDoIp,
    Enet,
    Icom,
}

/// `EnetConnection`; ports are -1 if the default port is used
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Conn {
    pub kind: ConnType,
    pub ip: Ipv4Addr,
    pub diag: i32,
    pub control: i32,
    pub doip: i32,
    pub ssl: i32,
    /// Vehicle identification number, if it was told
    pub vin: String,
}

impl Conn {
    pub fn new(kind: ConnType, ip: Ipv4Addr) -> Self {
        Conn {
            kind,
            ip,
            diag: -1,
            control: -1,
            doip: -1,
            ssl: -1,
            vin: String::new(),
        }
    }
    fn with_vin(self, vin: &[u8]) -> Self {
        let vin = vin.iter().map(|&c| if c < 0x80 { c as char } else { '?' });
        Conn {
            vin: vin.collect(),
            ..self
        }
    }
    pub fn is_rplus(&self) -> bool {
        self.kind == ConnType::Icom && self.diag == 6801 && self.control < 0
    }
    pub fn is_doip(&self) -> bool {
        self.kind == ConnType::DirectDoIp || self.doip >= 0 || self.ssl >= 0
    }
}

impl std::fmt::Display for Conn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.ip)?;
        if self.is_rplus() {
            return f.write_str(":RPLUS");
        }
        let (name, a, b) = if self.is_doip() {
            ("DoIP", self.doip, self.ssl)
        } else {
            ("HSFZ", self.diag, self.control)
        };
        write!(f, ":{name}")?;
        if a >= 0 {
            write!(f, ":{a}")?;
        }
        if b >= 0 {
            write!(f, "{}:{b}", if a < 0 { ":" } else { "" })?;
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum Routing {
    #[default]
    None,
    Requested,
    Accepted,
    Rejected,
}

#[derive(Default)]
pub(super) struct RxState {
    pub queue: VecDeque<Vec<u8>>,
    /// `TcpDiagStreamRecEvent` (auto reset)
    pub event: bool,
    pub routing: Routing,
    /// The receiver has closed the connection because of a protocol error.
    pub lost: bool,
    /// Messages of the receiver thread for the trace file
    pub log: Vec<(Option<Vec<u8>>, &'static str)>,
}

/// State shared with the receiver thread.
#[derive(Default)]
pub(super) struct Shared {
    state: Mutex<RxState>,
    signal: Condvar,
    pub cancel: AtomicBool,
}

impl Shared {
    pub fn lock(&self) -> MutexGuard<'_, RxState> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Waits for the receive event and resets it; `false` after a timeout or if cancelled.
    pub fn wait(&self, timeout: Duration) -> bool {
        let end = Instant::now() + timeout;
        let mut s = self.lock();
        loop {
            if std::mem::take(&mut s.event) {
                return true;
            }
            let left = end.saturating_duration_since(Instant::now());
            if left.is_zero() || self.cancel.load(Ordering::Relaxed) {
                return false;
            }
            // wake up regularly to notice a cancellation
            s = self
                .signal
                .wait_timeout(s, left.min(Duration::from_millis(50)))
                .unwrap_or_else(|e| e.into_inner())
                .0;
        }
    }

    /// `ReceiveTelegram`: an empty telegram is possible after a spurious event
    pub fn receive(&self, timeout: Duration) -> Option<Vec<u8>> {
        if self.cancel.load(Ordering::Relaxed) {
            return None;
        }
        let empty = {
            let mut s = self.lock();
            if s.queue.is_empty() {
                s.event = false;
            }
            s.queue.is_empty()
        };
        if empty && !self.wait(timeout) {
            return None;
        }
        Some(self.lock().queue.pop_front().unwrap_or_default())
    }

    fn update(&self, f: impl FnOnce(&mut RxState)) {
        f(&mut self.lock());
        self.signal.notify_all();
    }
}

/// The diagnostic stream, plain or secured
pub(super) enum Wire {
    Tcp(TcpStream),
    Tls(TlsStream),
}

impl Wire {
    fn try_clone(&self) -> std::io::Result<Self> {
        Ok(match self {
            Wire::Tcp(s) => Wire::Tcp(s.try_clone()?),
            Wire::Tls(s) => Wire::Tls(s.try_clone()),
        })
    }

    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Wire::Tcp(s) => s.read(buf),
            Wire::Tls(s) => s.read(buf),
        }
    }

    fn write_all(&mut self, data: &[u8]) -> std::io::Result<()> {
        match self {
            Wire::Tcp(s) => s.write_all(data),
            Wire::Tls(s) => s.write_all(data),
        }
    }

    /// Closes the connection and returns messages about that.
    fn shutdown(&self) -> &'static [&'static str] {
        match self {
            Wire::Tcp(s) => {
                let _ = s.shutdown(std::net::Shutdown::Both);
            }
            Wire::Tls(s) => {
                if s.shutdown() {
                    return &tls::CLOSED;
                }
            }
        }
        &[]
    }
}

/// Diagnostic connection with its receiver thread.
pub(super) struct Diag {
    stream: Wire,
}

impl Diag {
    pub fn start(stream: Wire, rx: Arc<Shared>, doip: bool, tester: u32) -> std::io::Result<Self> {
        let reader = Receiver {
            stream: stream.try_clone()?,
            rx,
            doip,
            tester,
            buf: vec![0; BUFFER_SIZE],
            len: 0,
        };
        std::thread::Builder::new()
            .name("ediabas-enet".into())
            .spawn(move || reader.run())?;
        Ok(Diag { stream })
    }

    /// Closes the connection and returns messages about that.
    pub fn close(self) -> &'static [&'static str] {
        self.stream.shutdown()
    }

    /// `WriteNetworkStream`: at most 1400 bytes per packet
    pub fn write(&mut self, data: &[u8]) -> std::io::Result<()> {
        data.chunks(1400).try_for_each(|c| self.stream.write_all(c))
    }
}

impl Drop for Diag {
    fn drop(&mut self) {
        self.stream.shutdown();
    }
}

struct Receiver {
    stream: Wire,
    rx: Arc<Shared>,
    doip: bool,
    tester: u32,
    buf: Vec<u8>,
    len: usize,
}

impl Receiver {
    /// `TcpDiagReceiver`
    fn run(mut self) {
        let header = if self.doip { 8 } else { 6 };
        let mut want: usize = header;
        let mut last = Instant::now();
        loop {
            let from = self.len;
            let n = match self.stream.read(&mut self.buf[from..want]) {
                Ok(n) if n > 0 => n,
                _ => return,
            };
            if self.len > 0 && last.elapsed() > Duration::from_millis(300) {
                // pending telegram parts too late
                self.len = 0;
            }
            last = Instant::now();
            self.len += n;
            want = header;
            if self.len < header {
                continue;
            }
            let at = header - if self.doip { 4 } else { 6 };
            let tel = u32::from_be_bytes([
                self.buf[at],
                self.buf[at + 1],
                self.buf[at + 2],
                self.buf[at + 3],
            ]) as usize
                + header;
            if self.len == tel {
                let ok = if self.doip {
                    self.doip_telegram()
                } else {
                    self.hsfz_telegram()
                };
                if !ok {
                    return;
                }
                self.len = 0;
            } else if self.len > tel {
                self.len = 0;
            } else if tel > self.buf.len() {
                self.skip_pending();
                self.len = 0;
            } else {
                want = tel;
            }
        }
    }

    /// `ClearNetworkStream`
    fn skip_pending(&mut self) {
        // the original does not do this for secured connections
        if let Wire::Tcp(s) = &mut self.stream {
            let _ = s.set_nonblocking(true);
            while matches!(s.read(&mut self.buf), Ok(n) if n > 0) {}
            let _ = s.set_nonblocking(false);
        }
    }

    fn enqueue(&self) {
        let tel = self.buf[..self.len].to_vec();
        self.rx.update(|s| {
            if s.queue.len() > 256 {
                s.queue.pop_front();
            }
            s.queue.push_back(tel);
            s.event = true;
        });
    }

    fn log(&self, info: &'static str) {
        let tel = self.buf[..self.len].to_vec();
        self.rx.update(|s| s.log.push((Some(tel), info)));
    }

    fn send(&mut self, data: &[u8]) -> bool {
        self.stream.write_all(data).is_ok()
    }

    /// `TcpDiagEnetReceiver` for a complete telegram; `false` ends the reception
    fn hsfz_telegram(&mut self) -> bool {
        match self.buf[5] {
            0x01 | 0x02 | 0x40..=0x4F | 0xFF => self.enqueue(),
            0x10 => self.log("Ignoring terminal 15 message"),
            0x11 => self.log("Ignoring vehicle ident data message"),
            0x12 => return self.send(&[0, 0, 0, 2, 0, 0x13, 0, self.tester as u8]),
            _ => self.log("*** Ignoring unknown telegram type"),
        }
        true
    }

    /// Closes the connection after a protocol error; the next transmission connects again.
    fn abort(&self, info: &'static str) -> bool {
        self.log(info);
        let messages = self.stream.shutdown();
        self.rx.update(|s| {
            s.log.push((None, "Disconnect"));
            s.log.extend(messages.iter().map(|m| (None, *m)));
            s.lost = true;
        });
        false
    }

    /// `TcpDiagDoIpReceiver` for a complete telegram
    fn doip_telegram(&mut self) -> bool {
        if self.buf[0] != !self.buf[1] {
            return self.abort("*** Protocol version invalid");
        }
        let [hi, lo] = (self.tester as u16).to_be_bytes();
        match u16::from_be_bytes([self.buf[2], self.buf[3]]) {
            0x0000 => return self.abort("*** Error response"),
            0x0006 => {
                if self.len < 11 {
                    return self.abort("*** DoIp routing response invalid");
                }
                let accepted = self.buf[8] == hi && self.buf[9] == lo && self.buf[12] == 0x10;
                if !accepted {
                    self.log("*** DoIp routing rejected");
                }
                self.rx.update(|s| {
                    s.routing = if accepted {
                        Routing::Accepted
                    } else {
                        Routing::Rejected
                    };
                    s.event = true;
                });
            }
            0x8001..=0x8003 => self.enqueue(),
            0x0007 => return self.send(&[DOIP_VERSION, !DOIP_VERSION, 0, 8, 0, 0, 0, 2, hi, lo]),
            _ => self.log("*** Ignoring unknown telegram type"),
        }
        true
    }
}

/// Parameters of `DetectedVehicles`.
pub(super) struct Detect<'a> {
    pub hsfz: bool,
    pub doip: bool,
    /// only answers of this host
    pub filter: Option<Ipv4Addr>,
    /// `HostIdentService`
    pub ident_host: &'a str,
    /// adapter selection after `auto`
    pub adapters: String,
    pub ident_port: u16,
    pub doip_port: i32,
    pub gateway: i32,
    pub diag_filter: Option<i32>,
    pub doip_filter: Option<i32>,
    pub ssl_filter: Option<i32>,
    pub icom_owner: Option<&'a str>,
}

const SRV_LOC_PORT: u16 = 427;
const IDENT_REQ: [u8; 6] = [0, 0, 0, 0, 0, 0x11];
const DOIP_IDENT_REQ: [u8; 8] = [DOIP_VERSION, !DOIP_VERSION, 0, 1, 0, 0, 0, 0];
const SRV_LOC_REQ: [u8; 33] = [
    0x02, 0x06, 0x00, 0x00, 0x21, 0x00, 0x00, 0x00, 0x00, 0x00, 0xAB, 0xCD, 0x00, 0x02, 0x65, 0x6E,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x07, 0x64, 0x65, 0x66, 0x61, 0x75, 0x6C, 0x74, 0x00, 0x00, 0x00,
    0x00,
];

impl Detect<'_> {
    /// Sends the identification requests until a vehicle answers.
    pub fn run(&self, cancel: &AtomicBool, mut log: impl FnMut(String)) -> Option<Vec<Conn>> {
        let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).ok()?;
        socket.set_broadcast(true).ok()?;
        for _ in 0..4 {
            if !self.send(&socket, &mut log) {
                log("No broadcast send".into());
                return None;
            }
            let end = Instant::now() + Duration::from_millis(1000);
            loop {
                let left = end.saturating_duration_since(Instant::now());
                if cancel.load(Ordering::Relaxed) {
                    log("No broadcast cancelled".into());
                    return None;
                }
                if left.is_zero() {
                    break;
                }
                let mut buf = [0; 1500];
                let _ = socket.set_read_timeout(Some(left.min(Duration::from_millis(50))));
                let Ok((n, SocketAddr::V4(from))) = socket.recv_from(&mut buf) else {
                    continue;
                };
                let mut found = self.parse(&buf[..n], from);
                found.retain(|c| self.wanted(c));
                if !found.is_empty() {
                    // the original only wants one vehicle and takes the first one
                    return Some(found);
                }
            }
            log("No answer received".into());
        }
        None
    }

    fn send(&self, socket: &UdpSocket, log: &mut impl FnMut(String)) -> bool {
        if let Some(name) = self.adapters.strip_prefix(':') {
            let config = &self.adapters;
            log(format!("DetectedVehicles: Config='{config}'"));
            let name = if starts_with_ignore_case(&self.adapters, ":all") {
                ""
            } else {
                name
            };
            let mut sent = false;
            for i in if_addrs::get_if_addrs().unwrap_or_default() {
                let if_addrs::IfAddr::V4(a) = &i.addr else {
                    continue;
                };
                if !name.is_empty() && !starts_with_ignore_case(&i.name, name) {
                    continue;
                }
                let bc = Ipv4Addr::from(u32::from(a.ip) | !u32::from(a.netmask));
                let mut one = |kind: &str, port: u16, data: &[u8]| {
                    log(format!(
                        "Sending {kind}: '{}': Ip={} Mask={} Broadcast={bc} Port={port}",
                        i.name, a.ip, a.netmask
                    ));
                    socket.send_to(data, (bc, port)).map(drop)
                };
                let r = (|| {
                    if self.hsfz {
                        one("ident", self.ident_port, &IDENT_REQ)?;
                    }
                    if self.doip {
                        one("DoIp ident", self.doip_port as u16, &DOIP_IDENT_REQ)?;
                    }
                    one("SvrLoc", SRV_LOC_PORT, &SRV_LOC_REQ)
                })();
                match r {
                    Ok(()) => sent = true,
                    Err(_) => log("Broadcast failed".into()),
                }
            }
            return sent;
        }
        let Some(host) = self
            .filter
            .or_else(|| super::enet::parse_ip(self.ident_host))
        else {
            log("Broadcast failed, Exception: An invalid IP address was specified.".into());
            return false;
        };
        let mut one = |name: &str, bind: &str, failed: &str, port: u16, data: &[u8]| {
            log(format!("{name} broadcast={host} Port={port}"));
            log(format!("{bind} bind IP=, Broadcast="));
            if let Err(e) = socket.send_to(data, (host, port)) {
                log(format!("{failed} failed, Exception: {e}"));
            }
        };
        if self.hsfz {
            one(
                "Ident",
                "Ident",
                "Ident ident broadcast",
                self.ident_port,
                &IDENT_REQ,
            );
        }
        if self.doip {
            one(
                "DoIp ident",
                "DoIp ident",
                "DoIp ident broadcast",
                self.doip_port as u16,
                &DOIP_IDENT_REQ,
            );
        }
        one(
            "SvrLoc",
            "SvrLoc",
            "SvrLoc broadcast",
            SRV_LOC_PORT,
            &SRV_LOC_REQ,
        );
        true
    }

    fn wanted(&self, c: &Conn) -> bool {
        let port = |filter: Option<i32>, p: i32| filter.is_none_or(|f| p < 0 || p == f);
        self.filter.is_none_or(|f| f.is_unspecified() || f == c.ip)
            && port(self.diag_filter, c.diag)
            && port(self.doip_filter, c.doip)
            && port(self.ssl_filter, c.ssl)
    }

    /// `UdpReceiver`
    fn parse(&self, b: &[u8], from: SocketAddrV4) -> Vec<Conn> {
        let ip = *from.ip();
        if from.port() == self.ident_port {
            let ok = b.len() >= 44 && b[6..].starts_with(b"DIAGADR10");
            return ok
                .then(|| {
                    Conn::new(ConnType::DirectHsfz, ip).with_vin(b.get(39..56).unwrap_or_default())
                })
                .into_iter()
                .collect();
        }
        if from.port() as i32 == self.doip_port {
            const MIN: usize = 17 + 2 + 6 + 6 + 2;
            let ok = b.len() >= 8 + MIN
                && b.starts_with(&[DOIP_VERSION, !DOIP_VERSION, 0x00, 0x04])
                && {
                    let payload = u32::from_be_bytes([b[4], b[5], b[6], b[7]]) as usize;
                    let gateway = u16::from_be_bytes([b[25], b[26]]) as i32;
                    payload >= MIN && (gateway == self.gateway || self.gateway == 0xFFFF)
                };
            return ok
                .then(|| Conn::new(ConnType::DirectDoIp, ip).with_vin(&b[8..25]))
                .into_iter()
                .collect();
        }
        if from.port() == SRV_LOC_PORT {
            if let Some(items) = service_location(b, 0xABCD) {
                return self.icom(&items, ip);
            }
        }
        Vec::new()
    }

    /// Connections offered by an ICOM or ENET adapter
    fn icom(&self, items: &HashMap<String, String>, from: Ipv4Addr) -> Vec<Conn> {
        let get = |k: &str| items.get(k).map(|s| s.trim_matches(is_white)).unwrap_or("");
        let ip = get("IPADDRESS").parse().unwrap_or(from);
        let vin = items.get("VIN").map_or("", |v| v).as_bytes();
        let kind = get("DEVTYPE");
        if starts_with_ignore_case(kind, "ENET") {
            return vec![Conn::new(ConnType::Enet, ip).with_vin(vin)];
        }
        if !starts_with_ignore_case(kind, "ICOM") {
            return Vec::new();
        }
        let gateway = match string_to_value(get("GATEWAY")) {
            (v, true) if items.contains_key("GATEWAY") => v as i32,
            _ => -1,
        };
        let channels: Vec<&str> = get("VCICHANNELS")
            .trim_start_matches('[')
            .trim_end_matches(']')
            .split(';')
            .collect();
        let has = |n: &str| {
            channels
                .iter()
                .any(|c| *c == format!("{n}+") || *c == format!("{n}*"))
        };
        let owner = get("OWNER");
        if !owner.is_empty() && self.icom_owner.is_some_and(|o| !eq_ignore_case(owner, o)) {
            return Vec::new();
        }
        let doip = eq_ignore_case(get("DOIP"), "Yes");
        let icom = Conn::new(ConnType::Icom, ip).with_vin(vin);
        let mut list = Vec::new();
        if has("3") && gateway >= 0 {
            list.push(if doip {
                Conn {
                    doip: 50162,
                    ssl: 50163,
                    ..icom.clone()
                }
            } else {
                Conn {
                    diag: 50160,
                    control: 50161,
                    ..icom.clone()
                }
            });
        }
        if !doip && (has("0") || has("1")) {
            list.push(Conn { diag: 6801, ..icom });
        }
        list
    }
}

/// `ExtractSvrLocItems`: attributes of a service location reply
fn service_location(b: &[u8], id: usize) -> Option<HashMap<String, String>> {
    let num = |at: usize, n: usize| {
        Some(
            b.get(at..at + n)?
                .iter()
                .fold(0usize, |v, &x| v << 8 | x as usize),
        )
    };
    if !b.starts_with(&[0x02, 0x07])
        || num(2, 3)? != b.len()
        || num(5, 2)? != 0
        || num(7, 3)? != 0
        || num(10, 2)? != id
    {
        return None;
    }
    let at = 14 + num(12, 2)? + 2;
    let len = num(at, 2)?;
    if at + 2 + len >= b.len() {
        return None;
    }
    let text: String = b[at + 2..][..len]
        .iter()
        .map(|&c| if c < 0x80 { c as char } else { '?' })
        .collect();
    let mut items = HashMap::new();
    for a in text.split(',') {
        let Some(a) = a
            .trim_matches(is_white)
            .strip_prefix('(')
            .and_then(|a| a.strip_suffix(')'))
        else {
            continue;
        };
        if let [k, v] = a.split('=').collect::<Vec<_>>()[..] {
            items
                .entry(crate::dotnet::upper(k))
                .or_insert_with(|| v.to_string());
        }
    }
    Some(items)
}
