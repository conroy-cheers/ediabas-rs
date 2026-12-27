//! Adapters with the replacement firmware of the original project (`EdCustomAdapterCommon`),
//! connected by a serial port (`EdBluetoothInterface`) or by TCP (`EdCustomWiFiInterface`).

use super::checksum_sum;
use super::enet::parse_ip;
use super::line::{
    log_failure, sleep_ms, Adapter, Control, LineConfig, LineProtocol, SerialLine, Timeouts,
    BAUD_AUTO, CAN_BUS_CHECK, CAN_DISCONNECT,
};
use crate::dotnet::{format_custom, is_white, pad, starts_with_ignore_case, to_i32_dec};
use crate::log::Log;
use std::io::{self, ErrorKind, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

const READ_TIMEOUT_OFFSET: Duration = Duration::from_millis(1000);
const VOLTAGE_TIMEOUT: Duration = Duration::from_secs(10);
const KWP1281_TIMEOUT: u8 = 60;
const ESCAPE_XOR: u8 = 0x55;
const DEFAULT_IP: &str = "192.168.0.10";
const DEFAULT_PORT: i32 = 35000;
const ESP_LINK_IP: &str = "192.168.4.1";
const ESP_LINK_PORT: i32 = 23;

const F1_PARITY_EVEN: u8 = 0x01;
const F1_USE_LLINE: u8 = 0x08;
const F1_SEND_PULSE: u8 = 0x10;
const F1_NO_ECHO: u8 = 0x20;
const F1_FAST_INIT: u8 = 0x40;
const F1_USE_KLINE: u8 = 0x80;
const F2_KWP1281_DETECT: u8 = 0x01;

/// Result of a read from the adapter
pub(crate) enum Received {
    All,
    /// Number of bytes for the trace
    Partial(usize),
    Nothing,
}

/// Connection to the adapter
pub(crate) trait Io: Default + Send {
    const PORT_ID: &'static str;
    const NAME: &'static str;
    /// `readTimeoutOffsetShort`
    const SHORT_OFFSET: Option<Duration>;
    const ECHO_TIMEOUT: Duration;
    const RECONNECT_ON_ECHO: bool;

    /// Opens the port; `None`: failed without a message.  The result tells if raw mode is requested.
    fn open(&mut self, port: &str, log: &Log) -> io::Result<Option<bool>>;
    fn is_open(&self) -> bool;
    fn close(&mut self);
    fn write(&mut self, data: &[u8], escape: bool) -> io::Result<()>;
    fn discard(&mut self, c: &Control) -> io::Result<()>;
    fn read_all(&mut self, c: &Control) -> io::Result<Vec<u8>>;
    fn receive(&mut self, data: &mut [u8], t: Timeouts, c: &Control) -> io::Result<Received>;
}

fn closed() -> io::Error {
    io::Error::new(
        ErrorKind::NotConnected,
        "Object reference not set to an instance of an object.",
    )
}

/// Splits the text behind the port id at `:`.
pub(crate) fn port_fields<'a>(port: &'a str, id: &str) -> Option<Vec<&'a str>> {
    port.get(id.len()..)?
        .strip_prefix(':')
        .map(|s| s.split(':').collect())
}

/// `NetworkStream`
pub(crate) struct NetStream {
    stream: TcpStream,
    data: Vec<u8>,
}

impl NetStream {
    pub fn connect(ip: &str, port: i32) -> io::Result<Self> {
        let invalid = |m: &str| io::Error::new(ErrorKind::InvalidInput, m.to_string());
        let ip = parse_ip(ip).ok_or_else(|| invalid("An invalid IP address was specified."))?;
        let port = u16::try_from(port).map_err(|_| invalid("port"))?;
        let stream =
            TcpStream::connect_timeout(&SocketAddr::from((ip, port)), Duration::from_secs(5))?;
        stream.set_nodelay(true)?;
        Ok(NetStream {
            stream,
            data: Vec::new(),
        })
    }

    /// `DataAvailable`; the end of the stream does not count as data
    pub fn available(&mut self) -> io::Result<bool> {
        self.stream.set_nonblocking(true)?;
        let mut b = [0; 4096];
        let r = self.stream.read(&mut b);
        self.stream.set_nonblocking(false)?;
        match r {
            Ok(n) => self.data.extend_from_slice(&b[..n]),
            Err(e) if e.kind() == ErrorKind::WouldBlock => {}
            Err(e) if self.data.is_empty() => return Err(e),
            Err(_) => {}
        }
        Ok(!self.data.is_empty())
    }

    /// A single `Read` with a timeout
    pub fn read(&mut self, target: &mut [u8], time: Duration) -> io::Result<usize> {
        if self.available()? {
            let n = target.len().min(self.data.len());
            target[..n].copy_from_slice(&self.data[..n]);
            self.data.drain(..n);
            return Ok(n);
        }
        self.stream.set_read_timeout(Some(time))?;
        self.stream.read(target)
    }

    pub fn write(&mut self, data: &[u8]) -> io::Result<()> {
        self.stream.write_all(data)
    }
}

/// Is this computer in the network of an adapter with ESP-Link, which is a wireless access point?
/// The original looks for the address of the DHCP server.  That is not available everywhere, but the
/// server gives out addresses of its own network.
fn in_esp_link_network() -> bool {
    if_addrs::get_if_addrs()
        .unwrap_or_default()
        .iter()
        .any(|i| {
            matches!(&i.addr, if_addrs::IfAddr::V4(a) if is_esp_link_client(a.ip))
                && is_wireless(&i.name)
        })
}

fn is_esp_link_client(ip: Ipv4Addr) -> bool {
    matches!(ip.octets(), [192, 168, 4, n] if n > 1)
}

/// Only Linux tells it in a simple way.
fn is_wireless(interface: &str) -> bool {
    // additional addresses have names like `wlan0:1`
    let name = interface.split(':').next().unwrap_or_default();
    let info = Path::new("/sys/class/net").join(name);
    !cfg!(target_os = "linux") || info.join("wireless").exists() || info.join("phy80211").exists()
}

/// `EdCustomWiFiInterface`
#[derive(Default)]
pub(crate) struct Wifi(Option<NetStream>);

impl Io for Wifi {
    const PORT_ID: &'static str = "DEEPOBDWIFI";
    const NAME: &'static str = "WiFi";
    const SHORT_OFFSET: Option<Duration> = None;
    const ECHO_TIMEOUT: Duration = Duration::from_millis(1000);
    const RECONNECT_ON_ECHO: bool = true;

    fn open(&mut self, port: &str, log: &Log) -> io::Result<Option<bool>> {
        let (mut ip, mut tcp_port, mut raw) = (DEFAULT_IP, DEFAULT_PORT, false);
        let mut specified = false;
        if let Some(mut f) = port_fields(port, Self::PORT_ID) {
            if f.last() == Some(&"RAW") {
                log.text("Connecting: Raw mode enabled");
                raw = true;
                f.pop();
            }
            if let Some(a) = f.first() {
                specified = true;
                ip = a.trim_matches(is_white);
                if ip == ESP_LINK_IP {
                    log.text("Using ESP-Link port");
                    tcp_port = ESP_LINK_PORT;
                }
            }
            if let Some(p) = f.get(1) {
                match to_i32_dec(p.trim_matches(is_white)) {
                    Some(p) => tcp_port = p,
                    None => {
                        log.ifh(|| format!("Connecting: Invalid port parameters: '{port}'"));
                        return Ok(None);
                    }
                }
            }
        }
        if !specified && in_esp_link_network() {
            log.text("ESP-Link detected");
            (ip, tcp_port) = (ESP_LINK_IP, ESP_LINK_PORT);
        }
        log.ifh(|| format!("Connecting to: '{ip}':{tcp_port}"));
        self.0 = Some(NetStream::connect(ip, tcp_port)?);
        Ok(Some(raw))
    }

    fn is_open(&self) -> bool {
        self.0.is_some()
    }
    fn close(&mut self) {
        self.0 = None;
    }

    /// `EscapeStreamWriter`
    fn write(&mut self, data: &[u8], escape: bool) -> io::Result<()> {
        let Some(s) = &mut self.0 else { return Ok(()) };
        if !escape {
            return s.write(data);
        }
        let mut b = Vec::with_capacity(data.len() + 8);
        for &d in data {
            match d {
                0x00 | 0xFF => b.extend([0xFF, d ^ 0x80]),
                _ => b.push(d),
            }
        }
        s.write(&b)
    }

    fn discard(&mut self, c: &Control) -> io::Result<()> {
        self.read_all(c).map(drop)
    }

    fn read_all(&mut self, c: &Control) -> io::Result<Vec<u8>> {
        let s = self.0.as_mut().ok_or_else(closed)?;
        let mut r = Vec::new();
        while s.available()? && !c.cancelled() {
            r.append(&mut s.data);
        }
        Ok(r)
    }

    /// The rest of the data is taken with a single read, as in the original.
    fn receive(&mut self, data: &mut [u8], t: Timeouts, c: &Control) -> io::Result<Received> {
        let Some(s) = &mut self.0 else {
            return Ok(Received::Nothing);
        };
        if c.cancelled() || !matches!(s.read(&mut data[..1], t.first), Ok(1)) {
            return Ok(Received::Nothing);
        }
        if data.len() == 1 {
            return Ok(Received::All);
        }
        if c.cancelled() {
            return Ok(Received::Partial(1));
        }
        Ok(match s.read(&mut data[1..], t.end) {
            Err(_) => Received::Nothing,
            Ok(n) if n + 1 < data.len() => Received::Partial(n + 1),
            Ok(_) => Received::All,
        })
    }
}

/// `EdBluetoothInterface` with the serial port of the Bluetooth driver
#[derive(Default)]
pub(crate) struct BluetoothPort {
    line: SerialLine,
    closed: Option<Instant>,
}

impl Io for BluetoothPort {
    const PORT_ID: &'static str = "BLUETOOTH";
    const NAME: &'static str = "Bluetooth";
    const SHORT_OFFSET: Option<Duration> = Some(Duration::from_millis(100));
    const ECHO_TIMEOUT: Duration = Duration::from_millis(500);
    const RECONNECT_ON_ECHO: bool = false;

    fn open(&mut self, port: &str, log: &Log) -> io::Result<Option<bool>> {
        if let Some(t) = self.closed {
            let delay = 2000 - t.elapsed().as_millis() as i64;
            if delay > 0 {
                log.ifh(|| format!("Disconnect delay: {delay}"));
                sleep_ms(delay);
            }
        }
        let start = Instant::now();
        let Some(name) = port
            .get(Self::PORT_ID.len()..)
            .and_then(|s| s.strip_prefix(':'))
        else {
            return Ok(None);
        };
        // a device id with PIN needs the Bluetooth stack
        if name.contains(['#', ';']) {
            return Ok(None);
        }
        self.line.open(name, 115200)?;
        log.ifh(|| format!("Connect time: {}ms", start.elapsed().as_millis()));
        Ok(Some(false))
    }

    fn is_open(&self) -> bool {
        self.line.is_open()
    }

    fn close(&mut self) {
        if self.line.is_open() {
            self.line.close();
            self.closed = Some(Instant::now());
        }
    }

    fn write(&mut self, data: &[u8], _escape: bool) -> io::Result<()> {
        Ok(self.line.write(data)?)
    }

    fn discard(&mut self, _c: &Control) -> io::Result<()> {
        Ok(self.line.discard()?)
    }

    fn read_all(&mut self, _c: &Control) -> io::Result<Vec<u8>> {
        let mut b = vec![0; self.line.available()?];
        if b.is_empty() {
            return Ok(b);
        }
        let n = self.line.read(&mut b)?;
        b.truncate(n);
        Ok(b)
    }

    fn receive(&mut self, data: &mut [u8], t: Timeouts, c: &Control) -> io::Result<Received> {
        if c.cancelled() {
            return Ok(Received::Nothing);
        }
        let len = data.len();
        Ok(match self.line.receive(data, 0, len, t)? {
            None => Received::Nothing,
            Some(n) if n < len => Received::Partial(n),
            Some(_) => Received::All,
        })
    }
}

/// `EdCustomAdapterCommon` and the functions around it
pub(crate) struct CustomAdapter<T> {
    io: T,
    log: Log,
    control: Arc<Control>,
    port: String,
    keep_open: Option<bool>,
    raw: bool,
    cur: LineConfig,
    /// The configuration that the adapter has got with a telegram
    active: LineConfig,
    interbyte: Duration,
    fast_init: bool,
    can: (i32, i32, u8),
    convert_baud: bool,
    auto_key_byte: bool,
    ignition: i32,
    /// `EscapeModeRead`, `EscapeModeWrite`
    escape: (bool, bool),
    escape_required: bool,
    kind: i32,
    version: i32,
    serial: Option<Vec<u8>>,
    voltage: i32,
    update_voltage: bool,
    last_voltage: Instant,
    last_comm: Option<Instant>,
    reconnect: bool,
}

pub(crate) type CustomWifi = CustomAdapter<Wifi>;
pub(crate) type Bluetooth = CustomAdapter<BluetoothPort>;

fn on_off(b: bool) -> &'static str {
    if b {
        "True"
    } else {
        "False"
    }
}

fn high_low(v: i32) -> [u8; 2] {
    (v as u16).to_be_bytes()
}

impl<T: Io> CustomAdapter<T> {
    pub fn new(log: Log) -> Self {
        CustomAdapter {
            io: T::default(),
            log,
            control: Arc::default(),
            port: String::new(),
            keep_open: None,
            raw: false,
            cur: LineConfig::new(LineProtocol::Uart, 0, false),
            active: LineConfig::new(LineProtocol::Uart, -1, false),
            interbyte: Duration::ZERO,
            fast_init: false,
            can: (-1, -1, 0),
            convert_baud: false,
            auto_key_byte: false,
            ignition: -1,
            escape: (false, false),
            escape_required: false,
            kind: -1,
            version: -1,
            serial: None,
            voltage: -1,
            update_voltage: false,
            last_voltage: Instant::now(),
            last_comm: None,
            reconnect: false,
        }
    }

    /// `Init`
    fn init(&mut self) {
        self.raw = false;
        self.fast_init = false;
        self.convert_baud = false;
        self.auto_key_byte = false;
        self.ignition = -1;
        self.escape = (false, false);
        self.kind = -1;
        self.version = -1;
        self.serial = None;
        self.voltage = -1;
        self.update_voltage = false;
        self.reconnect = false;
        self.last_comm = None;
    }

    fn close(&mut self) {
        self.log.ifh(|| format!("{} disconnect", T::NAME));
        self.io.close();
        self.control.set_open(false);
    }

    fn open(&mut self, port: &str, reconnect: bool) -> bool {
        let serial = !T::RECONNECT_ON_ECHO;
        if self.io.is_open() {
            if self.port == port {
                return true;
            }
            self.log.ifh(|| {
                format!(
                    "{} port '{port}' different, disconnect",
                    if serial { "Bluetooth" } else { "Wifi" }
                )
            });
            self.close();
            if !serial {
                return true; // as in the original
            }
        }
        if serial {
            self.init();
        }
        if !starts_with_ignore_case(port, T::PORT_ID) {
            if !serial {
                self.log
                    .ifh(|| format!("Connecting: Invalid port id: '{port}'"));
            }
            self.close();
            return false;
        }
        self.init();
        self.control.set_cancel(false);
        self.port = port.into();
        self.log.ifh(|| format!("{} connect: '{port}'", T::NAME));
        if !reconnect {
            self.escape_required = false;
        }
        match self.io.open(port, &self.log) {
            Err(e) => {
                log_failure(&self.log, "*** Connect failure", &e);
                self.close();
                return false;
            }
            Ok(None) => {
                if serial {
                    self.close();
                } else {
                    self.disconnect();
                }
                return false;
            }
            Ok(Some(raw)) => self.raw = raw,
        }
        self.control.set_open(true);
        if !serial && !self.raw {
            if !reconnect && !self.detect_escape() {
                self.log.text("Update write escape failed");
                self.close();
                return false;
            }
            self.escape.1 = self.escape_required;
            if !self.update_info(true) {
                self.log.text("Update adapter info failed");
                self.close();
                return false;
            }
        }
        true
    }

    /// Opens the connection again after a failure
    fn reopen(&mut self) -> bool {
        if !self.reconnect {
            return true;
        }
        self.log.text("Reconnecting");
        self.close();
        let port = self.port.clone();
        let ok = self.open(&port, true);
        self.reconnect = !ok;
        if !T::RECONNECT_ON_ECHO {
            self.log.text(if ok {
                "Reconnected"
            } else {
                "*** Reconnect failed"
            });
        }
        ok
    }

    fn write(&mut self, data: &[u8]) -> io::Result<()> {
        self.io.write(data, self.escape.1)?;
        self.last_comm = Some(Instant::now());
        Ok(())
    }

    fn update_active(&mut self) {
        self.active = self.cur;
    }

    /// Exceptions are logged and the connection is opened again before the next telegram.
    fn guard(&mut self, r: io::Result<bool>) -> bool {
        r.unwrap_or_else(|e| {
            log_failure(&self.log, "*** Stream failure", &e);
            self.reconnect = true;
            false
        })
    }

    /// Sends a telegram to the adapter itself: echo and answer, or an incomplete answer
    fn query(
        &mut self,
        tel: &[u8],
        resp_len: usize,
        title: &str,
        escape: Option<bool>,
    ) -> io::Result<Result<Vec<u8>, Vec<u8>>> {
        self.log.data(tel, "AdSend");
        self.io.discard(&self.control)?;
        self.io.write(tel, escape.unwrap_or(self.escape.1))?;
        self.last_comm = Some(Instant::now());
        let mut resp = Vec::new();
        let mut start = Instant::now();
        loop {
            let new = self.io.read_all(&self.control)?;
            if !new.is_empty() {
                resp.extend(new);
                start = Instant::now();
                self.last_comm = Some(start);
            }
            if resp.len() >= tel.len() + resp_len {
                self.log.data(&resp, "AdResp");
                return Ok(Ok(resp));
            }
            if start.elapsed() > READ_TIMEOUT_OFFSET {
                self.log.data(&resp, "AdResp");
                self.log.ifh(|| format!("{title}: Response timeout"));
                return Ok(Err(resp));
            }
            // the original polls without a pause
            std::thread::sleep(Duration::from_micros(200));
        }
    }

    fn check_answer(&self, tel: &[u8], resp: &[u8], len: usize, title: &str) -> bool {
        let problem = if !resp.starts_with(tel) {
            "Echo"
        } else if checksum_sum(&resp[tel.len()..][..len - 1]) != resp[tel.len() + len - 1] {
            "Checksum"
        } else {
            return true;
        };
        self.log.ifh(|| format!("{title}: {problem} invalid"));
        false
    }

    /// `UpdateWriteEscapeRequired`: some WiFi modules do not transfer zero bytes.
    fn detect_escape(&mut self) -> bool {
        self.log.text("UpdateWriteEscapeRequired");
        self.escape_required = false;
        let r = self.try_detect_escape();
        if !self.guard(r) {
            return false;
        }
        let on = on_off(self.escape_required);
        self.log.ifh(|| format!("UpdateWriteEscapeRequired: {on}"));
        true
    }

    fn try_detect_escape(&mut self) -> io::Result<bool> {
        for (i, value) in [0x01, 0x00].into_iter().enumerate() {
            let mut tel = vec![0x82, 0xF1, 0xF1, 0x82, value];
            tel.push(checksum_sum(&tel));
            let title = format!("UpdateWriteEscapeRequired Type={i}");
            match self.query(&tel, 6, &title, Some(false))? {
                Ok(resp) if !self.check_answer(&tel, &resp, 6, &title) => return Ok(false),
                Ok(_) => {}
                Err(_) if i == 0 => return Ok(false),
                Err(_) => self.escape_required = true,
            }
        }
        Ok(true)
    }

    /// `UpdateAdapterInfo`
    fn update_info(&mut self, force: bool) -> bool {
        let mut voltage_only = false;
        if !force && self.kind >= 0 {
            voltage_only = self.cur.protocol != LineProtocol::Kwp
                && self.update_voltage
                && self.last_voltage.elapsed() > VOLTAGE_TIMEOUT;
            if !voltage_only {
                return true;
            }
        }
        self.log.ifh(|| {
            format!(
                "UpdateAdapterInfo: ForceUpdate={}, VoltageUpdate={}",
                on_off(force),
                on_off(voltage_only)
            )
        });
        if !voltage_only {
            self.ignition = -1;
            self.kind = -1;
            self.serial = None;
        }
        self.voltage = -1;
        let r = self.try_update_info(voltage_only);
        if !self.guard(r) {
            return false;
        }
        self.log
            .ifh(|| format!("IgnitionStatus: {:02X}", self.ignition));
        self.log
            .ifh(|| format!("EscapeModeRead: {}", on_off(self.escape.0)));
        self.log
            .ifh(|| format!("EscapeModeWrite: {}", on_off(self.escape.1)));
        self.log.ifh(|| format!("AdapterType: {}", self.kind));
        self.log.ifh(|| {
            format!(
                "AdapterVersion: {}.{}",
                self.version >> 8,
                self.version & 0xFF
            )
        });
        if let Some(s) = &self.serial {
            self.log.ifh(|| {
                format!(
                    "AdapterSerial: '{}'",
                    s.iter().map(|b| format!("{b:02X}")).collect::<String>()
                )
            });
        }
        if self.voltage >= 0 {
            let v = format_custom(self.voltage as f64 * 0.1, 1, None);
            self.log
                .ifh(|| format!("AdapterVoltage: {}", pad(v, 4, false)));
        }
        self.update_voltage = true;
        true
    }

    fn try_update_info(&mut self, voltage_only: bool) -> io::Result<bool> {
        for i in 0..5 {
            if voltage_only && i != 4 {
                continue;
            }
            let (len, mut tel) = match i {
                0 => (6, vec![0x82, 0xF1, 0xF1, 0xFE, 0xFE]),
                1 => {
                    let mode = self.escape.0 as u8 | (self.escape.1 as u8) << 1;
                    (
                        8,
                        vec![
                            0x84,
                            0xF1,
                            0xF1,
                            0x06,
                            mode ^ ESCAPE_XOR,
                            0xFF ^ ESCAPE_XOR,
                            0x80 ^ ESCAPE_XOR,
                        ],
                    )
                }
                2 => (9, vec![0x82, 0xF1, 0xF1, 0xFD, 0xFD]),
                // id and voltage are not supported by all adapters
                _ if self.kind < 2 => break,
                3 => (13, vec![0x82, 0xF1, 0xF1, 0xFB, 0xFB]),
                _ => (6, vec![0x82, 0xF1, 0xF1, 0xFC, 0xFC]),
            };
            tel.push(checksum_sum(&tel));
            let title = format!("UpdateAdapterInfo Type={i}");
            let resp = match self.query(&tel, len, &title, None)? {
                Ok(r) => r,
                Err(r) => {
                    let echo = r.starts_with(&tel);
                    if echo && i == 1 {
                        self.escape = (false, false);
                        continue;
                    }
                    if echo && i == 0 {
                        self.kind = 0;
                    }
                    self.log.ifh(|| format!("{title}: Response failure"));
                    return Ok(false);
                }
            };
            if !self.check_answer(&tel, &resp, len, &title) {
                return Ok(false);
            }
            let d = &resp[tel.len() + 4..];
            let word = |i: usize| (d[i] as i32) << 8 | d[i + 1] as i32;
            match i {
                0 => self.ignition = d[0] as i32,
                1 => {
                    let mode = d[0] ^ ESCAPE_XOR;
                    self.escape = (mode & 1 != 0, mode & 2 != 0);
                }
                2 => (self.kind, self.version) = (word(0), word(2)),
                3 => self.serial = Some(d[..8].to_vec()),
                _ => {
                    self.voltage = d[0] as i32;
                    self.last_voltage = Instant::now();
                }
            }
        }
        Ok(true)
    }

    fn valid_baud(&self) -> bool {
        let min = if self.kind < 2 || self.version < 0x0D {
            4000
        } else {
            980
        };
        (min..=25000).contains(&self.cur.baud)
    }

    fn reject<R>(&self, what: &str, why: std::fmt::Arguments) -> Option<R> {
        self.log.ifh(|| format!("{what}, invalid {why}"));
        None
    }

    fn parity_flags(&self) -> u8 {
        if self.cur.even_parity {
            F1_PARITY_EVEN
        } else {
            0
        }
    }

    /// Telegram for the K-line functions of the adapter
    fn kline_telegram(&self, baud: i32, flags1: u8, interbyte: u8, data: &[u8]) -> Vec<u8> {
        let [hi, lo] = high_low(baud >> 1);
        let mut t = if self.version < 8 {
            vec![0x00, 0x00, hi, lo, flags1, interbyte]
        } else {
            let flags2 = if self.cur.protocol == LineProtocol::Kwp {
                F2_KWP1281_DETECT
            } else {
                0
            };
            vec![
                0x00,
                0x02,
                hi,
                lo,
                flags1,
                flags2,
                interbyte,
                KWP1281_TIMEOUT,
            ]
        };
        t.extend(high_low(data.len() as i32));
        t.extend_from_slice(data);
        t.push(checksum_sum(&t));
        t
    }

    /// `CreateAdapterTelegram`
    fn data_telegram(&mut self, data: &[u8], set_dtr: bool) -> Option<Vec<u8>> {
        const NAME: &str = "CreateAdapterTelegram";
        self.convert_baud = false;
        if self.kind < 2 || self.version < 3 {
            return self.reject(
                NAME,
                format_args!("adapter: {} {}", self.kind, self.version),
            );
        }
        let fast = self.cur.baud == 115200;
        if !fast && !self.valid_baud() {
            return self.reject(NAME, format_args!("baud rate: {}", self.cur.baud));
        }
        let Ok(mut interbyte) = u8::try_from(self.interbyte.as_millis()) else {
            return self.reject(
                NAME,
                format_args!("inter byte time: {}", self.interbyte.as_millis()),
            );
        };
        let mut flags = F1_NO_ECHO;
        if !fast {
            flags |= self.parity_flags();
            if !set_dtr {
                flags |= F1_USE_LLINE;
            }
            if self.fast_init {
                flags |= F1_FAST_INIT;
            }
        }
        if self.cur.protocol == LineProtocol::Kwp && interbyte > 0 && self.version < 0x0B {
            self.log.ifh(|| {
                format!(
                    "Setting interbyte time {interbyte} to 0 for adapter version: {}",
                    self.version
                )
            });
            interbyte = 0;
        }
        Some(self.kline_telegram(if fast { 0 } else { self.cur.baud }, flags, interbyte, data))
    }

    /// `CreatePulseTelegram`
    fn pulse_telegram(
        &mut self,
        bits: u64,
        length: i32,
        width: i32,
        set_dtr: bool,
        both: bool,
        key_delay: Duration,
    ) -> Option<Vec<u8>> {
        const NAME: &str = "CreatePulseTelegram";
        self.convert_baud = false;
        self.auto_key_byte = false;
        if self.kind < 2 || self.version < 7 {
            return self.reject(
                NAME,
                format_args!("adapter: {} {}", self.kind, self.version),
            );
        }
        let auto = self.cur.baud == BAUD_AUTO;
        if !auto && !self.valid_baud() {
            return self.reject(NAME, format_args!("baud rate: {}", self.cur.baud));
        }
        if !(0..=64).contains(&length) {
            return self.reject(NAME, format_args!("length: {length}"));
        }
        if !(0..=255).contains(&width) {
            return self.reject(NAME, format_args!("pulse width: {width}"));
        }
        self.convert_baud = self.version < 8 && auto;
        let mut flags = F1_SEND_PULSE | F1_NO_ECHO | self.parity_flags();
        if both {
            flags |= F1_USE_LLINE | F1_USE_KLINE;
        } else if !set_dtr {
            flags |= F1_USE_LLINE;
        }
        let mut data = vec![width as u8, length as u8];
        data.extend_from_slice(&bits.to_le_bytes()[..(length as usize).div_ceil(8)]);
        data.push(key_delay.as_millis() as u8);
        Some(self.kline_telegram(
            self.cur.baud,
            flags,
            self.interbyte.as_millis() as u8,
            &data,
        ))
    }

    /// `CreateCanTelegram`
    fn can_telegram(&mut self, data: &[u8]) -> Option<Vec<u8>> {
        const NAME: &str = "CreateCanTelegram";
        self.convert_baud = false;
        self.auto_key_byte = false;
        if self.kind < 2 || self.version < 8 {
            return self.reject(
                NAME,
                format_args!("adapter: {} {}", self.kind, self.version),
            );
        }
        let (tx, rx, can_flags) = self.can;
        let iso_tp = self.cur.protocol == LineProtocol::IsoTp;
        if iso_tp {
            let problem = if self.version < 9 {
                "ISO-TP not supported by adapter"
            } else if tx < 0 || rx < 0 {
                "No CAN IDs present for ISO-TP"
            } else {
                ""
            };
            if !problem.is_empty() {
                self.log.text(problem);
                return None;
            }
        }
        let speed = match self.cur.baud {
            500000 => 0x01,
            100000 => 0x09,
            b => return self.reject(NAME, format_args!("baud rate: {b}")),
        };
        // no echo, report CAN errors
        let mut flags = 0x03;
        if can_flags & CAN_BUS_CHECK != 0 {
            flags |= 0x04;
        }
        if can_flags & CAN_DISCONNECT != 0 {
            flags |= 0x08;
        }
        let short = self.version < 9;
        let mut t = vec![
            0x00,
            if short { 0x01 } else { 0x03 },
            if iso_tp { 0x02 } else { 0x01 },
            speed,
            flags,
        ];
        if iso_tp {
            t.extend([0, 0]);
            t.extend(high_low(tx));
            t.extend(high_low(rx));
        } else {
            // block size, packet interval, idle time in 10 ms
            t.extend([0x0F, 0x0A, 100]);
            if !short {
                t.extend([0, 0, 0]);
            }
        }
        t.extend(high_low(data.len() as i32));
        t.extend_from_slice(data);
        t.push(checksum_sum(&t));
        Some(t)
    }

    /// `InterfaceSendData` of the common part
    fn try_send(&mut self, data: &[u8], set_dtr: bool) -> io::Result<bool> {
        if matches!(self.cur.protocol, LineProtocol::Tp20 | LineProtocol::IsoTp) {
            self.update_info(false);
            let Some(t) = self.can_telegram(data) else {
                return Ok(false);
            };
            self.write(&t)?;
            self.update_active();
            return Ok(true);
        }
        if !self.raw && self.cur.baud != 115200 {
            self.update_info(false);
            let t = self.data_telegram(data, set_dtr);
            self.fast_init = false;
            let Some(t) = t else { return Ok(false) };
            self.write(&t)?;
            self.update_active();
            return Ok(true);
        }
        // BMW-FAST
        if !self.raw {
            self.update_info(false);
        }
        if data.len() >= 5
            && data[1..5] == [0xF1, 0xF1, 0xFA, 0xFA]
            && (self.raw || self.version < 0x0A)
        {
            self.log.text("*** Read clamp status not supported");
            return Ok(false);
        }
        if data.len() >= 6
            && data[0] & 0x3F == 0
            && data[3] == 0
            && !self.raw
            && self.version < 0x0C
        {
            self.log.text("*** Long telegrams not supported");
            return Ok(false);
        }
        self.write(data)?;
        let mut echo = vec![0; data.len()];
        let t = Timeouts {
            first: T::ECHO_TIMEOUT,
            end: T::ECHO_TIMEOUT,
        };
        if !self.receive_data(&mut echo, t, false) {
            self.log.text("*** Echo not received");
        } else if echo != data {
            self.log.data(&echo, "*** Echo incorrect");
        } else {
            return Ok(true);
        }
        if T::RECONNECT_ON_ECHO {
            self.reconnect = true;
        }
        Ok(false)
    }

    /// `SettingsUpdateRequired`
    fn needs_settings(&self) -> bool {
        !matches!(self.cur.protocol, LineProtocol::Tp20 | LineProtocol::IsoTp)
            && self.cur.baud != 115200
            && self.active.baud != BAUD_AUTO
            && (self.cur.baud, self.cur.even_parity) != (self.active.baud, self.active.even_parity)
    }

    /// `InterfaceReceiveData` of the common part
    fn receive_data(&mut self, data: &mut [u8], t: Timeouts, log: bool) -> bool {
        let mut offset = READ_TIMEOUT_OFFSET;
        if let Some(short) = T::SHORT_OFFSET {
            let recent = self
                .last_comm
                .is_some_and(|t| t.elapsed() < Duration::from_millis(100));
            if self.cur.baud >= 3000 && recent && t.first < Duration::from_millis(100) {
                offset = short;
            }
        }
        let r = self.try_receive(data, t.plus(offset), log);
        self.guard(r)
    }

    fn try_receive(&mut self, data: &mut [u8], t: Timeouts, log: bool) -> io::Result<bool> {
        let convert = std::mem::take(&mut self.convert_baud);
        let key_byte = std::mem::take(&mut self.auto_key_byte);
        if !self.raw && self.needs_settings() {
            self.log.text("InterfaceReceiveData, update settings");
            self.update_info(false);
            let Some(tel) = self.pulse_telegram(0, 0, 0, false, false, Duration::ZERO) else {
                return Ok(false);
            };
            self.write(&tel)?;
            self.update_active();
        }
        let mut len = data.len();
        if convert && len == 2 {
            self.log.text("Convert baud response");
            len = 1;
            self.auto_key_byte = true;
        }
        match self.io.receive(&mut data[..len], t, &self.control)? {
            Received::All => {
                if T::SHORT_OFFSET.is_some() {
                    self.last_comm = Some(Instant::now());
                }
            }
            Received::Partial(n) => {
                if log {
                    self.log.data(&data[..n], "Rec ");
                }
                return Ok(false);
            }
            Received::Nothing => return Ok(false),
        }
        if convert {
            // old adapters send the synchronization byte
            let baud = match data[0] {
                0x55 => 9600,
                b if b & 0x87 == 0x85 => 10400,
                _ => 0,
            };
            if let Some(d) = data.get_mut(..2) {
                d.copy_from_slice(&high_low(baud / 2));
            }
        }
        if key_byte && len == 2 {
            self.log.text("Auto key byte response");
            let Some(tel) = self.data_telegram(&[!data[1]], true) else {
                return Ok(false);
            };
            self.write(&tel)?;
        }
        Ok(true)
    }
}

impl<T: Io> Adapter for CustomAdapter<T> {
    fn attach(&mut self, log: Log) {
        self.log = log;
    }
    fn set_keep_open(&mut self, keep: Option<bool>) {
        self.keep_open = keep;
    }

    fn connect(&mut self, port: &str) -> bool {
        self.open(port, false)
    }

    fn disconnect(&mut self) -> bool {
        if let Some(keep) = self.keep_open {
            self.log
                .ifh(|| format!("ObdKeepConnectionOpen: {}", keep as i32));
            if keep {
                return true;
            }
        }
        self.close();
        true
    }

    fn set_config(&mut self, c: LineConfig) -> bool {
        if !self.io.is_open() {
            return false;
        }
        self.cur = c;
        self.fast_init = false;
        self.convert_baud = false;
        true
    }

    fn set_interbyte_time(&mut self, time: Duration) {
        self.interbyte = time;
    }
    fn set_can_ids(&mut self, tx: i32, rx: i32, flags: u8) {
        self.can = (tx, rx, flags);
    }

    fn purge(&mut self) -> bool {
        if self.reconnect && T::SHORT_OFFSET.is_some() {
            return true;
        }
        self.io.is_open() && self.io.discard(&self.control).is_ok()
    }

    fn send(&mut self, data: &[u8], set_dtr: bool) -> bool {
        // the serial port is reopened even if it is closed
        if !self.io.is_open() && (T::RECONNECT_ON_ECHO || !self.reconnect) {
            self.log.text("*** Port closed");
            return false;
        }
        for _ in 0..2 {
            if !self.reopen() {
                return false;
            }
            self.convert_baud = false;
            self.auto_key_byte = false;
            let r = self.try_send(data, set_dtr);
            if self.guard(r) {
                return true;
            }
            if !self.reconnect {
                return false;
            }
        }
        false
    }

    fn receive(&mut self, data: &mut [u8], t: Timeouts, log: bool) -> bool {
        self.io.is_open() && self.receive_data(data, t, log)
    }

    fn send_pulse(
        &mut self,
        bits: u64,
        length: i32,
        width: i32,
        set_dtr: bool,
        both_lines: bool,
        key_delay: Duration,
    ) -> bool {
        if !self.io.is_open() && (T::RECONNECT_ON_ECHO || !self.reconnect) {
            self.log.text("*** Port closed");
            return false;
        }
        if !self.reopen() {
            return false;
        }
        self.convert_baud = false;
        self.update_info(false);
        self.fast_init = (bits, length, width) == (0x02, 2, 25);
        if self.fast_init {
            // is done with the next telegram
            return true;
        }
        let Some(tel) = self.pulse_telegram(bits, length, width, set_dtr, both_lines, key_delay)
        else {
            return false;
        };
        let r = self.write(&tel).map(|_| true);
        if !self.guard(r) {
            return false;
        }
        self.update_active();
        sleep_ms((width * length) as i64);
        true
    }

    fn overflow(&mut self) {
        // the WiFi class ignores this exception
        if !T::RECONNECT_ON_ECHO {
            let _ = self.guard(Err(io::Error::new(
                ErrorKind::InvalidInput,
                "Offset and length were out of bounds",
            )));
        }
    }

    fn has_auto_baud_rate(&self) -> bool {
        true
    }
    fn has_auto_kwp1281(&mut self) -> bool {
        self.update_info(false) && self.version >= 8
    }
    fn has_ignition_status(&self) -> bool {
        true
    }

    fn version(&mut self) -> Option<i32> {
        (!self.raw && self.update_info(false) && self.version >= 0).then_some(self.version)
    }
    fn serial(&mut self) -> Option<Vec<u8>> {
        self.serial.clone().filter(|_| !self.raw)
    }
    fn voltage(&mut self) -> Option<f64> {
        if self.raw {
            return None;
        }
        self.update_voltage = true;
        (self.voltage >= 0).then_some(self.voltage as f64 * 0.1)
    }

    fn control(&self) -> Arc<Control> {
        self.control.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn esp_link() {
        assert!(is_esp_link_client(Ipv4Addr::new(192, 168, 4, 2)));
        assert!(!is_esp_link_client(Ipv4Addr::new(192, 168, 4, 1)));
        assert!(!is_esp_link_client(Ipv4Addr::new(192, 168, 5, 2)));
    }
}
