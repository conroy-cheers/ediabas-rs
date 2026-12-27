//! `EdInterfaceEnet`/`EdInterfaceRplus`: diagnostics over Ethernet.
//!
//! HSFZ and DoIP are implemented, the latter also over TLS and with the authentication by service 29.
//! The RPLUS protocol of the original is not; connecting with it fails.

use super::hsfz::{Conn, ConnType, Detect, Diag, Routing, Shared, Wire, DOIP_VERSION};
use super::s29::{self, CertificateSource, Identity, Paths};
use super::tls::{TlsError, TlsStream};
use super::{
    bmw_fast_len, checksum_sum, icom, log_words, pki, update_answer_len, EdInterface, Simulation,
    IFH, NO_VOLTAGE,
};
use crate::ctx::{Ctx, LogLevel};
use crate::dotnet::{eq_ignore_case, is_white, starts_with_ignore_case};
use crate::error::{Error, ErrorCode, Result};
use crate::format::string_to_value;
use crate::ini::IniFile;
use crate::simfile::SimAddr;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};

const RPLUS_SECTION: &str = "ICOM_P";
const DIAG_PORT: i32 = 6801;
const CONTROL_PORT: i32 = 6811;
const DOIP_PORT: i32 = 13400;
const SSL_PORT: i32 = 3496;
const ENET_ACK_TIMEOUT: i32 = 5000;
const ICOM_TIMEOUT: Duration = Duration::from_millis(2000);
/// `DoIpGwAddrDefault`
const GATEWAY: u8 = 0x10;
const SEC: fn(u32) -> ErrorCode = ErrorCode::sec;

#[derive(Clone, Copy, PartialEq)]
enum Mode {
    Hsfz,
    DoIp,
}

struct Settings {
    remote_host: String,
    network_protocol: String,
    authentication: String,
    vehicle_protocol: String,
    ident_host: String,
    tester: i32,
    doip_tester: i32,
    gateway: i32,
    diag_port: i32,
    control_port: i32,
    doip_port: i32,
    ssl_port: i32,
    connect_timeout: i32,
    ack_timeout: i32,
    battery: i32,
    ignition: i32,
    add_timeout: i32,
    add_timeout_icom: i32,
    icom_allocate: bool,
    icom_keep: bool,
    /// `SslBC`: selects one of two TLS implementations of the original, which differ in the errors
    bouncy_castle: bool,
    paths: Paths,
}

#[derive(Default)]
struct Timing {
    std: i32,
    nr78: i32,
    retry_nr78: i32,
}

pub struct EnetInterface {
    sim: Simulation,
    rplus: Option<String>,
    set: Settings,
    par: Option<Vec<u32>>,
    answer_len: [i16; 2],
    repeats: u32,
    /// `ParTransmitFunc` is set
    bmw_fast: bool,
    timing: Timing,
    nr78: Vec<(u8, i32)>,

    rx: Arc<Shared>,
    diag: Option<Diag>,
    control: Option<(TcpStream, Instant)>,
    host: Option<Conn>,
    doip: bool,
    reconnect_required: bool,

    certificate_source: Option<CertificateSource>,
    machine_key: Option<pki::Key>,
    identity: Option<Identity>,
}

impl EnetInterface {
    pub fn new() -> Self {
        EnetInterface {
            sim: Simulation::default(),
            rplus: None,
            set: Settings {
                remote_host: "auto".into(),
                network_protocol: "TCP".into(),
                authentication: "None".into(),
                vehicle_protocol: "HSFZ,DoIP".into(),
                ident_host: "255.255.255.255".into(),
                tester: 0xF4,
                doip_tester: 0x0EF3,
                gateway: 0x0010,
                diag_port: DIAG_PORT,
                control_port: CONTROL_PORT,
                doip_port: DOIP_PORT,
                ssl_port: SSL_PORT,
                connect_timeout: 5000,
                ack_timeout: 2000,
                battery: 12000,
                ignition: 12000,
                add_timeout: 1000,
                add_timeout_icom: 2000,
                icom_allocate: false,
                icom_keep: false,
                bouncy_castle: true,
                paths: Paths::default(),
            },
            par: None,
            answer_len: [0; 2],
            repeats: 0,
            bmw_fast: false,
            timing: Timing::default(),
            nr78: Vec::new(),
            rx: Arc::default(),
            diag: None,
            control: None,
            host: None,
            doip: false,
            reconnect_required: false,
            certificate_source: None,
            machine_key: None,
            identity: None,
        }
    }

    /// Issues the certificates for the authentication of DoIP connections over TLS.  It is asked if
    /// the setting `selectCertificate` is empty.
    pub fn set_certificate_source(&mut self, source: Option<CertificateSource>) {
        self.certificate_source = source;
    }

    pub fn new_rplus() -> Self {
        EnetInterface {
            rplus: Some(RPLUS_SECTION.into()),
            ..Self::new()
        }
    }

    /// Writes a message after those of the receiver thread.
    fn log(&self, ctx: &mut Ctx, f: impl FnOnce() -> String) {
        self.log_receiver(ctx);
        ctx.log(LogLevel::Ifh, f);
    }

    fn log_receiver(&self, ctx: &mut Ctx) {
        let pending = std::mem::take(&mut self.rx.lock().log);
        for (data, info) in pending {
            match data {
                Some(d) => ctx.log_data(LogLevel::Ifh, &d, info),
                None => ctx.log(LogLevel::Ifh, || info.into()),
            }
        }
    }

    fn log_tel(&self, ctx: &mut Ctx, data: &[u8], info: &str) {
        self.log_receiver(ctx);
        ctx.log_data(LogLevel::Ifh, data, info);
    }

    /// Is the diagnostic stream open?  Takes over a disconnect made by the receiver thread.
    fn online(&mut self, ctx: &mut Ctx) -> bool {
        if self.diag.is_some() && self.rx.lock().lost {
            self.log_receiver(ctx);
            self.diag = None;
            self.control = None;
            self.reconnect_required = true;
        }
        self.diag.is_some()
    }

    fn is_ipv4(s: &str) -> bool {
        s.split('.').count() == 4
    }

    /// `DetectedVehicles`
    fn detect(&self, ctx: &mut Ctx, host: &str, modes: &[Mode]) -> Vec<Conn> {
        self.log(ctx, || format!("DetectedVehicles: RemoteHostConfig={host}"));
        let auto = starts_with_ignore_case(host, "auto");
        let filter: Option<Ipv4Addr> = host.split(':').next().and_then(parse_ip);
        if !auto {
            let Some(ip) = filter else { return Vec::new() };
            self.log(ctx, || format!("DetectedVehicles: RemoteHostIP={ip}"));
        }
        let (hsfz, doip) = (modes.contains(&Mode::Hsfz), modes.contains(&Mode::DoIp));
        let name = |b| if b { "True" } else { "False" };
        self.log(ctx, || {
            format!("DetectedVehicles: HSFZ={}, DoIp={}", name(hsfz), name(doip))
        });
        if !hsfz && !doip {
            self.log(ctx, || "DetectedVehicles: No protocol specified".into());
            return Vec::new();
        }
        let mut adapters = if auto {
            host.chars().skip(4).collect()
        } else {
            String::new()
        };
        if auto
            && !adapters.starts_with(':')
            && parse_ip(&self.set.ident_host) == Some(Ipv4Addr::BROADCAST)
        {
            adapters = ":all".into();
        }
        let differs = |v: i32, std: i32| (v != std).then_some(v);
        let d = Detect {
            hsfz,
            doip,
            filter: if auto { None } else { filter },
            ident_host: &self.set.ident_host,
            adapters,
            ident_port: CONTROL_PORT as u16,
            doip_port: self.set.doip_port,
            gateway: self.set.gateway,
            diag_filter: differs(self.set.diag_port, DIAG_PORT),
            doip_filter: differs(self.set.doip_port, DOIP_PORT),
            ssl_filter: differs(self.set.ssl_port, SSL_PORT),
            icom_owner: self.set.icom_allocate.then_some(icom::OWNER),
        };
        for (name, value) in [
            ("IP filter", d.filter.map(|v| v.to_string())),
            ("diag port filter", d.diag_filter.map(|v| v.to_string())),
            ("DoIp port filter", d.doip_filter.map(|v| v.to_string())),
            ("DoIp SSL port filter", d.ssl_filter.map(|v| v.to_string())),
            ("ICOM owner filter", d.icom_owner.map(|o| format!("'{o}'"))),
        ] {
            if let Some(v) = value {
                self.log(ctx, || format!("DetectedVehicles: UDP {name}: {v}"));
            }
        }
        d.run(&self.rx.cancel, |s| ctx.log(LogLevel::Ifh, || s))
            .unwrap_or_default()
    }

    /// Splits `ip[:protocol[:port[:port]]]`; the protocol is optional
    fn parse_host(&mut self, ctx: &mut Ctx, modes: &mut Vec<Mode>) -> Option<Conn> {
        let host = self.set.remote_host.clone();
        let parts: Vec<&str> = host.split(':').collect();
        let named = |s: &str| parts.get(1).is_some_and(|p| eq_ignore_case(p, s));
        let (kind, mode, mut at) = if named("DoIP") {
            (ConnType::DirectDoIp, Mode::DoIp, 2)
        } else {
            (ConnType::DirectHsfz, Mode::Hsfz, 1 + named("HSFZ") as usize)
        };
        if at == 2 {
            *modes = vec![mode];
        }
        let mut port = || {
            let v = parts
                .get(at)
                .map(|p| string_to_value(p))
                .filter(|v| v.1)
                .map(|v| v.0 as i32);
            at += 1;
            v
        };
        let (a, b) = (port(), port());
        let Some(ip) = parse_ip(parts[0]) else {
            self.log(ctx, || {
                "InterfaceConnect exception: An invalid IP address was specified.".into()
            });
            self.disconnect_net(ctx, false);
            return None;
        };
        let mut c = Conn::new(kind, ip);
        if mode == Mode::DoIp {
            (c.doip, c.ssl) = (a.unwrap_or(-1), b.unwrap_or(-1));
        } else {
            (c.diag, c.control) = (a.unwrap_or(-1), b.unwrap_or(-1));
            if a.is_some() || b.is_some() {
                c.kind = ConnType::Icom;
            }
        }
        Some(c)
    }

    fn open_tcp(&self, ip: Ipv4Addr, port: i32) -> std::io::Result<TcpStream> {
        let port = u16::try_from(port).map_err(|_| {
            std::io::Error::other("Specified argument was out of the range of valid values.")
        })?;
        let timeout = Duration::from_millis(self.set.connect_timeout.max(1) as u64);
        let s = TcpStream::connect_timeout(&SocketAddr::from((ip, port)), timeout)?;
        s.set_nodelay(true)?;
        Ok(s)
    }

    fn is_ssl(&self) -> bool {
        eq_ignore_case(&self.set.network_protocol, "SSL")
    }

    /// `InterfaceConnect(reconnect)`
    fn connect_net(&mut self, ctx: &mut Ctx, reconnect: bool) -> Result<bool> {
        let r = self.try_connect(ctx, reconnect);
        if let Err(e) = &r {
            self.log(ctx, || format!("InterfaceConnect exception: {e}"));
            self.disconnect_net(ctx, reconnect);
        }
        r
    }

    fn try_connect(&mut self, ctx: &mut Ctx, reconnect: bool) -> Result<bool> {
        if self.online(ctx) {
            return Ok(true);
        }
        let (host, rplus) = (self.set.remote_host.clone(), self.rplus.clone());
        let flag = if reconnect { "True" } else { "False" };
        self.log(ctx, || {
            format!(
                "Connect to: '{host}', Reconnect: {flag}, RPLUS: '{}'",
                rplus.as_deref().unwrap_or("")
            )
        });
        self.rx.cancel.store(false, Ordering::Relaxed);
        let mut modes = Vec::new();
        if reconnect {
            self.log(ctx, || "Reconnect: Use Last RPLUS Mode=False".into());
            modes.push(if self.doip { Mode::DoIp } else { Mode::Hsfz });
        } else {
            self.host = None;
            for p in self
                .set
                .vehicle_protocol
                .split(',')
                .map(|p| p.trim_matches(is_white))
            {
                if eq_ignore_case(p, "HSFZ") {
                    modes.push(Mode::Hsfz);
                }
                if eq_ignore_case(p, "DoIP") {
                    modes.push(Mode::DoIp);
                }
            }
        }
        if rplus.is_some() {
            self.log(ctx, || "*** RPLUS is not supported".into());
            return Ok(false);
        }
        if self.host.is_none() {
            self.host = if starts_with_ignore_case(&host, "auto") {
                let found = self.detect(ctx, &host, &modes).into_iter().next();
                if let Some(c) = &found {
                    self.log(ctx, || format!("Received: Connection={c}"));
                    if c.is_rplus() {
                        self.log(ctx, || "*** RPLUS is not supported".into());
                        return Ok(false);
                    }
                    if c.is_doip() {
                        modes = vec![Mode::DoIp];
                    } else if c.kind == ConnType::DirectHsfz || c.diag >= 0 || c.control >= 0 {
                        modes = vec![Mode::Hsfz];
                    }
                }
                found
            } else {
                self.parse_host(ctx, &mut modes)
            };
        }
        let Some(host) = self.host.clone() else {
            return Ok(false);
        };
        if modes.is_empty() {
            let p = self.set.vehicle_protocol.clone();
            self.log(ctx, || {
                format!("No valid vehicle protocol specified: '{p}'")
            });
            return Ok(false);
        }
        for mode in modes {
            self.doip = mode == Mode::DoIp;
            let mut target = host.clone();
            let mut secure = None;
            if self.doip {
                let ip = host.ip.to_string();
                let Some(found) = self.detect(ctx, &ip, &[Mode::DoIp]).into_iter().next() else {
                    self.log(ctx, || format!("No DoIp UDP response for host: '{ip}'"));
                    continue;
                };
                target = found;
                self.host = Some(target.clone());
                if self.is_ssl() {
                    match self.load_certificates(ctx, &target.vin)? {
                        Trust::Roots(roots) => secure = Some(roots),
                        Trust::Nothing => continue,
                        Trust::NoIdentity => break,
                    }
                }
            }
            self.host = Some(target.clone());
            let (own, std) = match (self.doip, &secure) {
                (true, Some(_)) => (target.ssl, self.set.ssl_port),
                (true, None) => (target.doip, self.set.doip_port),
                _ => (target.diag, self.set.diag_port),
            };
            let port = if own >= 0 { own } else { std };
            if !reconnect {
                self.reserve_icom(ctx, &target, true);
            }
            match self.open(ctx, target.ip, port, secure.as_deref(), reconnect) {
                Ok(true) => break,
                Ok(false) => {}
                Err(e) => {
                    self.log(ctx, || format!("InterfaceConnect exception: {e}"));
                    self.disconnect_net(ctx, reconnect);
                    return Err(e);
                }
            }
        }
        Ok(self.is_connected())
    }

    /// Opens the diagnostic connection; `false` if the next protocol should be tried.
    fn open(
        &mut self,
        ctx: &mut Ctx,
        ip: Ipv4Addr,
        port: i32,
        secure: Option<&[pki::Cert]>,
        reconnect: bool,
    ) -> Result<bool> {
        self.log(ctx, || format!("Connecting to: {ip}:{port}"));
        let tester = if self.doip {
            self.set.doip_tester
        } else {
            self.set.tester
        };
        // a new state, so that the receiver of the previous connection cannot disturb
        self.rx = Arc::default();
        let wire = match self.open_tcp(ip, port) {
            Ok(s) => match secure {
                Some(roots) => self.start_tls(ctx, s, ip, roots)?,
                None => Ok(Wire::Tcp(s)),
            },
            Err(e) => Err(e.to_string()),
        };
        let opened = wire.and_then(|w| {
            Diag::start(w, self.rx.clone(), self.doip, tester as u32).map_err(|e| e.to_string())
        });
        match opened {
            Ok(d) => self.diag = Some(d),
            Err(e) => {
                self.log(ctx, || format!("InterfaceConnect exception: {e}"));
                self.disconnect_net(ctx, reconnect);
                return Ok(false);
            }
        }
        self.log(ctx, || format!("Connected to: {ip}:{port}"));
        self.reconnect_required = false;
        if self.doip {
            if !self.activate_routing(ctx) {
                self.disconnect_net(ctx, reconnect);
                return Ok(false);
            }
            let s29 = eq_ignore_case(&self.set.authentication, "S29");
            self.log(ctx, || {
                format!("Authenticate S29: {}", if s29 { "True" } else { "False" })
            });
            if s29 && !reconnect && !self.authenticate(ctx)? {
                let code = SEC(36);
                self.log(ctx, || format!("*** DoIp authentication failed: {code}"));
                ctx.set_error(code)?;
                // like in the original, the connection stays open if the error is masked
                return Ok(true);
            }
        }
        Ok(self.is_connected())
    }

    // ---- secured connections -------------------------------------------------------------------

    /// Loads the trusted certificates, the key of this computer, and the certificates for the
    /// authentication.
    fn load_certificates(&mut self, ctx: &mut Ctx, vin: &str) -> Result<Trust> {
        self.log_receiver(ctx);
        let mut messages = Vec::new();
        let log = &mut |t| messages.push(t);
        let paths = self.set.paths.clone();
        self.machine_key = None;
        self.identity = None;
        let trust = 'load: {
            let Some(roots) = s29::trusted_certs(&paths.trusted, log) else {
                log(format!(
                    "No trusted certificates found in path: '{}'",
                    paths.trusted
                ));
                break 'load Trust::Nothing;
            };
            let Some(key) = s29::machine_key(&paths.certificates, log) else {
                log(format!(
                    "No S29 certificates found in path: '{}'",
                    paths.certificates
                ));
                break 'load Trust::Nothing;
            };
            self.machine_key = key;
            if !paths.select.is_empty() {
                match s29::load_chain(&paths.certificates, &paths.select, &roots, log) {
                    Some(chain) => {
                        self.identity = self.machine_key.clone().map(|key| Identity { chain, key });
                    }
                    None => {
                        log(format!(
                            "Selected S29 certificate load failed: '{}'",
                            paths.select
                        ));
                        break 'load Trust::NoIdentity;
                    }
                }
                break 'load Trust::Roots(roots);
            }
            if let (Some(source), Some(key)) = (&self.certificate_source, &self.machine_key) {
                self.identity = s29::ask_source(source, &paths, vin, &roots, key, log);
            }
            if self.identity.is_none() {
                if !paths.json_request.is_empty()
                    && !s29::write_request(&paths.json_request, vin, self.machine_key.as_ref(), log)
                {
                    log("External S29 certificate request generation failed".into());
                }
                if !paths.json_response.is_empty()
                    && s29::store_responses(&paths.json_response, &paths.certificates, vin, log)
                {
                    log(format!(
                        "External S29 response certificate stored in: '{}'",
                        paths.json_response
                    ));
                }
            }
            Trust::Roots(roots)
        };
        for t in messages {
            ctx.log(LogLevel::Ifh, || t);
        }
        if matches!(trust, Trust::NoIdentity) {
            ctx.set_error(SEC(36))?;
        }
        Ok(trust)
    }

    /// `CreateBcSslStream`, `CreateSslStream`; the inner error is one that is only logged
    fn start_tls(
        &mut self,
        ctx: &mut Ctx,
        socket: TcpStream,
        ip: Ipv4Addr,
        roots: &[pki::Cert],
    ) -> Result<std::result::Result<Wire, String>> {
        let bouncy_castle = self.set.bouncy_castle;
        let cancel = &self.rx.cancel;
        let r = TlsStream::connect(socket, ip.into(), roots, cancel, bouncy_castle, |t| {
            ctx.log(LogLevel::Ifh, || t)
        });
        let e = match r {
            Ok(s) => return Ok(Ok(Wire::Tls(s))),
            Err(e) => e,
        };
        if bouncy_castle {
            let (kind, code) = match e {
                TlsError::Io(_) => ("", IFH(3)),
                _ => ("TLS ", SEC(2)),
            };
            self.log(ctx, || {
                format!("*** CreateBcSslStream {kind}exception: {e}")
            });
            ctx.set_error(code)?;
        } else if matches!(&e, TlsError::Io(e) if e.kind() == std::io::ErrorKind::TimedOut) {
            self.log(ctx, || "*** CreateSslStream auth timeout".into());
        }
        Ok(Err(e.to_string()))
    }

    /// `DoIpAuthenticate`
    fn authenticate(&mut self, ctx: &mut Ctx) -> Result<bool> {
        let timing = std::mem::replace(
            &mut self.timing,
            Timing {
                std: 0,
                nr78: 0,
                retry_nr78: 0,
            },
        );
        let r = self.authenticate_steps(ctx);
        self.timing = timing;
        r
    }

    fn authenticate_steps(&mut self, ctx: &mut Ctx) -> Result<bool> {
        let request = [0x82, GATEWAY, 0xF1, 0x29, 0x08];
        let Some(config) = self.auth_step(ctx, &request, 3, ["conf request", "conf response"])?
        else {
            return Ok(false);
        };
        let kind = config.data()[2];
        self.log(ctx, || format!("DoIp auth configuration: {kind:02X}"));
        let Some((chain, key)) = self
            .identity
            .as_ref()
            .map(|i| (i.chain.clone(), i.key.clone()))
        else {
            self.log(ctx, || {
                "*** No S29 certificate selected for DoIp authentication".into()
            });
            return Ok(false);
        };
        let request = s29::certificate_request(GATEWAY, &chain).map_err(Error::msg)?;
        let Some(answer) =
            self.auth_step(ctx, &request, 3 + 2 + 16, ["cert request", "cert response"])?
        else {
            return Ok(false);
        };
        let kind = answer.data()[2];
        if kind != 0x11 {
            self.log(ctx, || {
                format!("*** DoIp auth cert response type invalid: {kind:02X}")
            });
            return Ok(false);
        }
        let problem = match s29::first_parameter(&answer.data()[3..]) {
            None => "*** DoIp auth challenge parameter invalid",
            Some(c) if c.len() < 16 => "*** DoIp auth challenge too short",
            Some(_) => "",
        };
        if !problem.is_empty() {
            self.log_tel(ctx, &answer.0, problem);
            return Ok(false);
        }
        let challenge = s29::first_parameter(&answer.data()[3..]).unwrap_or_default();
        let request = match s29::proof_request(GATEWAY, &key, challenge) {
            Ok(r) => r,
            Err(_) => {
                self.log(ctx, || {
                    "*** DoIp auth proof of ownership calculation failed".into()
                });
                return Ok(false);
            }
        };
        // the original has the same text here as for the certificates
        let Some(answer) = self.auth_step(ctx, &request, 3, ["proof request", "cert response"])?
        else {
            return Ok(false);
        };
        let kind = answer.data()[2];
        if kind != 0x12 {
            self.log(ctx, || {
                format!("*** DoIp auth proof response type invalid: {kind:02X}")
            });
        }
        Ok(kind == 0x12)
    }

    /// Sends a request of service 29 and checks the length and the service of the answer.
    fn auth_step(
        &mut self,
        ctx: &mut Ctx,
        request: &[u8],
        min_len: usize,
        [sent, received]: [&str; 2],
    ) -> Result<Option<Answer>> {
        let Ok(answer) = self.transmit_once(ctx, request)? else {
            self.log(ctx, || format!("*** Sending DoIp auth {sent} failed"));
            return Ok(None);
        };
        let answer = Answer(answer);
        let data = answer.data();
        if data.len() < min_len || data[0] != 0x29 | 0x40 {
            self.log_tel(ctx, &answer.0, &format!("*** DoIp auth {received} invalid"));
            return Ok(None);
        }
        Ok(Some(answer))
    }

    // ---- ICOM ----------------------------------------------------------------------------------

    /// Reserves or releases the ICOM, if this is one.  The connection does not depend on the result.
    fn reserve_icom(&self, ctx: &mut Ctx, host: &Conn, allocate: bool) {
        let wanted = self.set.icom_allocate && (allocate || !self.set.icom_keep);
        if !wanted || host.kind != ConnType::Icom {
            return;
        }
        let name = if allocate { "Allocate" } else { "Deallocate" };
        self.log(ctx, || format!("{name} ICOM at: {}", host.ip));
        // the cancellation of a job must not prevent the release
        let outcome = icom::request(host.ip, allocate, ICOM_TIMEOUT, || {
            allocate && self.rx.cancel.load(Ordering::Relaxed)
        });
        self.log(ctx, || {
            let result = match outcome {
                icom::Outcome::Done(c) if c == 0 || !allocate => format!("ok: Code={c}"),
                icom::Outcome::Done(c) => format!("rejected: Code={c}"),
                icom::Outcome::Failed => "rejected: Code=-1".into(),
                icom::Outcome::Timeout => "timeout".into(),
                icom::Outcome::Cancelled => "cancelled".into(),
            };
            format!("{name} ICOM {result}")
        });
        self.log(ctx, || format!("{name} ICOM finished"));
    }

    fn is_connected(&self) -> bool {
        self.diag.is_some() || self.reconnect_required
    }

    /// `InterfaceDisconnect(reconnect)`
    fn disconnect_net(&mut self, ctx: &mut Ctx, reconnect: bool) {
        self.log(ctx, || "Disconnect".into());
        let messages = self.diag.take().map_or(&[][..], Diag::close);
        for m in messages {
            self.log(ctx, || m.to_string());
        }
        self.control = None;
        if !reconnect {
            self.machine_key = None;
            self.identity = None;
            if let Some(host) = self.host.take() {
                self.reserve_icom(ctx, &host, false);
            }
        }
        self.reconnect_required = false;
    }

    /// Reconnects after an error; `false` if the vehicle cannot be reached any more
    fn reconnect(&mut self, ctx: &mut Ctx) -> Result<bool> {
        self.disconnect_net(ctx, true);
        if self.connect_net(ctx, true)? {
            return Ok(true);
        }
        self.log(ctx, || "*** Reconnect failed".into());
        self.reconnect_required = true;
        Ok(false)
    }

    // ---- DoIP routing --------------------------------------------------------------------------

    fn ack_wait(&self) -> Duration {
        let extra = if self.doip {
            self.set.ack_timeout
        } else {
            ENET_ACK_TIMEOUT
        };
        Duration::from_millis(self.set.connect_timeout.wrapping_add(extra).max(0) as u64)
    }

    /// `DoIpRoutingActivation`
    fn activate_routing(&mut self, ctx: &mut Ctx) -> bool {
        for _ in 0..2 {
            self.rx.lock().routing = Routing::Requested;
            let [hi, lo] = (self.set.doip_tester as u16).to_be_bytes();
            let request = [
                DOIP_VERSION,
                !DOIP_VERSION,
                0,
                5,
                0,
                0,
                0,
                11,
                hi,
                lo,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
                0,
            ];
            if !self
                .diag
                .as_mut()
                .is_some_and(|d| d.write(&request).is_ok())
            {
                self.log(ctx, || "Sending DoIp routing request failed".into());
                return false;
            }
            if self.wait_routing(ctx) {
                return true;
            }
            self.log(ctx, || "Receiving DoIp routing response failed".into());
        }
        false
    }

    /// `WaitForDoIpRoutingResponse`
    fn wait_routing(&mut self, ctx: &mut Ctx) -> bool {
        let timeout = self.ack_wait();
        let start = Instant::now();
        loop {
            if !self.online(ctx) || self.rx.cancel.load(Ordering::Relaxed) {
                return false;
            }
            let state = self.rx.lock().routing;
            match state {
                Routing::Requested => {}
                Routing::Rejected => {
                    self.log(ctx, || "DoIp routing response: Rejected".into());
                    return false;
                }
                Routing::Accepted => {
                    self.log(ctx, || "DoIp routing response: Accepted".into());
                    return true;
                }
                Routing::None => {
                    self.log(ctx, || "DoIp routing state invalid".into());
                    return false;
                }
            }
            if !self.rx.wait(timeout) {
                self.log(ctx, || "*** DoIp routing event response timeout".into());
                return false;
            }
            if start.elapsed() > timeout {
                self.log(ctx, || "*** DoIp routing response timeout".into());
                return false;
            }
        }
    }

    // ---- telegrams -----------------------------------------------------------------------------

    fn receive(&mut self, ctx: &mut Ctx, timeout: Duration) -> Option<Vec<u8>> {
        if !self.online(ctx) {
            return None;
        }
        self.rx.receive(timeout)
    }

    /// `ReceiveEnetAck`, `ReceiveDoIpAck`; an empty telegram stands for a gateway error
    fn receive_ack(&mut self, ctx: &mut Ctx) -> Option<Vec<u8>> {
        let timeout = self.ack_wait();
        let start = Instant::now();
        loop {
            let tel = self.receive(ctx, timeout)?;
            if self.doip {
                if tel.len() >= 8 && tel[2] == 0x80 && matches!(tel[3], 2 | 3) {
                    return Some(tel);
                }
                self.log_tel(ctx, &tel, "*** Ack expected");
            } else {
                if tel.len() >= 6 {
                    if matches!(tel[5], 0x02 | 0xFF) {
                        return Some(tel);
                    }
                    if tel[5] & 0xF0 == 0x40 {
                        self.log_tel(ctx, &tel, "*** Gateway error");
                        return Some(Vec::new());
                    }
                }
                self.log_tel(ctx, &tel, "*** Ack or nack expected");
            }
            if start.elapsed() > timeout {
                self.log(ctx, || "*** Ack timeout".into());
                return None;
            }
        }
    }

    /// Address and data of a BMW-FAST telegram; `None` if it is too short
    fn split_request(send: &[u8]) -> Option<(u8, u8, &[u8])> {
        let (target, source) = (*send.get(1)?, *send.get(2)?);
        let (at, len) = match (send[0] & 0x3F) as usize {
            0 => match *send.get(3)? as usize {
                0 => (6, (*send.get(4)? as usize) << 8 | *send.get(5)? as usize),
                n => (4, n),
            },
            n => (3, n),
        };
        Some((target, source, send.get(at..at + len)?))
    }

    fn write(&mut self, data: &[u8]) -> std::io::Result<()> {
        self.diag
            .as_mut()
            .ok_or_else(|| std::io::Error::other("No network stream"))?
            .write(data)
    }

    fn begin_send(&mut self) {
        let mut s = self.rx.lock();
        s.event = false;
        s.queue.clear();
    }

    /// Runs one of the send functions, which return `Err` for exceptions of the original.
    fn send_retry(
        &mut self,
        ctx: &mut Ctx,
        send: &[u8],
        name: &str,
        f: fn(&mut Self, &mut Ctx, &[u8]) -> std::io::Result<ErrorCode>,
    ) -> Result<ErrorCode> {
        for _ in 0..3 {
            if !self.online(ctx) {
                return Ok(IFH(3));
            }
            match f(self, ctx, send) {
                Ok(r) => return Ok(r),
                Err(e) => {
                    self.log(ctx, || format!("{name} exception: {e}"));
                    if !self.reconnect(ctx)? {
                        return Ok(IFH(3));
                    }
                    self.log(ctx, || "Reconnected: retrying".into());
                }
            }
        }
        Ok(IFH(3))
    }

    /// `SendEnetData`
    fn send_hsfz(&mut self, ctx: &mut Ctx, send: &[u8]) -> std::io::Result<ErrorCode> {
        self.begin_send();
        let (target, source, data) =
            Self::split_request(send).ok_or_else(|| std::io::Error::other("Invalid telegram"))?;
        let source = if source == 0xF1 {
            self.set.tester as u8
        } else {
            source
        };
        let mut tel = (data.len() as u32 + 2).to_be_bytes().to_vec();
        tel.extend([0x00, 0x01, source, target]);
        tel.extend(data);
        self.write(&tel)?;
        let mut ack = self.receive_ack(ctx);
        if ack.is_none() {
            self.log(ctx, || "*** No ack received".into());
            if !self.reconnect(ctx).map_err(std::io::Error::other)? {
                return Ok(IFH(3));
            }
            self.log(ctx, || "Reconnected: resending".into());
            ack = self.resend(ctx, &tel)?;
        }
        if ack.as_ref().is_some_and(|a| a.is_empty()) {
            self.log_tel(ctx, &[], "*** Gateway error received");
            return Ok(IFH(9));
        }
        if ack.as_ref().is_some_and(|a| a.len() == 6 && a[5] == 0xFF) {
            self.log(ctx, || "Nack received: resending".into());
            ack = self.resend(ctx, &tel)?;
        }
        let Some(mut ack) = ack else {
            return Ok(IFH(3));
        };
        if ack.len() < 6 || ack.len() > tel.len() || ack.len() > 13 || ack[5] != 0x02 {
            self.log_tel(ctx, &ack, "*** Ack frame invalid");
            return Ok(IFH(3));
        }
        (ack[4], ack[5]) = (tel[4], tel[5]);
        if ack[4..] != tel[4..ack.len()] {
            self.log_tel(ctx, &ack, "*** Ack data not matching");
            return Ok(IFH(3));
        }
        Ok(ErrorCode::NONE)
    }

    fn resend(&mut self, ctx: &mut Ctx, tel: &[u8]) -> std::io::Result<Option<Vec<u8>>> {
        self.write(tel)?;
        let ack = self.receive_ack(ctx);
        if ack.is_none() {
            self.log(ctx, || "*** No resend ack received".into());
        }
        Ok(ack)
    }

    /// `SendDoIpData`
    fn send_doip(&mut self, ctx: &mut Ctx, send: &[u8]) -> std::io::Result<ErrorCode> {
        self.begin_send();
        let none = self.rx.lock().routing == Routing::None;
        if none {
            self.log(ctx, || "Routing activation required".into());
            if !self.activate_routing(ctx) && !self.reconnect(ctx).map_err(std::io::Error::other)? {
                return Ok(IFH(3));
            }
        }
        let (target, source, data) =
            Self::split_request(send).ok_or_else(|| std::io::Error::other("Invalid telegram"))?;
        let source = if source == 0xF1 {
            self.set.doip_tester as u16
        } else {
            source as u16
        };
        let mut tel = vec![DOIP_VERSION, !DOIP_VERSION, 0x80, 0x01];
        tel.extend((data.len() as u32 + 4).to_be_bytes());
        tel.extend(source.to_be_bytes());
        tel.extend([0, target]);
        tel.extend(data);
        self.write(&tel)?;
        let mut ack = self.receive_ack(ctx);
        if ack.is_none() {
            self.log(ctx, || "*** No ack received".into());
            if !self.activate_routing(ctx) && !self.reconnect(ctx).map_err(std::io::Error::other)? {
                return Ok(IFH(3));
            }
            self.log(ctx, || "Reconnected: resending".into());
            ack = self.resend(ctx, &tel)?;
        }
        if let Some(a) = ack.as_ref().filter(|a| a[3] == 0x03) {
            if a.len() < 13 || a[12] != 0 {
                self.log(ctx, || "Nack received: aborting".into());
                self.disconnect_net(ctx, true);
                self.reconnect_required = true;
                return Ok(IFH(3));
            }
            self.log(ctx, || "Nack received: resending".into());
            if !self.activate_routing(ctx) && !self.reconnect(ctx).map_err(std::io::Error::other)? {
                return Ok(IFH(3));
            }
            ack = self.resend(ctx, &tel)?;
        }
        let Some(ack) = ack else { return Ok(IFH(3)) };
        let problem = if ack[3] != 0x02 {
            "*** No Ack received"
        } else if ack.len() < 13 || ack.len() - 1 > tel.len() || ack.len() - 13 > 5 || ack[12] != 0
        {
            "*** Ack frame invalid"
        } else if ack[8..10] != tel[10..12] || ack[10..12] != tel[8..10] {
            "*** Ack address not matching"
        } else if ack[13..] != tel[12..ack.len() - 1] {
            "*** Ack data not matching"
        } else {
            return Ok(ErrorCode::NONE);
        };
        self.log_tel(ctx, &ack, problem);
        Ok(IFH(3))
    }

    /// `ReceiveEnetData`, `ReceiveDoIpData`: the answer as BMW-FAST telegram with checksum
    fn receive_data(&mut self, ctx: &mut Ctx, timeout: Duration) -> Option<Vec<u8>> {
        let tel = self.receive(ctx, timeout)?;
        let (header, source, len) = if self.doip {
            if tel.len() < 8 {
                return None;
            }
            let kind = u16::from_be_bytes([tel[2], tel[3]]);
            if kind != 0x8001 {
                self.log(ctx, || format!("*** Invalid data payload type: {kind:04X}"));
                return None;
            }
            (
                12,
                9,
                i32::from_be_bytes([tel[4], tel[5], tel[6], tel[7]]) - 4,
            )
        } else {
            if tel.len() < 4 {
                return None;
            }
            if tel[5] != 0x01 {
                self.log(ctx, || {
                    format!("*** Invalid data telegram type: {:02X}", tel[5])
                });
                return None;
            }
            (
                8,
                6,
                i32::from_be_bytes([tel[0], tel[1], tel[2], tel[3]]) - 2,
            )
        };
        if len < 1 || len as usize + header > tel.len() || len > 0xFFFF {
            self.log(ctx, || format!("*** Invalid data length: {len}"));
            return None;
        }
        let n = len as usize;
        let mut out = vec![0x80, 0xF1, tel[source]];
        match n {
            0x100.. => out.extend([0, (n >> 8) as u8, n as u8]),
            0x40.. => out.push(n as u8),
            _ => out[0] |= n as u8,
        }
        out.extend(&tel[header..header + n]);
        out.push(checksum_sum(&out));
        Some(out)
    }

    /// `TransKwp2000`
    fn transmit_once(
        &mut self,
        ctx: &mut Ctx,
        send: &[u8],
    ) -> Result<std::result::Result<Vec<u8>, ErrorCode>> {
        if !send.is_empty() {
            self.nr78.clear();
            let tel = &send[..bmw_fast_len(send)?];
            self.log_tel(ctx, tel, "Send");
            let code = if self.doip {
                self.send_retry(ctx, send, "SendDoIpData", Self::send_doip)?
            } else {
                self.send_retry(ctx, send, "SendEnetData", Self::send_hsfz)?
            };
            if code != ErrorCode::NONE {
                let text = if code == IFH(9) {
                    "*** Gateway error"
                } else {
                    "*** Sending failed"
                };
                self.log(ctx, || text.into());
                return Ok(Err(code));
            }
        }
        loop {
            let icom = self.host.as_ref().is_some_and(|h| h.kind == ConnType::Icom);
            let timeout = if self.nr78.is_empty() {
                self.timing.std
            } else {
                self.timing.nr78
            }
            .wrapping_add(if icom {
                self.set.add_timeout_icom
            } else {
                self.set.add_timeout
            });
            let Some(tel) = self.receive_data(ctx, Duration::from_millis(timeout.max(0) as u64))
            else {
                self.log(ctx, || "*** No data received".into());
                if self.doip {
                    // request new routing activation
                    self.rx.lock().routing = Routing::None;
                }
                return Ok(Err(IFH(9)));
            };
            self.log_tel(ctx, &tel, "Resp");
            let at = match (tel[0] & 0x3F, tel[3]) {
                (0, 0) => 6,
                (0, _) => 4,
                _ => 3,
            };
            let data = &tel[at..tel.len() - 1];
            let pending = data.len() == 3 && data[0] == 0x7F && data[2] == 0x78;
            self.update_nr78(ctx, tel[2], pending);
            // a final answer ends the reception, even if other control units are still pending
            if !pending || self.nr78.is_empty() {
                return Ok(Ok(tel));
            }
        }
    }

    /// `Nr78DictAdd`, `Nr78DictRemove`
    fn update_nr78(&mut self, ctx: &mut Ctx, addr: u8, pending: bool) {
        let known = self
            .nr78
            .iter()
            .position(|n| n.0 == addr)
            .map(|i| self.nr78.swap_remove(i).1);
        let text = match (pending, known) {
            (true, Some(n)) if n < self.timing.retry_nr78 => {
                self.nr78.push((addr, n + 1));
                format!("NR78({addr:02X}) count={}", n + 1)
            }
            (true, Some(_)) => format!("*** NR78({addr:02X}) exceeded"),
            (true, None) => {
                self.nr78.push((addr, 0));
                format!("NR78({addr:02X}) added")
            }
            (false, Some(_)) => format!("NR78({addr:02X}) removed"),
            (false, None) => return,
        };
        self.log(ctx, || text);
    }

    /// `ObdTrans`
    fn transmit(
        &mut self,
        ctx: &mut Ctx,
        send: &[u8],
    ) -> Result<std::result::Result<Vec<u8>, ErrorCode>> {
        if !self.online(ctx) {
            return Ok(Err(IFH(19)));
        }
        if !self.bmw_fast {
            return Ok(Err(IFH(3)));
        }
        let retry = ctx
            .config("RetryComm")
            .is_none_or(|v| string_to_value(v).0 != 0);
        let mut left = if retry { self.repeats } else { 0 };
        loop {
            let r = self.transmit_once(ctx, send)?;
            if r.is_ok() || r == Err(IFH(3)) || send.is_empty() || left == 0 {
                return Ok(r);
            }
            left -= 1;
        }
    }

    /// `ReadIgnitionControlState`.  The original closes the control connection two seconds after its
    /// last use, here it is replaced when it is used again later than that.
    fn read_ignition(&mut self, ctx: &mut Ctx) -> Option<bool> {
        if self
            .control
            .as_ref()
            .is_some_and(|c| c.1.elapsed() > Duration::from_secs(2))
        {
            self.control = None;
        }
        if self.control.is_none() {
            let host = self.host.clone()?;
            let port = if host.control >= 0 {
                host.control
            } else {
                self.set.control_port
            };
            self.log(ctx, || format!("TcpControlConnect: '{}':{port}", host.ip));
            match self.open_tcp(host.ip, port) {
                Ok(s) => self.control = Some((s, Instant::now())),
                Err(e) => {
                    self.log(ctx, || format!("TcpControlConnect exception: {e}"));
                    return None;
                }
            }
        }
        let (stream, used) = self.control.as_mut()?;
        let mut answer = [0; 7];
        let r = stream
            .set_read_timeout(Some(Duration::from_millis(1000)))
            .and_then(|()| stream.write_all(&[0, 0, 0, 0, 0, 0x10]))
            .and_then(|()| stream.read_exact(&mut answer));
        *used = Instant::now();
        (r.is_ok() && answer[5] == 0x10).then_some(answer[6] & 0x0C == 0x04)
    }

    /// Values of EDIABAS.INI, used if the configuration does not contain an address
    fn read_ini(&mut self, ctx: &mut Ctx) {
        let Some(path) = ctx.ini_file.clone() else {
            return;
        };
        ctx.log(LogLevel::Ifh, || {
            format!("Using ENET ini file at: '{path}'")
        });
        let Ok(ini) = IniFile::load(&path) else {
            return;
        };
        let get = |s: &str, k: &str| ini.get(s, k).filter(|v| !v.is_empty()).map(String::from);
        let Some(host) = get("XEthernet", "RemoteHost").filter(|h| Self::is_ipv4(h)) else {
            return;
        };
        ctx.log(LogLevel::Ifh, || {
            format!("Using remote host from ini file: '{host}'")
        });
        self.set.remote_host = host;
        for (section, key, name, target) in [
            (
                "XEthernet",
                "DiagnosticPort",
                "diagnostic port",
                &mut self.set.diag_port,
            ),
            (
                "XEthernet",
                "ControlPort",
                "control port",
                &mut self.set.control_port,
            ),
            (
                "XEthernet",
                "PortDoIP",
                "DoIp port",
                &mut self.set.doip_port,
            ),
            ("SSL", "SSLPORT", "DoIpSslPort port", &mut self.set.ssl_port),
        ] {
            if let Some(v) = get(section, key) {
                *target = string_to_value(&v).0 as i32;
                let v = *target;
                ctx.log(LogLevel::Ifh, || format!("Using {name} from ini file: {v}"));
            }
        }
        if let Some(v) = get("SSL", "SecurityPath") {
            ctx.log(LogLevel::Ifh, || {
                format!("Using DoIpSslSecurityPath from ini file: '{v}'")
            });
            self.set.paths.trusted = v;
        }
        if let Some(v) = get("XEthernet", "VehicleProtocol") {
            ctx.log(LogLevel::Ifh, || {
                format!("Using vehicle protocol from ini file: '{v}'")
            });
            self.set.vehicle_protocol = v;
        }
    }
}

/// Result of loading the certificates for a secured connection
enum Trust {
    /// The certificates that may issue one for the vehicle
    Roots(Vec<pki::Cert>),
    /// This protocol cannot be used.
    Nothing,
    /// The selected certificates cannot be used, so no other protocol is tried either.
    NoIdentity,
}

/// A BMW-FAST telegram with checksum
struct Answer(Vec<u8>);

impl Answer {
    fn data(&self) -> &[u8] {
        let at = match (self.0[0] & 0x3F, self.0[3]) {
            (0, 0) => 6,
            (0, _) => 4,
            _ => 3,
        };
        &self.0[at..self.0.len() - 1]
    }
}

/// `IPAddress.Parse` for IPv4: up to four decimal, octal or hexadecimal parts, the last one fills the rest
pub(super) fn parse_ip(s: &str) -> Option<Ipv4Addr> {
    let parts: Vec<u64> = s
        .split('.')
        .map(|p| {
            let hex = p.strip_prefix("0x").or(p.strip_prefix("0X"));
            let (digits, radix) = match hex {
                Some(h) => (h, 16),
                None if p.len() > 1 && p.starts_with('0') => (p, 8),
                None => (p, 10),
            };
            digits
                .bytes()
                .all(|b| b.is_ascii_hexdigit())
                .then(|| u64::from_str_radix(digits, radix).ok())?
        })
        .collect::<Option<_>>()?;
    let (last, first) = parts.split_last()?;
    if first.len() > 3
        || first.iter().any(|&p| p > 0xFF)
        || *last > 0xFFFF_FFFF >> (8 * first.len())
    {
        return None;
    }
    let high = first
        .iter()
        .enumerate()
        .fold(0, |v, (i, &p)| v | (p as u32) << (24 - 8 * i));
    Some(Ipv4Addr::from(high | *last as u32))
}

impl Default for EnetInterface {
    fn default() -> Self {
        Self::new()
    }
}

impl EdInterface for EnetInterface {
    fn sim(&self) -> &Simulation {
        &self.sim
    }
    fn sim_mut(&mut self) -> &mut Simulation {
        &mut self.sim
    }

    fn set_connection(&mut self, port: &str) {
        if self.rplus.is_none() {
            self.set.remote_host = port.into();
        }
    }

    fn set_ifh_name(&mut self, name: &str) {
        if self.rplus.is_none() {
            return;
        }
        let parts: Vec<&str> = name.split(':').collect();
        let trim = |s: &str| s.trim_matches(is_white).to_string();
        self.rplus = Some(parts.get(1).map_or(RPLUS_SECTION.into(), |s| trim(s)));
        for p in parts.get(2).unwrap_or(&"").split(';') {
            if let [k, v] = p.split('=').collect::<Vec<_>>()[..] {
                if eq_ignore_case(&trim(k), "RemoteHost") {
                    self.set.remote_host = trim(v);
                }
            }
        }
    }

    fn configure(&mut self, ctx: &mut Ctx) {
        let rplus = self.rplus.as_ref().is_some_and(|r| !r.is_empty());
        let get = |names: &[&str]| {
            names
                .iter()
                .rev()
                .find_map(|n| ctx.config(n).filter(|v| !v.is_empty()))
                .map(String::from)
        };
        let number = |names: &[&str]| get(names).map(|v| string_to_value(&v).0 as i32);
        // addresses are always hexadecimal
        let address = |names: &[&str]| {
            get(names).map(|v| {
                let v = v.trim_matches(is_white);
                let hex = if starts_with_ignore_case(v, "0x") {
                    v.to_string()
                } else {
                    format!("0x{v}")
                };
                string_to_value(&hex).0 as i32
            })
        };
        let s = &mut self.set;
        for (target, names) in [
            (
                &mut s.network_protocol,
                ["EnetNetworkProtocol", "NetworkProtocol"],
            ),
            (
                &mut s.authentication,
                ["EnetAuthentication", "Authentication"],
            ),
            (
                &mut s.vehicle_protocol,
                ["EnetVehicleProtocol", "VehicleProtocol"],
            ),
            (
                &mut s.ident_host,
                ["EnetHostIdentService", "HostIdentService"],
            ),
        ] {
            if let Some(v) = get(&names) {
                *target = v;
            }
        }
        let host = match &self.rplus {
            Some(r) if rplus => get(&[&format!("RemoteHost_{r}")]),
            _ => get(&["EnetRemoteHost", "RemoteHost"]),
        };
        if let Some(v) = host {
            s.remote_host = v;
        }
        for (target, value) in [
            (&mut s.tester, number(&["EnetTesterAddress"])),
            (
                &mut s.doip_tester,
                address(&["EnetDoIPTesterAddress", "DoIPTesterAddress"]),
            ),
            (
                &mut s.gateway,
                address(&["EnetDoipGatewayAddress", "DoipGatewayAddress"]),
            ),
            (
                &mut s.diag_port,
                number(&["EnetDiagnosticPort", "DiagnosticPort"]),
            ),
            (
                &mut s.control_port,
                number(&["EnetControlPort", "ControlPort"]),
            ),
            (&mut s.doip_port, number(&["EnetDoIPPort", "PortDoIP"])),
            (&mut s.ssl_port, number(&["EnetSslPort", "SslPort"])),
            (
                &mut s.connect_timeout,
                number(&["EnetTimeoutConnect", "TimeoutConnect"]),
            ),
            (&mut s.battery, number(&["EnetBatteryVoltage"])),
            (&mut s.ignition, number(&["EnetIgnitionVoltage"])),
            (
                &mut s.ack_timeout,
                number(&["EnetTimeoutAcknowledge", "TimeoutAcknowledge"]),
            ),
            (&mut s.add_timeout, number(&["EnetAddRecTimeout"])),
            (&mut s.add_timeout_icom, number(&["EnetAddRecTimeoutIcom"])),
        ] {
            if let Some(v) = value {
                *target = v;
            }
        }
        s.icom_allocate = number(&["EnetIcomAllocate"]).is_some_and(|v| v != 0);
        s.icom_keep = number(&["EnetKeepIcomAllocated"]).is_some_and(|v| v != 0);
        s.bouncy_castle = number(&["SslBC"]).map_or(s.bouncy_castle, |v| v != 0);
        if let Some(v) = get(&["SslSecurityPath"]) {
            s.paths.set_trusted(v);
        }
        for (target, name) in [
            (&mut s.paths.certificates, "S29Path"),
            (&mut s.paths.select, "selectCertificate"),
            (&mut s.paths.json_request, "JSONRequestPath"),
            (&mut s.paths.json_response, "JSONResponsePath"),
        ] {
            if let Some(v) = get(&[name]) {
                *target = v;
            }
        }
        if !rplus && !Self::is_ipv4(&self.set.remote_host) {
            self.read_ini(ctx);
        }
        self.set.connect_timeout = self.set.connect_timeout.max(1000);
        if self.is_ssl() && self.set.paths.select.is_empty() {
            // creates the key, so that a certificate can be issued for it before the first connection
            let path = &self.set.paths.certificates;
            if s29::machine_key(path, &mut |t| ctx.log(LogLevel::Ifh, || t)).is_none() {
                ctx.log(LogLevel::Ifh, || {
                    format!("S29 certificate generation failed path: '{path}'")
                });
            }
        }
    }

    fn connect(&mut self, ctx: &mut Ctx) -> Result<bool> {
        self.repeats = 0;
        self.par = None;
        self.answer_len = [0; 2];
        let kind = self.interface_type().to_string();
        self.sim.load_interface(ctx, &kind);
        if Simulation::active(ctx) {
            return Ok(true);
        }
        // a failed connection is not an error yet, the first transmission raises it
        self.connect_net(ctx, false)
    }

    fn disconnect(&mut self, ctx: &mut Ctx) -> Result<bool> {
        self.sim.unload_interface();
        if !Simulation::active(ctx) {
            self.disconnect_net(ctx, false);
        }
        Ok(true)
    }

    fn reset(&mut self, ctx: &mut Ctx) -> Result<bool> {
        self.set_comm_parameter(ctx, None)?;
        Ok(true)
    }

    fn boot(&mut self, ctx: &mut Ctx) -> Result<bool> {
        self.set_comm_parameter(ctx, None)?;
        Ok(true)
    }

    fn connected(&self, ctx: &Ctx) -> bool {
        if Simulation::active(ctx) {
            self.sim.connected
        } else {
            self.is_connected()
        }
    }

    fn transmit_data(&mut self, ctx: &mut Ctx, send: &[u8]) -> Result<Option<Vec<u8>>> {
        if self.par.is_none() {
            ctx.log(LogLevel::Info, || {
                "TransmitData with default CommParameter".into()
            });
            self.bmw_fast = true;
            self.timing = Timing {
                std: 1200,
                nr78: 5000,
                retry_nr78: 2,
            };
        }
        if Simulation::active(ctx) {
            let r = self
                .sim
                .transmit(ctx, send, SimAddr::default(), self.bmw_fast)?;
            if r.is_none() {
                ctx.set_error(IFH(9))?;
            }
            return Ok(r);
        }
        self.online(ctx);
        if self.reconnect_required {
            self.disconnect_net(ctx, true);
            if !self.connect_net(ctx, true)? {
                self.reconnect_required = true;
                ctx.set_error(IFH(3))?;
                return Ok(None);
            }
        }
        match self.transmit(ctx, send)? {
            Ok(r) => Ok(Some(r)),
            Err(e) => {
                if e == IFH(3) {
                    self.reconnect_required = true;
                }
                ctx.set_error(e)?;
                Ok(None)
            }
        }
    }

    fn transmit_frequent(&mut self, _ctx: &mut Ctx, _send: &[u8]) -> Result<bool> {
        Ok(true)
    }

    fn receive_frequent(&mut self, _ctx: &mut Ctx) -> Result<Option<Vec<u8>>> {
        Ok(Some(Vec::new()))
    }

    fn stop_frequent(&mut self, _ctx: &mut Ctx) -> Result<bool> {
        Ok(true)
    }

    fn raw_data(&mut self, ctx: &mut Ctx, send: &[u8]) -> Result<Option<Vec<u8>>> {
        ctx.log_data(LogLevel::Ifh, send, "Send Raw");
        Ok(Some(Vec::new()))
    }

    fn transmit_cancel(&mut self, ctx: &mut Ctx, cancel: bool) {
        if !Simulation::active(ctx) {
            self.rx.cancel.store(cancel, Ordering::Relaxed);
        }
    }

    fn set_comm_repeats(&mut self, repeats: u32) {
        self.repeats = repeats;
    }

    fn set_comm_parameter(&mut self, ctx: &mut Ctx, par: Option<Vec<u32>>) -> Result<()> {
        self.par = par;
        self.answer_len = [0; 2];
        self.bmw_fast = false;
        self.timing = Timing::default();
        self.nr78.clear();
        let Some(p) = self.par.clone() else {
            return Ok(());
        };
        if p.is_empty() {
            return ctx.set_error(IFH(41));
        }
        log_words(ctx, &p, || {
            format!(
                "{} CommParameter Host={}, Tester=0x{:02X}, DiagPort={}, ControlPort={}",
                self.interface_name(),
                self.set.remote_host,
                self.set.tester,
                self.set.diag_port,
                self.set.control_port
            )
        });
        let at = |std: usize, nr78: usize, retry: usize| Timing {
            std: p[std] as i32,
            nr78: p[nr78] as i32,
            retry_nr78: p[retry] as i32,
        };
        self.timing = match p[0] {
            0x010F if p.len() >= 7 => at(2, 6, 5),
            0x0110 if p.len() >= 30 => at(7, 9, 10),
            _ => return ctx.set_error(IFH(41)),
        };
        self.bmw_fast = true;
        Ok(())
    }

    fn set_comm_answer_len(&mut self, ctx: &mut Ctx, len: &[i16]) -> Result<()> {
        update_answer_len(ctx, &mut self.answer_len, len);
        Ok(())
    }

    fn interface_type(&self) -> &str {
        "ENET"
    }
    fn interface_version(&self) -> u32 {
        0x0707
    }
    fn interface_name(&self) -> String {
        self.rplus
            .as_ref()
            .map_or("ENET".into(), |s| format!("RPLUS:{s}"))
    }

    fn key_bytes(&mut self, _ctx: &mut Ctx) -> Result<Option<Vec<u8>>> {
        Ok(Some(Vec::new()))
    }

    fn state(&mut self, ctx: &mut Ctx) -> Result<Option<Vec<u8>>> {
        if !self.connected(ctx) {
            ctx.set_error(IFH(56))?;
            return Ok(None);
        }
        Ok(Some(Vec::new()))
    }

    fn loop_test(&mut self, ctx: &mut Ctx) -> Result<u32> {
        ctx.log(LogLevel::Ifh, || "Loop test".into());
        if !self.connected(ctx) {
            ctx.set_error(IFH(56))?;
        }
        Ok(0)
    }

    fn battery_voltage(&mut self, ctx: &mut Ctx) -> Result<i64> {
        ctx.log(LogLevel::Ifh, || "Read battery voltage".into());
        if Simulation::active(ctx) {
            return self.sim.ubat(ctx);
        }
        if !self.connected(ctx) {
            ctx.set_error(IFH(56))?;
            return Ok(NO_VOLTAGE);
        }
        Ok(self.set.battery as i64)
    }

    fn ignition_voltage(&mut self, ctx: &mut Ctx) -> Result<i64> {
        ctx.log(LogLevel::Ifh, || "Read ignition voltage".into());
        if Simulation::active(ctx) {
            return self.sim.ignition(ctx);
        }
        self.online(ctx);
        if self.reconnect_required {
            self.disconnect_net(ctx, true);
            if !self.connect_net(ctx, true)? {
                self.reconnect_required = true;
                ctx.set_error(IFH(3))?;
                return Ok(NO_VOLTAGE);
            }
        }
        if !self.connected(ctx) {
            ctx.set_error(IFH(56))?;
            return Ok(NO_VOLTAGE);
        }
        match self.read_ignition(ctx) {
            Some(on) => Ok(if on { self.set.ignition as i64 } else { 0 }),
            None => {
                ctx.set_error(IFH(3))?;
                Ok(NO_VOLTAGE)
            }
        }
    }

    fn get_port(&mut self, _index: u32) -> i64 {
        0x0301
    }
}
