//! `EdInterfaceEnet`/`EdInterfaceRplus`: diagnostics over Ethernet.
//!
//! HSFZ and DoIP are implemented, the latter also over TLS and with the authentication by service 29.
//! The RPLUS protocol of the original is not; connecting with it fails.

use super::hsfz::{Conn, ConnType, Detect, Diag, Routing, Shared, Wire, DOIP_VERSION};
use super::s29::{self, CertificateSource, Identity, Paths};
use super::tls::{TlsError, TlsStream};
use super::{
    bmw_fast_len, checksum_sum, icom, log_answer_len, log_words,
    params::{self, Retry},
    pki, EdInterface, Failure, Result, Session, Simulation, IFH,
};
use crate::config::Config;
use crate::dotnet::{eq_ignore_case, is_white, starts_with_ignore_case};
use crate::error::ErrorCode;
use crate::format::string_to_value;
use crate::ini::IniFile;
use crate::log::{Log, LogLevel};
use crate::settings::{settings, Setting};
use crate::simfile::SimAddr;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};

const DIAG_PORT: u16 = 6801;
const CONTROL_PORT: u16 = 6811;
const DOIP_PORT: u16 = 13400;
const SSL_PORT: u16 = 3496;
/// If the program has not set any
const DEFAULT_TIMES: (Duration, Retry) = (
    Duration::from_millis(1200),
    Retry {
        time: Duration::from_millis(5000),
        count: 2,
    },
);
const ENET_ACK_TIMEOUT: Duration = Duration::from_millis(5000);
const ICOM_TIMEOUT: Duration = Duration::from_millis(2000);
/// `DoIpGwAddrDefault`
const GATEWAY: u8 = 0x10;
const SEC: fn(u32) -> ErrorCode = ErrorCode::sec;

/// Address of the vehicle
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum Host {
    /// Asks all adapters of the usual kinds of connections, see `EnetHostIdentService`.
    #[default]
    Auto,
    /// Asks only the network adapters whose name starts with this text; `all` stands for all of them.
    Adapter(String),
    /// `<ip>`, `<ip>:DoIP` with up to two ports (diagnosis, TLS), or `<ip>:HSFZ` with up to two ports
    /// (diagnosis, control).  An address with ports, but without a protocol, is that of an ICOM.
    Address(String),
}

/// The text form of the original, for example `auto`, `auto:eth0` or an address
impl From<&str> for Host {
    fn from(text: &str) -> Self {
        match (text, text.strip_prefix("auto:")) {
            ("auto", _) => Host::Auto,
            (_, Some(name)) => Host::Adapter(name.into()),
            _ => Host::Address(text.into()),
        }
    }
}

impl std::fmt::Display for Host {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Host::Auto => f.write_str("auto"),
            Host::Adapter(name) => write!(f, "auto:{name}"),
            Host::Address(text) => f.write_str(text),
        }
    }
}

impl Setting for Host {
    fn parse(text: &str) -> Self {
        text.into()
    }
    fn text(&self) -> crate::error::Result<String> {
        Ok(self.to_string())
    }
}

/// How the data of a DoIP connection is protected
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Network {
    #[default]
    Tcp,
    /// TLS, called `SSL` in the settings
    Tls,
}

impl Setting for Network {
    fn parse(text: &str) -> Self {
        if eq_ignore_case(text, "SSL") {
            Network::Tls
        } else {
            Network::Tcp
        }
    }
    fn text(&self) -> crate::error::Result<String> {
        Ok(if *self == Network::Tls { "SSL" } else { "TCP" }.into())
    }
}

/// How the tester proves its authority to the vehicle
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Authentication {
    #[default]
    None,
    /// By service 0x29 with a certificate, see [`Enet::certificate_source`]
    S29,
}

impl Setting for Authentication {
    fn parse(text: &str) -> Self {
        if eq_ignore_case(text, "S29") {
            Authentication::S29
        } else {
            Authentication::None
        }
    }
    fn text(&self) -> crate::error::Result<String> {
        Ok(format!("{self:?}"))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VehicleProtocol {
    Hsfz,
    DoIp,
}

impl Setting for Vec<VehicleProtocol> {
    fn parse(text: &str) -> Self {
        text.split(',')
            .map(|p| p.trim_matches(is_white))
            .filter_map(|p| match p {
                p if eq_ignore_case(p, "HSFZ") => Some(VehicleProtocol::Hsfz),
                p if eq_ignore_case(p, "DoIP") => Some(VehicleProtocol::DoIp),
                _ => None,
            })
            .collect()
    }
    fn text(&self) -> crate::error::Result<String> {
        let names = self.iter().map(|p| match p {
            VehicleProtocol::Hsfz => "HSFZ",
            VehicleProtocol::DoIp => "DoIP",
        });
        Ok(names.collect::<Vec<_>>().join(","))
    }
}

impl Setting for Option<Ipv4Addr> {
    fn parse(text: &str) -> Self {
        parse_ip(text)
    }
    fn text(&self) -> crate::error::Result<String> {
        Ok(self.map_or(String::new(), |a| a.to_string()))
    }
}

/// Logical address of a DoIP device.  The text form is always hexadecimal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DoIpAddress(pub u16);

impl Setting for DoIpAddress {
    fn parse(text: &str) -> Self {
        let v = text.trim_matches(is_white);
        DoIpAddress(if starts_with_ignore_case(v, "0x") {
            u16::parse(v)
        } else {
            u16::parse(&format!("0x{v}"))
        })
    }
    fn text(&self) -> crate::error::Result<String> {
        Ok(format!("0x{:04X}", self.0))
    }
}

settings! {
    /// Settings of the Ethernet interface
    pub struct Enet {
        host: Host = Host::Auto, ["RemoteHost", "EnetRemoteHost"];
        /// Protocols in the order in which they are tried
        protocols: Vec<VehicleProtocol> = vec![VehicleProtocol::Hsfz, VehicleProtocol::DoIp],
            ["VehicleProtocol", "EnetVehicleProtocol"];
        network: Network = Network::Tcp, ["NetworkProtocol", "EnetNetworkProtocol"];
        authentication: Authentication = Authentication::None, ["Authentication", "EnetAuthentication"];
        /// Address that is asked for vehicles
        ident_host: Option<Ipv4Addr> = Some(Ipv4Addr::BROADCAST),
            ["HostIdentService", "EnetHostIdentService"];
        /// Address of the tester in HSFZ telegrams
        tester_address: u8 = 0xF4, ["EnetTesterAddress"];
        doip_tester_address: DoIpAddress = DoIpAddress(0x0EF3),
            ["DoIPTesterAddress", "EnetDoIPTesterAddress"];
        doip_gateway_address: DoIpAddress = DoIpAddress(0x0010),
            ["DoipGatewayAddress", "EnetDoipGatewayAddress"];
        diagnostic_port: u16 = DIAG_PORT, ["DiagnosticPort", "EnetDiagnosticPort"];
        control_port: u16 = CONTROL_PORT, ["ControlPort", "EnetControlPort"];
        doip_port: u16 = DOIP_PORT, ["PortDoIP", "EnetDoIPPort"];
        tls_port: u16 = SSL_PORT, ["SslPort", "EnetSslPort"];
        /// At least one second
        connect_timeout: Duration = Duration::from_millis(5000), ["TimeoutConnect", "EnetTimeoutConnect"];
        acknowledge_timeout: Duration = Duration::from_millis(2000),
            ["TimeoutAcknowledge", "EnetTimeoutAcknowledge"];
        /// Time added to all receive timeouts
        add_receive_timeout: Duration = Duration::from_millis(1000), ["EnetAddRecTimeout"];
        /// The same for an ICOM
        add_receive_timeout_icom: Duration = Duration::from_millis(2000), ["EnetAddRecTimeoutIcom"];
        /// Battery voltage reported to programs in mV; the vehicle does not tell it.
        battery_voltage: i32 = 12000, ["EnetBatteryVoltage"];
        /// Ignition voltage reported to programs in mV, if the ignition is on
        ignition_voltage: i32 = 12000, ["EnetIgnitionVoltage"];
        /// Reserves an ICOM before it is used and releases it afterwards.
        allocate_icom: bool = false, ["EnetIcomAllocate"];
        /// Does not release the ICOM.
        keep_icom_allocated: bool = false, ["EnetKeepIcomAllocated"];
        /// Reports errors of TLS connections like the original with BouncyCastle, not with the
        /// implementation of the operating system.
        bouncy_castle: bool = true, ["SslBC"];
        /// Directory of the trusted certificates
        trusted_path: String = String::new(), ["SslSecurityPath"];
        /// Directory of the certificates for the authentication
        certificate_path: String = String::new(), ["S29Path"];
        /// Name of the certificate for the authentication
        certificate: String = String::new(), ["selectCertificate"];
        /// Directory for requests of certificates
        json_request_path: String = String::new(), ["JSONRequestPath"];
        /// Directory of the answers to these requests
        json_response_path: String = String::new(), ["JSONResponsePath"];
        /// Issues the certificates for the authentication while a connection is made, if none is
        /// selected.
        certificate_source: Option<CertificateSource> = None;
    }
}

impl Enet {
    /// Searches the vehicle.
    pub fn auto() -> Self {
        Self::default()
    }

    /// Uses the vehicle at this address, see [`Host::Address`].
    pub fn at(address: impl Into<String>) -> Self {
        Enet {
            host: Host::Address(address.into()),
            ..Default::default()
        }
    }
}

/// `CommParameter`
#[derive(Clone, Copy, Debug, Default, PartialEq)]
enum CommParameter {
    #[default]
    Missing,
    Rejected,
    /// Time until the answer begins, and if the control unit asks for more
    BmwFast(Duration, Retry),
}

impl CommParameter {
    fn set(&mut self, name: &str, set: &Enet, log: &Log, words: Option<Vec<u32>>) -> Result<()> {
        let Some(words) = words else {
            *self = CommParameter::Missing;
            return Ok(());
        };
        *self = CommParameter::Rejected;
        if words.is_empty() {
            return Err(IFH(41).into());
        }
        log_words(log, &words, || {
            format!(
                "{name} CommParameter Host={}, Tester=0x{:02X}, DiagPort={}, ControlPort={}",
                set.host, set.tester_address, set.diagnostic_port, set.control_port
            )
        });
        let (answer, pending) = params::bmw_fast_times(&words).ok_or(IFH(41))?;
        *self = CommParameter::BmwFast(answer, pending);
        Ok(())
    }

    /// The parameters for a transmission, `None` after wrong ones
    fn times(self, log: &Log) -> Option<(Duration, Retry)> {
        match self {
            CommParameter::Missing => {
                log.write(LogLevel::Info, || {
                    "TransmitData with default CommParameter".into()
                });
                Some(DEFAULT_TIMES)
            }
            CommParameter::Rejected => None,
            CommParameter::BmwFast(answer, pending) => Some((answer, pending)),
        }
    }
}

/// `InterfaceName`
fn interface_name(rplus: Option<&str>) -> String {
    rplus.map_or("ENET".into(), |s| format!("RPLUS:{s}"))
}

/// Creates an interface.  `rplus`: name of an RPLUS interface
pub(crate) fn create(
    rplus: Option<String>,
    set: Enet,
    session: Session,
    config: &Config,
    ini_file: Option<&str>,
    simulation: Option<Simulation>,
) -> Box<dyn EdInterface> {
    let i = EnetInterface::new(rplus, set, session, config, ini_file);
    match simulation {
        Some(simulation) => Box::new(EnetSimulation {
            session: i.session,
            rplus: i.rplus,
            set: i.set,
            parameter: CommParameter::Missing,
            simulation,
        }),
        None => Box::new(i),
    }
}

pub(crate) struct EnetInterface {
    session: Session,
    rplus: Option<String>,
    set: Enet,
    paths: Paths,
    parameter: CommParameter,
    repeats: u32,
    nr78: Vec<(u8, u32)>,

    rx: Arc<Shared>,
    diag: Option<Diag>,
    control: Option<(TcpStream, Instant)>,
    host: Option<Conn>,
    doip: bool,
    reconnect_required: bool,

    machine_key: Option<pki::Key>,
    identity: Option<Identity>,
}

impl EnetInterface {
    /// `rplus`: name of the RPLUS interface
    pub fn new(
        rplus: Option<String>,
        mut set: Enet,
        session: Session,
        config: &Config,
        ini_file: Option<&str>,
    ) -> Self {
        let named = rplus.as_ref().is_some_and(|r| !r.is_empty());
        let get = |name: &str| {
            let text = config.get(name).filter(|v| !v.is_empty());
            text.map(String::from)
        };
        set.read(&|name| match name {
            "RemoteHost" | "EnetRemoteHost" if named => None,
            // depends on the next setting
            "S29Path" => None,
            _ => get(name),
        });
        if let Some(r) = rplus.as_ref().filter(|_| named) {
            if let Some(v) = get(&format!("RemoteHost_{r}")) {
                set.host = v.as_str().into();
            }
        }
        let mut paths = Paths {
            select: set.certificate.clone(),
            json_request: set.json_request_path.clone(),
            json_response: set.json_response_path.clone(),
            ..Default::default()
        };
        if !set.trusted_path.is_empty() {
            paths.set_trusted(set.trusted_path.clone());
        }
        if let Some(p) = Some(set.certificate_path.clone())
            .filter(|p| !p.is_empty())
            .or_else(|| get("S29Path"))
        {
            paths.certificates = p;
        }
        let mut i = EnetInterface {
            session,
            rplus,
            set,
            paths,
            parameter: CommParameter::Missing,
            repeats: 0,
            nr78: Vec::new(),
            rx: Arc::default(),
            diag: None,
            control: None,
            host: None,
            doip: false,
            reconnect_required: false,
            machine_key: None,
            identity: None,
        };
        if let Some(ini) = ini_file {
            if !named && !Self::is_ipv4(&i.set.host.to_string()) {
                i.read_ini(ini);
            }
        }
        i.set.connect_timeout = i.set.connect_timeout.max(Duration::from_secs(1));
        if i.set.network == Network::Tls && i.paths.select.is_empty() {
            // creates the key, so that a certificate can be issued for it before the first connection
            let path = &i.paths.certificates;
            if s29::machine_key(path, &mut |t| i.session.log.ifh(|| t)).is_none() {
                i.session
                    .log
                    .ifh(|| format!("S29 certificate generation failed path: '{path}'"));
            }
        }
        i
    }

    /// Writes a message after those of the receiver thread.
    fn log(&self, f: impl FnOnce() -> String) {
        self.log_receiver();
        self.session.log.ifh(f);
    }

    fn log_receiver(&self) {
        let pending = std::mem::take(&mut self.rx.lock().log);
        for (data, info) in pending {
            match data {
                Some(d) => self.session.log.data(&d, info),
                None => self.session.log.text(info),
            }
        }
    }

    fn log_tel(&self, data: &[u8], info: &str) {
        self.log_receiver();
        self.session.log.data(data, info);
    }

    /// Is the diagnostic stream open?  Takes over a disconnect made by the receiver thread.
    fn online(&mut self) -> bool {
        if self.diag.is_some() && self.rx.lock().lost {
            self.log_receiver();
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
    fn detect(&self, host: &str, modes: &[VehicleProtocol]) -> Vec<Conn> {
        self.log(|| format!("DetectedVehicles: RemoteHostConfig={host}"));
        let auto = starts_with_ignore_case(host, "auto");
        let filter: Option<Ipv4Addr> = host.split(':').next().and_then(parse_ip);
        if !auto {
            let Some(ip) = filter else { return Vec::new() };
            self.log(|| format!("DetectedVehicles: RemoteHostIP={ip}"));
        }
        let (hsfz, doip) = (
            modes.contains(&VehicleProtocol::Hsfz),
            modes.contains(&VehicleProtocol::DoIp),
        );
        let name = |b| if b { "True" } else { "False" };
        self.log(|| format!("DetectedVehicles: HSFZ={}, DoIp={}", name(hsfz), name(doip)));
        if !hsfz && !doip {
            self.log(|| "DetectedVehicles: No protocol specified".into());
            return Vec::new();
        }
        let mut adapters = if auto {
            host.chars().skip(4).collect()
        } else {
            String::new()
        };
        if auto && !adapters.starts_with(':') && self.set.ident_host == Some(Ipv4Addr::BROADCAST) {
            adapters = ":all".into();
        }
        let differs = |v: u16, std: u16| (v != std).then_some(v.into());
        let d = Detect {
            hsfz,
            doip,
            filter: if auto { None } else { filter },
            ident_host: self.set.ident_host,
            adapters,
            ident_port: CONTROL_PORT,
            doip_port: self.set.doip_port,
            gateway: self.set.doip_gateway_address.0,
            diag_filter: differs(self.set.diagnostic_port, DIAG_PORT),
            doip_filter: differs(self.set.doip_port, DOIP_PORT),
            ssl_filter: differs(self.set.tls_port, SSL_PORT),
            icom_owner: self.set.allocate_icom.then_some(icom::OWNER),
        };
        for (name, value) in [
            ("IP filter", d.filter.map(|v| v.to_string())),
            ("diag port filter", d.diag_filter.map(|v| v.to_string())),
            ("DoIp port filter", d.doip_filter.map(|v| v.to_string())),
            ("DoIp SSL port filter", d.ssl_filter.map(|v| v.to_string())),
            ("ICOM owner filter", d.icom_owner.map(|o| format!("'{o}'"))),
        ] {
            if let Some(v) = value {
                self.log(|| format!("DetectedVehicles: UDP {name}: {v}"));
            }
        }
        d.run(&self.rx.cancel, |s| self.session.log.ifh(|| s))
            .unwrap_or_default()
    }

    /// Splits `ip[:protocol[:port[:port]]]`; the protocol is optional
    fn parse_host(&mut self, modes: &mut Vec<VehicleProtocol>) -> Option<Conn> {
        let host = self.set.host.to_string();
        let parts: Vec<&str> = host.split(':').collect();
        let named = |s: &str| parts.get(1).is_some_and(|p| eq_ignore_case(p, s));
        let (kind, mode, mut at) = if named("DoIP") {
            (ConnType::DirectDoIp, VehicleProtocol::DoIp, 2)
        } else {
            (
                ConnType::DirectHsfz,
                VehicleProtocol::Hsfz,
                1 + named("HSFZ") as usize,
            )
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
            self.log(|| "InterfaceConnect exception: An invalid IP address was specified.".into());
            self.disconnect_net(false);
            return None;
        };
        let mut c = Conn::new(kind, ip);
        if mode == VehicleProtocol::DoIp {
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
        let address = SocketAddr::from((ip, port));
        let s = TcpStream::connect_timeout(&address, self.set.connect_timeout)?;
        s.set_nodelay(true)?;
        Ok(s)
    }

    /// `InterfaceConnect(reconnect)`
    fn connect_net(&mut self, reconnect: bool) -> Result<bool> {
        let r = self.try_connect(reconnect);
        if let Err(e) = &r {
            self.log(|| format!("InterfaceConnect exception: {e}"));
            self.disconnect_net(reconnect);
        }
        r
    }

    fn try_connect(&mut self, reconnect: bool) -> Result<bool> {
        if self.online() {
            return Ok(true);
        }
        let (host, rplus) = (self.set.host.to_string(), self.rplus.clone());
        let flag = if reconnect { "True" } else { "False" };
        self.log(|| {
            format!(
                "Connect to: '{host}', Reconnect: {flag}, RPLUS: '{}'",
                rplus.as_deref().unwrap_or("")
            )
        });
        self.rx.cancel.store(false, Ordering::Relaxed);
        let mut modes = Vec::new();
        if reconnect {
            self.log(|| "Reconnect: Use Last RPLUS Mode=False".into());
            modes.push(if self.doip {
                VehicleProtocol::DoIp
            } else {
                VehicleProtocol::Hsfz
            });
        } else {
            self.host = None;
            modes.clone_from(&self.set.protocols);
        }
        if rplus.is_some() {
            self.log(|| "*** RPLUS is not supported".into());
            return Ok(false);
        }
        if self.host.is_none() {
            self.host = if starts_with_ignore_case(&host, "auto") {
                let found = self.detect(&host, &modes).into_iter().next();
                if let Some(c) = &found {
                    self.log(|| format!("Received: Connection={c}"));
                    if c.is_rplus() {
                        self.log(|| "*** RPLUS is not supported".into());
                        return Ok(false);
                    }
                    if c.is_doip() {
                        modes = vec![VehicleProtocol::DoIp];
                    } else if c.kind == ConnType::DirectHsfz || c.diag >= 0 || c.control >= 0 {
                        modes = vec![VehicleProtocol::Hsfz];
                    }
                }
                found
            } else {
                self.parse_host(&mut modes)
            };
        }
        let Some(host) = self.host.clone() else {
            return Ok(false);
        };
        if modes.is_empty() {
            self.log(|| "No valid vehicle protocol specified".into());
            return Ok(false);
        }
        for mode in modes {
            self.doip = mode == VehicleProtocol::DoIp;
            let mut target = host.clone();
            let mut secure = None;
            if self.doip {
                let ip = host.ip.to_string();
                let Some(found) = self
                    .detect(&ip, &[VehicleProtocol::DoIp])
                    .into_iter()
                    .next()
                else {
                    self.log(|| format!("No DoIp UDP response for host: '{ip}'"));
                    continue;
                };
                target = found;
                self.host = Some(target.clone());
                if self.set.network == Network::Tls {
                    match self.load_certificates(&target.vin)? {
                        Trust::Roots(roots) => secure = Some(roots),
                        Trust::Nothing => continue,
                        Trust::NoIdentity => break,
                    }
                }
            }
            self.host = Some(target.clone());
            let (own, std) = match (self.doip, &secure) {
                (true, Some(_)) => (target.ssl, self.set.tls_port),
                (true, None) => (target.doip, self.set.doip_port),
                _ => (target.diag, self.set.diagnostic_port),
            };
            let port = if own >= 0 { own } else { std.into() };
            if !reconnect {
                self.reserve_icom(&target, true);
            }
            match self.open(target.ip, port, secure.as_deref(), reconnect) {
                Ok(true) => break,
                Ok(false) => {}
                Err(e) => {
                    self.log(|| format!("InterfaceConnect exception: {e}"));
                    self.disconnect_net(reconnect);
                    return Err(e);
                }
            }
        }
        Ok(self.is_connected())
    }

    /// Opens the diagnostic connection; `false` if the next protocol should be tried.
    fn open(
        &mut self,
        ip: Ipv4Addr,
        port: i32,
        secure: Option<&[pki::Cert]>,
        reconnect: bool,
    ) -> Result<bool> {
        self.log(|| format!("Connecting to: {ip}:{port}"));
        let tester = if self.doip {
            self.set.doip_tester_address.0
        } else {
            self.set.tester_address.into()
        };
        // a new state, so that the receiver of the previous connection cannot disturb
        self.rx = Arc::default();
        let wire = match self.open_tcp(ip, port) {
            Ok(s) => match secure {
                Some(roots) => self.start_tls(s, ip, roots)?,
                None => Ok(Some(Wire::Tcp(s))),
            },
            Err(e) => Err(e.to_string()),
        };
        let opened = wire.and_then(|w| {
            w.map(|w| Diag::start(w, self.rx.clone(), self.doip, tester.into()))
                .transpose()
                .map_err(|e| e.to_string())
        });
        match opened {
            // without a stream the first request fails
            Ok(d) => self.diag = d,
            Err(e) => {
                self.log(|| format!("InterfaceConnect exception: {e}"));
                self.disconnect_net(reconnect);
                return Ok(false);
            }
        }
        self.log(|| format!("Connected to: {ip}:{port}"));
        self.reconnect_required = false;
        if self.doip {
            if !self.activate_routing() {
                self.disconnect_net(reconnect);
                return Ok(false);
            }
            let s29 = self.set.authentication == Authentication::S29;
            self.log(|| format!("Authenticate S29: {}", if s29 { "True" } else { "False" }));
            if s29 && !reconnect && !self.authenticate()? {
                let code = SEC(36);
                self.log(|| format!("*** DoIp authentication failed: {code}"));
                self.session.tolerate(code)?;
                // like in the original, the connection stays open if the error is masked
                return Ok(true);
            }
        }
        Ok(self.is_connected())
    }

    /// Connects again if the last connection was lost.
    fn ensure_connection(&mut self) -> Result<()> {
        self.online();
        if self.reconnect_required {
            self.disconnect_net(true);
            if !self.connect_net(true)? {
                self.reconnect_required = true;
                return Err(IFH(3).into());
            }
        }
        Ok(())
    }

    fn check_connected(&self) -> Result<()> {
        if self.connected() {
            Ok(())
        } else {
            Err(IFH(56).into())
        }
    }

    // ---- secured connections -------------------------------------------------------------------

    /// Loads the trusted certificates, the key of this computer, and the certificates for the
    /// authentication.
    fn load_certificates(&mut self, vin: &str) -> Result<Trust> {
        self.log_receiver();
        let mut messages = Vec::new();
        let log = &mut |t| messages.push(t);
        let paths = self.paths.clone();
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
            if let (Some(source), Some(key)) = (&self.set.certificate_source, &self.machine_key) {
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
            self.session.log.ifh(|| t);
        }
        if matches!(trust, Trust::NoIdentity) {
            self.session.tolerate(SEC(36))?;
        }
        Ok(trust)
    }

    /// `CreateBcSslStream`, `CreateSslStream`; the inner error is one that is only logged.
    /// `None`: the vehicle does not answer.
    fn start_tls(
        &mut self,
        socket: TcpStream,
        ip: Ipv4Addr,
        roots: &[pki::Cert],
    ) -> Result<std::result::Result<Option<Wire>, String>> {
        let bouncy_castle = self.set.bouncy_castle;
        let cancel = &self.rx.cancel;
        let r = TlsStream::connect(socket, ip.into(), roots, cancel, bouncy_castle, |t| {
            self.session.log.ifh(|| t)
        });
        let e = match r {
            Ok(s) => return Ok(Ok(Some(Wire::Tls(s)))),
            Err(e) => e,
        };
        if bouncy_castle {
            let (kind, code) = match e {
                TlsError::Io(_) => ("", IFH(3)),
                _ => ("TLS ", SEC(2)),
            };
            self.log(|| format!("*** CreateBcSslStream {kind}exception: {e}"));
            self.session.tolerate(code)?;
        } else if matches!(&e, TlsError::Io(e) if e.kind() == std::io::ErrorKind::TimedOut) {
            self.log(|| "*** CreateSslStream auth timeout".into());
            return Ok(Ok(None));
        }
        Ok(Err(e.to_string()))
    }

    /// `DoIpAuthenticate`
    fn authenticate(&mut self) -> Result<bool> {
        let request = [0x82, GATEWAY, 0xF1, 0x29, 0x08];
        let Some(config) = self.auth_step(&request, 3, ["conf request", "conf response"])? else {
            return Ok(false);
        };
        let kind = config.data()[2];
        self.log(|| format!("DoIp auth configuration: {kind:02X}"));
        let Some((chain, key)) = self
            .identity
            .as_ref()
            .map(|i| (i.chain.clone(), i.key.clone()))
        else {
            self.log(|| "*** No S29 certificate selected for DoIp authentication".into());
            return Ok(false);
        };
        let request = s29::certificate_request(GATEWAY, &chain).map_err(|_| Failure::Malformed)?;
        let Some(answer) =
            self.auth_step(&request, 3 + 2 + 16, ["cert request", "cert response"])?
        else {
            return Ok(false);
        };
        let kind = answer.data()[2];
        if kind != 0x11 {
            self.log(|| format!("*** DoIp auth cert response type invalid: {kind:02X}"));
            return Ok(false);
        }
        let problem = match s29::first_parameter(&answer.data()[3..]) {
            None => "*** DoIp auth challenge parameter invalid",
            Some(c) if c.len() < 16 => "*** DoIp auth challenge too short",
            Some(_) => "",
        };
        if !problem.is_empty() {
            self.log_tel(&answer.0, problem);
            return Ok(false);
        }
        let challenge = s29::first_parameter(&answer.data()[3..]).unwrap_or_default();
        let request = match s29::proof_request(GATEWAY, &key, challenge) {
            Ok(r) => r,
            Err(_) => {
                self.log(|| "*** DoIp auth proof of ownership calculation failed".into());
                return Ok(false);
            }
        };
        // the original has the same text here as for the certificates
        let Some(answer) = self.auth_step(&request, 3, ["proof request", "cert response"])? else {
            return Ok(false);
        };
        let kind = answer.data()[2];
        if kind != 0x12 {
            self.log(|| format!("*** DoIp auth proof response type invalid: {kind:02X}"));
        }
        Ok(kind == 0x12)
    }

    /// Sends a request of service 29 and checks the length and the service of the answer.
    fn auth_step(
        &mut self,
        request: &[u8],
        min_len: usize,
        [sent, received]: [&str; 2],
    ) -> Result<Option<Answer>> {
        let Ok(answer) = self.transmit_once(request, Default::default())? else {
            self.log(|| format!("*** Sending DoIp auth {sent} failed"));
            return Ok(None);
        };
        let answer = Answer(answer);
        let data = answer.data();
        if data.len() < min_len || data[0] != 0x29 | 0x40 {
            self.log_tel(&answer.0, &format!("*** DoIp auth {received} invalid"));
            return Ok(None);
        }
        Ok(Some(answer))
    }

    // ---- ICOM ----------------------------------------------------------------------------------

    /// Reserves or releases the ICOM, if this is one.  The connection does not depend on the result.
    fn reserve_icom(&self, host: &Conn, allocate: bool) {
        let wanted = self.set.allocate_icom && (allocate || !self.set.keep_icom_allocated);
        if !wanted || host.kind != ConnType::Icom {
            return;
        }
        let name = if allocate { "Allocate" } else { "Deallocate" };
        self.log(|| format!("{name} ICOM at: {}", host.ip));
        // the cancellation of a job must not prevent the release
        let outcome = icom::request(host.ip, allocate, ICOM_TIMEOUT, || {
            allocate && self.rx.cancel.load(Ordering::Relaxed)
        });
        self.log(|| {
            let result = match outcome {
                icom::Outcome::Done(c) if c == 0 || !allocate => format!("ok: Code={c}"),
                icom::Outcome::Done(c) => format!("rejected: Code={c}"),
                icom::Outcome::Failed => "rejected: Code=-1".into(),
                icom::Outcome::Timeout => "timeout".into(),
                icom::Outcome::Cancelled => "cancelled".into(),
            };
            format!("{name} ICOM {result}")
        });
        self.log(|| format!("{name} ICOM finished"));
    }

    fn is_connected(&self) -> bool {
        self.diag.is_some() || self.reconnect_required
    }

    /// `InterfaceDisconnect(reconnect)`
    fn disconnect_net(&mut self, reconnect: bool) {
        self.log(|| "Disconnect".into());
        let messages = self.diag.take().map_or(&[][..], Diag::close);
        for m in messages {
            self.log(|| m.to_string());
        }
        self.control = None;
        if !reconnect {
            self.machine_key = None;
            self.identity = None;
            if let Some(host) = self.host.take() {
                self.reserve_icom(&host, false);
            }
        }
        self.reconnect_required = false;
    }

    /// Reconnects after an error; `false` if the vehicle cannot be reached any more
    fn reconnect(&mut self) -> Result<bool> {
        self.disconnect_net(true);
        if self.connect_net(true)? {
            return Ok(true);
        }
        self.log(|| "*** Reconnect failed".into());
        self.reconnect_required = true;
        Ok(false)
    }

    /// Reconnects while a telegram is sent.  An error leads to another attempt.
    fn try_reconnect(&mut self) -> std::io::Result<bool> {
        self.reconnect().map_err(|e| {
            if let Failure::Code(c) = e {
                self.session.note(c);
            }
            std::io::Error::other(e)
        })
    }

    // ---- DoIP routing --------------------------------------------------------------------------

    fn ack_wait(&self) -> Duration {
        let extra = if self.doip {
            self.set.acknowledge_timeout
        } else {
            ENET_ACK_TIMEOUT
        };
        self.set.connect_timeout + extra
    }

    /// `DoIpRoutingActivation`
    fn activate_routing(&mut self) -> bool {
        for _ in 0..2 {
            self.rx.lock().routing = Routing::Requested;
            let [hi, lo] = self.set.doip_tester_address.0.to_be_bytes();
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
                self.log(|| "Sending DoIp routing request failed".into());
                return false;
            }
            if self.wait_routing() {
                return true;
            }
            self.log(|| "Receiving DoIp routing response failed".into());
        }
        false
    }

    /// `WaitForDoIpRoutingResponse`
    fn wait_routing(&mut self) -> bool {
        let timeout = self.ack_wait();
        let start = Instant::now();
        loop {
            if !self.online() || self.rx.cancel.load(Ordering::Relaxed) {
                return false;
            }
            let state = self.rx.lock().routing;
            match state {
                Routing::Requested => {}
                Routing::Rejected => {
                    self.log(|| "DoIp routing response: Rejected".into());
                    return false;
                }
                Routing::Accepted => {
                    self.log(|| "DoIp routing response: Accepted".into());
                    return true;
                }
                Routing::None => {
                    self.log(|| "DoIp routing state invalid".into());
                    return false;
                }
            }
            if !self.rx.wait(timeout) {
                self.log(|| "*** DoIp routing event response timeout".into());
                return false;
            }
            if start.elapsed() > timeout {
                self.log(|| "*** DoIp routing response timeout".into());
                return false;
            }
        }
    }

    // ---- telegrams -----------------------------------------------------------------------------

    fn receive(&mut self, timeout: Duration) -> Option<Vec<u8>> {
        if !self.online() {
            return None;
        }
        self.rx.receive(timeout)
    }

    /// `ReceiveEnetAck`, `ReceiveDoIpAck`; an empty telegram stands for a gateway error
    fn receive_ack(&mut self) -> Option<Vec<u8>> {
        let timeout = self.ack_wait();
        let start = Instant::now();
        loop {
            let tel = self.receive(timeout)?;
            if self.doip {
                if tel.len() >= 8 && tel[2] == 0x80 && matches!(tel[3], 2 | 3) {
                    return Some(tel);
                }
                self.log_tel(&tel, "*** Ack expected");
            } else {
                if tel.len() >= 6 {
                    if matches!(tel[5], 0x02 | 0xFF) {
                        return Some(tel);
                    }
                    if tel[5] & 0xF0 == 0x40 {
                        self.log_tel(&tel, "*** Gateway error");
                        return Some(Vec::new());
                    }
                }
                self.log_tel(&tel, "*** Ack or nack expected");
            }
            if start.elapsed() > timeout {
                self.log(|| "*** Ack timeout".into());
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
        send: &[u8],
        name: &str,
        f: fn(&mut Self, &[u8]) -> std::io::Result<ErrorCode>,
    ) -> Result<ErrorCode> {
        for _ in 0..3 {
            if !self.online() {
                return Ok(IFH(3));
            }
            match f(self, send) {
                Ok(r) => return Ok(r),
                Err(e) => {
                    self.log(|| format!("{name} exception: {e}"));
                    if !self.reconnect()? {
                        return Ok(IFH(3));
                    }
                    self.log(|| "Reconnected: retrying".into());
                }
            }
        }
        Ok(IFH(3))
    }

    /// `SendEnetData`
    fn send_hsfz(&mut self, send: &[u8]) -> std::io::Result<ErrorCode> {
        self.begin_send();
        let (target, source, data) =
            Self::split_request(send).ok_or_else(|| std::io::Error::other("Invalid telegram"))?;
        let source = if source == 0xF1 {
            self.set.tester_address
        } else {
            source
        };
        let mut tel = (data.len() as u32 + 2).to_be_bytes().to_vec();
        tel.extend([0x00, 0x01, source, target]);
        tel.extend(data);
        self.write(&tel)?;
        let mut ack = self.receive_ack();
        if ack.is_none() {
            self.log(|| "*** No ack received".into());
            if !self.try_reconnect()? {
                return Ok(IFH(3));
            }
            self.log(|| "Reconnected: resending".into());
            ack = self.resend(&tel)?;
        }
        if ack.as_ref().is_some_and(|a| a.is_empty()) {
            self.log_tel(&[], "*** Gateway error received");
            return Ok(IFH(9));
        }
        if ack.as_ref().is_some_and(|a| a.len() == 6 && a[5] == 0xFF) {
            self.log(|| "Nack received: resending".into());
            ack = self.resend(&tel)?;
        }
        let Some(mut ack) = ack else {
            return Ok(IFH(3));
        };
        if ack.len() < 6 || ack.len() > tel.len() || ack.len() > 13 || ack[5] != 0x02 {
            self.log_tel(&ack, "*** Ack frame invalid");
            return Ok(IFH(3));
        }
        (ack[4], ack[5]) = (tel[4], tel[5]);
        if ack[4..] != tel[4..ack.len()] {
            self.log_tel(&ack, "*** Ack data not matching");
            return Ok(IFH(3));
        }
        Ok(ErrorCode::NONE)
    }

    fn resend(&mut self, tel: &[u8]) -> std::io::Result<Option<Vec<u8>>> {
        self.write(tel)?;
        let ack = self.receive_ack();
        if ack.is_none() {
            self.log(|| "*** No resend ack received".into());
        }
        Ok(ack)
    }

    /// `SendDoIpData`
    fn send_doip(&mut self, send: &[u8]) -> std::io::Result<ErrorCode> {
        self.begin_send();
        let none = self.rx.lock().routing == Routing::None;
        if none {
            self.log(|| "Routing activation required".into());
            if !self.activate_routing() && !self.try_reconnect()? {
                return Ok(IFH(3));
            }
        }
        let (target, source, data) =
            Self::split_request(send).ok_or_else(|| std::io::Error::other("Invalid telegram"))?;
        let source = if source == 0xF1 {
            self.set.doip_tester_address.0
        } else {
            source as u16
        };
        let mut tel = vec![DOIP_VERSION, !DOIP_VERSION, 0x80, 0x01];
        tel.extend((data.len() as u32 + 4).to_be_bytes());
        tel.extend(source.to_be_bytes());
        tel.extend([0, target]);
        tel.extend(data);
        self.write(&tel)?;
        let mut ack = self.receive_ack();
        if ack.is_none() {
            self.log(|| "*** No ack received".into());
            if !self.activate_routing() && !self.try_reconnect()? {
                return Ok(IFH(3));
            }
            self.log(|| "Reconnected: resending".into());
            ack = self.resend(&tel)?;
        }
        if let Some(a) = ack.as_ref().filter(|a| a[3] == 0x03) {
            if a.len() < 13 || a[12] != 0 {
                self.log(|| "Nack received: aborting".into());
                self.disconnect_net(true);
                self.reconnect_required = true;
                return Ok(IFH(3));
            }
            self.log(|| "Nack received: resending".into());
            if !self.activate_routing() && !self.try_reconnect()? {
                return Ok(IFH(3));
            }
            ack = self.resend(&tel)?;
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
        self.log_tel(&ack, problem);
        Ok(IFH(3))
    }

    /// `ReceiveEnetData`, `ReceiveDoIpData`: the answer as BMW-FAST telegram with checksum
    fn receive_data(&mut self, timeout: Duration) -> Option<Vec<u8>> {
        let tel = self.receive(timeout)?;
        let (header, source, len) = if self.doip {
            if tel.len() < 8 {
                return None;
            }
            let kind = u16::from_be_bytes([tel[2], tel[3]]);
            if kind != 0x8001 {
                self.log(|| format!("*** Invalid data payload type: {kind:04X}"));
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
                self.log(|| format!("*** Invalid data telegram type: {:02X}", tel[5]));
                return None;
            }
            (
                8,
                6,
                i32::from_be_bytes([tel[0], tel[1], tel[2], tel[3]]) - 2,
            )
        };
        if len < 1 || len as usize + header > tel.len() || len > 0xFFFF {
            self.log(|| format!("*** Invalid data length: {len}"));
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
        send: &[u8],
        (answer, pending): (Duration, Retry),
    ) -> Result<std::result::Result<Vec<u8>, ErrorCode>> {
        if !send.is_empty() {
            self.nr78.clear();
            let tel = &send[..bmw_fast_len(send)?];
            self.log_tel(tel, "Send");
            let code = if self.doip {
                self.send_retry(send, "SendDoIpData", Self::send_doip)?
            } else {
                self.send_retry(send, "SendEnetData", Self::send_hsfz)?
            };
            if code != ErrorCode::NONE {
                let text = if code == IFH(9) {
                    "*** Gateway error"
                } else {
                    "*** Sending failed"
                };
                self.log(|| text.into());
                return Ok(Err(code));
            }
        }
        loop {
            let icom = self.host.as_ref().is_some_and(|h| h.kind == ConnType::Icom);
            let timeout = if self.nr78.is_empty() {
                answer
            } else {
                pending.time
            };
            let add = if icom {
                self.set.add_receive_timeout_icom
            } else {
                self.set.add_receive_timeout
            };
            let Some(tel) = self.receive_data(timeout + add) else {
                self.log(|| "*** No data received".into());
                if self.doip {
                    // request new routing activation
                    self.rx.lock().routing = Routing::None;
                }
                return Ok(Err(IFH(9)));
            };
            self.log_tel(&tel, "Resp");
            let at = match (tel[0] & 0x3F, tel[3]) {
                (0, 0) => 6,
                (0, _) => 4,
                _ => 3,
            };
            let data = &tel[at..tel.len() - 1];
            let wait = data.len() == 3 && data[0] == 0x7F && data[2] == 0x78;
            self.update_nr78(tel[2], wait, pending.count);
            // a final answer ends the reception, even if other control units are still pending
            if !wait || self.nr78.is_empty() {
                return Ok(Ok(tel));
            }
        }
    }

    /// `Nr78DictAdd`, `Nr78DictRemove`
    fn update_nr78(&mut self, addr: u8, wait: bool, retries: u32) {
        let known = self
            .nr78
            .iter()
            .position(|n| n.0 == addr)
            .map(|i| self.nr78.swap_remove(i).1);
        let text = match (wait, known) {
            (true, Some(n)) if n < retries => {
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
        self.log(|| text);
    }

    /// `ObdTrans`
    fn transmit(
        &mut self,
        send: &[u8],
        times: Option<(Duration, Retry)>,
    ) -> Result<std::result::Result<Vec<u8>, ErrorCode>> {
        if !self.online() {
            return Ok(Err(IFH(19)));
        }
        let Some(times) = times else {
            return Ok(Err(IFH(3)));
        };
        let mut left = if self.session.live.retries {
            self.repeats
        } else {
            0
        };
        loop {
            let r = self.transmit_once(send, times)?;
            if r.is_ok() || r == Err(IFH(3)) || send.is_empty() || left == 0 {
                return Ok(r);
            }
            left -= 1;
        }
    }

    /// `ReadIgnitionControlState`.  The original closes the control connection two seconds after its
    /// last use, here it is replaced when it is used again later than that.
    fn read_ignition(&mut self) -> Option<bool> {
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
                self.set.control_port.into()
            };
            self.log(|| format!("TcpControlConnect: '{}':{port}", host.ip));
            match self.open_tcp(host.ip, port) {
                Ok(s) => self.control = Some((s, Instant::now())),
                Err(e) => {
                    self.log(|| format!("TcpControlConnect exception: {e}"));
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
    fn read_ini(&mut self, path: &str) {
        self.session
            .log
            .ifh(|| format!("Using ENET ini file at: '{path}'"));
        let Ok(ini) = IniFile::load(path) else {
            return;
        };
        let get = |s: &str, k: &str| ini.get(s, k).filter(|v| !v.is_empty()).map(String::from);
        let Some(host) = get("XEthernet", "RemoteHost").filter(|h| Self::is_ipv4(h)) else {
            return;
        };
        self.session
            .log
            .ifh(|| format!("Using remote host from ini file: '{host}'"));
        self.set.host = host.as_str().into();
        for (section, key, name, target) in [
            (
                "XEthernet",
                "DiagnosticPort",
                "diagnostic port",
                &mut self.set.diagnostic_port,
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
            ("SSL", "SSLPORT", "DoIpSslPort port", &mut self.set.tls_port),
        ] {
            if let Some(v) = get(section, key) {
                *target = u16::parse(&v);
                let v = *target;
                self.session
                    .log
                    .ifh(|| format!("Using {name} from ini file: {v}"));
            }
        }
        if let Some(v) = get("SSL", "SecurityPath") {
            self.session
                .log
                .ifh(|| format!("Using DoIpSslSecurityPath from ini file: '{v}'"));
            self.paths.trusted = v;
        }
        if let Some(v) = get("XEthernet", "VehicleProtocol") {
            self.session
                .log
                .ifh(|| format!("Using vehicle protocol from ini file: '{v}'"));
            self.set.protocols = Setting::parse(&v);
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

const VERSION: u32 = 0x0707;
const PORT_VALUE: u32 = 0x0301;

impl EdInterface for EnetInterface {
    fn session(&mut self) -> &mut Session {
        &mut self.session
    }
    fn simulation(&mut self) -> Option<&mut Simulation> {
        None
    }

    fn connect(&mut self) -> Result<()> {
        self.repeats = 0;
        self.parameter = CommParameter::Missing;
        // a failed connection is not an error yet, the first transmission raises it
        self.connect_net(false).map(drop)
    }

    fn disconnect(&mut self) -> Result<()> {
        self.disconnect_net(false);
        Ok(())
    }

    fn connected(&self) -> bool {
        self.is_connected()
    }

    fn transmit_data(&mut self, send: &[u8]) -> Result<Vec<u8>> {
        let times = self.parameter.times(&self.session.log);
        self.ensure_connection()?;
        let r = self.transmit(send, times)?;
        if r == Err(IFH(3)) {
            self.reconnect_required = true;
        }
        Ok(r?)
    }

    fn raw_data(&mut self, send: &[u8]) -> Result<Vec<u8>> {
        self.session.log.data(send, "Send Raw");
        Ok(Vec::new())
    }

    fn transmit_cancel(&mut self, cancel: bool) {
        self.rx.cancel.store(cancel, Ordering::Relaxed);
    }

    fn set_comm_repeats(&mut self, repeats: u32) {
        self.repeats = repeats;
    }

    fn set_comm_parameter(&mut self, par: Option<Vec<u32>>) -> Result<()> {
        self.nr78.clear();
        let name = self.interface_name();
        self.parameter.set(&name, &self.set, &self.session.log, par)
    }

    fn set_comm_answer_len(&mut self, len: [i16; 2]) {
        log_answer_len(&self.session.log, len);
    }

    fn interface_type(&self) -> &str {
        "ENET"
    }
    fn interface_version(&self) -> u32 {
        VERSION
    }
    fn interface_name(&self) -> String {
        interface_name(self.rplus.as_deref())
    }

    fn state(&mut self) -> Result<Vec<u8>> {
        self.check_connected()?;
        Ok(Vec::new())
    }

    fn loop_test(&mut self) -> Result<bool> {
        self.session.log.text("Loop test");
        self.check_connected()?;
        Ok(false)
    }

    fn battery_voltage(&mut self) -> Result<i32> {
        self.session.log.text("Read battery voltage");
        self.check_connected()?;
        Ok(self.set.battery_voltage)
    }

    fn ignition_voltage(&mut self) -> Result<i32> {
        self.session.log.text("Read ignition voltage");
        self.ensure_connection()?;
        self.check_connected()?;
        match self.read_ignition() {
            Some(on) => Ok(if on { self.set.ignition_voltage } else { 0 }),
            None => Err(IFH(3).into()),
        }
    }

    fn get_port(&mut self, _index: u32) -> u32 {
        PORT_VALUE
    }
}

/// An ENET interface without a vehicle
struct EnetSimulation {
    session: Session,
    rplus: Option<String>,
    set: Enet,
    parameter: CommParameter,
    simulation: Simulation,
}

impl EdInterface for EnetSimulation {
    fn session(&mut self) -> &mut Session {
        &mut self.session
    }
    fn simulation(&mut self) -> Option<&mut Simulation> {
        Some(&mut self.simulation)
    }

    fn connect(&mut self) -> Result<()> {
        self.parameter = CommParameter::Missing;
        self.simulation.load_interface(&mut self.session, "ENET");
        Ok(())
    }

    fn disconnect(&mut self) -> Result<()> {
        self.simulation.unload_interface();
        Ok(())
    }

    fn connected(&self) -> bool {
        self.simulation.connected
    }

    fn transmit_data(&mut self, send: &[u8]) -> Result<Vec<u8>> {
        let log = &self.session.log;
        let bmw_fast = self.parameter.times(log).is_some();
        let addr = SimAddr::default();
        let r = self.simulation.transmit(log, send, addr, bmw_fast)?;
        Ok(r.ok_or(IFH(9))?)
    }

    fn raw_data(&mut self, send: &[u8]) -> Result<Vec<u8>> {
        self.session.log.data(send, "Send Raw");
        Ok(Vec::new())
    }

    fn set_comm_parameter(&mut self, par: Option<Vec<u32>>) -> Result<()> {
        let name = self.interface_name();
        self.parameter.set(&name, &self.set, &self.session.log, par)
    }

    fn set_comm_answer_len(&mut self, len: [i16; 2]) {
        log_answer_len(&self.session.log, len);
    }

    fn interface_type(&self) -> &str {
        "ENET"
    }
    fn interface_version(&self) -> u32 {
        VERSION
    }
    fn interface_name(&self) -> String {
        interface_name(self.rplus.as_deref())
    }

    fn state(&mut self) -> Result<Vec<u8>> {
        self.simulation.check()?;
        Ok(Vec::new())
    }

    fn loop_test(&mut self) -> Result<bool> {
        self.session.log.text("Loop test");
        self.simulation.check()?;
        Ok(false)
    }

    fn battery_voltage(&mut self) -> Result<i32> {
        self.session.log.text("Read battery voltage");
        self.simulation.ubat()
    }

    fn ignition_voltage(&mut self) -> Result<i32> {
        self.session.log.text("Read ignition voltage");
        self.simulation.ignition()
    }

    fn get_port(&mut self, _index: u32) -> u32 {
        PORT_VALUE
    }
}
