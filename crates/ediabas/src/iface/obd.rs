//! `EdInterfaceObd` with its variants `EdInterfaceEdic` and `EdInterfaceAds`.

use super::comm::{
    Edic, Settings, Status, ISO_TP_RESPONSE_OFFSET, KWP1281_INIT_LONG_DELAY, TRANS_BUFFER_SIZE,
};
use super::line::{LineFeatures, LineProtocol};
use super::params::{
    Adapter, EdicCommand, Parameters, Protocol, Retry, TesterPresent, Timing, Transport,
    DEFAULT_ANSWER_TIME,
};
use super::vehicle::Vehicle;
use super::{
    log_answer_len, log_words, AdapterInfo, EdInterface, Failure, Result, Session, Simulation, IFH,
};
use crate::config::Config;
use crate::dotnet::format_f64;
use crate::format::string_to_value;
use crate::settings::{settings, Setting};
use crate::simfile::SimAddr;
use std::sync::Arc;
use std::time::Duration;

/// What an OBD, EDIC or ADS interface is connected to.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum Port {
    /// There is none, which is sufficient for a simulation.
    #[default]
    None,
    /// Serial port, for example `/dev/ttyUSB0` or `COM3`
    Serial(String),
    /// Adapter with the replacement firmware at a Bluetooth serial port, for example `/dev/rfcomm0`
    Bluetooth(String),
    /// Adapter with the replacement firmware in the network: `<ip>` or `<ip>:<port>`.  `None` stands
    /// for an adapter this computer has a direct wireless connection to: `192.168.4.1` in the
    /// network of an ESP-Link module, `192.168.0.10` otherwise.
    DeepObdWifi(Option<String>),
    /// ELM327 compatible adapter in the network: `<ip>` or `<ip>:<port>`.  `None` stands for the
    /// address `192.168.0.10`, which these adapters usually have.
    Elm327Wifi(Option<String>),
}

pub(super) const BLUETOOTH: &str = "BLUETOOTH";
pub(super) const DEEP_OBD_WIFI: &str = "DEEPOBDWIFI";
pub(super) const ELM327_WIFI: &str = "ELM327WIFI";

/// The text form of the original.  What does not look like an adapter is a serial port.
impl From<&str> for Port {
    fn from(text: &str) -> Self {
        let (kind, address) = match text.split_once(':') {
            Some((k, a)) => (k, Some(a.to_string())),
            None => (text, None),
        };
        match (kind, address) {
            ("", None) => Port::None,
            (BLUETOOTH, Some(a)) => Port::Bluetooth(a),
            (DEEP_OBD_WIFI, a) => Port::DeepObdWifi(a),
            (ELM327_WIFI, a) => Port::Elm327Wifi(a),
            _ => Port::Serial(text.into()),
        }
    }
}

impl std::fmt::Display for Port {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (kind, address) = match self {
            Port::None => return Ok(()),
            Port::Serial(p) => return f.write_str(p),
            Port::Bluetooth(p) => (BLUETOOTH, Some(p)),
            Port::DeepObdWifi(a) => (DEEP_OBD_WIFI, a.as_ref()),
            Port::Elm327Wifi(a) => (ELM327_WIFI, a.as_ref()),
        };
        match address {
            Some(a) => write!(f, "{kind}:{a}"),
            None => f.write_str(kind),
        }
    }
}

impl Setting for Port {
    fn parse(text: &str) -> Self {
        text.into()
    }
    fn text(&self) -> crate::error::Result<String> {
        Ok(self.to_string())
    }
}

/// Numbers with `:` in between
impl Setting for Vec<u32> {
    fn parse(text: &str) -> Self {
        text.split(':')
            .map(|p| string_to_value(p).0 as u32)
            .collect()
    }
    fn text(&self) -> crate::error::Result<String> {
        Ok(self
            .iter()
            .map(|v| v.to_string())
            .collect::<Vec<_>>()
            .join(":"))
    }
}

settings! {
    /// Settings of an OBD, EDIC or ADS interface
    pub struct Obd {
        port: Port = Port::None, ["ObdComPort"];
        /// Abilities of the cable at a serial port.  The default is that of the original, which does
        /// not suit plain K-line cables for protocols with a 5 baud initialization.
        features: LineFeatures = LineFeatures::default();
        /// The interface has only an on/off signal for the battery; this is the voltage for "on" in mV.
        battery_voltage: i32 = 12000, ["ObdBatteryVoltage"];
        /// The same for the ignition
        ignition_voltage: i32 = 12000, ["ObdIgnitionVoltage"];
        /// Keeps the connection to an adapter with the replacement firmware for the next instance of
        /// the same environment.
        keep_open: bool = false, ["ObdKeepConnectionOpen"];
        /// Time added to all receive timeouts
        add_receive_timeout: Duration = Duration::from_millis(20), ["ObdAddRecTimeout"];
        /// Correction of the time that DTR stays active after sending in ms, for ports without FTDI chip
        dtr_time_com: f64 = 0.3, ["ObdDtrTimeCorrCom"];
        /// The same for FTDI chips, only shown in the trace
        dtr_time_ftdi: f64 = 0.3, ["ObdDtrTimeCorrFtdi"];
        /// Only shown in the trace
        ftdi_bit_bang: bool = false, ["ObdFtdiBitBang"];
        /// Protocols (first communication parameter) that are refused
        disabled_concepts: Vec<u32> = Vec::new(), ["ObdDisabledConcepts"];
        /// Status mask that replaces 0x0C when error memories are read by service 0x19 (EDIC)
        dtc_status_override: Option<u8> = None, ["ObdUdsDtcStatusOverride"];
        /// CAN ID that replaces that of the control unit (EDIC)
        ecu_can_id_override: Option<u16> = None, ["ObdUdsEcuCanIdOverride"];
        /// CAN ID that replaces that of the tester (EDIC)
        tester_can_id_override: Option<u16> = None, ["ObdUdsTesterCanIdOverride"];
    }
}

impl Obd {
    pub fn new(port: Port) -> Self {
        Obd {
            port,
            ..Default::default()
        }
    }

    /// Part of the trace
    fn describe(&self) -> String {
        format!(
            "CorrCom={}, CorrFtdi={}, RecTimeout={}",
            format_f64(self.dtr_time_com),
            format_f64(self.dtr_time_ftdi),
            self.add_receive_timeout.as_millis()
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kind {
    Obd,
    Edic,
    Ads,
}

/// Where the telegrams go
enum Link {
    Vehicle(Vehicle),
    Simulation(Simulation),
}

pub(crate) struct ObdInterface {
    kind: Kind,
    session: Session,
    set: Obd,
    link: Link,
    status: Arc<Status>,
    /// The numbers behind the parameters
    words: Option<Vec<u32>>,
    p: Parameters,
    edic: Edic,
    /// `CommRepeats`
    repeats: u32,
    /// `CommAnswerLen`
    answer_len: [i16; 2],
}

impl ObdInterface {
    pub fn new(
        kind: Kind,
        mut set: Obd,
        session: Session,
        config: &Config,
        simulation: Option<Simulation>,
    ) -> Self {
        let get = |name: &str| config.get(name).map(String::from);
        if set.port == Port::None {
            let own = match kind {
                Kind::Obd => None,
                Kind::Edic => get("EdicComPort"),
                Kind::Ads => get("AdsComPort"),
            };
            set.port = own.map_or(Port::None, |p| p.as_str().into());
        }
        set.read(&get);
        let status = Arc::<Status>::default();
        ObdInterface {
            kind,
            link: match simulation {
                Some(s) => Link::Simulation(s),
                None => {
                    let log = session.log.clone();
                    Link::Vehicle(Vehicle::new(kind, set.clone(), log, status.clone()))
                }
            },
            session,
            set,
            status,
            words: None,
            p: Parameters::default(),
            edic: Edic::default(),
            repeats: 0,
            answer_len: [0; 2],
        }
    }

    /// Makes the current parameters known to the communication thread.
    fn settings(&self) -> Settings {
        Settings {
            p: self.p.clone(),
            edic: self.edic.clone(),
            retries: self.session.live.retries,
            repeats: self.repeats,
            sgbd_name: self.session.sgbd_name.clone(),
        }
    }

    /// `StopCommThread`
    fn stop_thread(&mut self) {
        self.session.log.text("Stop comm thread");
        let settings = self.settings();
        if let Link::Vehicle(v) = &mut self.link {
            v.stop(settings);
        }
    }

    fn is_frequent(&self) -> bool {
        matches!(&self.link, Link::Vehicle(v) if v.is_frequent())
    }

    fn store_answer_len(&mut self, len: [i16; 2]) {
        self.answer_len = len;
        if let Link::Vehicle(v) = &mut self.link {
            v.set_answer_len(len);
        }
    }

    /// Addresses that select the answers of a simulation
    fn set_address(&mut self, set: impl FnOnce(&mut SimAddr)) {
        if let Link::Simulation(s) = &mut self.link {
            set(&mut s.addr);
        }
    }

    fn set_retry(&mut self, init_delay: Option<Duration>, add_retries: u32) {
        if let Link::Vehicle(v) = &mut self.link {
            v.set_retry(init_delay, add_retries);
        }
    }

    fn is_edic(&self) -> bool {
        self.kind == Kind::Edic
    }

    /// `CommParameter` setter
    fn apply_parameter(&mut self, new: Option<Vec<u32>>) -> Result<()> {
        self.stop_thread();
        self.words = new;
        let words = self.words.clone();
        let edic = words.as_ref().is_some_and(|w| w.first() == Some(&0));
        if self.is_edic() {
            if let Some(w) = &words {
                if w.is_empty() || (w.len() > 4 && w[0] == 0 && w[4] == 0) {
                    log_words(&self.session.log, w, || "EDIC CommParameter ignored".into());
                    return Ok(());
                }
            }
        }
        self.store_answer_len([0; 2]);
        self.p = Parameters {
            timing: if edic {
                self.p.timing
            } else {
                Timing::default()
            },
            ..Default::default()
        };
        match &mut self.link {
            Link::Vehicle(v) => v.reset_protocol(),
            Link::Simulation(s) => s.addr = SimAddr::default(),
        }
        self.status.set_connected(false);
        self.status.set_key_bytes(Vec::new());
        let Some(words) = words else { return Ok(()) };
        if words.is_empty() {
            self.session.log.text("*** Parameter length too short: 0");
            return Err(IFH(41).into());
        }
        log_words(&self.session.log, &words, || {
            format!(
                "{} CommParameter Port={}, {}, BitBang={}",
                self.interface_name(),
                self.set.port,
                self.set.describe(),
                if self.set.ftdi_bit_bang {
                    "True"
                } else {
                    "False"
                }
            )
        });
        if self.set.disabled_concepts.contains(&words[0]) {
            self.session
                .log
                .ifh(|| format!("*** Concept {:04X} disabled", words[0]));
            return Err(IFH(14).into());
        }
        let adapter = Adapter {
            edic: self.is_edic(),
            // a simulation is like a serial port
            echo: match &self.link {
                Link::Vehicle(v) => v.echo(),
                Link::Simulation(_) => self.kind != Kind::Ads,
            },
        };
        let (parameters, problem) = match Parameters::parse(&words, adapter, self.p.timing) {
            Ok(p) => (p, None),
            Err(r) => (*r.parameters, Some(r.problem)),
        };
        self.p = parameters;
        self.store_answer_len([self.p.answer_len, 0]);
        self.status.set_connected(self.p.connected);
        if let Some(problem) = problem {
            if let Some(m) = problem.message() {
                self.session.log.text(&m);
            }
            return Err(problem.into());
        }
        if let Some(Protocol::Kwp1281 { wake } | Protocol::Concept3 { wake }) = self.p.protocol {
            self.set_address(|a| a.wake = Some(wake.into()));
        }
        if let Some(t) = self.p.transport() {
            return self.set_transport(t);
        }
        if self.p.default_time() {
            self.session.log.ifh(|| {
                let time = DEFAULT_ANSWER_TIME.as_millis();
                format!("No timeout specified, using: {time}")
            });
        }
        let settings = self.settings();
        let Link::Vehicle(v) = &mut self.link else {
            return Ok(());
        };
        v.start(settings);
        if v.set_line(self.p.line) {
            return Ok(());
        }
        Err(IFH(41).into())
    }

    /// Prepares the adapter for the CAN protocols of an EDIC.
    fn set_transport(&mut self, transport: Transport) -> Result<()> {
        let (protocol, name) = match transport {
            Transport::Tp20 => (LineProtocol::Tp20, "TP2.0"),
            Transport::IsoTp => (LineProtocol::IsoTp, "ISO-TP"),
            _ => return Ok(()),
        };
        let Link::Vehicle(v) = &mut self.link else {
            return Ok(());
        };
        if !v.set_protocol(protocol, 500000) {
            self.session
                .log
                .ifh(|| format!("*** Set {name} protocol failed"));
            if let Err(e) = self.session.tolerate(IFH(41)) {
                // the job ends here, but the next one can go on with these parameters
                self.p.send_dtr = false;
                self.p.has_key_bytes = false;
                self.p.supports_frequent = false;
                return Err(e.into());
            }
        }
        Ok(())
    }

    /// EDIC commands selected by the second answer length; `false` for data transmission
    fn edic_command(&mut self, send: &[u8]) -> Result<bool> {
        let command = self.answer_len[1] as u16;
        if command == 0 {
            return Ok(false);
        }
        if self.p.transport() == Some(Transport::Unsupported) {
            self.session.log.text("*** EDIC transport unsupported");
            return Err(IFH(11).into());
        }
        let words = self.words.as_deref().unwrap_or_default();
        let command = EdicCommand::parse(command, words, send)?;
        let timing = command.timing();
        let log = self.session.log.clone();
        match command {
            EdicCommand::Transmit => return Ok(false),
            EdicCommand::Other => {}
            EdicCommand::KLine {
                tester,
                ecu,
                w,
                p,
                interval,
                telegram,
            } => {
                (self.edic.tester, self.edic.ecu) = (tester, ecu);
                self.set_address(|a| a.ecu = Some(ecu.into()));
                log.ifh(|| format!("EDIC Tester: {tester:02X}, Ecu: {ecu:02X}"));
                let list = |times: &[Duration]| {
                    let texts: Vec<_> = times.iter().map(|t| t.as_millis().to_string()).collect();
                    texts.join(" ")
                };
                log.ifh(|| format!("EDIC W1-W5: {}", list(&w)));
                log.ifh(|| format!("EDIC P1-P4: {}", list(&p)));
                self.edic.w = w;
                self.set_keep_alive(interval, telegram)?;
                self.set_retry(Some(KWP1281_INIT_LONG_DELAY), 1);
            }
            EdicCommand::WakeAddress(wake) => {
                self.edic.wake = wake;
                let ecu = Some(self.edic.ecu.into());
                self.set_address(|a| {
                    *a = SimAddr {
                        ecu,
                        wake: Some(wake.into()),
                    }
                });
                log.ifh(|| format!("EDIC Wake: {wake:02X}"));
            }
            EdicCommand::Tp20 { wake, tester, ecu } => {
                (self.edic.wake, self.edic.tester, self.edic.ecu) = (wake, tester, ecu);
                self.set_address(|a| {
                    *a = SimAddr {
                        ecu: Some(ecu.into()),
                        wake: Some(wake.into()),
                    }
                });
                log.ifh(|| format!("EDIC CAN: {wake:02X}, Tester: {tester:02X}, Ecu: {ecu:02X}"));
                self.set_retry(None, 3);
                self.status
                    .set_key_bytes(vec![0xDA, 0x8F, wake, 0x54, 0x50]);
            }
            EdicCommand::IsoTp {
                tester,
                ecu,
                answer,
                pending,
                interval,
                telegram,
            } => {
                (self.edic.tester_can, self.edic.ecu_can) = (tester, ecu);
                self.set_address(|a| a.ecu = Some(ecu.into()));
                log.ifh(|| format!("EDIC ISO-TP: Tester: {tester:03X}, Ecu: {ecu:03X}"));
                self.set_keep_alive(interval, telegram)?;
                self.set_retry(None, 3);
                self.session.log.ifh(|| {
                    let (a, b) = (answer.as_millis(), pending.as_millis());
                    format!("EDIC UDS P2={a}, P2Ext={b}")
                });
                self.p.timing = Timing {
                    answer,
                    end: Duration::from_millis(200),
                    interbyte: Duration::ZERO,
                    regeneration: Duration::ZERO,
                    pending: Retry {
                        time: pending,
                        count: 50,
                    },
                    // the original does not touch the others
                    ..self.p.timing
                };
            }
        }
        if let Some(t) = timing {
            self.p.timing = t;
        }
        Ok(true)
    }

    fn set_keep_alive(&mut self, interval: Duration, telegram: TesterPresent) -> Result<()> {
        let keep_alive = &mut self.edic.keep_alive;
        keep_alive.interval = interval;
        self.session
            .log
            .ifh(|| format!("EDIC Tester present time: {}", interval.as_millis()));
        telegram.store(&mut keep_alive.telegram)?;
        let log = &self.session.log;
        log.data(&keep_alive.telegram, "EDIC tester present");
        Ok(())
    }

    /// Data transmission in simulation mode
    fn transmit_simulated(&mut self, send: &[u8]) -> Result<Vec<u8>> {
        let Link::Simulation(sim) = &mut self.link else {
            return Err(IFH(56).into());
        };
        let mut request = send.to_vec();
        let mut addr = sim.addr;
        let transport = self.p.transport();
        if transport == Some(Transport::IsoTp) {
            if send.is_empty() {
                // tester present check
                if !self.edic.keep_alive.telegram.is_empty() {
                    let r = sim.transmit(
                        &self.session.log,
                        &self.edic.keep_alive.telegram,
                        addr,
                        false,
                    )?;
                    if matches!(r.as_deref(), Some([0x7E]) | Some([0x7E, 0xF1])) {
                        return Ok(Vec::new());
                    }
                    return Err(IFH(9).into());
                }
                return Ok(Vec::new());
            }
            if let (Some(v), [0x19, 0x02, 0x0C]) = (self.set.dtc_status_override, &request[..]) {
                request[2] = v;
                self.session
                    .log
                    .ifh(|| format!("Overriding UDS DTC status with {v:02X}"));
            }
            if let Some(v) = self.set.ecu_can_id_override {
                addr.ecu = Some(v.into());
                self.session
                    .log
                    .ifh(|| format!("Overriding UDS ECU CAN ID with {v:04X}"));
            }
        } else if send.is_empty() && transport == Some(Transport::Tp20) {
            let r = sim.transmit(&self.session.log, &[0x3E], addr, false)?;
            if matches!(r.as_deref(), Some([0x81, 0xF1, _, 0x7E, _])) {
                return Ok(Vec::new());
            }
            return Err(IFH(9).into());
        } else if send.is_empty() && transport == Some(Transport::KLine) {
            if sim.key_bytes(&self.session.log, addr)?.is_none() {
                return Err(IFH(9).into());
            }
            return Ok(Vec::new());
        }
        let Some(answer) = sim.transmit(
            &self.session.log,
            &request,
            addr,
            self.p.protocol == Some(Protocol::BmwFast),
        )?
        else {
            return Err(IFH(9).into());
        };
        if transport == Some(Transport::IsoTp) {
            let mut r = vec![0; ISO_TP_RESPONSE_OFFSET];
            r[..2].copy_from_slice(&self.edic.tester_can.to_le_bytes());
            r[15] = 1;
            r[16] = answer.len() as u8;
            r[17] = (answer.len() >> 8) as u8;
            r.extend(answer);
            return Ok(r);
        }
        Ok(answer)
    }

    /// Fails with IFH-0056 without a connection.
    fn check_connected(&self) -> Result<()> {
        if self.connected() {
            Ok(())
        } else {
            Err(IFH(56).into())
        }
    }
}

impl EdInterface for ObdInterface {
    fn session(&mut self) -> &mut Session {
        &mut self.session
    }

    fn simulation(&mut self) -> Option<&mut Simulation> {
        match &mut self.link {
            Link::Vehicle(_) => None,
            Link::Simulation(s) => Some(s),
        }
    }

    fn ecu_connected(&self) -> bool {
        self.status.connected()
    }

    fn adapter_info(&mut self) -> AdapterInfo {
        match &mut self.link {
            Link::Vehicle(v) => v.adapter_info(),
            Link::Simulation(_) => AdapterInfo::default(),
        }
    }

    fn connect(&mut self) -> Result<()> {
        self.words = None;
        self.store_answer_len([0; 2]);
        self.repeats = 0;
        let kind = self.interface_type().to_string();
        match &mut self.link {
            Link::Vehicle(v) => v.connect(&self.session),
            Link::Simulation(s) => {
                s.load_interface(&mut self.session, &kind);
                Ok(())
            }
        }
    }

    fn disconnect(&mut self) -> Result<()> {
        self.stop_thread();
        match &mut self.link {
            Link::Vehicle(v) => v.disconnect(&self.session),
            Link::Simulation(s) => s.unload_interface(),
        }
        Ok(())
    }

    fn reset(&mut self) -> Result<()> {
        if !self.connected() {
            self.session.tolerate(IFH(56))?;
        }
        self.apply_parameter(None)
    }

    fn boot(&mut self) -> Result<()> {
        if !self.is_edic() && self.is_frequent() {
            self.session
                .log
                .text("Ignoring interface boot in frequent mode");
            return Ok(());
        }
        self.apply_parameter(None)
    }

    fn connected(&self) -> bool {
        match &self.link {
            Link::Vehicle(v) => v.is_connected(),
            Link::Simulation(s) => s.connected,
        }
    }

    fn transmit_data(&mut self, send: &[u8]) -> Result<Vec<u8>> {
        if self.is_edic() {
            if self.answer_len[1] == 0x84 {
                self.stop_frequent()?;
            }
            if self.is_frequent() {
                self.session.log.text("*** Frequent mode active");
                return Err(IFH(6).into());
            }
            self.session.log.data(send, "Send EDIC");
            if self.edic_command(send)? {
                return Ok(Vec::new());
            }
        } else if self.is_frequent() {
            self.session
                .log
                .text("Frequent mode active, stopping before transmission");
            self.stop_frequent()?;
        }
        if self.words.is_none() {
            return Err(IFH(6).into());
        }
        if send.len() > TRANS_BUFFER_SIZE {
            return Err(IFH(31).into());
        }
        let settings = self.settings();
        match &mut self.link {
            Link::Vehicle(v) => v.transmit(settings, Some(send.to_vec())),
            Link::Simulation(_) => self.transmit_simulated(send),
        }
    }

    fn transmit_frequent(&mut self, send: &[u8]) -> Result<()> {
        self.session.log.data(send, "Send Frequent");
        if self.words.is_none() || !self.p.supports_frequent || send.is_empty() {
            if self.words.is_some() {
                let m = if self.p.supports_frequent {
                    "No frequent send data"
                } else {
                    "Frequent not supported"
                };
                self.session.log.text(m);
            }
            return Err(IFH(6).into());
        }
        let edic = self.is_edic();
        let settings = self.settings();
        match &mut self.link {
            Link::Vehicle(v) => {
                if edic && v.is_frequent() {
                    self.session.log.text("Frequent mode active");
                    return Err(IFH(6).into());
                }
                if send.len() > TRANS_BUFFER_SIZE {
                    return Err(Failure::Malformed);
                }
                v.set_frequent(settings, send)?;
                self.session.log.text("Frequent mode started");
            }
            Link::Simulation(s) => {
                s.frequent = None;
                s.frequent = s.transmit(&self.session.log, send, s.addr, false)?;
            }
        }
        Ok(())
    }

    fn receive_frequent(&mut self) -> Result<Vec<u8>> {
        self.session.log.text("ReceiveFrequent");
        if self.words.is_none() {
            return Err(IFH(6).into());
        }
        if !self.p.supports_frequent {
            return Ok(Vec::new());
        }
        let edic = self.is_edic();
        let settings = self.settings();
        match &mut self.link {
            Link::Vehicle(v) => {
                if edic && !v.is_frequent() {
                    self.session.log.text("Frequent mode not active");
                    return Ok(Vec::new());
                }
                let r = v.transmit(settings, Some(Vec::new()))?;
                self.session.log.data(&r, "Frequent");
                Ok(r)
            }
            Link::Simulation(s) => Ok(s.frequent.clone().unwrap_or_default()),
        }
    }

    fn stop_frequent(&mut self) -> Result<()> {
        self.session.log.text("StopFrequent");
        if let Link::Simulation(s) = &mut self.link {
            s.frequent = None;
            return Ok(());
        }
        if self.is_edic() {
            let settings = self.settings();
            if let Link::Vehicle(v) = &mut self.link {
                v.set_frequent(settings, &[])?;
            }
        } else {
            self.stop_thread();
        }
        self.session.log.text("Frequent mode stopped");
        Ok(())
    }

    fn raw_data(&mut self, send: &[u8]) -> Result<Vec<u8>> {
        self.session.log.data(send, "Send Raw");
        let r: Vec<u8> = match (self.is_edic(), send) {
            (true, [0xF1, 0x07]) => vec![0x00, 0x00, 0xFF],
            (true, [0x2E, 0x00]) => {
                let (a, b) = if self.status.connected() {
                    (0x02, 0x80)
                } else {
                    (0, 0)
                };
                vec![0x00, 0x00, a, b | 0x01, 0x00, 0x00]
            }
            (true, [0x24, 0x00, 0x80]) => vec![0x0B, 0x00],
            (false, [0xF1, 0x07]) => vec![0x05, 0x03, 0x00],
            _ => Vec::new(),
        };
        self.session.log.data(&r, "Resp Raw");
        Ok(r)
    }

    fn set_comm_parameter(&mut self, par: Option<Vec<u32>>) -> Result<()> {
        self.apply_parameter(par)
    }

    fn transmit_cancel(&mut self, cancel: bool) {
        if let Link::Vehicle(v) = &self.link {
            v.set_cancel(cancel);
        }
    }

    fn set_comm_repeats(&mut self, repeats: u32) {
        self.repeats = repeats;
    }

    fn needs_functional_addresses(&self) -> bool {
        matches!(&self.link, Link::Vehicle(v) if v.needs_functional_addresses())
    }

    fn set_functional_addresses(&mut self, addr: Vec<u8>) {
        if let Link::Vehicle(v) = &mut self.link {
            v.set_functional_addresses(addr);
        }
    }

    fn set_comm_answer_len(&mut self, len: [i16; 2]) {
        self.store_answer_len(len);
        log_answer_len(&self.session.log, len);
    }

    fn interface_type(&self) -> &str {
        match self.kind {
            Kind::Obd => "OBD",
            Kind::Edic => "EDIC",
            Kind::Ads => "ADS",
        }
    }
    fn interface_version(&self) -> u32 {
        if self.is_edic() {
            63
        } else {
            209
        }
    }
    fn interface_name(&self) -> String {
        if self.kind == Kind::Obd {
            "STD:OBD".into()
        } else {
            self.interface_type().into()
        }
    }

    fn key_bytes(&mut self) -> Result<Vec<u8>> {
        self.session.log.text("Read key bytes");
        self.check_connected()?;
        let settings = self.settings();
        if let Link::Vehicle(v) = &mut self.link {
            v.start(settings.clone());
        }
        if self.words.is_none() || !self.p.has_key_bytes {
            return Ok(Vec::new());
        }
        let r = match &mut self.link {
            Link::Vehicle(v) => {
                if !self.status.connected() {
                    // starts the communication with the telegram of the last request
                    v.transmit(settings, None)?;
                }
                self.status.key_bytes()
            }
            Link::Simulation(s) => match s.key_bytes(&self.session.log, s.addr)? {
                Some(k) => k,
                None => {
                    let stored = self.status.key_bytes();
                    if stored.is_empty() {
                        return Ok(stored);
                    }
                    stored
                }
            },
        };
        self.session.log.data(&r, "KeyBytes");
        Ok(r)
    }

    fn state(&mut self) -> Result<Vec<u8>> {
        self.check_connected()?;
        let Link::Vehicle(v) = &mut self.link else {
            return Err(IFH(19).into());
        };
        Ok(vec![0x00, if v.dsr_state()? { 0x00 } else { 0x30 }])
    }

    fn loop_test(&mut self) -> Result<bool> {
        self.session.log.text("Loop test");
        self.check_connected().map(|()| true)
    }

    fn battery_voltage(&mut self) -> Result<i32> {
        self.session.log.text("Read battery voltage");
        self.check_connected()?;
        let v = match &mut self.link {
            Link::Vehicle(v) => v,
            Link::Simulation(s) => return s.ubat(),
        };
        let voltage = if v.dsr_state()? {
            self.set.battery_voltage
        } else {
            0
        };
        self.session
            .log
            .ifh(|| format!("Battery voltage: {voltage}"));
        Ok(voltage)
    }

    fn ignition_voltage(&mut self) -> Result<i32> {
        self.session.log.text("Read ignition voltage");
        self.check_connected()?;
        let edic = self.is_edic();
        let v = match &mut self.link {
            Link::Vehicle(v) => v,
            Link::Simulation(s) => return s.ignition(),
        };
        let fast = self.p.protocol == Some(Protocol::BmwFast);
        if !v.has_ignition_status() || edic || (self.p.protocol.is_some() && !fast) {
            let voltage = if v.dsr_state()? {
                self.set.ignition_voltage
            } else {
                0
            };
            self.session
                .log
                .ifh(|| format!("Ignition voltage from DSR: {voltage}"));
            return Ok(voltage);
        }
        self.session.log.text("Read ignition status from interface");
        if !fast {
            self.p.protocol = Some(Protocol::BmwFast);
            if !v.set_protocol(LineProtocol::Uart, 115200) {
                self.session.log.text("Set interface func failed");
                return Ok(0);
            }
        }
        let request = [0x82, 0xF1, 0xF1, 0xFA, 0xFA];
        let settings = self.settings();
        let Link::Vehicle(v) = &mut self.link else {
            return Err(IFH(56).into());
        };
        let r = match v.transmit(settings, Some(request.to_vec())) {
            Ok(r) => r,
            Err(Failure::Code(_)) => {
                let m = "Read ignition status failed, assume active";
                self.session.log.text(m);
                return Ok(self.set.ignition_voltage);
            }
            Err(e) => return Err(e),
        };
        let on = match r[..] {
            [_, _, _, 0xFA, status, value, _, ..] => {
                // CAN enabled and status present, else K-line
                let present = status & 0x03 == 0x03;
                self.session.log.ifh(|| {
                    if present {
                        "Status present"
                    } else {
                        "Status not present"
                    }
                    .into()
                });
                !present || value & 0x0C == 0x04
            }
            _ => {
                self.session.log.data(&r, "Ignition RxData");
                false
            }
        };
        let voltage = if on { self.set.ignition_voltage } else { 0 };
        self.session
            .log
            .ifh(|| format!("Ignition voltage: {voltage}"));
        Ok(voltage)
    }
}
