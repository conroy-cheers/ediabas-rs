//! `EdInterfaceObd` with its variants `EdInterfaceEdic` and `EdInterfaceAds`.

use super::comm::{
    lock, Comm, Command, Edic, Settings, Shared, Worker, ISO_TP_RESPONSE_OFFSET,
    KWP1281_INIT_LONG_DELAY, TRANS_BUFFER_SIZE,
};
use super::line::{Control, Line, LineConfig, LineFeatures, LineProtocol, SerialLine};
use super::params::{
    Adapter, EdicCommand, KeepAlive, LineSetup, Parameters, Protocol, Retry, Timing, Transport,
    DEFAULT_ANSWER_TIME,
};
use super::{
    adapter::{Bluetooth, CustomWifi},
    elm::ElmWifi,
};
use super::{
    log_answer_len, log_words, AdapterInfo, EdInterface, Failure, Result, Session, Simulation, IFH,
};
use crate::config::Config;
use crate::dotnet::{format_f64, starts_with_ignore_case};
use crate::format::string_to_value;
use crate::log::Log;
use crate::settings::{settings, Setting};
use crate::simfile::SimAddr;
use serialport::SerialPort;
use std::sync::{atomic::Ordering::SeqCst, Arc, Mutex, MutexGuard};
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

const BLUETOOTH: &str = "BLUETOOTH";
const DEEP_OBD_WIFI: &str = "DEEPOBDWIFI";
const ELM327_WIFI: &str = "ELM327WIFI";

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

/// Position in the store for lines
#[derive(Clone, Copy, PartialEq, Eq)]
enum LineKind {
    Serial,
    Bluetooth,
    Elm,
    Wifi,
}

impl LineKind {
    /// Adapters are also recognized with other spellings than those of [`Port`].
    fn of(port: &str) -> Self {
        let is = |id: &str| starts_with_ignore_case(port, id);
        if is(BLUETOOTH) {
            LineKind::Bluetooth
        } else if is(ELM327_WIFI) {
            LineKind::Elm
        } else if is(DEEP_OBD_WIFI) {
            LineKind::Wifi
        } else {
            LineKind::Serial
        }
    }
}

/// The lines of an [`Environment`](crate::Environment) that are not used by an interface, so that an
/// open connection (`ObdKeepConnectionOpen`) and the state of the adapter outlive the interface.
#[derive(Default)]
pub(crate) struct LineStore(Mutex<[Option<Line>; 4]>);

impl LineStore {
    fn take(&self, kind: LineKind, log: &Log) -> Line {
        let stored = lock(&self.0)[kind as usize].take();
        let mut line = stored.unwrap_or_else(|| match kind {
            LineKind::Serial => Line::Serial(SerialLine::default()),
            LineKind::Bluetooth => Line::Adapter(Box::new(Bluetooth::new(log.clone()))),
            LineKind::Elm => Line::Adapter(Box::new(ElmWifi::new(log.clone()))),
            LineKind::Wifi => Line::Adapter(Box::new(CustomWifi::new(log.clone()))),
        });
        if let Line::Adapter(a) = &mut line {
            a.attach(log.clone());
        }
        line
    }

    fn put(&self, kind: LineKind, line: Line) {
        lock(&self.0)[kind as usize] = Some(line);
    }
}

pub(crate) struct ObdInterface {
    kind: Kind,
    session: Session,
    sim: Simulation,
    /// The numbers behind the parameters
    words: Option<Vec<u32>>,
    p: Parameters,
    edic: Edic,
    /// Belongs to the communication thread while it handles a request
    comm: Arc<Mutex<Comm>>,
    shared: Arc<Shared>,
    worker: Option<Worker>,
    line_kind: LineKind,
    /// The line of the last connection
    last_kind: LineKind,
    connected: bool,
    has_ignition_status: bool,
    control: Option<Arc<Control>>,
    dsr: Option<Box<dyn SerialPort>>,
    set: Obd,
    /// Text form of the port
    com_port: String,
}

impl ObdInterface {
    pub fn new(kind: Kind, mut set: Obd, session: Session, config: &Config) -> Self {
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
        let comm = Comm::new(kind, session.log.clone(), set.clone());
        ObdInterface {
            kind,
            session,
            sim: Simulation::default(),
            words: None,
            p: Parameters::default(),
            edic: Edic::default(),
            shared: comm.shared.clone(),
            comm: Arc::new(Mutex::new(comm)),
            worker: None,
            line_kind: LineKind::Serial,
            last_kind: LineKind::Serial,
            connected: false,
            has_ignition_status: false,
            control: None,
            dsr: None,
            com_port: set.port.to_string(),
            set,
        }
    }

    fn comm(&self) -> MutexGuard<'_, Comm> {
        lock(&self.comm)
    }

    /// Returns the line to the store
    fn release_line(&mut self) {
        let line = std::mem::take(&mut self.comm().line);
        self.session.env.lines().put(self.line_kind, line);
        self.line_kind = LineKind::Serial;
        (self.control, self.dsr) = (None, None);
    }

    /// `StopCommThread`
    fn stop_thread(&mut self) {
        self.session.log.text("Stop comm thread");
        if self.worker.is_some() {
            self.push_settings();
        }
        if let Some(w) = self.worker.take() {
            w.stop();
        }
        if self.shared.frequent() != 0 {
            self.session.log.text("Stopping frequent mode");
            self.comm().stop_frequent();
        }
    }

    /// `StartCommThread`
    fn start_thread(&mut self) {
        if self.worker.is_none() {
            self.session.log.text("Start comm thread");
            self.worker = Worker::start(self.comm.clone()).ok();
        }
        self.push_settings();
    }

    /// Makes the current parameters known to the communication thread
    fn push_settings(&self) {
        *lock(&self.shared.settings) = Some(Settings {
            p: self.p.clone(),
            edic: self.edic.clone(),
            retries: self.session.live.retries,
            sgbd_name: self.session.sgbd_name.clone(),
        });
    }

    /// Starts the thread if necessary and waits until it has done the request
    fn request(&mut self, command: Command, send: Option<&[u8]>) -> Result<Vec<u8>> {
        self.start_thread();
        let Some(w) = &self.worker else {
            return Err(IFH(30).into());
        };
        if let Some(r) = w.request(command, send) {
            return Ok(r?);
        }
        self.worker = None;
        self.comm().repair();
        Err(Failure::Malformed)
    }

    /// The setting of baud rate and signals in the `CommParameter` setter
    fn set_line(&mut self) -> bool {
        let LineSetup {
            baud,
            even_parity,
            dtr,
        } = self.p.line;
        let mut c = self.comm();
        let ok = match &mut c.line {
            Line::Adapter(a) => {
                let ok = a.set_config(LineConfig::new(LineProtocol::Uart, baud, even_parity));
                if !ok {
                    return false;
                }
                a.set_interbyte_time(Duration::ZERO);
                ok
            }
            Line::Serial(s) => s
                .configure(baud, even_parity)
                .and_then(|_| s.update_lines(dtr, false))
                .is_ok(),
        };
        (c.baud, c.even_parity) = (baud, even_parity);
        ok
    }

    /// `GetDsrState`
    fn dsr_state(&mut self) -> Result<bool> {
        let state = match (&self.control, &mut self.dsr) {
            (Some(c), _) => c.is_open().then_some(true),
            (None, Some(p)) => p.read_data_set_ready().ok(),
            (None, None) => None,
        };
        state.ok_or(IFH(19).into())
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
        self.shared.set_answer_len([0; 2]);
        self.p = Parameters {
            timing: if edic {
                self.p.timing
            } else {
                Timing::default()
            },
            ..Default::default()
        };
        self.comm().reset_protocol();
        self.sim.addr = SimAddr::default();
        let Some(words) = words else { return Ok(()) };
        if words.is_empty() {
            self.session.log.text("*** Parameter length too short: 0");
            return Err(IFH(41).into());
        }
        log_words(&self.session.log, &words, || {
            format!(
                "{} CommParameter Port={}, {}, BitBang={}",
                self.interface_name(),
                self.com_port,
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
            echo: self.comm().echo(),
        };
        let (parameters, problem) = match Parameters::parse(&words, adapter, self.p.timing) {
            Ok(p) => (p, None),
            Err(r) => (*r.parameters, Some(r.problem)),
        };
        self.p = parameters;
        self.shared.set_answer_len([self.p.answer_len, 0]);
        self.shared.set_connected(self.p.connected);
        if let Some(problem) = problem {
            if let Some(m) = problem.message() {
                self.session.log.text(&m);
            }
            return Err(problem.into());
        }
        if let Some(Protocol::Kwp1281 { wake } | Protocol::Concept3 { wake }) = self.p.protocol {
            self.sim.addr.wake = Some(wake.into());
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
        if self.simulated() {
            return Ok(());
        }
        self.start_thread();
        if self.set_line() {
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
        if self.simulated() {
            return Ok(());
        }
        let done = match &mut self.comm().line {
            Line::Adapter(a) => a.set_config(LineConfig::new(protocol, 500000, false)),
            Line::Serial(_) => false,
        };
        if !done {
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
        let command = self.shared.answer_len(1) as u16;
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
        let log = &self.session.log;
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
                self.sim.addr.ecu = Some(ecu.into());
                log.ifh(|| format!("EDIC Tester: {tester:02X}, Ecu: {ecu:02X}"));
                let list = |times: &[Duration]| {
                    let texts: Vec<_> = times.iter().map(|t| t.as_millis().to_string()).collect();
                    texts.join(" ")
                };
                log.ifh(|| format!("EDIC W1-W5: {}", list(&w)));
                log.ifh(|| format!("EDIC P1-P4: {}", list(&p)));
                self.edic.w = w;
                self.set_keep_alive(interval, telegram)?;
                self.shared.set_retry(Some(KWP1281_INIT_LONG_DELAY), 1);
            }
            EdicCommand::WakeAddress(wake) => {
                self.edic.wake = wake;
                self.sim.addr = SimAddr {
                    ecu: Some(self.edic.ecu.into()),
                    wake: Some(wake.into()),
                };
                log.ifh(|| format!("EDIC Wake: {wake:02X}"));
            }
            EdicCommand::Tp20 { wake, tester, ecu } => {
                (self.edic.wake, self.edic.tester, self.edic.ecu) = (wake, tester, ecu);
                self.sim.addr = SimAddr {
                    ecu: Some(ecu.into()),
                    wake: Some(wake.into()),
                };
                log.ifh(|| format!("EDIC CAN: {wake:02X}, Tester: {tester:02X}, Ecu: {ecu:02X}"));
                self.shared.set_retry(None, 3);
                *lock(&self.shared.key_bytes) = vec![0xDA, 0x8F, wake, 0x54, 0x50];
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
                self.sim.addr.ecu = Some(ecu.into());
                log.ifh(|| format!("EDIC ISO-TP: Tester: {tester:03X}, Ecu: {ecu:03X}"));
                self.set_keep_alive(interval, telegram)?;
                self.shared.set_retry(None, 3);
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

    fn set_keep_alive(&mut self, interval: Duration, telegram: Option<Vec<u8>>) -> Result<()> {
        self.edic.keep_alive.interval = interval;
        self.session
            .log
            .ifh(|| format!("EDIC Tester present time: {}", interval.as_millis()));
        let telegram = telegram.ok_or(Failure::Malformed)?;
        self.session.log.data(&telegram, "EDIC tester present");
        self.edic.keep_alive = KeepAlive { interval, telegram };
        Ok(())
    }

    /// Data transmission in simulation mode
    fn transmit_simulated(&mut self, send: &[u8]) -> Result<Vec<u8>> {
        let mut request = send.to_vec();
        let mut addr = self.sim.addr;
        let transport = self.p.transport();
        if transport == Some(Transport::IsoTp) {
            if send.is_empty() {
                // tester present check
                if !self.edic.keep_alive.telegram.is_empty() {
                    let r = self.sim.transmit(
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
            let r = self.sim.transmit(&self.session.log, &[0x3E], addr, false)?;
            if matches!(r.as_deref(), Some([0x81, 0xF1, _, 0x7E, _])) {
                return Ok(Vec::new());
            }
            return Err(IFH(9).into());
        } else if send.is_empty() && transport == Some(Transport::KLine) {
            if self.sim.key_bytes(&self.session.log, addr)?.is_none() {
                return Err(IFH(9).into());
            }
            return Ok(Vec::new());
        }
        let Some(answer) = self.sim.transmit(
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

    fn simulated(&self) -> bool {
        self.session.simulation.is_some()
    }
}

impl EdInterface for ObdInterface {
    fn session(&mut self) -> &mut Session {
        &mut self.session
    }

    fn ecu_connected(&self) -> bool {
        self.shared.connected()
    }

    fn adapter_info(&mut self) -> AdapterInfo {
        let connected = self.connected;
        match &mut self.comm().line {
            Line::Adapter(a) if connected => AdapterInfo {
                version: a.version(),
                serial: a.serial(),
                voltage: a.voltage(),
            },
            _ => AdapterInfo::default(),
        }
    }

    fn sim(&self) -> &Simulation {
        &self.sim
    }
    fn sim_mut(&mut self) -> &mut Simulation {
        &mut self.sim
    }

    fn connect(&mut self) -> Result<()> {
        self.words = None;
        self.shared.set_answer_len([0; 2]);
        let kind = self.interface_type().to_string();
        self.sim.load_interface(&mut self.session, &kind);
        self.shared.repeats.store(0, SeqCst);
        if self.simulated() {
            return Ok(());
        }
        self.release_line();
        self.line_kind = LineKind::of(&self.com_port);
        self.last_kind = self.line_kind;
        self.has_ignition_status = false;
        let store = self.session.env.lines();
        let mut line = store.take(self.line_kind, &self.session.log);
        let opened = match &mut line {
            Line::Adapter(a) => {
                a.set_keep_open(self.session.live.keep_open);
                self.connected = a.connect(&self.com_port);
                self.control = Some(a.control());
                self.has_ignition_status = a.has_ignition_status();
                self.connected
            }
            Line::Serial(s) => {
                let was_open = s.is_open();
                let ok =
                    !self.com_port.is_empty() && (was_open || s.open(&self.com_port, 9600).is_ok());
                if ok {
                    self.dsr = s.monitor();
                    if !was_open {
                        self.comm().forget_last_comm();
                    }
                }
                ok
            }
        };
        let mut c = self.comm();
        c.line = line;
        c.connected();
        drop(c);
        if opened {
            Ok(())
        } else {
            Err(IFH(18).into())
        }
    }

    fn disconnect(&mut self) -> Result<()> {
        self.stop_thread();
        self.sim.unload_interface();
        if self.simulated() {
            return Ok(());
        }
        self.connected = false;
        if self.line_kind != self.last_kind {
            // a repeated disconnect goes to the adapter as well
            self.line_kind = self.last_kind;
            let line = self
                .session
                .env
                .lines()
                .take(self.line_kind, &self.session.log);
            self.comm().line = line;
        }
        match &mut self.comm().line {
            Line::Adapter(a) => {
                a.set_keep_open(self.session.live.keep_open);
                a.disconnect();
            }
            Line::Serial(s) => s.close(),
        }
        self.release_line();
        Ok(())
    }

    fn reset(&mut self) -> Result<()> {
        if !self.connected() {
            self.session.tolerate(IFH(56))?;
        }
        self.apply_parameter(None)
    }

    fn boot(&mut self) -> Result<()> {
        if !self.is_edic() && self.shared.frequent() != 0 {
            self.session
                .log
                .text("Ignoring interface boot in frequent mode");
            return Ok(());
        }
        self.apply_parameter(None)
    }

    fn connected(&self) -> bool {
        if self.simulated() {
            return self.sim.connected;
        }
        // without an adapter the serial port decides
        self.connected || self.dsr.is_some()
    }

    fn transmit_data(&mut self, send: &[u8]) -> Result<Vec<u8>> {
        if self.is_edic() {
            if self.shared.answer_len(1) == 0x84 {
                self.stop_frequent()?;
            }
            if self.shared.frequent() != 0 {
                self.session.log.text("*** Frequent mode active");
                return Err(IFH(6).into());
            }
            self.session.log.data(send, "Send EDIC");
            if self.edic_command(send)? {
                return Ok(Vec::new());
            }
        } else if self.shared.frequent() != 0 {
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
        if self.simulated() {
            return self.transmit_simulated(send);
        }
        self.request(Command::SingleTransmit, Some(send))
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
        if self.simulated() {
            self.sim.frequent = None;
            let addr = self.sim.addr;
            self.sim.frequent = self.sim.transmit(&self.session.log, send, addr, false)?;
            return Ok(());
        }
        if self.is_edic() && self.shared.frequent() != 0 {
            self.session.log.text("Frequent mode active");
            return Err(IFH(6).into());
        }
        if send.len() > TRANS_BUFFER_SIZE {
            return Err(Failure::Malformed);
        }
        self.request(Command::FrequentMode, Some(send))?;
        self.session.log.text("Frequent mode started");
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
        if self.simulated() {
            return Ok(self.sim.frequent.clone().unwrap_or_default());
        }
        if self.is_edic() && self.shared.frequent() == 0 {
            self.session.log.text("Frequent mode not active");
            return Ok(Vec::new());
        }
        let r = self.request(Command::SingleTransmit, Some(&[]))?;
        self.session.log.data(&r, "Frequent");
        Ok(r)
    }

    fn stop_frequent(&mut self) -> Result<()> {
        self.session.log.text("StopFrequent");
        self.sim.frequent = None;
        if !self.simulated() {
            if !self.is_edic() {
                self.stop_thread();
            } else {
                self.request(Command::FrequentMode, Some(&[]))?;
            }
            self.session.log.text("Frequent mode stopped");
        }
        Ok(())
    }

    fn raw_data(&mut self, send: &[u8]) -> Result<Vec<u8>> {
        self.session.log.data(send, "Send Raw");
        let r: Vec<u8> = match (self.is_edic(), send) {
            (true, [0xF1, 0x07]) => vec![0x00, 0x00, 0xFF],
            (true, [0x2E, 0x00]) => {
                let (a, b) = if self.shared.connected() {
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
        if let (Some(c), false) = (&self.control, self.simulated()) {
            c.set_cancel(cancel);
        }
    }

    fn set_comm_repeats(&mut self, repeats: u32) {
        self.shared.repeats.store(repeats, SeqCst);
    }

    fn needs_functional_addresses(&self) -> bool {
        self.line_kind == LineKind::Elm
    }

    fn set_functional_addresses(&mut self, addr: Vec<u8>) {
        if let Line::Adapter(a) = &mut self.comm().line {
            a.set_functional_addresses(addr);
        }
    }

    fn set_comm_answer_len(&mut self, len: [i16; 2]) {
        self.shared.set_answer_len(len);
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
        let simulation = self.simulated();
        if !simulation {
            self.start_thread();
        }
        if self.words.is_none() || !self.p.has_key_bytes {
            return Ok(Vec::new());
        }
        let stored = |s: &Shared| lock(&s.key_bytes).clone();
        let r = if simulation {
            let addr = self.sim.addr;
            match self.sim.key_bytes(&self.session.log, addr)? {
                Some(k) => k,
                None if stored(&self.shared).is_empty() => return Ok(Vec::new()),
                None => stored(&self.shared),
            }
        } else {
            if !self.shared.connected() {
                // starts the communication with the telegram of the last request
                self.request(Command::SingleTransmit, None)?;
            }
            stored(&self.shared)
        };
        self.session.log.data(&r, "KeyBytes");
        Ok(r)
    }

    fn state(&mut self) -> Result<Vec<u8>> {
        self.check_connected()?;
        Ok(vec![0x00, if self.dsr_state()? { 0x00 } else { 0x30 }])
    }

    fn loop_test(&mut self) -> Result<bool> {
        self.session.log.text("Loop test");
        self.check_connected().map(|()| true)
    }

    fn battery_voltage(&mut self) -> Result<i32> {
        self.session.log.text("Read battery voltage");
        if self.simulated() {
            return self.sim.ubat();
        }
        self.check_connected()?;
        let voltage = if self.dsr_state()? {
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
        if self.simulated() {
            return self.sim.ignition();
        }
        self.check_connected()?;
        let fast = self.p.protocol == Some(Protocol::BmwFast);
        if !self.has_ignition_status || self.is_edic() || (self.p.protocol.is_some() && !fast) {
            let voltage = if self.dsr_state()? {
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
            if let Line::Adapter(a) = &mut self.comm().line {
                if !a.set_config(LineConfig::new(LineProtocol::Uart, 115200, false)) {
                    self.session.log.text("Set interface func failed");
                    return Ok(0);
                }
            }
        }
        let request = [0x82, 0xF1, 0xF1, 0xFA, 0xFA];
        let r = match self.request(Command::SingleTransmit, Some(&request)) {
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
