//! `EdInterfaceObd` with its variants `EdInterfaceEdic` and `EdInterfaceAds`.

pub use super::line::LineFeatures;

use super::comm::{
    lock, Comm, Command, Edic, Settings, Shared, Tel, Worker, ISO_TP_RESPONSE_OFFSET,
    KWP1281_INIT_LONG_DELAY, TRANS_BUFFER_SIZE,
};
use super::line::{Control, Line, LineConfig, LineProtocol, SerialLine};
use super::{
    adapter::{Bluetooth, CustomWifi},
    elm::ElmWifi,
};
use super::{index_error, log_words, update_answer_len, EdInterface, Simulation, IFH, NO_VOLTAGE};
use crate::ctx::{Ctx, Log, LogLevel};
use crate::dotnet::starts_with_ignore_case;
use crate::error::{Error, ErrorCode, Result};
use crate::format::{string_to_float, string_to_value};
use crate::simfile::SimAddr;
use serialport::SerialPort;
use std::sync::{atomic::Ordering::SeqCst, Arc, Mutex, MutexGuard};

const DEFAULT_STD_TIMEOUT: i32 = 60000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Obd,
    Edic,
    Ads,
}

/// `ParTransmitFunc`
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Protocol {
    Ds2,
    Kwp1281,
    Concept3,
    Kwp2000,
    Kwp2000Bmw,
    Kwp2000S,
    BmwFast,
    Tp16,
    Tp20,
    IsoTp,
    Unsupported,
}

/// Transmission parameters (`ParXxx`), all times in ms.
#[derive(Clone, Debug, Default)]
pub(crate) struct Params {
    pub protocol: Option<Protocol>,
    pub timeout_std: i32,
    pub timeout_tel_end: i32,
    pub interbyte_time: i32,
    pub regen_time: i32,
    pub timeout_nr78: i32,
    pub retry_nr78: i32,
    pub request_time_nr21: i32,
    pub request_time_nr23: i32,
    pub retry_nr21: i32,
    pub retry_nr23: i32,
    pub wake_address: u8,
    pub tester_present_time: i32,
    pub tester_present: Tel,
    pub start_comm: Tel,
    /// `ParSendSetDtr`: DTR switches the transmitter
    pub send_set_dtr: bool,
    pub checksum_by_user: bool,
    pub checksum_no_check: bool,
    pub has_key_bytes: bool,
    pub support_frequent: bool,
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
    fn of(port: &str) -> Self {
        let is = |id: &str| starts_with_ignore_case(port, id);
        if is("BLUETOOTH") {
            LineKind::Bluetooth
        } else if is("ELM327WIFI") {
            LineKind::Elm
        } else if is("DEEPOBDWIFI") {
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

pub struct ObdInterface {
    kind: Kind,
    sim: Simulation,
    par: Option<Vec<u32>>,
    p: Params,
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
    com_port: String,
    params_text: String,
    bit_bang: bool,
    dtc_status_override: i32,
    ecu_can_override: i32,
    disabled: Vec<i32>,
    battery_voltage: i64,
    ignition_voltage: i64,
    features: LineFeatures,
}

impl ObdInterface {
    pub fn new(kind: Kind) -> Self {
        let comm = Comm::new(kind, Log::none());
        ObdInterface {
            kind,
            sim: Simulation::default(),
            par: None,
            p: Params::default(),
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
            com_port: String::new(),
            params_text: String::new(),
            bit_bang: false,
            dtc_status_override: -1,
            ecu_can_override: -1,
            disabled: Vec::new(),
            battery_voltage: 12000,
            ignition_voltage: 12000,
            features: LineFeatures::default(),
        }
    }

    /// Properties of the K-line adapter at a serial port
    pub fn set_line_features(&mut self, features: LineFeatures) {
        self.features = features;
    }

    /// `IsEcuConnected`
    pub fn ecu_connected(&self) -> bool {
        self.shared.connected()
    }

    /// `AdapterVersion`, `AdapterSerial` and `AdapterVoltage` of an adapter with the firmware of the
    /// original project
    pub fn adapter_info(&mut self) -> (Option<i32>, Option<Vec<u8>>, Option<f64>) {
        if !self.connected {
            return (None, None, None);
        }
        match &mut self.comm().line {
            Line::Adapter(a) => (a.version(), a.serial(), a.voltage()),
            Line::Serial(_) => (None, None, None),
        }
    }

    fn comm(&self) -> MutexGuard<'_, Comm> {
        lock(&self.comm)
    }

    /// Returns the line to the store
    fn release_line(&mut self, ctx: &Ctx) {
        let line = std::mem::take(&mut self.comm().line);
        ctx.env.lines().put(self.line_kind, line);
        self.line_kind = LineKind::Serial;
        (self.control, self.dsr) = (None, None);
    }

    /// `StopCommThread`
    fn stop_thread(&mut self, ctx: &mut Ctx) {
        ctx.log(LogLevel::Ifh, || "Stop comm thread".into());
        if self.worker.is_some() {
            self.push_settings(ctx);
        }
        if let Some(w) = self.worker.take() {
            w.stop();
        }
        if self.shared.frequent() != 0 {
            ctx.log(LogLevel::Ifh, || "Stopping frequent mode".into());
            self.comm().stop_frequent();
        }
    }

    /// `StartCommThread`
    fn start_thread(&mut self, ctx: &mut Ctx) {
        if self.worker.is_none() {
            ctx.log(LogLevel::Ifh, || "Start comm thread".into());
            self.worker = Worker::start(self.comm.clone()).ok();
        }
        self.push_settings(ctx);
    }

    /// Makes the current parameters known to the communication thread
    fn push_settings(&self, ctx: &Ctx) {
        *lock(&self.shared.settings) = Some(Settings {
            p: self.p.clone(),
            edic: self.edic.clone(),
            no_retries: ctx
                .config("RetryComm")
                .is_some_and(|v| string_to_value(v).0 == 0),
            sgbd_name: ctx.sgbd_name.clone(),
        });
    }

    /// Starts the thread if necessary and waits until it has done the request
    fn request(
        &mut self,
        ctx: &mut Ctx,
        command: Command,
        send: Option<&[u8]>,
    ) -> Result<std::result::Result<Vec<u8>, ErrorCode>> {
        self.start_thread(ctx);
        let Some(w) = &self.worker else {
            return Ok(Err(IFH(30)));
        };
        if let Some(r) = w.request(command, send) {
            return Ok(r);
        }
        self.worker = None;
        self.comm().repair();
        Err(index_error())
    }

    /// The setting of baud rate and signals in the `CommParameter` setter
    fn set_line(&mut self, baud: i32, even: bool, dtr: bool) -> bool {
        let mut c = self.comm();
        let ok = match &mut c.line {
            Line::Adapter(a) => {
                let ok = a.set_config(LineConfig::new(LineProtocol::Uart, baud, even));
                if !ok {
                    return false;
                }
                a.set_interbyte_time(0);
                ok
            }
            Line::Serial(s) => s
                .configure(baud, even)
                .and_then(|_| s.update_lines(dtr, false))
                .is_ok(),
        };
        (c.baud, c.even_parity) = (baud, even);
        ok
    }

    /// `GetDsrState`
    fn dsr_state(&mut self, ctx: &mut Ctx) -> Result<bool> {
        let state = match (&self.control, &mut self.dsr) {
            (Some(c), _) => c.is_open().then_some(true),
            (None, Some(p)) => p.read_data_set_ready().ok(),
            (None, None) => None,
        };
        if state.is_none() {
            ctx.set_error(IFH(19))?;
        }
        Ok(state.unwrap_or(false))
    }

    fn is_edic(&self) -> bool {
        self.kind == Kind::Edic
    }

    /// `EvalChecksumPar` for an optional parameter
    fn eval_checksum(&mut self, par: &[u32], index: usize) {
        if let Some(v) = par.get(index) {
            self.p.checksum_by_user = v & 1 == 0;
            self.p.checksum_no_check = v & 2 != 0;
        }
    }

    /// Timing parameters of the concepts 1, 2, 3, 5 and 6
    fn std_times(&mut self, par: &[u32]) -> Result<()> {
        self.p.timeout_std = par[5] as i32;
        self.p.regen_time = par[6] as i32;
        // the original accepts 7 parameters for some concepts, but reads 8
        self.p.timeout_tel_end = *par.get(7).ok_or_else(index_error)? as i32;
        Ok(())
    }

    /// `CommParameter` setter
    fn apply_parameter(&mut self, ctx: &mut Ctx, new: Option<Vec<u32>>) -> Result<()> {
        self.stop_thread(ctx);
        self.par = new;
        let par = self.par.clone();
        let edic_par = par.as_ref().is_some_and(|p| p.first() == Some(&0));
        if self.is_edic() {
            if let Some(p) = &par {
                if p.is_empty() || (p.len() > 4 && p[0] == 0 && p[4] == 0) {
                    log_words(ctx, p, || "EDIC CommParameter ignored".into());
                    return Ok(());
                }
            }
        }
        self.shared.set_answer_len([0; 2]);
        self.p = if edic_par {
            let old = std::mem::take(&mut self.p);
            Params {
                timeout_std: old.timeout_std,
                timeout_tel_end: old.timeout_tel_end,
                interbyte_time: old.interbyte_time,
                regen_time: old.regen_time,
                timeout_nr78: old.timeout_nr78,
                retry_nr78: old.retry_nr78,
                request_time_nr21: old.request_time_nr21,
                request_time_nr23: old.request_time_nr23,
                retry_nr21: old.retry_nr21,
                retry_nr23: old.retry_nr23,
                ..Default::default()
            }
        } else {
            Params::default()
        };
        self.comm().reset_protocol();
        self.sim.addr = SimAddr::default();
        let Some(par) = par else { return Ok(()) };
        if par.is_empty() {
            ctx.log(LogLevel::Ifh, || "*** Parameter length too short: 0".into());
            return ctx.set_error(IFH(41));
        }
        log_words(ctx, &par, || {
            format!(
                "{} CommParameter Port={}, {}, BitBang={}",
                self.interface_name(),
                self.com_port,
                self.params_text,
                if self.bit_bang { "True" } else { "False" }
            )
        });
        let concept = par[0];
        if let Some(d) = self.disabled.iter().find(|&&d| d as i64 == concept as i64) {
            ctx.log(LogLevel::Ifh, || format!("*** Concept {d:04X} disabled"));
            return ctx.set_error(IFH(14));
        }
        let echo = self.comm().echo();
        let simulation = Simulation::active(ctx);
        let n = par.len();
        let mut std_timeout = false;
        // settings of the line for the concepts, with DTR during idle times
        let mut baud = par.get(1).map_or(0, |&v| v as i32);
        let mut even = false;
        let mut dtr = false;
        match concept {
            0x0000 => {
                if !self.is_edic() {
                    ctx.log(LogLevel::Ifh, || "*** No EDIC simulation mode".into());
                    return ctx.set_error(IFH(14));
                }
                if n < 5 {
                    ctx.log(LogLevel::Ifh, || {
                        format!("*** Concept 0 parameter length too short: {n}")
                    });
                    return ctx.set_error(IFH(41));
                }
                self.p.protocol = Some(match par[4] {
                    0x81 => Protocol::Kwp2000,
                    0xA4 => Protocol::Tp16,
                    0xA5 => Protocol::Tp20,
                    0xAA => Protocol::IsoTp,
                    _ => Protocol::Unsupported,
                });
                let protocol = match par[4] {
                    0xA5 => Some((LineProtocol::Tp20, "TP2.0")),
                    0xAA => Some((LineProtocol::IsoTp, "ISO-TP")),
                    _ => None,
                };
                if let (Some((protocol, name)), false) = (protocol, simulation) {
                    let done = match &mut self.comm().line {
                        Line::Adapter(a) => a.set_config(LineConfig::new(protocol, 500000, false)),
                        Line::Serial(_) => false,
                    };
                    if !done {
                        ctx.log(LogLevel::Ifh, || format!("*** Set {name} protocol failed"));
                        ctx.set_error(IFH(41))?;
                    }
                }
                self.p.send_set_dtr = true;
                self.p.has_key_bytes = true;
                self.p.support_frequent = true;
                return Ok(());
            }
            1..=3 => {
                if echo {
                    // only with ADS adapter
                    return ctx.set_error(IFH(6));
                }
                if n < 7 {
                    return ctx.set_error(IFH(41));
                }
                self.eval_checksum(&par, 9);
                let (len, protocol) = match concept {
                    1 => (-2, Protocol::Ds2),
                    2 => (1, Protocol::Kwp1281),
                    _ => (52, Protocol::Concept3),
                };
                self.shared.set_answer_len([len, 0]);
                if concept == 1 {
                    even = true;
                } else {
                    baud = 9600;
                    self.p.send_set_dtr = true;
                }
                self.p.protocol = Some(protocol);
                if concept != 1 {
                    self.p.wake_address = par[2] as u8;
                }
                self.std_times(&par)?;
                std_timeout = true;
                self.p.support_frequent = concept != 2;
                self.shared.set_connected(concept == 1);
                if concept != 1 {
                    self.p.has_key_bytes = true;
                    self.sim.addr.wake = Some(self.p.wake_address as i32);
                }
            }
            5 | 6 => {
                if n < 8 {
                    return ctx.set_error(IFH(41));
                }
                self.eval_checksum(&par, 9);
                self.shared.set_answer_len([-1, 0]);
                even = true;
                self.p.protocol = Some(Protocol::Ds2);
                self.std_times(&par)?;
                std_timeout = true;
                self.p.interbyte_time = par.get(8).map_or(0, |&v| v as i32);
                self.p.send_set_dtr = concept == 6 && !echo;
                self.p.support_frequent = true;
                self.shared.set_connected(true);
            }
            0x010B => {
                ctx.log(LogLevel::Ifh, || {
                    "*** Concept KWP2000 standard not implemented".into()
                });
                return ctx.set_error(IFH(14));
            }
            0x010C => {
                if n < 33 {
                    return ctx.set_error(IFH(41));
                }
                self.eval_checksum(&par, 33);
                self.p.protocol = Some(Protocol::Kwp2000Bmw);
                self.kwp_times(&par);
                self.p.tester_present_time = par[8] as i32;
                for (at, start) in [(9, false), (21, true)] {
                    let len = par[at] as i32;
                    if len > 11 {
                        return ctx.set_error(IFH(41));
                    }
                    let tel = Tel::new(&par[at + 1..][..len.max(0) as usize]);
                    *if start {
                        &mut self.p.start_comm
                    } else {
                        &mut self.p.tester_present
                    } = tel;
                }
                self.p.send_set_dtr = !echo;
                self.p.support_frequent = true;
                self.shared.set_connected(true);
            }
            0x010D => {
                if n < 7 {
                    return ctx.set_error(IFH(41));
                }
                self.eval_checksum(&par, 21);
                self.p.protocol = Some(Protocol::Kwp2000S);
                even = true;
                self.p.send_set_dtr = !echo;
                self.p.timeout_std = par[2] as i32;
                self.p.regen_time = par[3] as i32;
                self.p.timeout_tel_end = par[4] as i32;
                self.p.interbyte_time = par[5] as i32;
                self.p.timeout_nr78 = *par.get(7).ok_or_else(index_error)? as i32;
                self.p.retry_nr78 = par[6] as i32;
            }
            0x010F => {
                if n < 7 {
                    return ctx.set_error(IFH(41));
                }
                self.eval_checksum(&par, 7);
                self.p.protocol = Some(Protocol::BmwFast);
                dtr = echo;
                self.p.send_set_dtr = !echo;
                self.p.timeout_std = par[2] as i32;
                self.p.regen_time = par[3] as i32;
                self.p.timeout_tel_end = par[4] as i32;
                self.p.timeout_nr78 = par[6] as i32;
                self.p.retry_nr78 = par[5] as i32;
            }
            0x0110 => {
                if n < 30 {
                    return ctx.set_error(IFH(41));
                }
                self.p.protocol = Some(Protocol::BmwFast);
                dtr = echo;
                self.p.send_set_dtr = !echo;
                baud = 115200;
                self.p.timeout_std = par[7] as i32;
                self.p.timeout_tel_end = 10;
                self.p.regen_time = par[8] as i32;
                self.p.timeout_nr78 = par[9] as i32;
                self.p.retry_nr78 = par[10] as i32;
            }
            _ => {
                ctx.log(LogLevel::Ifh, || {
                    format!("*** Concept not implemented: {concept:04X}")
                });
                return ctx.set_error(IFH(14));
            }
        }
        if std_timeout && self.p.timeout_std <= 0 {
            self.p.timeout_std = DEFAULT_STD_TIMEOUT;
            ctx.log(LogLevel::Ifh, || {
                format!("No timeout specified, using: {DEFAULT_STD_TIMEOUT}")
            });
        }
        if simulation {
            return Ok(());
        }
        self.start_thread(ctx);
        if self.set_line(baud, even, dtr) {
            return Ok(());
        }
        ctx.set_error(IFH(41))
    }

    fn kwp_times(&mut self, par: &[u32]) {
        self.p.timeout_std = par[2] as i32;
        self.p.regen_time = par[3] as i32;
        self.p.timeout_tel_end = par[4] as i32;
        self.p.interbyte_time = par[5] as i32;
        self.p.timeout_nr78 = par[7] as i32;
        self.p.retry_nr78 = par[6] as i32;
    }

    /// EDIC commands selected by the second answer length; `Ok(None)` for data transmission
    fn edic_command(&mut self, ctx: &mut Ctx, send: &[u8]) -> Result<Option<Option<Vec<u8>>>> {
        let done = Ok(Some(Some(Vec::new())));
        let command = self.shared.answer_len(1);
        if command == 0 {
            return Ok(None);
        }
        if self.p.protocol == Some(Protocol::Unsupported) {
            ctx.log(LogLevel::Ifh, || "*** EDIC transport unsupported".into());
            ctx.set_error(IFH(11))?;
            return Ok(Some(None));
        }
        let par = self.par.clone().unwrap_or_default();
        let is = |len: usize, protocol: u32| par.len() >= len && par[4] == protocol;
        let word = |i: usize| par[i].wrapping_add(par[i + 1] << 8) as i32;
        let long = |i: usize| {
            (word(i) as u32)
                .wrapping_add(par[i + 2] << 16)
                .wrapping_add(par[i + 3] << 24) as i32
        };
        let tel = |i: usize, len: u8| -> Result<Tel> {
            Ok(Tel::new(
                par.get(i..i + len as usize).ok_or_else(index_error)?,
            ))
        };
        match command as u16 {
            1 => {
                if is(89, 0x81) {
                    self.edic.tester = par[88] as u8;
                    self.edic.ecu = par[5] as u8;
                    self.sim.addr.ecu = Some(self.edic.ecu as i32);
                    let (t, e) = (self.edic.tester, self.edic.ecu);
                    ctx.log(LogLevel::Ifh, || {
                        format!("EDIC Tester: {t:02X}, Ecu: {e:02X}")
                    });
                    let list = |a: usize, b: usize| {
                        (a..b)
                            .step_by(2)
                            .map(|i| word(i).to_string())
                            .collect::<Vec<_>>()
                            .join(" ")
                    };
                    ctx.log(LogLevel::Ifh, || format!("EDIC W1-W5: {}", list(23, 35)));
                    ctx.log(LogLevel::Ifh, || format!("EDIC P1-P4: {}", list(35, 43)));
                    self.edic.w1 = word(23);
                    self.edic.w2 = word(25);
                    self.edic.w3 = word(27);
                    self.edic.w4a = word(29);
                    self.edic.w4 = word(31);
                    self.edic.tester_present_time = word(60);
                    ctx.log(LogLevel::Ifh, || {
                        format!("EDIC Tester present time: {}", word(60))
                    });
                    if self.p.tester_present.len > 11 {
                        ctx.set_error(IFH(10))?;
                        return Ok(Some(None));
                    }
                    self.edic.tester_present = tel(49, par[47] as u8)?;
                    ctx.log_data(
                        LogLevel::Ifh,
                        self.edic.tester_present.data(),
                        "EDIC tester present",
                    );
                    self.shared.set_retry(Some(KWP1281_INIT_LONG_DELAY), 1);
                    self.p.timeout_std = word(37);
                    self.p.timeout_tel_end = word(35);
                    self.p.interbyte_time = word(41);
                    self.p.regen_time = word(39);
                    self.p.request_time_nr21 = 500;
                    self.p.request_time_nr23 = 500;
                    self.p.retry_nr21 = 240;
                    self.p.retry_nr23 = 240;
                    self.p.timeout_nr78 = 5000;
                    self.p.retry_nr78 = 50;
                }
                done
            }
            2 => {
                if is(6, 0x81) {
                    let wake = par[5] as u8 & 0x7F;
                    self.edic.wake = if wake.count_ones().is_multiple_of(2) {
                        wake | 0x80
                    } else {
                        wake
                    };
                    self.sim.addr = SimAddr {
                        ecu: Some(self.edic.ecu as i32),
                        wake: Some(self.edic.wake as i32),
                    };
                    let w = self.edic.wake;
                    ctx.log(LogLevel::Ifh, || format!("EDIC Wake: {w:02X}"));
                }
                done
            }
            4 => {
                if is(74, 0xA5) {
                    let (w, t, e) = (par[5] as u8, par[70] as u8, par[71] as u8);
                    (self.edic.wake, self.edic.tester, self.edic.ecu) = (w, t, e);
                    self.sim.addr = SimAddr {
                        ecu: Some(e as i32),
                        wake: Some(w as i32),
                    };
                    ctx.log(LogLevel::Ifh, || {
                        format!("EDIC CAN: {w:02X}, Tester: {t:02X}, Ecu: {e:02X}")
                    });
                    self.shared.set_retry(None, 3);
                    self.p.timeout_std = 600;
                    self.p.timeout_tel_end = 200;
                    self.p.interbyte_time = 0;
                    self.p.regen_time = 0;
                    self.p.request_time_nr21 = 1;
                    self.p.request_time_nr23 = 1;
                    self.p.retry_nr21 = 240;
                    self.p.retry_nr23 = 240;
                    self.p.timeout_nr78 = 2000;
                    self.p.retry_nr78 = 50;
                    *lock(&self.shared.key_bytes) = vec![0xDA, 0x8F, w, 0x54, 0x50];
                }
                done
            }
            0x91 => {
                if is(86, 0xAA) && send.len() >= 15 && send[1] == 0xAA {
                    let hi = *send.get(15).ok_or_else(index_error)?;
                    self.edic.tester_can = u16::from_le_bytes([send[14], hi]);
                    self.edic.ecu_can = u16::from_le_bytes([send[10], send[11]]);
                    self.sim.addr.ecu = Some(self.edic.ecu_can as i32);
                    let (t, e) = (self.edic.tester_can, self.edic.ecu_can);
                    ctx.log(LogLevel::Ifh, || {
                        format!("EDIC ISO-TP: Tester: {t:03X}, Ecu: {e:03X}")
                    });
                    self.edic.tester_present_time = word(72);
                    ctx.log(LogLevel::Ifh, || {
                        format!("EDIC Tester present time: {}", word(72))
                    });
                    if self.p.tester_present.len > 10 {
                        ctx.set_error(IFH(10))?;
                        return Ok(Some(None));
                    }
                    self.edic.tester_present = tel(77, par[76] as u8)?;
                    ctx.log_data(
                        LogLevel::Ifh,
                        self.edic.tester_present.data(),
                        "EDIC tester present",
                    );
                    self.shared.set_retry(None, 3);
                    self.p.timeout_std = long(48);
                    self.p.timeout_nr78 = long(56);
                    let (a, b) = (self.p.timeout_std, self.p.timeout_nr78);
                    ctx.log(LogLevel::Ifh, || format!("EDIC UDS P2={a}, P2Ext={b}"));
                    self.p.retry_nr78 = 50;
                    self.p.timeout_tel_end = 200;
                    self.p.interbyte_time = 0;
                    self.p.regen_time = 0;
                }
                done
            }
            0x10 | 0x82 | 0x84 => Ok(None),
            _ => done,
        }
    }

    /// Data transmission in simulation mode
    fn transmit_simulated(&mut self, ctx: &mut Ctx, send: &[u8]) -> Result<Option<Vec<u8>>> {
        let mut request = send.to_vec();
        let mut addr = self.sim.addr;
        let protocol = self.p.protocol;
        if self.is_edic() && protocol == Some(Protocol::IsoTp) {
            if send.is_empty() {
                // tester present check
                if self.edic.tester_present.len > 0 {
                    let r = self
                        .sim
                        .transmit(ctx, self.edic.tester_present.data(), addr, false)?;
                    if matches!(r.as_deref(), Some([0x7E]) | Some([0x7E, 0xF1])) {
                        return Ok(Some(Vec::new()));
                    }
                    ctx.set_error(IFH(9))?;
                    return Ok(None);
                }
                return Ok(Some(Vec::new()));
            }
            if self.dtc_status_override >= 0 && request == [0x19, 0x02, 0x0C] {
                request[2] = self.dtc_status_override as u8;
                let v = request[2];
                ctx.log(LogLevel::Ifh, || {
                    format!("Overriding UDS DTC status with {v:02X}")
                });
            }
            if self.ecu_can_override >= 0 {
                let v = self.ecu_can_override;
                addr.ecu = Some(v);
                ctx.log(LogLevel::Ifh, || {
                    format!("Overriding UDS ECU CAN ID with {v:04X}")
                });
            }
        } else if self.is_edic() && send.is_empty() && protocol == Some(Protocol::Tp20) {
            let r = self.sim.transmit(ctx, &[0x3E], addr, false)?;
            if matches!(r.as_deref(), Some([0x81, 0xF1, _, 0x7E, _])) {
                return Ok(Some(Vec::new()));
            }
            ctx.set_error(IFH(9))?;
            return Ok(None);
        } else if self.is_edic() && send.is_empty() && protocol == Some(Protocol::Kwp2000) {
            if self.sim.key_bytes(ctx, addr)?.is_none() {
                ctx.set_error(IFH(9))?;
                return Ok(None);
            }
            return Ok(Some(Vec::new()));
        }
        let Some(answer) =
            self.sim
                .transmit(ctx, &request, addr, protocol == Some(Protocol::BmwFast))?
        else {
            ctx.set_error(IFH(9))?;
            return Ok(None);
        };
        if self.is_edic() && protocol == Some(Protocol::IsoTp) {
            let mut r = vec![0; ISO_TP_RESPONSE_OFFSET];
            r[..2].copy_from_slice(&self.edic.tester_can.to_le_bytes());
            r[15] = 1;
            r[16] = answer.len() as u8;
            r[17] = (answer.len() >> 8) as u8;
            r.extend(answer);
            return Ok(Some(r));
        }
        Ok(Some(answer))
    }

    /// Fails with IFH-0056 (and `false` if that is masked) without a connection.
    fn check_connected(&self, ctx: &mut Ctx) -> Result<bool> {
        if self.connected(ctx) {
            return Ok(true);
        }
        ctx.set_error(IFH(56))?;
        Ok(false)
    }
}

impl EdInterface for ObdInterface {
    fn set_connection(&mut self, port: &str) {
        self.com_port = port.into();
    }

    fn sim(&self) -> &Simulation {
        &self.sim
    }
    fn sim_mut(&mut self) -> &mut Simulation {
        &mut self.sim
    }

    fn configure(&mut self, ctx: &mut Ctx) {
        // `StopCommThread` has no trace yet
        if let Some(w) = self.worker.take() {
            w.stop();
        }
        self.comm().stop_frequent();
        let number = |n: &str| ctx.config(n).map(|v| string_to_value(v).0);
        let mut c = lock(&self.comm);
        c.log = ctx.trace();
        (c.valid_kline, c.valid_can) = (false, false);
        let port = match self.kind {
            Kind::Obd => None,
            Kind::Edic => ctx.config("EdicComPort"),
            Kind::Ads => ctx.config("AdsComPort"),
        };
        if let Some(p) = port.or(ctx.config("ObdComPort")) {
            self.com_port = p.into();
        }
        if let Some(v) = number("ObdUdsDtcStatusOverride") {
            self.dtc_status_override = v as i32;
        }
        if let Some(v) = number("ObdUdsEcuCanIdOverride") {
            self.ecu_can_override = v as i32;
        }
        if let Some(v) = ctx.config("ObdDisabledConcepts") {
            self.disabled = v.split(':').map(|p| string_to_value(p).0 as i32).collect();
        }
        if let Some(v) = ctx.config("ObdDtrTimeCorrCom") {
            c.dtr_corr_com = string_to_float(v).0;
        }
        if let Some(v) = ctx.config("ObdDtrTimeCorrFtdi") {
            c.dtr_corr_ftdi = string_to_float(v).0;
        }
        if let Some(v) = number("ObdAddRecTimeout") {
            c.add_rec_timeout = v as i32;
        }
        if let Some(v) = number("ObdFtdiBitBang") {
            self.bit_bang = v != 0;
        }
        if let Some(v) = number("ObdUdsTesterCanIdOverride") {
            c.tester_can_override = v as i32;
        }
        if let Some(v) = number("ObdBatteryVoltage") {
            self.battery_voltage = v as i32 as i64;
        }
        if let Some(v) = number("ObdIgnitionVoltage") {
            self.ignition_voltage = v as i32 as i64;
        }
        (c.dtc_status_override, c.ecu_can_override) =
            (self.dtc_status_override, self.ecu_can_override);
        self.params_text = c.describe();
    }

    fn connect(&mut self, ctx: &mut Ctx) -> Result<bool> {
        self.par = None;
        self.shared.set_answer_len([0; 2]);
        let kind = self.interface_type().to_string();
        self.sim.load_interface(ctx, &kind);
        self.shared.repeats.store(0, SeqCst);
        if Simulation::active(ctx) {
            return Ok(true);
        }
        self.release_line(ctx);
        self.line_kind = LineKind::of(&self.com_port);
        self.last_kind = self.line_kind;
        self.has_ignition_status = false;
        let log = ctx.trace();
        let mut line = ctx.env.lines().take(self.line_kind, &log);
        let opened = match &mut line {
            Line::Adapter(a) => {
                a.set_keep_open(keep_open(ctx));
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
        c.log = log;
        c.line = line;
        c.features = self.features;
        c.connected();
        drop(c);
        if !opened {
            ctx.set_error(IFH(18))?;
        }
        Ok(opened)
    }

    fn disconnect(&mut self, ctx: &mut Ctx) -> Result<bool> {
        self.stop_thread(ctx);
        self.sim.unload_interface();
        if Simulation::active(ctx) {
            return Ok(true);
        }
        self.connected = false;
        if self.line_kind != self.last_kind {
            // a repeated disconnect goes to the adapter as well
            self.line_kind = self.last_kind;
            let line = ctx.env.lines().take(self.line_kind, &ctx.trace());
            self.comm().line = line;
        }
        let ok = match &mut self.comm().line {
            Line::Adapter(a) => {
                a.set_keep_open(keep_open(ctx));
                a.disconnect()
            }
            Line::Serial(s) => {
                s.close();
                true
            }
        };
        self.release_line(ctx);
        Ok(ok)
    }

    fn reset(&mut self, ctx: &mut Ctx) -> Result<bool> {
        self.check_connected(ctx)?;
        self.apply_parameter(ctx, None)?;
        Ok(true)
    }

    fn boot(&mut self, ctx: &mut Ctx) -> Result<bool> {
        if !self.is_edic() && self.shared.frequent() != 0 {
            ctx.log(LogLevel::Ifh, || {
                "Ignoring interface boot in frequent mode".into()
            });
            return Ok(false);
        }
        self.apply_parameter(ctx, None)?;
        Ok(true)
    }

    fn connected(&self, ctx: &Ctx) -> bool {
        if Simulation::active(ctx) {
            return self.sim.connected;
        }
        // without an adapter the serial port decides
        self.connected || self.dsr.is_some()
    }

    fn transmit_data(&mut self, ctx: &mut Ctx, send: &[u8]) -> Result<Option<Vec<u8>>> {
        if self.is_edic() {
            if self.shared.answer_len(1) == 0x84 {
                self.stop_frequent(ctx)?;
            }
            if self.shared.frequent() != 0 {
                ctx.log(LogLevel::Ifh, || "*** Frequent mode active".into());
                ctx.set_error(IFH(6))?;
                return Ok(None);
            }
            ctx.log_data(LogLevel::Ifh, send, "Send EDIC");
            if let Some(r) = self.edic_command(ctx, send)? {
                return Ok(r);
            }
        } else if self.shared.frequent() != 0 {
            ctx.log(LogLevel::Ifh, || {
                "Frequent mode active, stopping before transmission".into()
            });
            self.stop_frequent(ctx)?;
        }
        if self.par.is_none() {
            ctx.set_error(IFH(6))?;
            return Ok(None);
        }
        if send.len() > TRANS_BUFFER_SIZE {
            ctx.set_error(IFH(31))?;
            return Ok(None);
        }
        if Simulation::active(ctx) {
            return self.transmit_simulated(ctx, send);
        }
        let r = self.request(ctx, Command::SingleTransmit, Some(send))?;
        r.map(Some).or_else(|e| ctx.set_error(e).map(|_| None))
    }

    fn transmit_frequent(&mut self, ctx: &mut Ctx, send: &[u8]) -> Result<bool> {
        ctx.log_data(LogLevel::Ifh, send, "Send Frequent");
        if self.par.is_none() || !self.p.support_frequent || send.is_empty() {
            if self.par.is_some() {
                let m = if self.p.support_frequent {
                    "No frequent send data"
                } else {
                    "Frequent not supported"
                };
                ctx.log(LogLevel::Ifh, || m.into());
            }
            ctx.set_error(IFH(6))?;
            return Ok(false);
        }
        if Simulation::active(ctx) {
            self.sim.frequent = None;
            let addr = self.sim.addr;
            self.sim.frequent = self.sim.transmit(ctx, send, addr, false)?;
            return Ok(true);
        }
        if self.is_edic() && self.shared.frequent() != 0 {
            ctx.log(LogLevel::Ifh, || "Frequent mode active".into());
            ctx.set_error(IFH(6))?;
            return Ok(false);
        }
        if send.len() > TRANS_BUFFER_SIZE {
            return Err(Error::msg("Destination array was not long enough."));
        }
        if let Err(e) = self.request(ctx, Command::FrequentMode, Some(send))? {
            ctx.set_error(e)?;
            return Ok(false);
        }
        ctx.log(LogLevel::Ifh, || "Frequent mode started".into());
        Ok(true)
    }

    fn receive_frequent(&mut self, ctx: &mut Ctx) -> Result<Option<Vec<u8>>> {
        ctx.log(LogLevel::Ifh, || "ReceiveFrequent".into());
        if self.par.is_none() {
            ctx.set_error(IFH(6))?;
            return Ok(None);
        }
        if !self.p.support_frequent {
            return Ok(Some(Vec::new()));
        }
        if Simulation::active(ctx) {
            return Ok(Some(self.sim.frequent.clone().unwrap_or_default()));
        }
        if self.is_edic() && self.shared.frequent() == 0 {
            ctx.log(LogLevel::Ifh, || "Frequent mode not active".into());
            return Ok(Some(Vec::new()));
        }
        match self.request(ctx, Command::SingleTransmit, Some(&[]))? {
            Ok(r) => {
                ctx.log_data(LogLevel::Ifh, &r, "Frequent");
                Ok(Some(r))
            }
            Err(e) => ctx.set_error(e).map(|_| None),
        }
    }

    fn stop_frequent(&mut self, ctx: &mut Ctx) -> Result<bool> {
        ctx.log(LogLevel::Ifh, || "StopFrequent".into());
        self.sim.frequent = None;
        if !Simulation::active(ctx) {
            if !self.is_edic() {
                self.stop_thread(ctx);
            } else if let Err(e) = self.request(ctx, Command::FrequentMode, Some(&[]))? {
                ctx.set_error(e)?;
                return Ok(false);
            }
            ctx.log(LogLevel::Ifh, || "Frequent mode stopped".into());
        }
        Ok(true)
    }

    fn raw_data(&mut self, ctx: &mut Ctx, send: &[u8]) -> Result<Option<Vec<u8>>> {
        ctx.log_data(LogLevel::Ifh, send, "Send Raw");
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
        ctx.log_data(LogLevel::Ifh, &r, "Resp Raw");
        Ok(Some(r))
    }

    fn set_comm_parameter(&mut self, ctx: &mut Ctx, par: Option<Vec<u32>>) -> Result<()> {
        self.apply_parameter(ctx, par)
    }

    fn transmit_cancel(&mut self, ctx: &mut Ctx, cancel: bool) {
        if let (Some(c), false) = (&self.control, Simulation::active(ctx)) {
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

    fn set_comm_answer_len(&mut self, ctx: &mut Ctx, len: &[i16]) -> Result<()> {
        let mut l = [0; 2];
        update_answer_len(ctx, &mut l, len);
        if len.len() >= 2 {
            self.shared.set_answer_len(l);
        }
        Ok(())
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

    fn key_bytes(&mut self, ctx: &mut Ctx) -> Result<Option<Vec<u8>>> {
        ctx.log(LogLevel::Ifh, || "Read key bytes".into());
        if !self.check_connected(ctx)? {
            return Ok(None);
        }
        let simulation = Simulation::active(ctx);
        if !simulation {
            self.start_thread(ctx);
        }
        if self.par.is_none() || !self.p.has_key_bytes {
            return Ok(Some(Vec::new()));
        }
        let stored = |s: &Shared| lock(&s.key_bytes).clone();
        let r = if simulation {
            let addr = self.sim.addr;
            match self.sim.key_bytes(ctx, addr)? {
                Some(k) => k,
                None if stored(&self.shared).is_empty() => return Ok(Some(Vec::new())),
                None => stored(&self.shared),
            }
        } else {
            if !self.shared.connected() {
                // starts the communication with the telegram of the last request
                if let Err(e) = self.request(ctx, Command::SingleTransmit, None)? {
                    ctx.set_error(e)?;
                    return Ok(Some(Vec::new()));
                }
            }
            stored(&self.shared)
        };
        ctx.log_data(LogLevel::Ifh, &r, "KeyBytes");
        Ok(Some(r))
    }

    fn state(&mut self, ctx: &mut Ctx) -> Result<Option<Vec<u8>>> {
        if !self.check_connected(ctx)? {
            return Ok(None);
        }
        Ok(Some(vec![
            0x00,
            if self.dsr_state(ctx)? { 0x00 } else { 0x30 },
        ]))
    }

    fn loop_test(&mut self, ctx: &mut Ctx) -> Result<u32> {
        ctx.log(LogLevel::Ifh, || "Loop test".into());
        Ok(self.check_connected(ctx)? as u32)
    }

    fn battery_voltage(&mut self, ctx: &mut Ctx) -> Result<i64> {
        ctx.log(LogLevel::Ifh, || "Read battery voltage".into());
        if Simulation::active(ctx) {
            return self.sim.ubat(ctx);
        }
        if !self.check_connected(ctx)? {
            return Ok(NO_VOLTAGE);
        }
        let voltage = if self.dsr_state(ctx)? {
            self.battery_voltage
        } else {
            0
        };
        ctx.log(LogLevel::Ifh, || format!("Battery voltage: {voltage}"));
        Ok(voltage)
    }

    fn ignition_voltage(&mut self, ctx: &mut Ctx) -> Result<i64> {
        ctx.log(LogLevel::Ifh, || "Read ignition voltage".into());
        if Simulation::active(ctx) {
            return self.sim.ignition(ctx);
        }
        if !self.check_connected(ctx)? {
            return Ok(NO_VOLTAGE);
        }
        let fast = self.p.protocol == Some(Protocol::BmwFast);
        if !self.has_ignition_status || self.is_edic() || (self.p.protocol.is_some() && !fast) {
            let voltage = if self.dsr_state(ctx)? {
                self.ignition_voltage
            } else {
                0
            };
            ctx.log(LogLevel::Ifh, || {
                format!("Ignition voltage from DSR: {voltage}")
            });
            return Ok(voltage);
        }
        ctx.log(LogLevel::Ifh, || {
            "Read ignition status from interface".into()
        });
        if !fast {
            self.p.protocol = Some(Protocol::BmwFast);
            if let Line::Adapter(a) = &mut self.comm().line {
                if !a.set_config(LineConfig::new(LineProtocol::Uart, 115200, false)) {
                    ctx.log(LogLevel::Ifh, || "Set interface func failed".into());
                    return Ok(0);
                }
            }
        }
        let Ok(r) = self.request(
            ctx,
            Command::SingleTransmit,
            Some(&[0x82, 0xF1, 0xF1, 0xFA, 0xFA]),
        )?
        else {
            ctx.log(LogLevel::Ifh, || {
                "Read ignition status failed, assume active".into()
            });
            return Ok(self.ignition_voltage);
        };
        let on = match r[..] {
            [_, _, _, 0xFA, status, value, _, ..] => {
                // CAN enabled and status present, else K-line
                let present = status & 0x03 == 0x03;
                ctx.log(LogLevel::Ifh, || {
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
                ctx.log_data(LogLevel::Ifh, &r, "Ignition RxData");
                false
            }
        };
        let voltage = if on { self.ignition_voltage } else { 0 };
        ctx.log(LogLevel::Ifh, || format!("Ignition voltage: {voltage}"));
        Ok(voltage)
    }
}

/// `ObdKeepConnectionOpen`
fn keep_open(ctx: &Ctx) -> Option<i32> {
    (!ctx.unloading).then(|| {
        ctx.config("ObdKeepConnectionOpen")
            .map_or(0, |v| string_to_value(v).0 as i32)
    })
}
