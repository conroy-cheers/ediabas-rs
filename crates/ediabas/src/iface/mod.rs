//! Communication interfaces (`EdInterfaceBase` and its descendants).

mod adapter;
mod comm;
mod elm;
pub mod enet;
mod hsfz;
mod icom;
mod line;
pub mod obd;
mod pki;
pub mod s29;
mod tls;

pub(crate) use obd::LineStore;

use crate::ctx::{Ctx, Live, Log};
use crate::dotnet::{eq_ignore_case, is_white, lower};
use crate::env::Environment;
use crate::error::ErrorCode;
use crate::names;
use crate::simfile::{SimAddr, SimFile, DEFAULT_VOLTAGE};
use crate::traps::TrapMask;
use std::collections::VecDeque;
use std::fmt;
use std::path::Path;

pub(crate) const IFH: fn(u32) -> ErrorCode = ErrorCode::ifh;

/// Why a function of an interface has failed
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Failure {
    /// The interpreter decides with the trap mask of the program if this ends the job.
    Code(ErrorCode),
    /// The program has passed a telegram or parameters that are too short for their own structure.
    Malformed,
}

pub type Result<T, E = Failure> = std::result::Result<T, E>;

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Failure::Code(c) => write!(f, "Error occurred: {c}"),
            Failure::Malformed => f.write_str("Malformed telegram or communication parameters"),
        }
    }
}

impl std::error::Error for Failure {}

impl From<ErrorCode> for Failure {
    fn from(c: ErrorCode) -> Self {
        Failure::Code(c)
    }
}

/// What an interface knows about the program that uses it.  The interpreter keeps it up to date.
#[derive(Default)]
pub struct Session {
    pub(crate) log: Log,
    pub(crate) env: Environment,
    pub(crate) live: Live,
    mask: TrapMask,
    noted: Vec<ErrorCode>,
    /// The error of [`tolerate`](Self::tolerate), which is in the trace already
    logged: Option<ErrorCode>,
}

impl Session {
    pub(crate) fn new(log: Log, env: Environment) -> Self {
        Session {
            log,
            env,
            ..Default::default()
        }
    }

    pub(crate) fn update(&mut self, mask: TrapMask, live: Option<Live>) {
        self.mask = mask;
        if let Some(l) = live {
            self.live = l;
        }
    }

    /// Reports an error without ending the current function.
    pub fn note(&mut self, error: ErrorCode) {
        self.log_once(error);
        self.noted.push(error);
    }

    /// Goes on after an error that the program handles itself.
    pub fn tolerate(&mut self, error: ErrorCode) -> Result<(), ErrorCode> {
        if !self.mask.ignores(error) {
            self.log.error(error);
            self.logged = Some(error);
            return Err(error);
        }
        self.note(error);
        Ok(())
    }

    /// Writes an error to the trace, unless [`tolerate`](Self::tolerate) has just done that.
    pub(crate) fn log_once(&mut self, error: ErrorCode) {
        if self.logged.take() != Some(error) {
            self.log.error(error);
        }
    }

    /// The errors reported by [`note`](Self::note) and [`tolerate`](Self::tolerate) since the last call
    pub(crate) fn take_noted(&mut self) -> Vec<ErrorCode> {
        std::mem::take(&mut self.noted)
    }
}

/// An EDIABAS interface.
pub trait EdInterface: Send {
    fn session(&mut self) -> &mut Session;
    fn sim(&self) -> &Simulation;
    fn sim_mut(&mut self) -> &mut Simulation;

    /// `IfhName` setter
    fn set_ifh_name(&mut self, _name: &str) {}
    /// `ComPort` or, for ENET, `RemoteHost`
    fn set_connection(&mut self, _name: &str) {}
    /// `Ediabas` setter: reads the interface properties from the configuration
    fn configure(&mut self, config: &Ctx, session: Session);

    fn connect(&mut self) -> Result<()>;
    fn disconnect(&mut self) -> Result<()>;
    fn reset(&mut self) -> Result<()>;
    fn boot(&mut self) -> Result<()>;
    fn connected(&self) -> bool;

    fn transmit_data(&mut self, send: &[u8]) -> Result<Vec<u8>>;
    fn transmit_frequent(&mut self, send: &[u8]) -> Result<()>;
    fn receive_frequent(&mut self) -> Result<Vec<u8>>;
    fn stop_frequent(&mut self) -> Result<()>;
    fn raw_data(&mut self, send: &[u8]) -> Result<Vec<u8>>;
    fn transmit_cancel(&mut self, _cancel: bool) {}

    /// Tells if functional requests need the addresses of the table `GROBNAME`.
    fn needs_functional_addresses(&self) -> bool {
        false
    }
    fn set_functional_addresses(&mut self, _addr: Vec<u8>) {}

    fn set_comm_repeats(&mut self, _repeats: u32) {}
    fn set_comm_parameter(&mut self, par: Option<Vec<u32>>) -> Result<()>;
    fn set_comm_answer_len(&mut self, len: [i16; 2]);

    fn interface_type(&self) -> &str;
    fn interface_version(&self) -> u32;
    fn interface_name(&self) -> String;
    fn interface_ver_name(&self) -> &str {
        "IFH-STD Version 7.6.0"
    }
    fn key_bytes(&mut self) -> Result<Vec<u8>>;
    fn state(&mut self) -> Result<Vec<u8>>;
    fn loop_test(&mut self) -> Result<bool>;
    /// In mV
    fn battery_voltage(&mut self) -> Result<i32>;
    /// In mV
    fn ignition_voltage(&mut self) -> Result<i32>;
    fn get_port(&mut self, _index: u32) -> u32 {
        0
    }
    fn set_port(&mut self, _index: u32, _value: u32) {}
    fn set_program_voltage(&mut self, _voltage: u32) {}
    fn switch_si_relais(&mut self, _time: u32) {}
}

/// Creates an interface from its EDIABAS name, like the tools of the original project do.
pub fn from_name(name: &str) -> Option<Box<dyn EdInterface>> {
    let parts: Vec<&str> = name.split(':').collect();
    let is = |i: usize, s: &str| parts.get(i).is_some_and(|p| eq_ignore_case(p, s));
    let mut iface: Box<dyn EdInterface> = if is(0, "STD") && (is(1, "OBD") || is(1, "OMITEC")) {
        Box::new(obd::ObdInterface::new(obd::Kind::Obd))
    } else if is(0, "EDIC") {
        Box::new(obd::ObdInterface::new(obd::Kind::Edic))
    } else if is(0, "ADS") {
        Box::new(obd::ObdInterface::new(obd::Kind::Ads))
    } else if is(0, "ENET") {
        Box::new(enet::EnetInterface::new())
    } else if is(0, "RPLUS") && parts.len() > 1 {
        Box::new(enet::EnetInterface::new_rplus())
    } else {
        return None;
    };
    iface.set_ifh_name(name);
    Some(iface)
}

/// `TelLengthBmwFast`: telegram length without checksum.  Short telegrams throw in the original.
pub(crate) fn bmw_fast_len(b: &[u8]) -> Result<usize> {
    let at = |i: usize| b.get(i).map(|&v| v as usize).ok_or(Failure::Malformed);
    let n = match at(0)? & 0x3F {
        0 => match at(3)? {
            0 => (at(4)? << 8) + at(5)? + 6,
            n => n + 4,
        },
        n => n + 3,
    };
    Ok(n.min(b.len()))
}

/// `CalcChecksumBmwFast`
pub(crate) fn checksum_sum(b: &[u8]) -> u8 {
    b.iter().fold(0, |s, &v| s.wrapping_add(v))
}

/// Simulation state of an interface (the simulation half of `EdInterfaceBase`).
#[derive(Default)]
pub struct Simulation {
    interface_file: Option<SimFile>,
    sgbd_file: Option<SimFile>,
    queue: VecDeque<Vec<u8>>,
    pub(crate) connected: bool,
    pub(crate) frequent: Option<Vec<u8>>,
    pub(crate) addr: SimAddr,
}

impl Simulation {
    /// `LoadInterfaceSimFile`
    pub(crate) fn load_interface(&mut self, s: &mut Session, interface_type: &str) {
        self.unload_interface();
        let Some(dir) = s.live.simulation() else {
            return;
        };
        let mut names_list: Vec<String> = s
            .live
            .simulation_interfaces
            .split(',')
            .filter(|s| !s.is_empty())
            .map(|s| lower(s.trim_matches(is_white)))
            .collect();
        if !names_list.iter().any(|n| eq_ignore_case(n, interface_type)) {
            names_list.push(lower(interface_type));
        }
        let found = names_list.iter().find_map(|n| {
            if n.contains('*') {
                return find_file(dir, &format!("{n}.sim"));
            }
            let path = names::combine(dir, &lower(&format!("{n}.sim")));
            Path::new(&path).is_file().then_some(path)
        });
        if let Some(path) = found {
            let Ok(file) = SimFile::load(&path) else {
                return;
            };
            let valid = file.valid;
            self.interface_file = Some(file);
            if !valid {
                s.note(IFH(26));
                return;
            }
        }
        self.connected = true;
    }

    /// `UnloadInterfaceSimFile`
    pub(crate) fn unload_interface(&mut self) {
        if self.interface_file.take().is_some() {
            self.queue.clear();
        }
        self.frequent = None;
        // the original keeps the wake address
        self.addr.ecu = None;
        self.connected = false;
    }

    /// `LoadSgbdSimFile`: an error is returned to be reported, but does not end the job.
    pub(crate) fn load_sgbd(&mut self, dir: Option<&str>, file: &str) -> Option<ErrorCode> {
        self.unload_sgbd();
        let dir = dir.filter(|_| !file.is_empty())?;
        let cut = file.len() - names::extension(file).len();
        let path = names::combine(dir, &lower(&format!("{}.sim", &file[..cut])));
        if !Path::new(&path).is_file() {
            return self.interface_file.is_none().then_some(IFH(26));
        }
        let sim = SimFile::load(&path).ok()?;
        let valid = sim.valid;
        self.sgbd_file = Some(sim);
        (!valid).then_some(IFH(26))
    }

    fn unload_sgbd(&mut self) {
        if self.sgbd_file.take().is_some() {
            self.queue.clear();
        }
        self.frequent = None;
    }

    /// `TransmitSimulationInternal`
    fn answer(&mut self, log: &Log, send: &[u8], addr: SimAddr) -> Result<Option<Vec<u8>>> {
        // the original prints the ECU address twice
        let ecu = addr.ecu.unwrap_or(0);
        log.ifh(|| format!("Transmit sim ECU={ecu:02X}, Wake={ecu:02X}"));
        log.data(send, "Send sim");
        for (file, info) in [
            (&mut self.sgbd_file, "Rec sim SGBD"),
            (&mut self.interface_file, "Rec sim interface"),
        ] {
            let Some(f) = file else { continue };
            let mut r = f.response(send, addr)?;
            if r.is_none() && addr.is_some() {
                r = f.response(send, SimAddr::default())?;
            }
            if let Some(r) = r {
                log.data(&r, info);
                return Ok(Some(r));
            }
        }
        log.text("*** No simulation data");
        Ok(None)
    }

    /// `TransmitSimulationData`
    pub(crate) fn transmit(
        &mut self,
        log: &Log,
        send: &[u8],
        addr: SimAddr,
        bmw_fast: bool,
    ) -> Result<Option<Vec<u8>>> {
        self.check()?;
        if send.is_empty() {
            log.text("Simulation request len zero");
        }
        if !bmw_fast {
            self.queue.clear();
            return self.answer(log, send, addr);
        }
        if !send.is_empty() {
            self.queue.clear();
            let Some(mut rest) = self.answer(log, send, addr)? else {
                return Ok(None);
            };
            loop {
                let len = bmw_fast_len(&rest)?;
                if len == 0 || len + 1 > rest.len() {
                    return Ok(None);
                }
                let mut tel: Vec<u8> = rest.drain(..=len).collect();
                let pending =
                    tel.len() == 7 && tel[3] == 0x7F && matches!(tel[5], 0x22 | 0x23 | 0x78);
                if !pending {
                    tel[len] = checksum_sum(&tel[..len]);
                    self.queue.push_back(tel);
                }
                if rest.is_empty() {
                    break;
                }
            }
            let n = self.queue.len();
            log.ifh(|| format!("BMW FAST simulation responses queued: {n}"));
        } else {
            let n = self.queue.len();
            log.ifh(|| format!("BMW FAST simulation queue count: {n}"));
        }
        let r = self.queue.pop_front();
        match &r {
            Some(d) => log.data(d, "BMW FAST sim rec"),
            None => log.text("BMW FAST simulation queue empty"),
        }
        Ok(r)
    }

    /// `GetKeyBytesSimulation`
    pub(crate) fn key_bytes(&mut self, log: &Log, addr: SimAddr) -> Result<Option<Vec<u8>>> {
        self.check()?;
        let ecu = addr.ecu.unwrap_or(0);
        log.ifh(|| format!("KeyBytes sim ECU={ecu:02X}, Wake={ecu:02X}"));
        for f in [&mut self.sgbd_file, &mut self.interface_file]
            .into_iter()
            .flatten()
        {
            let mut r = f.keybytes(SimAddr::default())?;
            if r.is_none() && addr.is_some() {
                r = f.keybytes(addr)?;
            }
            if r.is_some() {
                return Ok(r);
            }
        }
        log.text("*** No KeyBytes simulation data");
        Ok(None)
    }

    /// Fails without a loaded interface.
    fn check(&self) -> Result<()> {
        if self.connected {
            Ok(())
        } else {
            Err(IFH(56).into())
        }
    }

    fn voltage(&self, get: fn(&SimFile) -> i32) -> Result<i32> {
        self.check()?;
        Ok(self.interface_file.as_ref().map_or(DEFAULT_VOLTAGE, get))
    }

    pub(crate) fn ubat(&self) -> Result<i32> {
        self.voltage(|f| f.ubat_volt)
    }

    pub(crate) fn ignition(&self) -> Result<i32> {
        self.voltage(|f| f.ignition_volt)
    }

    /// `(name, value)` of UBATT and ignition current/history for the system result set
    pub(crate) fn status(&self) -> [(&'static str, i64); 4] {
        let get = |f: fn(&SimFile) -> i32| self.interface_file.as_ref().map_or(-1, f) as i64;
        [
            ("UBATTCURRENT", get(|f| f.ubat_current)),
            ("UBATTHISTORY", get(|f| f.ubat_history)),
            ("IGNITIONCURRENT", get(|f| f.ignition_current)),
            ("IGNITIONHISTORY", get(|f| f.ignition_history)),
        ]
    }
}

/// First directory entry matching a `*`/`?` pattern (`Directory.GetFiles`, directory order).
fn find_file(dir: &str, pattern: &str) -> Option<String> {
    fn matches(p: &[char], s: &[char]) -> bool {
        match p.split_first() {
            None => s.is_empty(),
            Some(('*', rest)) => (0..=s.len()).any(|i| matches(rest, &s[i..])),
            Some((c, rest)) => s
                .split_first()
                .is_some_and(|(d, t)| (*c == '?' || c == d) && matches(rest, t)),
        }
    }
    let p: Vec<char> = pattern.chars().collect();
    std::fs::read_dir(dir).ok()?.flatten().find_map(|e| {
        let name = e.file_name().into_string().ok()?;
        (matches(&p, &name.chars().collect::<Vec<_>>()) && e.path().is_file())
            .then(|| names::combine(dir, &name))
    })
}

pub(crate) fn log_words(log: &Log, data: &[u32], info: impl FnOnce() -> String) {
    log.ifh(|| {
        format!(
            " ({}): {}",
            info(),
            data.iter().map(|v| format!("{v:08X} ")).collect::<String>()
        )
    });
}

pub(crate) fn log_answer_len(log: &Log, [a, b]: [i16; 2]) {
    log.ifh(|| format!("Answer length: {a:04X} {b:04X}"));
}
