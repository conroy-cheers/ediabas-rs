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

use crate::ctx::{Ctx, LogLevel};
use crate::dotnet::{eq_ignore_case, is_white, lower};
use crate::error::{ErrorCode, Result};
use crate::names;
use crate::simfile::{SimAddr, SimFile, DEFAULT_VOLTAGE};
use std::collections::VecDeque;
use std::path::Path;

pub(crate) const IFH: fn(u32) -> ErrorCode = ErrorCode::ifh;

/// Result of voltage queries without a value (`Int64.MinValue`).
pub const NO_VOLTAGE: i64 = i64::MIN;

/// An EDIABAS interface.  Functions that fail with a masked error return `None`/`false` like the
/// original, unmasked errors are returned as `Err`.
pub trait EdInterface: Send {
    fn sim(&self) -> &Simulation;
    fn sim_mut(&mut self) -> &mut Simulation;

    /// `IfhName` setter
    fn set_ifh_name(&mut self, _name: &str) {}
    /// `ComPort` or, for ENET, `RemoteHost`
    fn set_connection(&mut self, _name: &str) {}
    /// `Ediabas` setter: reads the interface properties from the configuration
    fn configure(&mut self, _ctx: &mut Ctx) {}

    fn connect(&mut self, ctx: &mut Ctx) -> Result<bool>;
    fn disconnect(&mut self, ctx: &mut Ctx) -> Result<bool>;
    fn reset(&mut self, ctx: &mut Ctx) -> Result<bool>;
    fn boot(&mut self, ctx: &mut Ctx) -> Result<bool>;
    fn connected(&self, ctx: &Ctx) -> bool;

    fn transmit_data(&mut self, ctx: &mut Ctx, send: &[u8]) -> Result<Option<Vec<u8>>>;
    fn transmit_frequent(&mut self, ctx: &mut Ctx, send: &[u8]) -> Result<bool>;
    fn receive_frequent(&mut self, ctx: &mut Ctx) -> Result<Option<Vec<u8>>>;
    fn stop_frequent(&mut self, ctx: &mut Ctx) -> Result<bool>;
    fn raw_data(&mut self, ctx: &mut Ctx, send: &[u8]) -> Result<Option<Vec<u8>>>;
    fn transmit_cancel(&mut self, _ctx: &mut Ctx, _cancel: bool) {}

    /// Tells if functional requests need the addresses of the table `GROBNAME`.
    fn needs_functional_addresses(&self) -> bool {
        false
    }
    fn set_functional_addresses(&mut self, _addr: Vec<u8>) {}

    fn set_comm_repeats(&mut self, _repeats: u32) {}
    fn set_comm_parameter(&mut self, ctx: &mut Ctx, par: Option<Vec<u32>>) -> Result<()>;
    fn set_comm_answer_len(&mut self, ctx: &mut Ctx, len: &[i16]) -> Result<()>;

    fn interface_type(&self) -> &str;
    fn interface_version(&self) -> u32;
    fn interface_name(&self) -> String;
    fn interface_ver_name(&self) -> &str {
        "IFH-STD Version 7.6.0"
    }
    fn key_bytes(&mut self, ctx: &mut Ctx) -> Result<Option<Vec<u8>>>;
    fn state(&mut self, ctx: &mut Ctx) -> Result<Option<Vec<u8>>>;
    fn loop_test(&mut self, ctx: &mut Ctx) -> Result<u32>;
    fn battery_voltage(&mut self, ctx: &mut Ctx) -> Result<i64>;
    fn ignition_voltage(&mut self, ctx: &mut Ctx) -> Result<i64>;
    fn get_port(&mut self, _index: u32) -> i64 {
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
    let at = |i: usize| b.get(i).map(|&v| v as usize).ok_or_else(index_error);
    let n = match at(0)? & 0x3F {
        0 => match at(3)? {
            0 => (at(4)? << 8) + at(5)? + 6,
            n => n + 4,
        },
        n => n + 3,
    };
    Ok(n.min(b.len()))
}

pub(crate) fn index_error() -> crate::error::Error {
    crate::error::Error::msg("Index was outside the bounds of the array.")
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
    /// `IsSimulationMode`
    pub fn active(ctx: &Ctx) -> bool {
        ctx.simulation
            && ctx
                .simulation_path
                .as_deref()
                .is_some_and(|p| !p.is_empty() && Path::new(p).is_dir())
    }

    /// `LoadInterfaceSimFile`
    pub(crate) fn load_interface(&mut self, ctx: &mut Ctx, interface_type: &str) -> bool {
        self.unload_interface();
        if !Self::active(ctx) {
            return false;
        }
        let mut names_list: Vec<String> = ctx
            .config("SimulationInterfaces")
            .unwrap_or("")
            .split(',')
            .filter(|s| !s.is_empty())
            .map(|s| lower(s.trim_matches(is_white)))
            .collect();
        if !names_list.iter().any(|n| eq_ignore_case(n, interface_type)) {
            names_list.push(lower(interface_type));
        }
        let dir = ctx.simulation_path.clone().unwrap_or_default();
        let found = names_list.iter().find_map(|n| {
            if n.contains('*') {
                return find_file(&dir, &format!("{n}.sim"));
            }
            let path = names::combine(&dir, &lower(&format!("{n}.sim")));
            Path::new(&path).is_file().then_some(path)
        });
        if let Some(path) = found {
            let Ok(file) = SimFile::load(&path) else {
                return false;
            };
            let valid = file.valid;
            self.interface_file = Some(file);
            if !valid {
                let _ = ctx.set_error(IFH(26));
                return false;
            }
        }
        self.connected = true;
        true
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

    /// `LoadSgbdSimFile`: errors are reported through the callback only
    pub(crate) fn load_sgbd(&mut self, ctx: &mut Ctx, file: &str) {
        self.unload_sgbd();
        if !Self::active(ctx) || file.is_empty() {
            return;
        }
        let cut = file.len() - names::extension(file).len();
        let dir = ctx.simulation_path.clone().unwrap_or_default();
        let path = names::combine(&dir, &lower(&format!("{}.sim", &file[..cut])));
        if !Path::new(&path).is_file() {
            if self.interface_file.is_none() {
                let _ = ctx.set_error(IFH(26));
            }
            return;
        }
        let Ok(sim) = SimFile::load(&path) else {
            return;
        };
        let valid = sim.valid;
        self.sgbd_file = Some(sim);
        if !valid {
            let _ = ctx.set_error(IFH(26));
        }
    }

    fn unload_sgbd(&mut self) {
        if self.sgbd_file.take().is_some() {
            self.queue.clear();
        }
        self.frequent = None;
    }

    /// `TransmitSimulationInternal`
    fn answer(&mut self, ctx: &mut Ctx, send: &[u8], addr: SimAddr) -> Result<Option<Vec<u8>>> {
        // the original prints the ECU address twice
        let ecu = addr.ecu.unwrap_or(0);
        ctx.log(LogLevel::Ifh, || {
            format!("Transmit sim ECU={ecu:02X}, Wake={ecu:02X}")
        });
        ctx.log_data(LogLevel::Ifh, send, "Send sim");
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
                ctx.log_data(LogLevel::Ifh, &r, info);
                return Ok(Some(r));
            }
        }
        ctx.log(LogLevel::Ifh, || "*** No simulation data".into());
        Ok(None)
    }

    /// `TransmitSimulationData`
    pub(crate) fn transmit(
        &mut self,
        ctx: &mut Ctx,
        send: &[u8],
        addr: SimAddr,
        bmw_fast: bool,
    ) -> Result<Option<Vec<u8>>> {
        if !self.connected {
            ctx.set_error(IFH(56))?;
            return Ok(None);
        }
        if send.is_empty() {
            ctx.log(LogLevel::Ifh, || "Simulation request len zero".into());
        }
        if !bmw_fast {
            self.queue.clear();
            return self.answer(ctx, send, addr);
        }
        if !send.is_empty() {
            self.queue.clear();
            let Some(mut rest) = self.answer(ctx, send, addr)? else {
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
            ctx.log(LogLevel::Ifh, || {
                format!("BMW FAST simulation responses queued: {n}")
            });
        } else {
            let n = self.queue.len();
            ctx.log(LogLevel::Ifh, || {
                format!("BMW FAST simulation queue count: {n}")
            });
        }
        let r = self.queue.pop_front();
        match &r {
            Some(d) => ctx.log_data(LogLevel::Ifh, d, "BMW FAST sim rec"),
            None => ctx.log(LogLevel::Ifh, || "BMW FAST simulation queue empty".into()),
        }
        Ok(r)
    }

    /// `GetKeyBytesSimulation`
    pub(crate) fn key_bytes(&mut self, ctx: &mut Ctx, addr: SimAddr) -> Result<Option<Vec<u8>>> {
        if !self.connected {
            ctx.set_error(IFH(56))?;
            return Ok(None);
        }
        let ecu = addr.ecu.unwrap_or(0);
        ctx.log(LogLevel::Ifh, || {
            format!("KeyBytes sim ECU={ecu:02X}, Wake={ecu:02X}")
        });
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
        ctx.log(LogLevel::Ifh, || "*** No KeyBytes simulation data".into());
        Ok(None)
    }

    fn voltage(&self, ctx: &mut Ctx, get: fn(&SimFile) -> i32) -> Result<i64> {
        if !self.connected {
            ctx.set_error(IFH(56))?;
            return Ok(NO_VOLTAGE);
        }
        Ok(self.interface_file.as_ref().map_or(DEFAULT_VOLTAGE, get) as i64)
    }

    pub(crate) fn ubat(&self, ctx: &mut Ctx) -> Result<i64> {
        self.voltage(ctx, |f| f.ubat_volt)
    }

    pub(crate) fn ignition(&self, ctx: &mut Ctx) -> Result<i64> {
        self.voltage(ctx, |f| f.ignition_volt)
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

/// Shared implementation of the `CommAnswerLen` setter
pub(crate) fn update_answer_len(ctx: &mut Ctx, target: &mut [i16; 2], len: &[i16]) {
    if let [a, b, ..] = *len {
        *target = [a, b];
        ctx.log(LogLevel::Ifh, || format!("Answer length: {a:04X} {b:04X}"));
    }
}

pub(crate) fn log_words(ctx: &mut Ctx, data: &[u32], info: impl FnOnce() -> String) {
    ctx.log(LogLevel::Ifh, || {
        format!(
            " ({}): {}",
            info(),
            data.iter().map(|v| format!("{v:08X} ")).collect::<String>()
        )
    });
}
