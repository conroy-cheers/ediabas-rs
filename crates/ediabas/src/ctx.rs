//! State shared between the virtual machine and the communication interfaces: configuration,
//! error/trap state and logging.  In the C# code this is part of `EdiabasNet` itself and reached
//! through the back reference `EdiabasProtected`.

use crate::dotnet::{eq_ignore_case, upper};
use crate::env::Environment;
use crate::error::{Error, ErrorCode, Result};
use crate::format::string_to_value;
use crate::names;
use indexmap::IndexMap;
use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{BufWriter, Write};
use std::sync::atomic::{AtomicI32, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

/// `EdiabasNet.EdLogLevel`
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(i32)]
pub enum LogLevel {
    Ifh = 1,
    Error = 2,
    Info = 3,
}

/// Insertion order matters: `eerr` raises the first match.
pub(crate) const TRAP_BITS: [(ErrorCode, i32); 23] = [
    (ErrorCode::bip(2), 2),
    (ErrorCode::bip(6), 6),
    (ErrorCode::bip(9), 9),
    (ErrorCode::bip(10), 10),
    (ErrorCode::ifh(1), 11),
    (ErrorCode::ifh(2), 12),
    (ErrorCode::ifh(3), 13),
    (ErrorCode::ifh(4), 14),
    (ErrorCode::ifh(5), 15),
    (ErrorCode::ifh(6), 16),
    (ErrorCode::ifh(7), 17),
    (ErrorCode::ifh(8), 18),
    (ErrorCode::ifh(9), 19),
    (ErrorCode::ifh(10), 20),
    (ErrorCode::ifh(11), 21),
    (ErrorCode::ifh(12), 22),
    (ErrorCode::ifh(13), 23),
    (ErrorCode::ifh(14), 24),
    (ErrorCode::ifh(15), 25),
    (ErrorCode::ifh(16), 26),
    (ErrorCode::bip(11), 8),
    (ErrorCode::ifh(69), 28),
    (ErrorCode::ifh(74), 29),
];

type ErrorFn = Box<dyn FnMut(ErrorCode) + Send>;

#[derive(Clone, Debug)]
pub(crate) struct VariantInfo {
    pub variant: String,
    pub family: String,
}

pub struct Ctx {
    pub(crate) env: Environment,
    config: IndexMap<String, Option<String>>,
    pub(crate) lock_trace: bool,
    /// EDIABAS.INI, if there is one
    pub(crate) ini_file: Option<String>,
    pub(crate) ecu_path: String,
    pub(crate) ecu_path_default: String,
    pub(crate) simulation: bool,
    pub(crate) simulation_path: Option<String>,
    pub(crate) unloading: bool,
    /// `SgbdFileName`
    pub(crate) sgbd_name: String,

    pub(crate) job_std_exit: bool,
    pub(crate) close_sgbd: bool,
    pub(crate) resolve_last: String,
    pub(crate) group_mapping: HashMap<String, VariantInfo>,
    pub(crate) trap_bit: i32,
    pub(crate) trap_mask: u32,
    pub(crate) error_last: ErrorCode,
    pub(crate) error_raised: Option<ErrorFn>,
    trace: Log,
}

impl Ctx {
    pub(crate) fn new(env: &Environment) -> Self {
        Ctx {
            env: env.clone(),
            config: IndexMap::new(),
            lock_trace: false,
            ini_file: None,
            ecu_path: String::new(),
            ecu_path_default: String::new(),
            simulation: false,
            simulation_path: Some(String::new()),
            unloading: false,
            sgbd_name: String::new(),

            job_std_exit: false,
            close_sgbd: false,
            resolve_last: String::new(),
            group_mapping: HashMap::new(),
            trap_bit: -1,
            trap_mask: 0,
            error_last: ErrorCode::NONE,
            error_raised: None,
            trace: Log::new(env),
        }
    }

    // ---- configuration -----------------------------------------------------------------------

    /// `GetConfigProperty`
    pub fn config(&self, name: &str) -> Option<&str> {
        self.config.get(&upper(name))?.as_deref()
    }

    /// Numeric value of a property, 0 if it does not exist.
    pub fn config_value(&self, name: &str) -> i64 {
        self.config(name).map_or(0, |v| string_to_value(v).0)
    }

    /// `GetConfigProperty(name, CallSource.EdiabasOperation)`: hides the simulation mode from SGBDs.
    pub(crate) fn config_for_sgbd(&self, name: &str) -> Option<&str> {
        if self.simulation
            && eq_ignore_case(name, "Simulation")
            && self.config_value("SimulationCompat") as i32 == 0
        {
            return Some("0");
        }
        self.config(name)
    }

    /// `SetConfigProperty`
    pub fn set_config(&mut self, name: &str, value: Option<&str>) -> Result<()> {
        self.change_config(name, value, false)
    }

    /// A program changes a setting.  Settings that select files are stored, but have no effect.
    pub(crate) fn set_config_from_job(&mut self, name: &str, value: &str) -> Result<()> {
        self.change_config(name, Some(value), true)
    }

    fn change_config(&mut self, name: &str, value: Option<&str>, in_job: bool) -> Result<()> {
        let key = upper(name);
        const LOCKED: [&str; 7] = [
            "APITRACE",
            "IFHTRACE",
            "TRACEPATH",
            "TRACEBUFFERING",
            "APPENDTRACE",
            "IFHTRACENAME",
            "APITRACENAME",
        ];
        if self.lock_trace && LOCKED.contains(&key.as_str()) {
            return Ok(());
        }
        let mut old = None;
        if self.config.contains_key(&key) {
            old = self.config[&key].clone();
            if value.is_some_and(|v| !v.is_empty()) {
                self.config[&key] = value.map(String::from);
            } else {
                self.config.shift_remove(&key);
            }
        } else {
            self.config.insert(key.clone(), value.map(String::from));
        }
        self.trace
            .configure(&key, self.config.get(&key).cloned().flatten());
        if in_job && ["ECUPATH", "SIMULATION", "SIMULATIONPATH"].contains(&key.as_str()) {
            return Err(Error::arg(
                "JobRunning",
                "SetConfigProperty: Job is running",
            ));
        }
        let number = || {
            value
                .map(|v| string_to_value(v).0)
                .ok_or_else(Error::null_ref)
        };
        match key.as_str() {
            "ECUPATH" => {
                let path = match value {
                    Some(v) if !v.is_empty() => v.to_string(),
                    _ => self.ecu_path_default.clone(),
                };
                if !eq_ignore_case(&self.ecu_path, &path) {
                    self.ecu_path = path;
                    self.close_sgbd = true;
                    self.clear_group_mapping();
                }
            }
            "SIMULATION" => {
                let on = number()? != 0;
                if self.simulation != on {
                    self.simulation = on;
                    self.close_sgbd = true;
                }
            }
            "SIMULATIONPATH" => {
                let same = match (&self.simulation_path, value) {
                    (Some(a), Some(b)) => eq_ignore_case(a, b),
                    (None, None) => true,
                    _ => false,
                };
                if !same {
                    self.simulation_path = value.map(String::from);
                    self.close_sgbd = true;
                }
            }
            "EDIABASUNLOAD" => {
                if number()? != 0 {
                    self.unloading = true;
                }
            }
            "TRACEPATH" | "IFHTRACE" | "IFHTRACENAME"
                if old.as_deref().unwrap_or("") != value.unwrap_or("") =>
            {
                self.close_log();
            }
            _ => {}
        }
        Ok(())
    }

    /// `ClearGroupMapping`
    pub fn clear_group_mapping(&mut self) {
        self.resolve_last.clear();
        self.group_mapping.clear();
    }

    // ---- errors ------------------------------------------------------------------------------

    /// `SetError`: records the trap bit and raises unless the error is masked.
    pub fn set_error(&mut self, error: ErrorCode) -> Result<()> {
        self.log(LogLevel::Error, || format!("SetError: {error}"));
        if error == ErrorCode::NONE {
            self.trap_bit = -1;
            return Ok(());
        }
        self.trap_bit = TRAP_BITS.iter().find(|t| t.0 == error).map_or(0, |t| t.1);
        self.resolve_last.clear();
        if 1u32 << self.trap_bit & !self.trap_mask != 0 {
            return self.raise_error(error);
        }
        Ok(())
    }

    /// `RaiseError`: always fails.
    pub fn raise_error<T>(&mut self, error: ErrorCode) -> Result<T> {
        let code = if self.job_std_exit {
            ErrorCode::sys(18)
        } else {
            error
        };
        self.error_last = code;
        if let Some(f) = &mut self.error_raised {
            f(code);
        }
        Err(Error::Ediabas(code))
    }

    // ---- logging -----------------------------------------------------------------------------

    /// Handle for writing to the trace file from another thread
    pub(crate) fn trace(&self) -> Log {
        self.trace.clone()
    }

    /// `EdiabasNet.LogInfo`: extra line in the trace file header
    pub fn set_log_info(&mut self, info: Option<String>) {
        self.trace.file().info = info;
    }

    /// Is `level` written to the trace file?
    pub fn log_enabled(&mut self, level: LogLevel) -> bool {
        self.trace.enabled(level)
    }

    /// Checks only the cached level, which is unknown after the trace file has been closed.
    pub(crate) fn log_cached(&self, level: LogLevel) -> bool {
        level as i32 <= self.trace.0.level.load(Ordering::Relaxed)
    }

    /// `LogString`/`LogFormat`; the message is only built when needed.
    pub fn log(&mut self, level: LogLevel, message: impl FnOnce() -> String) {
        self.trace.write(level, message);
    }

    /// `LogData`
    pub fn log_data(&mut self, level: LogLevel, data: &[u8], info: &str) {
        self.log(level, || format!(" ({info}): {}", hex_list(data)));
    }

    /// `CloseLog`
    pub fn close_log(&mut self) {
        self.trace.close();
    }
}

/// The trace file.  The communication threads of the interfaces write to it as well, therefore it
/// keeps its own copy of the properties that it needs.
#[derive(Clone)]
pub(crate) struct Log(Arc<LogShared>);

struct LogShared {
    /// Cached `IfhTrace`, negative: unknown
    level: AtomicI32,
    file: Mutex<LogFile>,
}

const LOG_KEYS: [&str; 5] = [
    "IFHTRACE",
    "TRACEPATH",
    "APPENDTRACE",
    "IFHTRACENAME",
    "IFHTRACEBUFFERING",
];

#[derive(Default)]
struct LogFile {
    env: Environment,
    writer: Option<BufWriter<File>>,
    flush: bool,
    info: Option<String>,
    config: [Option<String>; LOG_KEYS.len()],
}

impl Log {
    fn new(env: &Environment) -> Self {
        Log(Arc::new(LogShared {
            level: AtomicI32::new(-1),
            file: Mutex::new(LogFile {
                env: env.clone(),
                ..Default::default()
            }),
        }))
    }

    /// A log without a file
    pub fn none() -> Self {
        Self::new(&Environment::default())
    }

    fn file(&self) -> MutexGuard<'_, LogFile> {
        self.0.file.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn configure(&self, key: &str, value: Option<String>) {
        if let Some(i) = LOG_KEYS.iter().position(|k| *k == key) {
            self.file().config[i] = value;
        }
    }

    pub fn enabled(&self, level: LogLevel) -> bool {
        let mut l = self.0.level.load(Ordering::Relaxed);
        if l < 0 {
            l = self.file().value(0) as i32;
            self.0.level.store(l, Ordering::Relaxed);
        }
        level as i32 <= l
    }

    pub fn write(&self, level: LogLevel, message: impl FnOnce() -> String) {
        if self.enabled(level) {
            let m = message();
            self.file().write(&m);
        }
    }

    pub fn ifh(&self, message: impl FnOnce() -> String) {
        self.write(LogLevel::Ifh, message);
    }

    pub fn text(&self, message: &str) {
        self.ifh(|| message.into());
    }

    pub fn data(&self, data: &[u8], info: &str) {
        self.ifh(|| format!(" ({info}): {}", hex_list(data)));
    }

    fn close(&self) {
        let mut f = self.file();
        if let Some(mut w) = f.writer.take() {
            let _ = w.flush();
        }
        self.0.level.store(-1, Ordering::Relaxed);
    }
}

impl LogFile {
    fn value(&self, key: usize) -> i64 {
        self.config[key]
            .as_deref()
            .map_or(0, |v| string_to_value(v).0)
    }

    fn write(&mut self, text: &str) {
        let mut header = false;
        if self.writer.is_none() {
            self.writer = self.open();
            header = true;
        }
        let info = self.info.clone().filter(|i| !i.is_empty());
        let Some(w) = &mut self.writer else { return };
        self.env.set_traced();
        if header {
            let _ = writeln!(
                w,
                "Date: {}",
                chrono::Local::now().format("%Y-%m-%d %H:%M:%S")
            );
            let _ = writeln!(
                w,
                "64 bit process: {}",
                if cfg!(target_pointer_width = "64") {
                    "True"
                } else {
                    "False"
                }
            );
            if let Some(i) = info {
                let _ = writeln!(w, "{i}");
            }
        }
        let _ = writeln!(w, "{text}");
        if self.flush {
            let _ = w.flush();
        }
    }

    fn open(&mut self) -> Option<BufWriter<File>> {
        let dir = self.config[1].clone()?;
        std::fs::create_dir_all(&dir).ok()?;
        let append = self.value(2) as i32;
        let name = self.config[3]
            .clone()
            .filter(|n| !n.is_empty())
            .unwrap_or("ifh.trc".into());
        self.flush = self.value(4) == 0;
        let allow = self.env.traced() || append != 0;
        for idx in 0..10 {
            let suffix = if idx > 0 {
                format!("_{idx}")
            } else {
                String::new()
            };
            let path = names::combine(
                &dir,
                &format!(
                    "{}{suffix}{}",
                    names::file_stem(&name),
                    names::extension(&name)
                ),
            );
            let mut size = 0;
            if allow {
                if let Ok(m) = std::fs::metadata(&path) {
                    let hours = m
                        .modified()
                        .ok()
                        .and_then(|t| t.elapsed().ok())
                        .map_or(0, |d| d.as_secs() / 3600 % 24);
                    // only the hour component is compared, as in the original
                    if append == 0 || hours <= 1 {
                        size = m.len();
                    }
                }
            }
            let opened = if size > 0 {
                OpenOptions::new().append(true).open(&path)
            } else {
                File::create(&path)
            };
            if let Ok(f) = opened {
                let mut w = BufWriter::new(f);
                if size == 0 {
                    let _ = w.write_all(&[0xEF, 0xBB, 0xBF]);
                }
                return Some(w);
            }
        }
        None
    }
}

/// `"AA BB "`
pub(crate) fn hex_list(data: &[u8]) -> String {
    data.iter().map(|b| format!("{b:02X} ")).collect()
}
