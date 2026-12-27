//! The trace file.

use crate::env::Environment;
use crate::error::ErrorCode;
use crate::names;
use crate::settings::Trace;
use std::fs::{File, OpenOptions};
use std::io::{BufWriter, Write};
use std::sync::atomic::{AtomicI32, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

/// What is written to the trace file; each level includes those above it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(i32)]
pub enum LogLevel {
    /// Telegrams and other actions of the interface
    Ifh = 1,
    /// and errors
    Error = 2,
    /// and every instruction
    Info = 3,
}

/// Handle of the trace file.  The communication threads of the interfaces have one as well.
#[derive(Clone)]
pub(crate) struct Log(Arc<LogShared>);

struct LogShared {
    /// Cached `IfhTrace`, negative: unknown
    level: AtomicI32,
    file: Mutex<LogFile>,
}

#[derive(Default)]
struct LogFile {
    env: Environment,
    writer: Option<BufWriter<File>>,
    trace: Trace,
}

impl Default for Log {
    fn default() -> Self {
        Self::none()
    }
}

impl Log {
    pub fn new(env: &Environment) -> Self {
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

    /// Takes over changed settings.  Those of a file that is already open stay in use until
    /// [`close`](Self::close).
    pub fn configure(&self, trace: Trace) {
        self.file().trace = trace;
    }

    /// Is `level` written?
    pub fn enabled(&self, level: LogLevel) -> bool {
        let mut l = self.0.level.load(Ordering::Relaxed);
        if l < 0 {
            l = self.file().trace.level.map_or(0, |l| l as i32);
            self.0.level.store(l, Ordering::Relaxed);
        }
        level as i32 <= l
    }

    /// Checks only the cached level, which is unknown after the trace file has been closed.
    pub fn cached(&self, level: LogLevel) -> bool {
        level as i32 <= self.0.level.load(Ordering::Relaxed)
    }

    /// The message is only built when needed.
    pub fn write(&self, level: LogLevel, message: impl FnOnce() -> String) {
        if self.enabled(level) {
            let m = message();
            self.file().write(&m);
        }
    }

    pub fn ifh(&self, message: impl FnOnce() -> String) {
        self.write(LogLevel::Ifh, message);
    }

    pub fn error(&self, error: ErrorCode) {
        self.write(LogLevel::Error, || format!("SetError: {error}"));
    }

    pub fn text(&self, message: &str) {
        self.ifh(|| message.into());
    }

    pub fn data(&self, data: &[u8], info: &str) {
        self.ifh(|| format!(" ({info}): {}", hex_list(data)));
    }

    pub fn close(&self) {
        let mut f = self.file();
        if let Some(mut w) = f.writer.take() {
            let _ = w.flush();
        }
        self.0.level.store(-1, Ordering::Relaxed);
    }
}

impl LogFile {
    fn write(&mut self, text: &str) {
        let mut header = false;
        if self.writer.is_none() {
            self.writer = self.open();
            header = true;
        }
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
            if let Some(i) = self.trace.info.as_ref().filter(|i| !i.is_empty()) {
                let _ = writeln!(w, "{i}");
            }
        }
        let _ = writeln!(w, "{text}");
        if !self.trace.buffered {
            let _ = w.flush();
        }
    }

    fn open(&self) -> Option<BufWriter<File>> {
        let dir = self.trace.dir.as_ref()?.to_str()?;
        std::fs::create_dir_all(dir).ok()?;
        let append = self.trace.append;
        let name = match &self.trace.file_name[..] {
            "" => "ifh.trc",
            n => n,
        };
        let allow = self.env.traced() || append;
        for idx in 0..10 {
            let suffix = if idx > 0 {
                format!("_{idx}")
            } else {
                String::new()
            };
            let path = names::combine(
                dir,
                &format!(
                    "{}{suffix}{}",
                    names::file_stem(name),
                    names::extension(name)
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
                    if !append || hours <= 1 {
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
