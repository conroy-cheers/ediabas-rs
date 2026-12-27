//! The way from an OBD interface to the vehicle: line, communication thread and the signals that are
//! read past the thread.

use super::adapter::{Bluetooth, CustomWifi};
use super::comm::{lock, Comm, Settings, Status};
use super::elm::ElmWifi;
use super::line::{Control, Line, LineConfig, LineProtocol, SerialLine};
use super::obd::{Kind, Obd, BLUETOOTH, DEEP_OBD_WIFI, ELM327_WIFI};
use super::params::LineSetup;
use super::worker::Worker;
use super::{AdapterInfo, Failure, Result, Session, IFH};
use crate::dotnet::starts_with_ignore_case;
use crate::error::ErrorCode;
use crate::log::Log;
use serialport::SerialPort;
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Position in the store for lines
#[derive(Clone, Copy, PartialEq, Eq)]
enum LineKind {
    Serial,
    Bluetooth,
    Elm,
    Wifi,
}

impl LineKind {
    /// Adapters are also recognized with other spellings than those of [`Port`](super::Port).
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

pub(crate) struct Vehicle {
    log: Log,
    /// Has the line as well
    worker: Worker,
    /// Text form of the port
    port: String,
    ads: bool,
    line_kind: LineKind,
    /// The line of the last connection
    last_kind: LineKind,
    connected: bool,
    has_ignition_status: bool,
    control: Option<Arc<Control>>,
    dsr: Option<Box<dyn SerialPort>>,
    /// The communication thread repeats a telegram.
    frequent: bool,
}

impl Vehicle {
    pub fn new(kind: Kind, set: Obd, log: Log, status: Arc<Status>) -> Self {
        Vehicle {
            port: set.port.to_string(),
            ads: kind == Kind::Ads,
            worker: Worker::new(Comm::new(kind, log.clone(), set, status)),
            log,
            line_kind: LineKind::Serial,
            last_kind: LineKind::Serial,
            connected: false,
            has_ignition_status: false,
            control: None,
            dsr: None,
            frequent: false,
        }
    }

    // ---- communication thread ------------------------------------------------------------------

    /// `StopCommThread` with the parameters for the last telegrams
    pub fn stop(&mut self, settings: Settings) {
        if self.worker.is_running() {
            self.worker.cast(|c| c.apply(settings));
        }
        self.worker.stop();
        if self.frequent {
            self.log.text("Stopping frequent mode");
            self.worker.cast(Comm::stop_frequent);
            self.frequent = false;
        }
    }

    /// `StartCommThread`.  Without the thread the next request fails.
    pub fn start(&mut self, settings: Settings) {
        if !self.worker.is_running() {
            self.log.text("Start comm thread");
            let _ = self.worker.start();
        }
        self.worker.cast(|c| c.apply(settings));
    }

    /// Starts the thread if necessary and waits until it has done the request.
    fn request<T: Send + 'static>(
        &mut self,
        settings: Settings,
        f: impl FnOnce(&mut Comm) -> Result<T, ErrorCode> + Send + 'static,
    ) -> Result<T> {
        self.start(settings);
        if !self.worker.is_running() {
            return Err(IFH(30).into());
        }
        Ok(self.worker.request(f).ok_or(Failure::Malformed)??)
    }

    /// Sends a telegram, or the last one again.
    pub fn transmit(&mut self, settings: Settings, send: Option<Vec<u8>>) -> Result<Vec<u8>> {
        self.request(settings, |c| c.transmit(send))
    }

    /// Repeats a telegram; an empty one ends that.
    pub fn set_frequent(&mut self, settings: Settings, send: &[u8]) -> Result<()> {
        let send = send.to_vec();
        let on = !send.is_empty();
        self.request(settings, |c| c.set_frequent(send))?;
        self.frequent = on;
        Ok(())
    }

    pub fn is_frequent(&self) -> bool {
        self.frequent
    }

    /// The part of the `CommParameter` setter that concerns the protocols
    pub fn reset_protocol(&mut self) {
        self.worker.cast(Comm::reset_protocol);
        self.frequent = false;
    }

    pub fn set_answer_len(&mut self, len: [i16; 2]) {
        self.worker.cast(move |c| c.answer_len = len);
    }

    pub fn set_retry(&mut self, init_delay: Option<Duration>, add_retries: u32) {
        self.worker
            .cast(move |c| c.set_retry(init_delay, add_retries));
    }

    // ---- line ----------------------------------------------------------------------------------

    /// Returns the line to the store.
    fn release_line(&mut self, session: &Session) {
        let line = self.worker.call(|c| std::mem::take(&mut c.line));
        let store = session.env.lines();
        store.put(self.line_kind, line.unwrap_or_default());
        self.line_kind = LineKind::Serial;
        (self.control, self.dsr) = (None, None);
    }

    pub fn connect(&mut self, session: &Session) -> Result<()> {
        self.release_line(session);
        self.line_kind = LineKind::of(&self.port);
        self.last_kind = self.line_kind;
        self.has_ignition_status = false;
        let mut line = session.env.lines().take(self.line_kind, &self.log);
        let mut reopened = false;
        let opened = match &mut line {
            Line::Adapter(a) => {
                a.set_keep_open(session.live.keep_open);
                self.connected = a.connect(&self.port);
                self.control = Some(a.control());
                self.has_ignition_status = a.has_ignition_status();
                self.connected
            }
            Line::Serial(s) => {
                let was_open = s.is_open();
                let ok = !self.port.is_empty() && (was_open || s.open(&self.port, 9600).is_ok());
                if ok {
                    self.dsr = s.monitor();
                    reopened = !was_open;
                }
                ok
            }
        };
        self.worker.cast(move |c| {
            c.line = line;
            c.connected();
            if reopened {
                c.forget_last_comm();
            }
        });
        if opened {
            Ok(())
        } else {
            Err(IFH(18).into())
        }
    }

    /// The thread has to be stopped before.
    pub fn disconnect(&mut self, session: &Session) {
        self.connected = false;
        if self.line_kind != self.last_kind {
            // a repeated disconnect goes to the adapter as well
            self.line_kind = self.last_kind;
            let line = session.env.lines().take(self.line_kind, &self.log);
            self.worker.cast(|c| c.line = line);
        }
        let keep_open = session.live.keep_open;
        self.worker.call(move |c| match &mut c.line {
            Line::Adapter(a) => {
                a.set_keep_open(keep_open);
                a.disconnect();
            }
            Line::Serial(s) => s.close(),
        });
        self.release_line(session);
    }

    /// Without an adapter the serial port decides.
    pub fn is_connected(&self) -> bool {
        self.connected || self.dsr.is_some()
    }

    /// The interface receives what it sends.
    pub fn echo(&self) -> bool {
        self.line_kind == LineKind::Serial && !self.ads
    }

    /// The setting of baud rate and signals in the `CommParameter` setter
    pub fn set_line(&mut self, setup: LineSetup) -> bool {
        self.worker.call(move |c| c.set_line(setup)) == Some(true)
    }

    /// Prepares an adapter, a serial port has no protocols.
    pub fn set_protocol(&mut self, protocol: LineProtocol, baud: i32) -> bool {
        let set = move |c: &mut Comm| match &mut c.line {
            Line::Adapter(a) => a.set_config(LineConfig::new(protocol, baud, false)),
            Line::Serial(_) => false,
        };
        self.worker.call(set) == Some(true)
    }

    pub fn adapter_info(&mut self) -> AdapterInfo {
        let connected = self.connected;
        let info = self.worker.call(move |c| match &mut c.line {
            Line::Adapter(a) if connected => AdapterInfo {
                version: a.version(),
                serial: a.serial(),
                voltage: a.voltage(),
            },
            _ => AdapterInfo::default(),
        });
        info.unwrap_or_default()
    }

    pub fn needs_functional_addresses(&self) -> bool {
        self.line_kind == LineKind::Elm
    }

    pub fn set_functional_addresses(&mut self, addr: Vec<u8>) {
        self.worker.cast(|c| {
            if let Line::Adapter(a) = &mut c.line {
                a.set_functional_addresses(addr);
            }
        });
    }

    // ---- past the thread -----------------------------------------------------------------------

    pub fn has_ignition_status(&self) -> bool {
        self.has_ignition_status
    }

    pub fn set_cancel(&self, cancel: bool) {
        if let Some(c) = &self.control {
            c.set_cancel(cancel);
        }
    }

    /// `GetDsrState`
    pub fn dsr_state(&mut self) -> Result<bool> {
        let state = match (&self.control, &mut self.dsr) {
            (Some(c), _) => c.is_open().then_some(true),
            (None, Some(p)) => p.read_data_set_ready().ok(),
            (None, None) => None,
        };
        state.ok_or(IFH(19).into())
    }
}
