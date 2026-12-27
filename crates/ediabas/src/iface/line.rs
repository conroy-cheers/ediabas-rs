//! Connection to the ECU used by `EdInterfaceObd`: a serial port or one of the adapters that
//! replace it (`Interface*Func` in the original).

use crate::log::Log;
use serialport::{ClearBuffer, DataBits, FlowControl, Parity, SerialPort, StopBits};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::thread::sleep;
use std::time::{Duration, Instant};

/// `EdInterfaceBase.BaudAuto`
pub(crate) const BAUD_AUTO: i32 = 2;

/// `EdInterfaceObd.Protocol`; the names appear in the trace.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LineProtocol {
    Uart,
    Kwp,
    Tp20,
    IsoTp,
}

pub(crate) const CAN_BUS_CHECK: u8 = 1;
pub(crate) const CAN_DISCONNECT: u8 = 2;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct LineConfig {
    pub protocol: LineProtocol,
    pub baud: i32,
    pub even_parity: bool,
}

impl LineConfig {
    pub fn new(protocol: LineProtocol, baud: i32, even_parity: bool) -> Self {
        LineConfig {
            protocol,
            baud,
            even_parity,
        }
    }
}

/// Deadlines of `ReceiveData`: first byte and pause between bytes
#[derive(Clone, Copy, Debug)]
pub(crate) struct Timeouts {
    pub first: Duration,
    pub end: Duration,
}

impl Timeouts {
    pub fn plus(self, time: Duration) -> Self {
        Timeouts {
            first: self.first + time,
            end: self.end + time,
        }
    }
}

/// Is a full millisecond more than `time` over?
fn expired(start: Instant, time: Duration) -> bool {
    start.elapsed().as_millis() > time.as_millis()
}

/// `EdBluetoothInterface`, `EdCustomWiFiInterface` and `EdElmWifiInterface`.  Bit banging is an
/// FTDI feature and not part of the configuration.
pub(crate) trait Adapter: Send {
    fn attach(&mut self, log: Log);
    /// ECU addresses for functional requests, used by ELM327 adapters only
    fn set_functional_addresses(&mut self, _addr: Vec<u8>) {}
    /// `ObdKeepConnectionOpen`, `None` while the library is unloaded
    fn set_keep_open(&mut self, _keep: Option<bool>) {}
    fn connect(&mut self, port: &str) -> bool;
    fn disconnect(&mut self) -> bool;
    fn set_config(&mut self, c: LineConfig) -> bool;
    fn set_interbyte_time(&mut self, time: Duration);
    fn set_can_ids(&mut self, tx: i32, rx: i32, flags: u8);
    fn purge(&mut self) -> bool;
    fn send(&mut self, data: &[u8], set_dtr: bool) -> bool;
    /// Fills `data`; `log`: write incomplete data to the trace
    fn receive(&mut self, data: &mut [u8], t: Timeouts, log: bool) -> bool;
    fn send_pulse(
        &mut self,
        bits: u64,
        length: i32,
        width: i32,
        set_dtr: bool,
        both_lines: bool,
        key_delay: Duration,
    ) -> bool;
    /// A telegram did not fit into the buffer: an exception in the original
    fn overflow(&mut self) {}
    fn has_auto_baud_rate(&self) -> bool;
    fn has_auto_kwp1281(&mut self) -> bool;
    fn has_ignition_status(&self) -> bool;
    fn version(&mut self) -> Option<i32> {
        None
    }
    fn serial(&mut self) -> Option<Vec<u8>> {
        None
    }
    fn voltage(&mut self) -> Option<f64> {
        None
    }
    /// State that other threads may look at
    fn control(&self) -> Arc<Control>;
}

/// The parts of an adapter that are used while a transmission is running.
#[derive(Default)]
pub(crate) struct Control {
    pub open: AtomicBool,
    pub cancel: AtomicBool,
}

impl Control {
    pub fn is_open(&self) -> bool {
        self.open.load(Ordering::SeqCst)
    }
    pub fn set_open(&self, open: bool) {
        self.open.store(open, Ordering::SeqCst);
    }
    pub fn cancelled(&self) -> bool {
        self.cancel.load(Ordering::SeqCst)
    }
    pub fn set_cancel(&self, cancel: bool) {
        self.cancel.store(cancel, Ordering::SeqCst);
    }
}

/// `AutoResetEvent`
#[derive(Default)]
pub(crate) struct Event(Mutex<bool>, Condvar);

impl Event {
    pub fn set(&self) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = true;
        self.1.notify_one();
    }
    pub fn wait(&self, time: Duration) {
        let g = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let r = self.1.wait_timeout_while(g, time, |set| !*set);
        *r.unwrap_or_else(PoisonError::into_inner).0 = false;
    }
}

/// `Thread.Sleep`
pub(crate) fn sleep_ms(ms: i64) {
    if ms > 0 {
        sleep(Duration::from_millis(ms as u64));
    }
}

/// Exact wait: sleeps while there is enough time and spins for the rest.
pub(crate) fn wait_until(end: Instant) {
    loop {
        let rest = end.saturating_duration_since(Instant::now());
        if rest.is_zero() {
            return;
        }
        if rest > Duration::from_millis(3) {
            sleep(rest - Duration::from_millis(2));
        } else {
            std::hint::spin_loop();
        }
    }
}

type PortResult = serialport::Result<()>;

/// `System.IO.Ports.SerialPort` as it is used by the original
#[derive(Default)]
pub(crate) struct SerialLine {
    port: Option<Box<dyn SerialPort>>,
    baud: i32,
    even: bool,
    dtr: bool,
    rts: bool,
}

/// Interval for looking at the receive buffer; the original waits up to 1 ms for an event.
const POLL: Duration = Duration::from_micros(300);

impl SerialLine {
    pub fn is_open(&self) -> bool {
        self.port.is_some()
    }

    pub fn open(&mut self, name: &str, baud: i32) -> PortResult {
        let mut p = serialport::new(name, baud as u32)
            .data_bits(DataBits::Eight)
            .parity(Parity::None)
            .stop_bits(StopBits::One)
            .flow_control(FlowControl::None)
            .timeout(Duration::from_secs(1))
            .open()?;
        // ports without modem lines can be opened as well
        let _ = p.write_data_terminal_ready(false);
        let _ = p.write_request_to_send(false);
        (self.baud, self.even, self.dtr, self.rts) = (baud, false, false, false);
        self.port = Some(p);
        Ok(())
    }

    pub fn close(&mut self) {
        self.port = None;
    }

    /// Second handle for reading DSR while a transmission is running
    pub fn monitor(&self) -> Option<Box<dyn SerialPort>> {
        self.port.as_ref()?.try_clone().ok()
    }

    fn port(&mut self) -> serialport::Result<&mut Box<dyn SerialPort>> {
        self.port
            .as_mut()
            .ok_or_else(|| serialport::Error::new(serialport::ErrorKind::NoDevice, "closed"))
    }

    pub fn configure(&mut self, baud: i32, even: bool) -> PortResult {
        if self.baud != baud {
            if baud <= 0 {
                return Err(serialport::Error::new(
                    serialport::ErrorKind::InvalidInput,
                    "baud rate",
                ));
            }
            self.port()?.set_baud_rate(baud as u32)?;
            self.baud = baud;
        }
        if self.even != even {
            self.port()?
                .set_parity(if even { Parity::Even } else { Parity::None })?;
            self.even = even;
        }
        Ok(())
    }

    /// Changes DTR only if necessary
    pub fn update_lines(&mut self, dtr: bool, rts: bool) -> PortResult {
        if self.dtr != dtr {
            self.set_dtr(dtr)?;
        }
        if self.rts != rts {
            self.port()?.write_request_to_send(rts)?;
            self.rts = rts;
        }
        Ok(())
    }

    pub fn set_dtr(&mut self, on: bool) -> PortResult {
        self.port()?.write_data_terminal_ready(on)?;
        self.dtr = on;
        Ok(())
    }

    pub fn set_break(&mut self, on: bool) -> PortResult {
        let p = self.port()?;
        if on {
            p.set_break()
        } else {
            p.clear_break()
        }
    }

    pub fn discard(&mut self) -> PortResult {
        self.port()?.clear(ClearBuffer::Input)
    }

    pub fn write(&mut self, data: &[u8]) -> PortResult {
        Ok(self.port()?.write_all(data)?)
    }

    pub fn available(&mut self) -> serialport::Result<usize> {
        Ok(self.port()?.bytes_to_read()? as usize)
    }

    pub fn read(&mut self, data: &mut [u8]) -> serialport::Result<usize> {
        Ok(self.port()?.read(data)?)
    }

    /// The receive loop shared by the serial port and the Bluetooth interface: nothing is taken from
    /// the port before `len` bytes are there.  Returns the number of bytes.
    pub fn receive(
        &mut self,
        buf: &mut [u8],
        offset: usize,
        len: usize,
        t: Timeouts,
    ) -> serialport::Result<Option<usize>> {
        let mut start = Instant::now();
        let mut last = loop {
            let n = self.available()?;
            if n > 0 {
                break n;
            }
            if expired(start, t.first) {
                return Ok(None);
            }
            sleep(POLL);
        };
        start = Instant::now();
        let mut done = 0;
        loop {
            let n = self.available()?;
            if n >= len {
                let target = buf.get_mut(offset + done..offset + len).ok_or_else(|| {
                    serialport::Error::new(serialport::ErrorKind::InvalidInput, "buffer too small")
                })?;
                done += self.read(target)?;
            }
            if done >= len {
                break;
            }
            if n != last {
                start = Instant::now();
                last = n;
            } else if expired(start, t.end) {
                break;
            }
            sleep(POLL);
        }
        Ok(Some(done))
    }
}

pub(crate) enum Line {
    Serial(SerialLine),
    Adapter(Box<dyn Adapter>),
}

impl Default for Line {
    fn default() -> Self {
        Line::Serial(SerialLine::default())
    }
}

/// Overrides for a plain K-line adapter (`InterfaceHasAutoBaudRateFunc`,
/// `InterfaceHasAutoKwp1281Func`, `InterfaceHasPreciseTimeoutFunc`).  The defaults are those of the
/// original.
#[derive(Clone, Copy, Debug)]
pub struct LineFeatures {
    /// The interface answers a wake-up with two bytes that contain the measured baud rate.
    pub auto_baud_rate: bool,
    /// The interface handles the handshake of KWP1281 blocks.
    pub auto_kwp1281: bool,
    /// Short pauses between bytes can be detected.
    pub precise_timeout: bool,
}

impl Default for LineFeatures {
    fn default() -> Self {
        LineFeatures {
            auto_baud_rate: true,
            auto_kwp1281: true,
            precise_timeout: true,
        }
    }
}

/// `EdiabasNet.GetExceptionText` as it appears in the trace; the texts themselves differ.
pub(crate) fn log_failure(log: &Log, what: &str, e: &dyn std::fmt::Display) {
    log.ifh(|| format!("{what}: '{e}'"));
}
