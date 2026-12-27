//! Communication thread of `EdInterfaceObd` with the K-line and CAN protocols.

use super::checksum_sum;
use super::line::{
    sleep_ms, wait_until, Line, LineConfig, LineFeatures, LineProtocol, Timeouts, BAUD_AUTO,
    CAN_BUS_CHECK, CAN_DISCONNECT,
};
use super::obd::{Kind, Params, Protocol};
use super::IFH;
use crate::ctx::{Log, LogLevel};
use crate::dotnet::{ends_with_ignore_case, format_f64};
use crate::error::ErrorCode;
use std::collections::BTreeMap;
use std::sync::atomic::{
    AtomicBool, AtomicI16, AtomicI32, AtomicU32, AtomicUsize, Ordering::SeqCst,
};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

pub(crate) const TRANS_BUFFER_SIZE: usize = 0x800;
pub(crate) const ISO_TP_RESPONSE_OFFSET: usize = 18;
const ECHO_TIMEOUT: i32 = 100;
const KWP1281_BYTE_TIMEOUT: i32 = 55;
const KWP1281_STATUS_TIMEOUT: i32 = 1000;
const KWP1281_ERROR_DELAY: i64 = 150;
const KWP1281_ERROR_RETRIES: i32 = 3;
const KWP1281_INIT_DELAY: i64 = 2600;
pub(crate) const KWP1281_INIT_LONG_DELAY: i32 = 2600;
const KWP1281_INIT_SHORT_DELAY: i32 = 1500;
const KWP1281_END_OUTPUT: u8 = 0x06;
const KWP1281_ACK: u8 = 0x09;
const KWP1281_NACK: u8 = 0x0A;
const UDS_NO_SEND_DATA: u8 = 0x00;

/// Length of the received telegram; an error counts as length 0.
type Outcome = Result<usize, ErrorCode>;
type Step = Result<(), ErrorCode>;

/// `CommThreadCommands`
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub(crate) enum Command {
    #[default]
    Idle,
    SingleTransmit,
    FrequentMode,
    IdleTransmit,
    Exit,
}

#[derive(Default)]
struct Mailbox {
    command: Command,
    requested: u32,
    answered: u32,
    /// `SendBuffer`; key byte requests send the last telegram once more
    send: Vec<u8>,
    result: Option<Result<Vec<u8>, ErrorCode>>,
}

/// Everything that the job thread may look at without waiting for the communication thread.
#[derive(Default)]
pub(crate) struct Shared {
    mailbox: Mutex<Mailbox>,
    request: Condvar,
    answer: Condvar,
    pub ecu_connected: AtomicBool,
    /// `SendBufferFrequentLength`
    pub frequent: AtomicUsize,
    pub key_bytes: Mutex<Vec<u8>>,
    /// `CommAnswerLen`
    pub answer_len: [AtomicI16; 2],
    /// `CommRepeats`
    pub repeats: AtomicU32,
    /// `ParEdicInitDelay`
    init_delay: AtomicI32,
    /// `ParEdicAddRetries`
    add_retries: AtomicI32,
    /// New parameters, used by the communication thread for its next action
    pub settings: Mutex<Option<Settings>>,
}

/// Parameters owned by the job thread
pub(crate) struct Settings {
    pub p: Params,
    pub edic: Edic,
    /// `RetryComm=0`
    pub no_retries: bool,
    pub sgbd_name: String,
}

pub(crate) fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Shared {
    pub fn answer_len(&self, i: usize) -> i32 {
        self.answer_len[i].load(SeqCst) as i32
    }
    pub fn set_answer_len(&self, len: [i16; 2]) {
        self.answer_len[0].store(len[0], SeqCst);
        self.answer_len[1].store(len[1], SeqCst);
    }
    pub fn set_retry(&self, delay: Option<i32>, add_retries: i32) {
        if let Some(d) = delay {
            self.init_delay.store(d, SeqCst);
        }
        self.add_retries.store(add_retries, SeqCst);
    }
    pub fn connected(&self) -> bool {
        self.ecu_connected.load(SeqCst)
    }
    pub fn set_connected(&self, on: bool) {
        self.ecu_connected.store(on, SeqCst);
    }
    pub fn frequent(&self) -> usize {
        self.frequent.load(SeqCst)
    }
}

/// The running communication thread
pub(crate) struct Worker {
    shared: Arc<Shared>,
    thread: JoinHandle<()>,
}

impl Worker {
    pub fn start(comm: Arc<Mutex<Comm>>) -> std::io::Result<Self> {
        let shared = lock(&comm).shared.clone();
        {
            let mut m = lock(&shared.mailbox);
            (m.command, m.requested, m.answered) = (Command::Idle, 0, 0);
        }
        let s = shared.clone();
        let thread = std::thread::Builder::new()
            .name("ediabas-comm".into())
            .spawn(move || run(&s, &comm))?;
        Ok(Worker { shared, thread })
    }

    /// Passes a request on and waits for the answer.  `None`: the thread has died, which ends the
    /// process in the original.
    pub fn request(
        &self,
        command: Command,
        send: Option<&[u8]>,
    ) -> Option<Result<Vec<u8>, ErrorCode>> {
        let mut m = lock(&self.shared.mailbox);
        if let Some(d) = send {
            m.send = d.to_vec();
        }
        m.requested += 1;
        m.command = command;
        m.result = None;
        self.shared.request.notify_all();
        while m.answered != m.requested {
            if self.thread.is_finished() {
                return None;
            }
            m = self
                .shared
                .answer
                .wait_timeout(m, Duration::from_millis(10))
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
        Some(m.result.take().unwrap_or(Ok(Vec::new())))
    }

    pub fn stop(self) {
        self.request(Command::Exit, None);
        let _ = self.thread.join();
    }
}

/// `CommThreadFunc`
fn run(shared: &Shared, comm: &Mutex<Comm>) {
    let mut last = 0;
    loop {
        let (command, requested, send) = {
            let mut m = lock(&shared.mailbox);
            if m.requested == last {
                let ms = Duration::from_millis(10);
                m = shared
                    .request
                    .wait_timeout(m, ms)
                    .unwrap_or_else(PoisonError::into_inner)
                    .0;
            }
            let new = m.requested != last;
            (m.command, m.requested, new.then(|| m.send.clone()))
        };
        if command == Command::IdleTransmit {
            let mut c = lock(comm);
            c.sync();
            let r = if shared.frequent() == 0 {
                c.idle_trans()
            } else {
                c.frequent_trans()
            };
            drop(c);
            let mut m = lock(&shared.mailbox);
            if r.is_err() && m.command == Command::IdleTransmit {
                m.command = Command::Idle;
            }
        }
        let Some(send) = send else { continue };
        last = requested;
        let mut c = lock(comm);
        c.sync();
        c.send_thread[..send.len()].copy_from_slice(&send);
        let (result, next) = c.serve(command, send.len());
        drop(c);
        let mut m = lock(&shared.mailbox);
        m.result = result;
        m.command = next;
        m.answered = requested;
        shared.answer.notify_all();
        if command == Command::Exit {
            return;
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Default)]
enum CanStatus {
    #[default]
    Undefined,
    Ok,
    Error,
}

#[derive(Clone, Copy, PartialEq, Eq, Default)]
enum KwpMode {
    #[default]
    Undefined,
    Kwp2000,
    Kwp1281,
}

/// A telegram in a buffer of fixed size, as the original keeps them (with old data behind the end)
#[derive(Clone, Debug)]
pub(crate) struct Tel {
    pub buf: Vec<u8>,
    pub len: usize,
}

impl Default for Tel {
    fn default() -> Self {
        Tel {
            buf: vec![0; TRANS_BUFFER_SIZE],
            len: 0,
        }
    }
}

impl Tel {
    pub fn new(data: &[u32]) -> Self {
        let mut t = Tel {
            len: data.len(),
            ..Default::default()
        };
        for (b, v) in t.buf.iter_mut().zip(data) {
            *b = *v as u8;
        }
        t
    }
    pub fn data(&self) -> &[u8] {
        &self.buf[..self.len]
    }
}

/// EDIC state that survives a change of the communication parameters (`ParEdicXxx`)
#[derive(Clone, Debug, Default)]
pub(crate) struct Edic {
    pub tester: u8,
    pub ecu: u8,
    pub wake: u8,
    pub tester_can: u16,
    pub ecu_can: u16,
    pub w1: i32,
    pub w2: i32,
    pub w3: i32,
    pub w4a: i32,
    pub w4: i32,
    pub tester_present_time: i32,
    pub tester_present: Tel,
}

/// Protocol state.  It belongs to the communication thread while that runs.
pub(crate) struct Comm {
    pub kind: Kind,
    pub log: Log,
    pub shared: Arc<Shared>,
    pub line: Line,
    pub features: LineFeatures,
    pub p: Params,
    pub edic: Edic,
    pub dtr_corr_com: f64,
    pub dtr_corr_ftdi: f64,
    pub add_rec_timeout: i32,
    pub dtc_status_override: i32,
    pub ecu_can_override: i32,
    pub tester_can_override: i32,
    /// `RetryComm=0`
    pub no_retries: bool,
    pub sgbd_name: String,
    pub baud: i32,
    pub even_parity: bool,
    pub valid_kline: bool,
    pub valid_can: bool,
    can_status: CanStatus,
    send_thread: Vec<u8>,
    rec_thread: Vec<u8>,
    send_frequent: Vec<u8>,
    rec_frequent: Vec<u8>,
    rec_frequent_len: usize,
    kwp: Vec<u8>,
    kwp_block: Vec<u8>,
    nr78: BTreeMap<u8, i32>,
    kwp_mode: KwpMode,
    kwp1281_auto: bool,
    /// `None` is `DateTime.MinValue`: long ago
    last_comm: Option<Instant>,
    last_response: Option<Instant>,
    send_nack: bool,
    block_counter: u8,
    last_cmd: u8,
}

fn younger(t: Option<Instant>, ms: i64) -> bool {
    t.is_some_and(|t| ms > 0 && t.elapsed() < Duration::from_millis(ms as u64))
}

fn now() -> Option<Instant> {
    Some(Instant::now())
}

/// `TelLengthBmwFast` for complete buffers
fn tel_len(b: &[u8]) -> usize {
    let n = match (b[0] & 0x3F, b[3]) {
        (0, 0) => ((b[4] as usize) << 8) + b[5] as usize + 6,
        (0, n) => n as usize + 4,
        (n, _) => n as usize + 3,
    };
    n.min(b.len())
}

fn checksum_xor(b: &[u8]) -> u8 {
    b.iter().fold(0, |s, v| s ^ v)
}

fn both(ms: i32) -> Timeouts {
    Timeouts { first: ms, end: ms }
}

/// `(byte)~value`
fn ones(b: u8) -> u8 {
    !b
}

impl Comm {
    pub fn new(kind: Kind, log: Log) -> Self {
        Comm {
            kind,
            log,
            shared: Arc::default(),
            line: Line::default(),
            features: LineFeatures::default(),
            p: Params::default(),
            edic: Edic::default(),
            dtr_corr_com: 0.3,
            dtr_corr_ftdi: 0.3,
            add_rec_timeout: 20,
            dtc_status_override: -1,
            ecu_can_override: -1,
            tester_can_override: -1,
            no_retries: false,
            sgbd_name: String::new(),
            baud: 0,
            even_parity: false,
            valid_kline: false,
            valid_can: false,
            can_status: CanStatus::Undefined,
            send_thread: vec![0; TRANS_BUFFER_SIZE],
            rec_thread: vec![0; TRANS_BUFFER_SIZE],
            send_frequent: vec![0; TRANS_BUFFER_SIZE],
            rec_frequent: vec![0; TRANS_BUFFER_SIZE],
            rec_frequent_len: 0,
            kwp: vec![0; 256],
            kwp_block: vec![0; 256],
            nr78: BTreeMap::new(),
            kwp_mode: KwpMode::Undefined,
            kwp1281_auto: false,
            last_comm: None,
            last_response: None,
            send_nack: false,
            block_counter: 0,
            last_cmd: 0,
        }
    }

    fn sync(&mut self) {
        let new = lock(&self.shared.settings).take();
        if let Some(s) = new {
            (self.p, self.edic, self.no_retries, self.sgbd_name) =
                (s.p, s.edic, s.no_retries, s.sgbd_name);
        }
    }

    /// Restores the buffers after a panic of the thread
    pub fn repair(&mut self) {
        for b in [
            &mut self.send_thread,
            &mut self.rec_thread,
            &mut self.send_frequent,
            &mut self.rec_frequent,
        ] {
            b.resize(TRANS_BUFFER_SIZE, 0);
        }
        self.kwp.resize(256, 0);
        self.kwp_block.resize(256, 0);
    }

    /// The part of the `CommParameter` setter that concerns the protocols
    pub fn reset_protocol(&mut self) {
        self.stop_frequent();
        self.nr78.clear();
        self.kwp_mode = KwpMode::Undefined;
        // the time of the last communication is kept
        self.last_response = None;
        self.send_nack = false;
        self.block_counter = 0;
        self.last_cmd = 0;
        self.shared.set_connected(false);
        lock(&self.shared.key_bytes).clear();
    }

    pub fn stop_frequent(&mut self) {
        self.shared.frequent.store(0, SeqCst);
        self.rec_frequent_len = 0;
    }

    /// State set by `InterfaceConnect`
    pub fn connected(&mut self) {
        (self.baud, self.even_parity) = (9600, false);
        self.can_status = CanStatus::Undefined;
    }

    pub fn forget_last_comm(&mut self) {
        self.last_comm = None;
    }

    fn is_edic(&self) -> bool {
        self.kind == Kind::Edic
    }

    pub fn echo(&self) -> bool {
        match self.line {
            Line::Serial(_) => self.kind != Kind::Ads,
            Line::Adapter(_) => false,
        }
    }

    fn set_key_bytes(&self, k: Vec<u8>) {
        *lock(&self.shared.key_bytes) = k;
    }

    fn text(&self, m: &str) {
        self.log.text(m);
    }

    fn text_if(&self, on: bool, m: &str) {
        if on {
            self.log.text(m);
        }
    }

    /// Logs a message and returns the error
    fn fail<T>(&self, m: &str, code: u32) -> Result<T, ErrorCode> {
        self.log.text(m);
        Err(IFH(code))
    }

    // ---- requests ----------------------------------------------------------------------------

    /// Handles a request: answer and next command
    fn serve(
        &mut self,
        command: Command,
        len: usize,
    ) -> (Option<Result<Vec<u8>, ErrorCode>>, Command) {
        let mut result;
        match command {
            Command::SingleTransmit => {
                result = Some(if self.shared.frequent() != 0 {
                    if self.rec_frequent_len == 0 {
                        let _ = self.frequent_trans();
                    }
                    let n = if self.shared.connected() {
                        std::mem::take(&mut self.rec_frequent_len)
                    } else {
                        0
                    };
                    // the old content of the buffer can show up in the trace
                    self.rec_thread[..n].copy_from_slice(&self.rec_frequent[..n]);
                    Ok(self.rec_frequent[..n].to_vec())
                } else {
                    let mut send = std::mem::take(&mut self.send_thread);
                    let mut rec = std::mem::take(&mut self.rec_thread);
                    let r = self.trans(&mut send, len, &mut rec);
                    let r = r.map(|n| rec[..n].to_vec());
                    (self.send_thread, self.rec_thread) = (send, rec);
                    r
                });
            }
            Command::FrequentMode => {
                result = Some(Ok(Vec::new()));
                if len == 0 {
                    self.stop_frequent();
                } else if !self.has_frequent() {
                    result = Some(Err(IFH(6)));
                } else {
                    self.send_frequent[..len].copy_from_slice(&self.send_thread[..len]);
                    self.shared.frequent.store(len, SeqCst);
                    self.rec_frequent_len = 0;
                }
            }
            Command::Exit => {
                self.finish_trans();
                return (None, Command::Idle);
            }
            Command::Idle | Command::IdleTransmit => return (None, command),
        }
        let busy = self.shared.frequent() != 0 || self.has_idle();
        (
            result,
            if busy {
                Command::IdleTransmit
            } else {
                Command::Idle
            },
        )
    }

    /// `ParIdleFunc != null`
    fn has_idle(&self) -> bool {
        use Protocol::*;
        matches!(
            self.p.protocol,
            Some(Kwp1281 | Concept3 | Kwp2000 | Kwp2000Bmw | IsoTp)
        )
    }

    /// `ParFrequentFunc != null`
    fn has_frequent(&self) -> bool {
        use Protocol::*;
        matches!(self.p.protocol, Some(Ds2 | Concept3 | Kwp2000 | Kwp2000Bmw))
    }

    /// `ObdTrans`
    fn trans(&mut self, send: &mut [u8], len: usize, rec: &mut [u8]) -> Outcome {
        if matches!(&self.line, Line::Serial(s) if !s.is_open()) {
            return Err(IFH(19));
        }
        if self.p.protocol.is_none() {
            return Err(IFH(6));
        }
        let repeats = if self.no_retries {
            0
        } else {
            self.shared.repeats.load(SeqCst)
        };
        let mut result = Ok(0);
        let mut i = 0;
        while i < repeats.wrapping_add(1) as i64
            + if self.is_edic() {
                self.shared.add_retries.load(SeqCst) as i64
            } else {
                0
            }
        {
            result = self.trans_protocol(send, len, rec);
            match result {
                Ok(_) => return result,
                Err(e) if e == IFH(3) || e == IFH(11) || len == 0 => break,
                Err(_) => {}
            }
            i += 1;
        }
        // hide interface error
        result.map_err(|e| if e == IFH(11) { IFH(10) } else { e })
    }

    fn trans_protocol(&mut self, send: &mut [u8], len: usize, rec: &mut [u8]) -> Outcome {
        match self.p.protocol {
            None => Err(IFH(6)),
            Some(Protocol::Ds2) => self.trans_ds2(send, len, rec),
            Some(Protocol::Kwp1281) => self.trans_kwp1281(send, len, rec),
            Some(Protocol::Concept3) => self.trans_concept3(rec),
            Some(Protocol::Kwp2000) => self.trans_kwp2000(send, len, rec),
            Some(Protocol::Kwp2000Bmw) => self.trans_kwp2000_bmw(send, len, rec),
            Some(Protocol::Kwp2000S) => self.trans_kwp2000s(send, len, rec),
            Some(Protocol::BmwFast) => self.kwp2000_telegram(send, len, rec, true),
            Some(Protocol::Tp16) => self.fail("*** TP1.6 unsupported", 11),
            Some(Protocol::Tp20) => self.trans_tp20(send, len, rec),
            Some(Protocol::IsoTp) => self.trans_iso_tp(Some(send), len, rec, true),
            Some(Protocol::Unsupported) => self.fail("*** Interface unsupported", 11),
        }
    }

    /// `ObdIdleTrans`
    fn idle_trans(&mut self) -> Step {
        match self.p.protocol {
            Some(Protocol::Kwp1281) => self.idle_kwp1281(),
            Some(Protocol::Concept3) => self.idle_concept3(),
            Some(Protocol::Kwp2000) => self.idle_kwp2000(),
            Some(Protocol::Kwp2000Bmw) => self.idle_kwp2000_bmw(),
            Some(Protocol::IsoTp) => self.idle_iso_tp(),
            _ => Err(IFH(14)),
        }
    }

    /// `ObdFrequentTrans`
    fn frequent_trans(&mut self) -> Step {
        let len = self.shared.frequent();
        let needs_connection = matches!(
            self.p.protocol,
            Some(Protocol::Concept3 | Protocol::Kwp2000)
        );
        if !self.has_frequent() {
            return Err(IFH(14));
        }
        if (needs_connection && !self.shared.connected()) || len == 0 {
            return Err(IFH(9));
        }
        let mut send = std::mem::take(&mut self.send_frequent);
        let mut rec = std::mem::take(&mut self.rec_frequent);
        let r = match self.p.protocol {
            Some(Protocol::Ds2) => self.trans_ds2(&mut send, len, &mut rec),
            Some(Protocol::Concept3) => self.trans_concept3(&mut rec),
            Some(Protocol::Kwp2000Bmw) => self.trans_kwp2000_bmw(&mut send, len, &mut rec),
            _ => {
                let r = match self.kwp_mode {
                    KwpMode::Kwp2000 => self.kwp2000_telegram(&mut send, len, &mut rec, false),
                    KwpMode::Kwp1281 => self.process_kwp1281(&send, len, &mut rec, None, false),
                    KwpMode::Undefined => Err(IFH(14)),
                };
                if r.is_err() && self.kwp_mode != KwpMode::Undefined {
                    self.shared.set_connected(false);
                }
                r
            }
        };
        (self.send_frequent, self.rec_frequent) = (send, rec);
        self.rec_frequent_len = *r.as_ref().unwrap_or(&0);
        r.map(drop)
    }

    /// `ObdFinishTrans`
    fn finish_trans(&mut self) {
        match self.p.protocol {
            Some(Protocol::Kwp1281) => self.finish_kwp1281(),
            Some(Protocol::Concept3) => drop(self.finish_concept3()),
            Some(Protocol::Kwp2000) if self.shared.connected() => match self.kwp_mode {
                KwpMode::Kwp2000 => {
                    let mut tel = [0x81, self.edic.ecu, self.edic.tester, 0x82, 0x00];
                    let _ = self.with_kwp(|c, rec| c.kwp2000_telegram(&mut tel, 4, rec, false));
                    self.shared.set_connected(false);
                }
                KwpMode::Kwp1281 => self.finish_kwp1281(),
                KwpMode::Undefined => {}
            },
            Some(Protocol::Tp20) => {
                // disconnect command
                let mut tel = [0x01, self.edic.wake, self.edic.tester, 0x01, 0x00];
                let _ = self.with_kwp(|c, rec| c.tp20_telegram(&mut tel, 4, rec));
            }
            _ => {}
        }
    }

    /// Uses `Kwp1281Buffer` as receive buffer
    fn with_kwp<T>(&mut self, f: impl FnOnce(&mut Self, &mut [u8]) -> T) -> T {
        let mut b = std::mem::take(&mut self.kwp);
        let r = f(self, &mut b);
        self.kwp = b;
        r
    }

    // ---- line --------------------------------------------------------------------------------

    /// Changes baud rate and parity of the port or configures the adapter
    fn configure(&mut self, protocol: LineProtocol, baud: i32, even: bool) -> bool {
        match &mut self.line {
            Line::Serial(s) => s.configure(baud, even).is_ok(),
            Line::Adapter(a) => a.set_config(LineConfig::new(protocol, baud, even)),
        }
    }

    fn set_adapter_interbyte_time(&mut self, time: i32) {
        if let Line::Adapter(a) = &mut self.line {
            a.set_interbyte_time(time);
        }
    }

    fn byte_time(&self) -> f64 {
        let bits = if self.even_parity { 11 } else { 10 };
        1.0 / self.baud as f64 * 1000.0 * bits as f64
    }

    /// `SendData` with a pause between the bytes
    fn send_data(&mut self, data: &[u8], set_dtr: bool, interbyte: i32) -> bool {
        if data.is_empty() {
            return true;
        }
        self.set_adapter_interbyte_time(interbyte);
        let Line::Serial(s) = &mut self.line else {
            return self.send(data, set_dtr, false);
        };
        if interbyte <= 0 {
            return self.send(data, set_dtr, false);
        }
        if s.discard().is_err() {
            return false;
        }
        if set_dtr && !self.set_dtr(true) {
            return false;
        }
        let time = Duration::try_from_secs_f64((interbyte as f64 + self.byte_time()) / 1000.0)
            .unwrap_or_default();
        for (i, b) in data.iter().enumerate() {
            let start = Instant::now();
            if !self.send(&[*b], set_dtr && i + 1 == data.len(), true) {
                return false;
            }
            wait_until(start + time);
        }
        true
    }

    fn send(&mut self, data: &[u8], set_dtr: bool, keep_input: bool) -> bool {
        if data.is_empty() {
            return true;
        }
        let byte_time = self.byte_time();
        if !byte_time.is_finite() {
            return false; // baud rate 0: the original waits forever
        }
        match &mut self.line {
            Line::Adapter(a) => (keep_input || a.purge()) && a.send(data, set_dtr),
            Line::Serial(s) => {
                let corr = self.dtr_corr_com;
                let mut transfer = || {
                    if !keep_input {
                        s.discard()?;
                    }
                    if set_dtr {
                        s.set_dtr(true)?;
                        let time = ((corr + byte_time * data.len() as f64) / 1000.0).max(0.0);
                        let start = Instant::now();
                        s.write(data)?;
                        wait_until(start + Duration::from_secs_f64(time));
                        return s.set_dtr(false);
                    }
                    s.write(data)?;
                    let time = (byte_time * data.len() as f64) as i64;
                    if time > 10 {
                        sleep_ms(time);
                    }
                    Ok(())
                };
                transfer().is_ok()
            }
        }
    }

    /// `ReceiveData`: a buffer that is too small fails like the exception in the original
    fn receive(&mut self, buf: &mut [u8], offset: usize, len: i64, t: Timeouts, log: bool) -> bool {
        let Ok(len @ 1..) = usize::try_from(len) else {
            return true;
        };
        let add = self.add_rec_timeout;
        let t = Timeouts {
            first: t.first.wrapping_add(add),
            end: t.end.wrapping_add(add),
        };
        match &mut self.line {
            Line::Adapter(a) => match buf.get_mut(offset..offset + len) {
                Some(b) => a.receive(b, t, log),
                None => {
                    if a.receive(&mut vec![0; len], t, log) {
                        a.overflow();
                    }
                    false
                }
            },
            Line::Serial(s) => {
                let Ok(Some(n)) = s.receive(buf, offset, len, t) else {
                    return false;
                };
                if log {
                    self.log.data(&buf[offset..offset + n], "Rec ");
                }
                n >= len
            }
        }
    }

    /// Reads into `Kwp1281Buffer`
    fn receive_kwp(&mut self, offset: usize, len: i64, t: Timeouts) -> bool {
        self.with_kwp(|c, b| c.receive(b, offset, len, t, false))
    }

    /// `SetDtrSignal`: errors of the serial port are ignored
    fn set_dtr(&mut self, on: bool) -> bool {
        match &mut self.line {
            Line::Adapter(a) => a.control().is_open(),
            Line::Serial(s) => {
                let _ = s.set_dtr(on);
                true
            }
        }
    }

    /// `SendWakeFastInit`
    fn send_fast_init(&mut self, set_dtr: bool) -> bool {
        match &mut self.line {
            Line::Adapter(a) => {
                a.purge();
                a.send_pulse(0x02, 2, 25, set_dtr, false, 0)
            }
            Line::Serial(s) => {
                let mut pulse = || {
                    if set_dtr {
                        s.set_dtr(true)?;
                    }
                    let start = Instant::now();
                    s.set_break(true)?;
                    wait_until(start + Duration::from_millis(25));
                    s.set_break(false)?;
                    wait_until(start + Duration::from_millis(50));
                    if set_dtr {
                        s.set_dtr(false)
                    } else {
                        Ok(())
                    }
                };
                pulse().is_ok()
            }
        }
    }

    /// `SendWakeAddress5Baud`
    fn send_wake_address(
        &mut self,
        value: u8,
        set_dtr: bool,
        both_lines: bool,
        key_delay: i32,
    ) -> bool {
        match &mut self.line {
            Line::Adapter(a) => {
                a.purge();
                a.send_pulse(
                    (value as u64) << 1 | 0x200,
                    10,
                    200,
                    set_dtr,
                    both_lines,
                    key_delay,
                )
            }
            Line::Serial(s) => {
                let mut bits = || {
                    s.discard()?;
                    let start = Instant::now();
                    for i in 0..9 {
                        // start bit, then the lowest bit first
                        s.set_break(i == 0 || value & 1 << (i - 1) == 0)?;
                        wait_until(start + Duration::from_millis(200 * (i as u64 + 1)));
                    }
                    s.set_break(false)?;
                    sleep_ms(200);
                    Ok::<_, serialport::Error>(())
                };
                bits().is_ok()
            }
        }
    }

    fn has_auto_baud_rate(&self) -> bool {
        match &self.line {
            Line::Adapter(a) => a.has_auto_baud_rate(),
            Line::Serial(_) => self.features.auto_baud_rate,
        }
    }

    fn has_auto_kwp1281(&mut self) -> bool {
        match &mut self.line {
            Line::Adapter(a) => a.has_auto_kwp1281(),
            Line::Serial(_) => self.features.auto_kwp1281,
        }
    }

    fn has_precise_timeout(&self) -> bool {
        matches!(self.line, Line::Serial(_)) && self.features.precise_timeout
    }

    // ---- KWP2000 and BMW-FAST ----------------------------------------------------------------

    fn nr78_add(&mut self, addr: u8, log: bool) {
        let retries = self.nr78.remove(&addr).map(|n| n + 1);
        match retries {
            None => {
                if log {
                    self.log.ifh(|| format!("NR78({addr:02X}) added"));
                }
                self.nr78.insert(addr, 0);
            }
            Some(n) if n <= self.p.retry_nr78 => {
                if log {
                    self.log.ifh(|| format!("NR78({addr:02X}) count={n}"));
                }
                self.nr78.insert(addr, n);
            }
            Some(_) => {
                if log {
                    self.log.ifh(|| format!("*** NR78({addr:02X}) exceeded"));
                }
            }
        }
    }

    fn nr78_remove(&mut self, addr: u8, log: bool) {
        if self.nr78.remove(&addr).is_some() && log {
            self.log.ifh(|| format!("NR78({addr:02X}) removed"));
        }
    }

    fn wait_regeneration(&self) {
        while younger(self.last_response, self.p.regen_time as i64) {
            sleep_ms(1);
        }
    }

    fn response_timeout(&self) -> Timeouts {
        let first = if self.nr78.is_empty() {
            self.p.timeout_std
        } else {
            self.p.timeout_nr78
        };
        Timeouts {
            first,
            end: self.p.timeout_tel_end,
        }
    }

    /// Sends a telegram and removes its echo
    fn send_with_echo(&mut self, send: &[u8], rec: &mut [u8], log: bool) -> Step {
        if log {
            self.log.data(send, "Send");
        }
        self.wait_regeneration();
        self.last_comm = now();
        if !self.send_data(send, self.p.send_set_dtr, self.p.interbyte_time) {
            self.text_if(log, "*** Sending failed");
            return Err(IFH(3));
        }
        if !self.echo() {
            return Ok(());
        }
        let len = send.len();
        let all = rec.len() as i64;
        let t = Timeouts {
            first: ECHO_TIMEOUT,
            end: self.p.timeout_tel_end,
        };
        if !self.receive(rec, 0, len as i64, t, false) {
            self.text_if(log, "*** No echo received");
            self.receive(rec, 0, all, t, log);
            return Err(IFH(3));
        }
        if log {
            self.log.data(&rec[..len], "Echo");
        }
        if rec[..len] != *send {
            self.text_if(log, "*** Echo incorrect");
            let t = Timeouts {
                first: self.p.timeout_std,
                end: self.p.timeout_tel_end,
            };
            self.receive(rec, 0, all, t, log);
            return Err(IFH(3));
        }
        Ok(())
    }

    /// `TransKwp2000` for a single telegram: `len == 0` only receives.  The checksum is stored behind
    /// the telegram in `send`.
    fn kwp2000_telegram(
        &mut self,
        send: &mut [u8],
        len: usize,
        rec: &mut [u8],
        log: bool,
    ) -> Outcome {
        let mut nr_count = 0;
        'restart: loop {
            if len > 0 {
                self.nr78.clear();
                let n = tel_len(send);
                if !self.p.checksum_by_user {
                    send[n] = checksum_sum(&send[..n]);
                }
                self.send_with_echo(&send[..=n], rec, log)?;
            }
            loop {
                let t = self.response_timeout();
                let all = rec.len() as i64;
                let mut head = 4;
                if !self.receive(rec, 0, head as i64, t, false) {
                    self.text_if(log, "*** No header received");
                    return Err(IFH(9));
                }
                if rec[0] & 0xC0 != 0x80 {
                    if log {
                        self.log.data(&rec[..4], "Head");
                        self.text("*** Invalid header");
                    }
                    self.receive(rec, 0, all, t, log);
                    return Err(IFH(9));
                }
                if rec[0] & 0x3F == 0 && rec[3] == 0 {
                    // 2 byte length
                    if !self.receive(rec, head, 2, t, false) {
                        self.text_if(log, "*** No length received");
                        return Err(IFH(9));
                    }
                    head += 2;
                }
                let n = tel_len(rec);
                let tail = Timeouts {
                    first: t.end,
                    end: t.end,
                };
                if !self.receive(rec, head, n as i64 - head as i64 + 1, tail, false) {
                    if log {
                        self.log.data(&rec[..4], "*** Rec");
                        self.log.ifh(|| format!("*** No tail received: Length={n}"));
                    }
                    return Err(IFH(9));
                }
                if log {
                    self.log.data(&rec[..=n], "Resp");
                }
                if !self.p.checksum_no_check && checksum_sum(&rec[..n]) != rec[n] {
                    self.text_if(log, "*** Checksum incorrect");
                    self.receive(rec, 0, all, t, log);
                    return Err(IFH(9));
                }
                let (data_len, start) = match rec[0] & 0x3F {
                    0 => (rec[3], 4),
                    n => (n, 3),
                };
                let negative = data_len == 3 && rec[start] == 0x7F;
                if negative {
                    let (time, retries) = match rec[start + 2] {
                        0x21 => (self.p.request_time_nr21, self.p.retry_nr21),
                        0x23 => (self.p.request_time_nr23, self.p.retry_nr23),
                        _ => (0, 0),
                    };
                    if time > 0 && retries > 0 {
                        if nr_count >= retries {
                            self.text_if(log, "*** NR21/23 exceeded");
                            break;
                        }
                        self.text_if(log, "NR21/23 request");
                        sleep_ms(time as i64);
                        nr_count += 1;
                        continue 'restart;
                    }
                }
                if negative && rec[start + 2] == 0x78 {
                    self.nr78_add(rec[2], log);
                } else {
                    self.nr78_remove(rec[2], log);
                    break;
                }
                if self.nr78.is_empty() {
                    break;
                }
            }
            self.last_response = now();
            return Ok(tel_len(rec) + 1);
        }
    }

    /// Telegram of `data` between tester and ECU with space for the checksum
    fn edic_telegram(&self, data: &[u8]) -> Vec<u8> {
        let mut t = if data.len() > 0x3F {
            vec![0x80, self.edic.ecu, self.edic.tester, data.len() as u8]
        } else {
            vec![0x80 | data.len() as u8, self.edic.ecu, self.edic.tester]
        };
        t.extend_from_slice(data);
        t.push(0);
        t
    }

    /// Sets the start baud rate and sends the wake address, first part of a 5 baud initialization
    fn wake_up(
        &mut self,
        addr: u8,
        interbyte: i32,
        dtr: bool,
        both_lines: bool,
        key_delay: i32,
    ) -> Step {
        self.text("Establish connection");
        if matches!(self.line, Line::Adapter(_)) && self.has_auto_baud_rate() {
            self.text("Auto baud rate");
        }
        let baud = if matches!(self.line, Line::Adapter(_)) && self.has_auto_baud_rate() {
            BAUD_AUTO
        } else {
            9600
        };
        if !self.configure(LineProtocol::Kwp, baud, false) {
            return self.fail("*** Set baud rate failed", 41);
        }
        self.set_adapter_interbyte_time(interbyte);
        (self.baud, self.even_parity) = (9600, false);
        if !self.set_dtr(dtr) {
            return self.fail("*** Set DTR failed", 41);
        }
        self.last_comm = now();
        let sent = self.send_wake_address(addr, dtr, both_lines, key_delay);
        self.last_comm = now();
        if !sent {
            return self.fail("*** Sending wake address failed", 3);
        }
        Ok(())
    }

    /// Baud rate of the answer to the wake address
    fn detect_baud_rate(&mut self, t: Timeouts) -> Step {
        let auto = self.has_auto_baud_rate();
        if !self.receive_kwp(0, if auto { 2 } else { 1 }, t) {
            return self.fail("*** No wake response", 9);
        }
        let first = self.kwp[0];
        if auto {
            let baud = ((first as i32) << 8 | self.kwp[1] as i32) << 1;
            if baud == 0 {
                return self.fail("*** Invalid baud rate", 9);
            }
            self.log.ifh(|| format!("Baud rate {baud} detected"));
            (self.baud, self.even_parity) = (baud, false);
            // a serial port keeps its baud rate, as in the original
            if matches!(self.line, Line::Adapter(_))
                && !self.configure(LineProtocol::Kwp, baud, false)
            {
                return self.fail("*** Set baud rate failed", 41);
            }
            return Ok(());
        }
        self.log.ifh(|| format!("Baud rate byte: {first:02X}"));
        if first == 0x55 {
            self.text("Baud rate 9.6k detected");
            if self.p.protocol == Some(Protocol::Kwp2000) {
                // the port keeps 9600 baud, but the key bytes contain this value
                self.baud = 10400;
            }
            return Ok(());
        }
        if first & 0x87 != 0x85 {
            return self.fail("*** Invalid baud rate", 9);
        }
        self.text("Baud rate 10.4k detected");
        if !self.configure(LineProtocol::Kwp, 10400, false) {
            return self.fail("*** Set baud rate failed", 41);
        }
        (self.baud, self.even_parity) = (10400, false);
        Ok(())
    }

    /// Sends the complement of the second key byte
    fn answer_key_byte(&mut self) -> bool {
        self.kwp[0] = ones(self.kwp[1]);
        let b = [self.kwp[0]];
        self.send(&b, self.p.send_set_dtr, false)
    }

    /// `TransKwp2000`: EDIC K-line with automatic detection of KWP2000 and KWP1281
    fn trans_kwp2000(&mut self, send: &mut [u8], len: usize, rec: &mut [u8]) -> Outcome {
        let mut keys = None;
        if !self.shared.connected() {
            keys = Some(self.connect_kwp2000()?);
        }
        match self.kwp_mode {
            KwpMode::Kwp2000 => {
                if len > 0 {
                    let mut tel = self.edic_telegram(&send[..len]);
                    let n = tel.len();
                    return self.process_kwp2000(&mut tel, n, rec);
                }
                Ok(0)
            }
            KwpMode::Kwp1281 => self.process_kwp1281(send, len, rec, keys, true),
            KwpMode::Undefined => Err(IFH(14)),
        }
    }

    fn connect_kwp2000(&mut self) -> Result<Vec<u8>, ErrorCode> {
        if self.can_status == CanStatus::Ok && self.valid_can {
            if !self.valid_kline {
                return self.fail("*** KWP2000 aborted because of CAN support", 9);
            }
            self.text("CAN and K-LINE support simultaneously");
        }
        self.kwp_mode = KwpMode::Undefined;
        self.kwp1281_auto = self.has_auto_kwp1281();
        self.send_nack = false;
        self.set_key_bytes(Vec::new());
        let delay = self.shared.init_delay.swap(KWP1281_INIT_LONG_DELAY, SeqCst);
        let auto = if self.kwp1281_auto { "True" } else { "False" };
        self.log.ifh(|| format!("Kwp1281Auto: {auto}"));
        self.log.ifh(|| format!("Delay time: {delay}"));
        while younger(self.last_comm, delay as i64) {
            sleep_ms(10);
        }
        let (dtr, w4a) = (self.p.send_set_dtr, self.edic.w4a);
        self.wake_up(self.edic.wake, 2, dtr, true, w4a)?;
        self.detect_baud_rate(both(self.edic.w1))?;
        self.last_comm = now();
        if !self.receive_kwp(
            0,
            2,
            Timeouts {
                first: self.edic.w2,
                end: self.edic.w3,
            },
        ) {
            return self.fail("*** No key bytes received", 9);
        }
        self.last_comm = now();
        let (k0, k1) = (self.kwp[0], self.kwp[1]);
        self.log.ifh(|| format!("Key bytes: {k0:02X} {k1:02X}"));
        let kwp2000 = k1 == 0x8F;
        self.kwp_mode = if kwp2000 {
            KwpMode::Kwp2000
        } else {
            KwpMode::Kwp1281
        };
        self.text(if kwp2000 {
            "KWP2000 protocol"
        } else {
            "KWP1281 protocol"
        });
        let [lo, hi, ..] = self.baud.to_le_bytes();
        let mut keys = vec![
            k0,
            k1,
            if kwp2000 { ones(self.edic.wake) } else { 0 },
            lo,
            hi,
        ];
        sleep_ms(w4a as i64);
        if !self.has_auto_baud_rate() && !self.answer_key_byte() {
            self.shared.set_connected(false);
            return self.fail("*** Sending key byte response failed", 3);
        }
        self.last_comm = now();
        let name = self.sgbd_name.clone();
        self.log.ifh(|| format!("SGBD name: '{name}'"));
        let prg = ends_with_ignore_case(&name, ".prg");
        let mismatch = prg && name.contains(if kwp2000 { "1281" } else { "2000" });
        if kwp2000 {
            self.init_kwp2000(&keys)?;
        } else {
            self.init_kwp1281(&mut keys)?;
        }
        self.valid_kline = true;
        self.text("Valid K-LINE response has been detected");
        if mismatch {
            self.text("*** SGBD protocol mismatch");
            self.shared.set_connected(false);
            self.shared.set_retry(Some(KWP1281_INIT_SHORT_DELAY), 3);
            return Err(IFH(10));
        }
        Ok(keys)
    }

    fn init_kwp2000(&mut self, keys: &[u8]) -> Step {
        if !self.receive_kwp(0, 1, both(self.edic.w4)) {
            return self.fail("*** No wake address received", 9);
        }
        let b = self.kwp[0];
        self.log.ifh(|| format!("Wake address byte: {b:02X}"));
        if self.edic.wake != ones(b) {
            return self.fail("*** Invalid wake address received", 9);
        }
        self.shared.set_connected(true);
        self.set_key_bytes(keys.to_vec());
        self.log.data(keys, "ID bytes");
        Ok(())
    }

    /// `ProcessKwp2000`: collects telegrams until the ECU is silent
    fn process_kwp2000(&mut self, send: &mut [u8], len: usize, rec: &mut [u8]) -> Outcome {
        let mut total = self.kwp2000_telegram(send, len, rec, true)?;
        let mut more = vec![0; rec.len()];
        loop {
            match self.kwp2000_telegram(&mut [], 0, &mut more, true) {
                Err(e) if e == IFH(3) => return Err(e),
                Err(_) => return Ok(total),
                Ok(n) if total + n <= rec.len() => {
                    rec[total..total + n].copy_from_slice(&more[..n]);
                    total += n;
                }
                Ok(_) => {}
            }
        }
    }

    fn idle_kwp2000(&mut self) -> Step {
        if !self.shared.connected() {
            return Err(IFH(9));
        }
        match self.kwp_mode {
            KwpMode::Kwp2000 => {
                if younger(self.last_comm, self.edic.tester_present_time as i64) {
                    return Ok(());
                }
                self.tester_present(true)?;
                self.last_comm = now();
                Ok(())
            }
            KwpMode::Kwp1281 => self.idle_kwp1281(),
            KwpMode::Undefined => Err(IFH(14)),
        }
    }

    /// Sends the tester present telegram; without an answer the connection is lost
    fn tester_present(&mut self, edic: bool) -> Step {
        let slot = |c: &mut Self| {
            std::mem::take(if edic {
                &mut c.edic.tester_present
            } else {
                &mut c.p.tester_present
            })
        };
        let mut tel = slot(self);
        let r = if tel.len > 0 {
            self.with_kwp(|c, rec| c.kwp2000_telegram(&mut tel.buf, tel.len, rec, false))
                .map(drop)
        } else {
            Ok(())
        };
        *if edic {
            &mut self.edic.tester_present
        } else {
            &mut self.p.tester_present
        } = tel;
        if r.is_err() {
            self.shared.set_connected(false);
        }
        r
    }

    // ---- TP2.0 -------------------------------------------------------------------------------

    fn trans_tp20(&mut self, send: &mut [u8], len: usize, rec: &mut [u8]) -> Outcome {
        let mut tel = if len == 0 {
            // connect check command
            vec![0x01, self.edic.wake, self.edic.tester, 0x00, 0x00]
        } else {
            self.edic_telegram(&send[..len])
        };
        let mut n = tel.len() - 1;
        let mut total = 0;
        loop {
            let mut part = vec![0; rec.len()];
            let got = self.tp20_telegram(&mut tel, n, &mut part)?;
            if got == 0 {
                return Ok(total);
            }
            n = 0;
            if total + got <= rec.len() {
                rec[total..total + got].copy_from_slice(&part[..got]);
                total += got;
            }
        }
    }

    fn tp20_telegram(&mut self, send: &mut [u8], len: usize, rec: &mut [u8]) -> Outcome {
        if len >= 3 {
            // replace ecu address with the CAN address
            send[1] = self.edic.wake;
        }
        let mut flags = 0;
        if len == 4 && send[0] == 0x01 {
            flags = if send[3] == 0 {
                CAN_BUS_CHECK
            } else {
                CAN_DISCONNECT
            };
            send[0] = 0x81;
        }
        self.set_can_ids(-1, -1, flags, true)?;
        let n = self.kwp2000_telegram(send, len, rec, true)?;
        if n == 6 && rec[1] == 0xF1 && rec[2] == 0xF1 && rec[3] == 0x7F {
            // adapter status telegram
            let status = rec[4];
            self.log.ifh(|| format!("Adapter status: {status:02X}"));
            match status {
                0x00 => {
                    self.text("Connect OK");
                    self.can_status = CanStatus::Ok;
                }
                0x01 => {
                    self.text("Disconnect OK");
                    if self.can_status != CanStatus::Error {
                        self.can_status = CanStatus::Ok;
                    }
                }
                0x02 => self.text("Receive complete"),
                0x03 => {
                    self.can_status = CanStatus::Error;
                    return self.fail("*** CAN error", 11);
                }
                _ => {}
            }
            return Ok(0);
        }
        if n >= 4 {
            // restore address in response
            rec[1] = self.edic.tester;
            rec[2] = self.edic.ecu;
            rec[n - 1] = checksum_sum(&rec[..n - 1]);
            self.valid_can = true;
            self.text("Valid CAN response has been detected");
        }
        Ok(n)
    }

    fn set_can_ids(&mut self, tx: i32, rx: i32, flags: u8, log: bool) -> Step {
        match &mut self.line {
            Line::Adapter(a) => {
                a.set_can_ids(tx, rx, flags);
                Ok(())
            }
            // the original has no function to call and the communication thread ends with an exception
            Line::Serial(_) => {
                self.text_if(log, "*** Setting CAN IDs failed");
                Err(IFH(3))
            }
        }
    }

    // ---- ISO-TP ------------------------------------------------------------------------------

    fn trans_iso_tp(
        &mut self,
        send: Option<&mut [u8]>,
        len: usize,
        rec: &mut [u8],
        log: bool,
    ) -> Outcome {
        let mut present = std::mem::take(&mut self.edic.tester_present);
        let r = match send {
            Some(s) if len > 0 => self.iso_tp_telegram(s, len, len, 0, rec, log),
            // connect check command
            _ if present.len > 0 => {
                let n = present.len;
                self.iso_tp_telegram(&mut present.buf, n, len, CAN_BUS_CHECK, rec, log)
            }
            _ => Ok(0),
        };
        self.edic.tester_present = present;
        r
    }

    /// `given`: `sendDataLength`, 0 for the check telegram
    fn iso_tp_telegram(
        &mut self,
        send: &mut [u8],
        len: usize,
        given: usize,
        flags: u8,
        rec: &mut [u8],
        log: bool,
    ) -> Outcome {
        let data_present = flags != 0 || !(len == 1 && send[0] == UDS_NO_SEND_DATA);
        if !data_present {
            self.text_if(log, "No send data present");
        }
        if self.dtc_status_override >= 0 && send[..len] == [0x19, 0x02, 0x0C] {
            // request error memory pendingDTC and confirmedDTC
            send[2] = self.dtc_status_override as u8;
            let v = send[2];
            if log {
                self.log
                    .ifh(|| format!("Overriding UDS DTC status with {v:02X}"));
            }
        }
        let mut ids = [self.edic.ecu_can as i32, self.edic.tester_can as i32];
        for (id, v, name) in [
            (0, self.ecu_can_override, "ECU"),
            (1, self.tester_can_override, "tester"),
        ] {
            if v >= 0 {
                ids[id] = v;
                if log {
                    self.log
                        .ifh(|| format!("Overriding UDS {name} CAN ID with {v:04X}"));
                }
            }
        }
        self.set_can_ids(ids[0], ids[1], flags, log)?;
        if log {
            self.log.data(&send[..len], "Send");
        }
        self.last_comm = now();
        if data_present && !self.send_data(&send[..len], false, 0) {
            self.text_if(log, "*** Sending failed");
            return Err(IFH(3));
        }
        let end = self.p.timeout_tel_end;
        let mut first = self.p.timeout_std;
        for _ in 0..self.p.retry_nr78 {
            if !self.receive(rec, 0, 3, Timeouts { first, end }, false) {
                if !data_present {
                    self.text_if(log, "*** No data received");
                    return Ok(0);
                }
                self.text_if(log, "*** No header received");
                return Err(IFH(9));
            }
            let n = (rec[1] as usize) << 8 | rec[2] as usize;
            let mut tel = vec![0; n + 4];
            tel[..3].copy_from_slice(&rec[..3]);
            if !self.receive(&mut tel, 3, n as i64 + 1, both(end), false) {
                if log {
                    self.log.data(&rec[..4], "*** Rec");
                    self.log.ifh(|| format!("*** No tail received: Length={n}"));
                }
                return Err(IFH(9));
            }
            self.last_comm = now();
            if log {
                self.log.data(&tel, "Resp");
            }
            if checksum_sum(&tel[..n + 3]) != tel[n + 3] {
                self.text_if(log, "*** Checksum incorrect");
                let t = Timeouts {
                    first: self.p.timeout_std,
                    end,
                };
                let all = rec.len() as i64;
                self.receive(rec, 0, all, t, false);
                return Err(IFH(9));
            }
            match tel[0] {
                0x01 => {}
                0x02 => {
                    let status = tel[3];
                    if log {
                        self.log.ifh(|| format!("Adapter status: {status:02X}"));
                    }
                    match status {
                        0x00 => {
                            self.text_if(log, "CAN bus OK");
                            self.can_status = CanStatus::Ok;
                        }
                        0x01 => {
                            self.text_if(log, "*** CAN error");
                            self.can_status = CanStatus::Error;
                            return Err(IFH(11));
                        }
                        _ => {}
                    }
                    return Ok(0);
                }
                kind => {
                    if log {
                        self.log
                            .ifh(|| format!("*** Unknown telegram type: {kind:02X}"));
                    }
                    return Err(IFH(9));
                }
            }
            if n >= 3 && tel[3] == 0x7F && tel[4] == send[0] && tel[5] == 0x78 {
                self.text("NR78");
                first = self.p.timeout_nr78;
                continue;
            }
            if given >= 2 && send[0] == 0x10 && n >= 6 && tel[3] == 0x50 {
                // positive response to session control
                let word = |i: usize| (tel[i] as i32) << 8 | tel[i + 1] as i32;
                let (p2, ext) = (word(5), word(7) * 10);
                self.log.ifh(|| format!("Info: UDS P2={p2}, P2Ext={ext}"));
            }
            if n > rec.len() {
                self.text_if(log, "*** Receive buffer too small");
                return Err(IFH(3));
            }
            rec[..ISO_TP_RESPONSE_OFFSET].fill(0);
            rec[..2].copy_from_slice(&self.edic.tester_can.to_le_bytes());
            rec[15] = 1;
            rec[16..18].copy_from_slice(&(n as u16).to_le_bytes());
            rec[ISO_TP_RESPONSE_OFFSET..][..n].copy_from_slice(&tel[3..3 + n]);
            self.valid_can = true;
            self.text("Valid CAN response has been detected");
            return Ok(n + ISO_TP_RESPONSE_OFFSET);
        }
        Err(IFH(9))
    }

    fn idle_iso_tp(&mut self) -> Step {
        if younger(self.last_comm, self.edic.tester_present_time as i64) {
            return Ok(());
        }
        let r = self.with_kwp(|c, rec| c.trans_iso_tp(None, 0, rec, false));
        self.last_comm = now();
        r.map(drop)
    }

    // ---- KWP2000 BMW, KWP2000*, DS2 ----------------------------------------------------------

    fn trans_kwp2000_bmw(&mut self, send: &mut [u8], len: usize, rec: &mut [u8]) -> Outcome {
        if !self.shared.connected() {
            while younger(self.last_comm, self.p.timeout_std as i64) {
                sleep_ms(10);
            }
            if self.p.start_comm.len > 0 {
                if !self.send_fast_init(self.p.send_set_dtr) {
                    return self.fail("*** Sending wake fast init failed", 3);
                }
                self.last_comm = now();
                let mut tel = std::mem::take(&mut self.p.start_comm);
                let r = self.kwp2000_telegram(&mut tel.buf, tel.len, rec, true);
                self.p.start_comm = tel;
                if r.is_err() {
                    self.text("*** Sending start communication failed");
                    return r;
                }
            }
            self.last_comm = now();
            self.shared.set_connected(true);
        }
        let r = self.kwp2000_telegram(send, len, rec, true);
        match r {
            Err(_) => self.shared.set_connected(false),
            Ok(_) => self.last_comm = now(),
        }
        r
    }

    fn idle_kwp2000_bmw(&mut self) -> Step {
        if !self.shared.connected() {
            return Err(IFH(9));
        }
        if younger(self.last_comm, self.p.tester_present_time as i64) {
            return Ok(());
        }
        self.tester_present(false)?;
        self.last_comm = now();
        Ok(())
    }

    fn trans_kwp2000s(&mut self, send: &mut [u8], len: usize, rec: &mut [u8]) -> Outcome {
        if len > 0 {
            self.nr78.clear();
            let n = send[3] as usize + 4;
            if !self.p.checksum_by_user {
                send[n] = checksum_xor(&send[..n]);
            }
            self.send_with_echo(&send[..=n], rec, true)?;
        }
        loop {
            let t = self.response_timeout();
            if !self.receive(rec, 0, 4, t, false) {
                return self.fail("*** No header received", 9);
            }
            let n = rec[3] as usize + 4;
            if !self.receive(rec, 4, n as i64 - 3, both(t.end), false) {
                self.log.data(&rec[..4], "*** Rec");
                return self.fail(&format!("*** No tail received: Length={n}"), 9);
            }
            self.log.data(&rec[..=n], "Resp");
            if !self.p.checksum_no_check && checksum_xor(&rec[..n]) != rec[n] {
                self.text("*** Checksum incorrect");
                let all = rec.len() as i64;
                self.receive(rec, 0, all, t, true);
                return Err(IFH(9));
            }
            if rec[3] == 3 && rec[4] == 0x7F && rec[6] == 0x78 {
                self.nr78_add(rec[2], true);
            } else {
                self.nr78_remove(rec[2], true);
                break;
            }
            if self.nr78.is_empty() {
                break;
            }
        }
        self.last_response = now();
        Ok(rec[3] as usize + 5)
    }

    fn trans_ds2(&mut self, send: &mut [u8], len: usize, rec: &mut [u8]) -> Outcome {
        if len > 0 {
            let mut n = len;
            if !self.p.checksum_by_user {
                send[n] = checksum_xor(&send[..n]);
                n += 1;
            }
            self.send_with_echo(&send[..n], rec, true)?;
        }
        let answer = [self.shared.answer_len(0), self.shared.answer_len(1)];
        let head = if answer[0] < 0 {
            1 - answer[0]
        } else {
            answer[0]
        };
        if head == 0 {
            return self.fail("*** Header length zero", 41);
        }
        let t = Timeouts {
            first: self.p.timeout_std,
            end: self.p.timeout_tel_end,
        };
        if !self.receive(rec, 0, head as i64, t, false) {
            return self.fail("*** No header received", 9);
        }
        // > 0: fixed length, else offset in the buffer
        let n = if answer[0] < 0 {
            rec[-answer[0] as usize] as i32 + answer[1]
        } else {
            answer[0]
        };
        if n == 0 {
            return self.fail("*** Receive length zero", 9);
        }
        if !self.receive(
            rec,
            head as usize,
            n as i64 - head as i64,
            both(t.end),
            false,
        ) {
            self.log.data(&rec[..4], "*** Rec");
            return self.fail(&format!("*** No tail received: Length={n}"), 9);
        }
        let n = n as usize;
        self.log.data(&rec[..n], "Resp");
        if !self.p.checksum_no_check && checksum_xor(&rec[..n - 1]) != rec[n - 1] {
            self.text("*** Checksum incorrect");
            let all = rec.len() as i64;
            self.receive(rec, 0, all, t, true);
            return Err(IFH(9));
        }
        self.last_response = now();
        Ok(n)
    }

    // ---- KWP1281 -----------------------------------------------------------------------------

    fn trans_kwp1281(&mut self, send: &mut [u8], len: usize, rec: &mut [u8]) -> Outcome {
        if len > self.kwp.len() {
            return self.fail("*** Invalid send data length", 41);
        }
        let mut keys = None;
        if !self.shared.connected() {
            self.send_nack = false;
            self.set_key_bytes(Vec::new());
            while younger(self.last_comm, KWP1281_INIT_DELAY) {
                sleep_ms(10);
            }
            // without DTR and only on the L-line
            self.wake_up_lline(LineProtocol::Kwp)?;
            self.detect_baud_rate(both(self.p.timeout_std))?;
            self.last_comm = now();
            if !self.receive_kwp(0, 2, both(500)) {
                return self.fail("*** No key bytes received", 9);
            }
            let (k0, k1) = (self.kwp[0], self.kwp[1]);
            let mut k = vec![k0 & 0x7F, k1 & 0x7F, 0x09, 0x03];
            self.last_comm = now();
            self.log.ifh(|| format!("Key bytes: {k0:02X} {k1:02X}"));
            sleep_ms(40);
            if !self.has_auto_baud_rate() && !self.answer_key_byte() {
                return self.fail("*** Sending key byte response failed", 3);
            }
            self.last_comm = now();
            let r = self.init_kwp1281(&mut k);
            self.last_comm = now();
            r?;
            keys = Some(k);
        }
        self.process_kwp1281(send, len, rec, keys, false)
    }

    /// Wake-up of the ADS concepts 2 and 3
    fn wake_up_lline(&mut self, protocol: LineProtocol) -> Step {
        let addr = self.p.wake_address;
        if protocol == LineProtocol::Kwp {
            return self.wake_up(addr, 0, false, false, 10);
        }
        self.text("Establish connection");
        if !self.configure(protocol, 9600, false) {
            return self.fail("*** Set baud rate failed", 41);
        }
        self.set_adapter_interbyte_time(0);
        (self.baud, self.even_parity) = (9600, false);
        if !self.set_dtr(false) {
            return self.fail("*** Set DTR failed", 41);
        }
        self.last_comm = now();
        let sent = self.send_wake_address(addr, false, false, 10);
        self.last_comm = now();
        if sent {
            Ok(())
        } else {
            self.fail("*** Sending wake address failed", 3)
        }
    }

    /// Sends the block in `Kwp1281Buffer` with the next block number
    fn send_numbered(&mut self, log: bool) -> Step {
        self.last_comm = now();
        self.kwp[1] = self.block_counter;
        self.block_counter = self.block_counter.wrapping_add(1);
        let r = self.send_block(log);
        self.last_comm = now();
        if r.is_err() {
            self.shared.set_connected(false);
        }
        r
    }

    /// Receives a block into `Kwp1281Buffer`
    fn receive_numbered(&mut self, log: bool) -> Step {
        let r = self.receive_block(log, 0);
        self.last_comm = now();
        if r.is_err() {
            self.shared.set_connected(false);
            return r;
        }
        self.block_counter = self.block_counter.wrapping_add(1);
        self.last_cmd = self.kwp[2];
        Ok(())
    }

    fn idle_kwp1281(&mut self) -> Step {
        if !self.shared.connected() {
            return Err(IFH(9));
        }
        if younger(self.last_comm, 500) {
            return Ok(());
        }
        self.kwp[0] = 0x03;
        self.kwp[2] = KWP1281_ACK;
        self.send_numbered(false)?;
        self.receive_numbered(false)
    }

    fn finish_kwp1281(&mut self) {
        if self.shared.connected() {
            let _ = self.process_kwp1281(
                &[0x03, 0x00, KWP1281_END_OUTPUT],
                3,
                &mut [0; 256],
                None,
                true,
            );
            self.shared.set_connected(false);
        }
    }

    /// Stores the block in `Kwp1281Buffer`
    fn append_block(&self, keys: &mut Vec<u8>) {
        keys.extend_from_slice(&self.kwp[..=self.kwp[0] as usize]);
    }

    fn init_kwp1281(&mut self, keys: &mut Vec<u8>) -> Step {
        self.block_counter = 1;
        let r = self.receive_block(true, 50);
        self.last_comm = now();
        r?;
        self.last_cmd = self.kwp[2];
        self.block_counter += 1;
        if self.is_edic() || self.last_cmd != KWP1281_ACK {
            self.append_block(keys);
        }
        self.shared.set_connected(true);
        Ok(())
    }

    fn process_kwp1281(
        &mut self,
        send: &[u8],
        len: usize,
        rec: &mut [u8],
        mut keys: Option<Vec<u8>>,
        append_ack: bool,
    ) -> Outcome {
        if len > self.kwp.len() {
            return self.fail("*** Invalid send data length", 41);
        }
        self.log.data(&send[..len], "Request");
        let mut total = 0;
        let mut blocks = 0;
        let max_blocks = if self.is_edic() {
            i32::MAX
        } else {
            self.shared.answer_len(0)
        };
        self.send_nack = false;
        let mut wait_count = 0;
        let mut wait_to_send = true;
        let mut done = false;
        let mut ack_stored = false;
        loop {
            let mut data_valid = false;
            if self.send_nack {
                self.text("Send NACK");
                self.kwp[0] = 0x03;
                self.kwp[2] = KWP1281_NACK;
            } else if self.last_cmd == KWP1281_ACK {
                if wait_to_send {
                    wait_to_send = false;
                    if len > 0 {
                        self.kwp[..len].copy_from_slice(&send[..len]);
                        data_valid = true;
                    } else {
                        self.text("Receive ID finished");
                        done = true;
                    }
                } else if blocks > 0 {
                    // at least one block received
                    self.text("Transmission finished");
                    done = true;
                }
            }
            if wait_to_send && !self.send_nack {
                wait_count += 1;
                if wait_count > 1000 {
                    self.shared.set_connected(false);
                    return self.fail("*** Wait for first ACK failed", 9);
                }
            }
            if !data_valid && !self.send_nack {
                self.kwp[0] = 0x03;
                self.kwp[2] = KWP1281_ACK;
            }
            sleep_ms(50);
            self.send_numbered(true)?;
            if data_valid && len == 3 && send[2] == KWP1281_END_OUTPUT {
                self.text("Disconnect");
                self.shared.set_connected(false);
                return Ok(0);
            }
            self.receive_numbered(true)?;
            if self.send_nack {
                continue;
            }
            let ack = self.last_cmd == KWP1281_ACK;
            if !wait_to_send {
                // store received data
                if blocks == 0 || !ack || (!ack_stored && append_ack) {
                    let n = self.kwp[0] as usize + 1;
                    if total + n > rec.len() {
                        self.text("*** Receive buffer overflow, ignore data");
                        done = true;
                    } else {
                        rec[total..total + n].copy_from_slice(&self.kwp[..n]);
                        total += n;
                        blocks += 1;
                        ack_stored |= ack;
                        if blocks >= max_blocks {
                            self.text("All blocks received");
                            done = true;
                        }
                    }
                }
            } else if self.is_edic() || !ack {
                if let Some(k) = &mut keys {
                    self.append_block(k);
                }
            }
            if done {
                break;
            }
        }
        if let Some(k) = keys {
            self.log.data(&k, "ID bytes");
            self.set_key_bytes(k);
        }
        self.last_response = now();
        self.log.data(&rec[..total], "Answer");
        Ok(total)
    }

    /// Checks the complement returned for a byte; `Err`: too many retries
    fn check_ack(&mut self, i: usize, retries: &mut i32, log: bool) -> Result<bool, ErrorCode> {
        let (ack, sent) = (ones(self.kwp_block[0]), self.kwp[i]);
        if log {
            self.log.write(LogLevel::Info, || format!("(A): {ack:02X}"));
        }
        if ack == sent {
            return Ok(true);
        }
        if log {
            self.log
                .ifh(|| format!("*** Response invalid: {ack:02X} {sent:02X}"));
        }
        *retries += 1;
        if *retries > KWP1281_ERROR_RETRIES {
            return Err(IFH(9));
        }
        if log {
            let n = *retries;
            self.log.ifh(|| format!("Retry: {n}"));
        }
        sleep_ms(KWP1281_ERROR_DELAY);
        Ok(false)
    }

    fn receive_status(&mut self, ms: i32) -> bool {
        let mut b = std::mem::take(&mut self.kwp_block);
        let r = self.receive(&mut b, 0, 1, both(ms), false);
        self.kwp_block = b;
        r
    }

    /// `SendKwp1281Block` for `Kwp1281Buffer`
    fn send_block(&mut self, log: bool) -> Step {
        let mut retries = 0;
        let len = self.kwp[0] as usize;
        let dtr = self.p.send_set_dtr;
        if log {
            self.log.data(&self.kwp[..len], "Send");
        }
        'block: loop {
            if self.kwp1281_auto {
                self.kwp_block[..len].copy_from_slice(&self.kwp[..len]);
                self.kwp_block[len] = 0x03;
                let tel = self.kwp_block[..=len].to_vec();
                if !self.send(&tel, dtr, false) {
                    self.text_if(log, "*** Sending failed");
                    return Err(IFH(3));
                }
            }
            for i in 0..len {
                if !self.kwp1281_auto {
                    self.kwp_block[0] = self.kwp[i];
                    let b = [self.kwp[i]];
                    if !self.send(&b, dtr, false) {
                        self.text_if(log, "*** Sending failed");
                        return Err(IFH(3));
                    }
                }
                if !self.receive_status(if self.kwp1281_auto {
                    KWP1281_STATUS_TIMEOUT
                } else {
                    KWP1281_BYTE_TIMEOUT
                }) {
                    self.text_if(log, &format!("*** No data ack received: {i}"));
                    return Err(IFH(9));
                }
                if !self.check_ack(i, &mut retries, log)? {
                    continue 'block;
                }
            }
            if !self.kwp1281_auto && !self.send(&[0x03], dtr, false) {
                self.text_if(log, "*** Sending failed");
                return Err(IFH(3));
            }
            return Ok(());
        }
    }

    /// `ReceiveKwp1281Block` into `Kwp1281Buffer`
    fn receive_block(&mut self, log: bool, add_start: i32) -> Step {
        self.send_nack = false;
        if self.kwp1281_auto {
            let mut status = [0; 2];
            if !self.receive(
                &mut status,
                0,
                2,
                both(KWP1281_STATUS_TIMEOUT + add_start),
                false,
            ) {
                self.text_if(log, "*** No block length received");
                return Err(IFH(9));
            }
            if log {
                self.log.write(LogLevel::Info, || {
                    format!("(R): {:02X} {:02X}", status[0], status[1])
                });
            }
            self.kwp[0] = status[0];
            let mut len = status[0] as usize;
            let mut i = 0;
            while i < len {
                if !self.receive(&mut status, 0, 2, both(KWP1281_STATUS_TIMEOUT), false) {
                    self.text_if(log, &format!("*** No status data received: {i}"));
                    return Err(IFH(9));
                }
                let time = (status[1] & 0x7F) as i32 * 10;
                if log {
                    self.log.write(LogLevel::Info, || {
                        format!("(R): {:02X} {:02X} t={time}ms", status[0], status[1])
                    });
                }
                if status[1] & 0x80 != 0 {
                    self.text_if(log, &format!("*** Restart block at {i} t={time}ms"));
                    self.kwp[0] = status[0];
                    len = status[0] as usize;
                    i = 0;
                    continue;
                }
                self.kwp[i + 1] = status[0];
                i += 1;
            }
        } else {
            let dtr = self.p.send_set_dtr;
            'block: loop {
                if !self.receive_kwp(0, 1, both(KWP1281_BYTE_TIMEOUT + add_start)) {
                    self.text_if(log, "*** No block length received");
                    return Err(IFH(9));
                }
                let b = self.kwp[0];
                if log {
                    self.log.write(LogLevel::Info, || format!("(R): {b:02X}"));
                }
                for i in 0..b as usize {
                    self.kwp_block[0] = ones(self.kwp[i]);
                    let ack = [self.kwp_block[0]];
                    if !self.send(&ack, dtr, false) {
                        self.text_if(log, "*** Sending failed");
                        return Err(IFH(3));
                    }
                    if !self.receive_kwp(i + 1, 1, both(KWP1281_BYTE_TIMEOUT)) {
                        self.text_if(log, &format!("*** No block data received: {i}"));
                        continue 'block;
                    }
                    let b = self.kwp[i + 1];
                    if log {
                        self.log.write(LogLevel::Info, || format!("(R): {b:02X}"));
                    }
                }
                break;
            }
        }
        let len = self.kwp[0] as usize;
        if log {
            self.log.data(&self.kwp[..=len], "Resp");
        }
        let end = self.kwp[len];
        if end != 0x03 {
            if log {
                self.log.ifh(|| format!("*** Block end invalid: {end:02X}"));
            }
            self.send_nack = true;
        }
        Ok(())
    }

    // ---- concept 3 ---------------------------------------------------------------------------

    fn trans_concept3(&mut self, rec: &mut [u8]) -> Outcome {
        let mut keys = None;
        if !self.shared.connected() {
            self.set_key_bytes(Vec::new());
            while younger(self.last_comm, KWP1281_INIT_DELAY) {
                sleep_ms(10);
            }
            self.wake_up_lline(LineProtocol::Uart)?;
            if !self.receive_kwp(0, 1, both(self.p.timeout_std)) {
                return self.fail("*** No wake response", 9);
            }
            let b = self.kwp[0];
            self.log.ifh(|| format!("Baud rate byte: {b:02X}"));
            if b != 0x55 {
                return self.abort_concept3("*** Invalid baud rate", 9);
            }
            self.text("Baud rate 9.6k detected");
            self.shared.set_connected(true);
            self.last_comm = now();
            if !self.receive_kwp(0, 3, both(200)) {
                return self.abort_concept3("*** No key bytes received", 9);
            }
            let [a, b, c] = [self.kwp[0], self.kwp[1], self.kwp[2]];
            keys = Some(vec![a & 0x7F, b & 0x7F, c & 0x7F, 0x09, 0x03]);
            self.last_comm = now();
            self.log
                .ifh(|| format!("Key bytes: {a:02X} {b:02X} {c:02X}"));
            if !self.configure(LineProtocol::Uart, 9600, true) {
                if let Line::Serial(_) = self.line {
                    return self.fail("*** Set parity failed", 41);
                }
                return self.abort_concept3("*** Set baud rate failed", 41);
            }
        }
        let n = match self.receive_concept3() {
            Ok(n) => n,
            Err((n, m)) => {
                if n > 0 {
                    self.log.data(&self.kwp[..n], "Rec");
                }
                return self.abort_concept3(m, 9);
            }
        };
        self.log.data(&self.kwp[..n], "Rec");
        rec[..n].copy_from_slice(&self.kwp[..n]);
        if let Some(mut k) = keys {
            k.extend_from_slice(&self.kwp[..n]);
            k.push(0x03);
            self.set_key_bytes(k);
        }
        self.last_comm = now();
        Ok(n)
    }

    fn abort_concept3<T>(&mut self, m: &str, code: u32) -> Result<T, ErrorCode> {
        self.text(m);
        let _ = self.finish_concept3();
        Err(IFH(code))
    }

    /// Receives a data block into `Kwp1281Buffer`: length, or number of bytes and message
    fn receive_concept3(&mut self) -> Result<usize, (usize, &'static str)> {
        if !self.receive_kwp(0, 1, both(self.p.timeout_std)) {
            return Err((0, "*** No header byte"));
        }
        let expected = self.shared.answer_len(0);
        let mut n = 1;
        while n < self.kwp.len() {
            // without exact timing the end of the telegram can't be detected
            if !self.has_precise_timeout() && expected > 0 && n as i32 >= expected {
                break;
            }
            if !self.receive_kwp(n, 1, both(20)) {
                break;
            }
            n += 1;
        }
        if expected > 0 && n as i32 != expected {
            return Err((n, "*** Invalid response length"));
        }
        if !self.p.checksum_no_check && checksum_xor(&self.kwp[..n - 1]) != self.kwp[n - 1] {
            return Err((n, "*** Checksum incorrect"));
        }
        Ok(n)
    }

    fn idle_concept3(&mut self) -> Step {
        if !self.shared.connected() {
            return Err(IFH(9));
        }
        if self.receive_concept3().is_err() {
            let _ = self.finish_concept3();
            return Err(IFH(9));
        }
        self.last_comm = now();
        Ok(())
    }

    fn finish_concept3(&mut self) -> Step {
        self.shared.set_connected(false);
        if !self.configure(LineProtocol::Uart, 10400, false) {
            return self.fail("*** Set baud rate failed", 41);
        }
        (self.baud, self.even_parity) = (10400, false);
        sleep_ms(10);
        self.last_comm = now();
        self.kwp[0] = 0xFF;
        if !self.send(&[0xFF], false, false) {
            return self.fail("*** Sending stop byte failed", 3);
        }
        Ok(())
    }

    /// Part of the parameter line in the trace
    pub fn describe(&self) -> String {
        format!(
            "CorrCom={}, CorrFtdi={}, RecTimeout={}",
            format_f64(self.dtr_corr_com),
            format_f64(self.dtr_corr_ftdi),
            self.add_rec_timeout
        )
    }
}
