//! ELM327 adapters for D-CAN (`EdElmInterface`, `EdElmWifiInterface`).

use super::adapter::{port_fields, NetStream};
use super::comm::lock;
use super::line::{
    log_failure, sleep_ms, Adapter, Control, Event, LineConfig, LineProtocol, Timeouts,
};
use super::{checksum_sum, millis};
use crate::dotnet::{is_white, parse_f64, starts_with_ignore_case, to_i32_dec};
use crate::log::Log;
use std::collections::VecDeque;
use std::io;
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

const PORT_ID: &str = "ELM327WIFI";
const DEFAULT_IP: &str = "192.168.0.10";
const DEFAULT_PORT: i32 = 35000;
const READ_TIMEOUT_OFFSET: Duration = Duration::from_millis(1000);
const COMMAND_TIMEOUT: Duration = Duration::from_millis(1500);
const DATA_TIMEOUT: Duration = Duration::from_millis(2000);
const DATA_FULL_TIMEOUT: i32 = 500;
const DATA_FULL_FUNC_TIMEOUT: i32 = 200;
const CAN_BLOCK_SIZE: u8 = 3;
const CAN_SEP_TIME: u8 = 0;

/// Commands and whether they may fail
const INIT_COMMANDS: [(&str, bool); 16] = [
    ("ATD", false),
    ("ATE0", false),
    ("ATSH6F1", false),
    ("ATCF600", false),
    ("ATCM700", false),
    ("ATPBC001", false),
    ("ATSPB", false),
    ("ATAT0", false),
    ("ATSTFF", false),
    ("ATAL", false),
    ("ATH1", false),
    ("ATS0", false),
    ("ATL0", false),
    ("ATCSM0", true),
    ("ATCTM5", true),
    ("ATJE", true),
];
const INIT_FULL_TRANSPORT: [&str; 5] = ["ATGB1", "ATSH6F1", "ATFCSH6F1", "ATPBC101", "ATBI"];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Transport {
    Standard,
    WgSoft,
    Carly,
}

#[derive(Default)]
struct Buffers {
    request: Option<Vec<u8>>,
    /// Requests with their timeouts, for adapters that handle the ISO-TP protocol
    requests: VecDeque<(Vec<u8>, Option<i32>)>,
    responses: VecDeque<u8>,
    /// `_elm327FullRespList`
    lines: VecDeque<String>,
}

struct Shared {
    log: Log,
    control: Arc<Control>,
    buffers: Mutex<Buffers>,
    functional: Mutex<Vec<u8>>,
    receiving: AtomicBool,
    terminate: AtomicBool,
    failure: AtomicBool,
    request: Event,
    response: Event,
    /// Start of the timeout of the job; every valid CAN telegram starts it again
    started: Mutex<Instant>,
}

/// Protocol state; it is moved to the thread while that is running.
struct Elm {
    shared: Arc<Shared>,
    stream: NetStream,
    threaded: bool,
    data_mode: bool,
    transport: Transport,
    multiplier: i32,
    binary: bool,
    can_header: i32,
    timeout: i32,
}

fn text(data: &[u8]) -> String {
    data.iter().map(|&b| b as char).collect()
}

fn hex(data: &[u8]) -> String {
    data.iter().map(|b| format!("{b:02X}")).collect()
}

/// A CAN telegram: identifier and data
type Frame = (i32, Vec<u8>);

impl Elm {
    fn progress(&self) {
        *lock(&self.shared.started) = Instant::now();
    }

    fn log(&self, m: &str) {
        self.shared.log.text(m);
    }

    /// Stream failures end the use of the connection.
    fn guard<T>(&mut self, r: io::Result<T>) -> Option<T> {
        r.map_err(|e| {
            log_failure(&self.shared.log, "*** ELM stream failure", &e);
            self.shared.failure.store(true, SeqCst);
        })
        .ok()
    }

    fn aborted(&self) -> bool {
        let m = if self.shared.terminate.load(SeqCst) {
            "ELM thread terminate request"
        } else if self.shared.control.cancelled() {
            "ELM transmit cancel request"
        } else {
            return false;
        };
        self.log(m);
        true
    }

    fn pause(&self) {
        if self.threaded {
            self.shared.request.wait(Duration::from_millis(10));
        } else {
            sleep_ms(10);
        }
    }

    /// `ReadByteAsync` for available data
    fn read_byte(&mut self) -> io::Result<Option<u8>> {
        let mut b = [0];
        if self.shared.control.cancelled() {
            return Ok(None);
        }
        Ok((self.stream.read(&mut b, DATA_TIMEOUT)? == 1).then_some(b[0]))
    }

    fn flush(&mut self) -> io::Result<()> {
        while self.stream.available()? && self.read_byte()?.is_some() {}
        Ok(())
    }

    /// `Elm327Init`
    fn init(&mut self) -> io::Result<bool> {
        for (i, (cmd, optional)) in INIT_COMMANDS.into_iter().enumerate() {
            if self.command(cmd, true) {
                if cmd == "ATCTM5" {
                    self.multiplier = 5;
                }
            } else if i > 0 {
                if !optional {
                    return Ok(false);
                }
                self.shared
                    .log
                    .ifh(|| format!("ELM optional command '{cmd}' failed"));
            } else if !self.command(cmd, true) {
                return Ok(false);
            }
        }
        self.shared
            .log
            .ifh(|| format!("ELM timeout multiplier: {}", self.multiplier));
        let Some(id) = self.query("AT@1", "@1")? else {
            return Ok(false);
        };
        self.shared.log.ifh(|| format!("ELM ID: '{id}'"));
        if id.to_uppercase().contains("CARLY-UNIVERSAL") {
            self.transport = Transport::Carly;
        }
        let Some(maker) = self.query("AT#1", "#1")? else {
            return Ok(false);
        };
        self.shared
            .log
            .ifh(|| format!("ELM Manufacturer: '{maker}'"));
        if self.transport == Transport::Standard
            && maker.to_uppercase().contains("WGSOFT")
            && parse_f64(&id).is_some_and(|v| v < 2.4)
        {
            self.transport = Transport::WgSoft;
        }
        let Some(stn) = self.query("STI", "STI")? else {
            return Ok(false);
        };
        if stn.to_uppercase().contains("STN") {
            self.shared.log.ifh(|| format!("STN Version: '{stn}'"));
            let Some(ext) = self.query("STIX", "STIX")? else {
                return Ok(false);
            };
            if !ext.is_empty() {
                self.shared.log.ifh(|| format!("STN Ext Version: '{ext}'"));
            }
        }
        self.shared
            .log
            .ifh(|| format!("ELM transport type: {:?}", self.transport));
        if self.transport != Transport::Standard {
            for cmd in INIT_FULL_TRANSPORT {
                let binary = cmd == "ATGB1";
                if self.command(cmd, true) {
                    self.binary |= binary;
                    continue;
                }
                self.shared
                    .log
                    .ifh(|| format!("ELM carly transport command '{cmd}' failed"));
                if !binary {
                    return Ok(false);
                }
            }
        }
        self.shared.log.ifh(|| {
            format!(
                "ELM binary data: {}",
                if self.binary { "True" } else { "False" }
            )
        });
        Ok(true)
    }

    fn query(&mut self, cmd: &str, name: &str) -> io::Result<Option<String>> {
        if !self.command(cmd, false) {
            self.log(&format!("Sending {name} failed"));
            return Ok(None);
        }
        let r = self.receive_answer(COMMAND_TIMEOUT, false)?;
        if r.trim_matches(is_white).is_empty() {
            return Ok(Some(String::new()));
        }
        Ok(Some(r.trim_matches(['\r', '\n', '>', ' ']).to_string()))
    }

    /// `Elm327SendCommand`
    fn command(&mut self, cmd: &str, read_answer: bool) -> bool {
        let r = self.try_command(cmd, read_answer);
        self.guard(r).unwrap_or(false)
    }

    fn try_command(&mut self, cmd: &str, read_answer: bool) -> io::Result<bool> {
        if !self.leave_data_mode(COMMAND_TIMEOUT)? {
            self.data_mode = false;
            return Ok(false);
        }
        self.flush()?;
        self.stream.write(format!("{cmd}\r").as_bytes())?;
        self.shared.log.ifh(|| format!("ELM CMD send: '{cmd}'"));
        if read_answer {
            let answer = self.receive_answer(COMMAND_TIMEOUT, false)?;
            if !answer.contains("OK\r") {
                self.shared
                    .log
                    .ifh(|| format!("*** ELM invalid response: '{answer}'"));
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// `Elm327LeaveDataMode`
    fn leave_data_mode(&mut self, timeout: Duration) -> io::Result<bool> {
        if self.transport != Transport::Standard {
            self.data_mode = false;
            self.shared.receiving.store(false, SeqCst);
            lock(&self.shared.buffers).lines.clear();
            return Ok(true);
        }
        if !self.data_mode {
            return Ok(true);
        }
        let mut answer = String::new();
        while self.stream.available()? {
            let Some(b) = self.read_byte()? else { break };
            answer.push(b as char);
            if b == b'>' {
                self.log(&format!("ELM data mode already terminated: {answer}"));
                self.data_mode = false;
                return Ok(true);
            }
        }
        for _ in 0..4 {
            self.stream.write(b" ")?;
        }
        self.log("ELM send SPACE");
        let start = Instant::now();
        loop {
            while self.stream.available()? {
                let Some(b) = self.read_byte()? else { break };
                answer.push(b as char);
                if b == b'>' {
                    if answer.contains("STOPPED\r") {
                        self.log("ELM data mode terminated");
                    } else {
                        self.log(&format!("ELM data mode not stopped: {answer}"));
                    }
                    self.data_mode = false;
                    return Ok(true);
                }
            }
            if start.elapsed() > timeout {
                self.log("*** ELM leave data mode timeout");
                return Ok(false);
            }
            if self.aborted() {
                return Ok(false);
            }
            self.pause();
        }
    }

    /// `Elm327ReceiveAnswer`: a command answer up to the prompt or a line with CAN data
    fn receive_answer(&mut self, timeout: Duration, can_data: bool) -> io::Result<String> {
        let mut answer = String::new();
        let start = Instant::now();
        loop {
            while self.stream.available()? {
                let Some(b) = self.read_byte()? else { break };
                if b == 0 {
                    continue;
                }
                if can_data && b == b'\r' {
                    self.shared.log.ifh(|| format!("ELM CAN rec: '{answer}'"));
                    return Ok(answer);
                }
                answer.push(b as char);
                if b == b'>' {
                    self.data_mode = false;
                    if can_data {
                        self.log("ELM Data mode aborted");
                        return Ok(String::new());
                    }
                    self.shared.log.ifh(|| format!("ELM CMD rec: '{answer}'"));
                    return Ok(answer);
                }
            }
            if start.elapsed() > timeout {
                self.log("ELM rec timeout");
                return Ok(String::new());
            }
            if self.aborted() {
                return Ok(String::new());
            }
            self.pause();
        }
    }

    /// `Elm327DataFullAnswer`: the next line of an answer of an adapter with ISO-TP support
    fn full_answer(&mut self, timeout: Duration) -> io::Result<String> {
        {
            let mut b = lock(&self.shared.buffers);
            if let Some(line) = b.lines.pop_front() {
                if b.lines.is_empty() {
                    self.data_mode = false;
                }
                self.shared
                    .log
                    .ifh(|| format!("ELM CAN rec cached: '{line}'"));
                return Ok(line);
            }
        }
        let timeout = if self.timeout > 0 {
            millis(self.timeout * 4 * self.multiplier + 200)
        } else {
            timeout
        };
        self.shared
            .log
            .ifh(|| format!("ELM receive timeout: {}", timeout.as_millis()));
        self.shared.receiving.store(true, SeqCst);
        let r = self.read_full_answer(timeout);
        self.shared.receiving.store(false, SeqCst);
        r
    }

    /// Returns the first line and stores the others
    fn first_line(&mut self, mut lines: VecDeque<String>) -> String {
        let Some(line) = lines.pop_front() else {
            self.data_mode = false;
            self.log("ELM CAN receive list empty");
            return String::new();
        };
        if lines.is_empty() {
            self.data_mode = false;
        } else {
            lock(&self.shared.buffers).lines = lines;
        }
        self.shared.log.ifh(|| format!("ELM CAN rec: '{line}'"));
        line
    }

    fn read_full_answer(&mut self, timeout: Duration) -> io::Result<String> {
        let mut data = Vec::new();
        let mut chars = String::new();
        let mut start = Instant::now();
        loop {
            while self.stream.available()? {
                let mut b = [0; 100];
                let n = self.stream.read(&mut b, DATA_TIMEOUT)?;
                let b = &b[..n];
                if b.is_empty() {
                    continue;
                }
                start = Instant::now();
                if !self.binary {
                    chars.push_str(&text(b).replace(['\n', '>'], ""));
                    if b.contains(&b'>') {
                        let lines = chars
                            .split('\r')
                            .map(|l| l.trim_matches(is_white))
                            .filter(|l| !l.is_empty());
                        let lines = lines.map(String::from).collect();
                        return Ok(self.first_line(lines));
                    }
                    break;
                }
                if n < 2 {
                    break;
                }
                let last = match b[0] {
                    0xBB | 0xBE => b[0] == 0xBE,
                    _ => {
                        self.data_mode = false;
                        self.log("ELM rec no binary data");
                        return Ok(String::new());
                    }
                };
                let name = if last { "last length" } else { "length" };
                self.shared
                    .log
                    .ifh(|| format!("ELM rec bin {name}: {}", n - 1));
                data.extend_from_slice(&b[1..]);
                if last {
                    return Ok(self.binary_lines(&data));
                }
            }
            if self.shared.control.cancelled() {
                self.log("ELM transmit cancelled");
                return Ok(String::new());
            }
            if start.elapsed() > timeout {
                self.data_mode = false;
                self.log("ELM rec timeout");
                return Ok(String::new());
            }
            if self.aborted() {
                return Ok(String::new());
            }
            self.pause();
        }
    }

    /// Telegrams in binary format: 2 bytes identifier and 8 bytes data
    fn binary_lines(&mut self, data: &[u8]) -> String {
        let problem = if !data.len().is_multiple_of(10) {
            Some(format!("ELM CAN data length invalid: {}", data.len()))
        } else {
            let high = data.chunks(10).map(|c| c[0]).find(|&h| h != 0x06);
            high.map(|h| format!("ELM CAN data high byte invalid: {h:02X}"))
        };
        if let Some(m) = problem {
            self.data_mode = false;
            self.log(&m);
            return String::new();
        }
        self.first_line(
            data.chunks(10)
                .map(|c| format!("{:03X}{}", (c[0] as i32) << 8 | c[1] as i32, hex(&c[2..])))
                .collect(),
        )
    }

    /// `Elm327SendCanTelegram`
    fn send_can(
        &mut self,
        data: &[u8],
        expect_response: bool,
        special_timeout: Option<i32>,
    ) -> bool {
        let r = self.try_send_can(data, expect_response, special_timeout);
        self.guard(r).unwrap_or(false)
    }

    fn try_send_can(
        &mut self,
        data: &[u8],
        expect_response: bool,
        special_timeout: Option<i32>,
    ) -> io::Result<bool> {
        let timeout = if self.transport != Transport::Standard {
            special_timeout.unwrap_or(DATA_FULL_TIMEOUT) / 4 / self.multiplier
        } else if expect_response {
            0xFF
        } else {
            0x00
        };
        if timeout == 0 || timeout != self.timeout {
            if !self.command(&format!("ATST{timeout:02X}"), false) {
                self.log("Setting timeout failed");
                self.timeout = -1;
                return Ok(false);
            }
            let answer = self.receive_answer(COMMAND_TIMEOUT, false)?;
            if !["OK\r", "STOPPED\r", "NO DATA\r", "DATA ERROR\r"]
                .iter()
                .any(|s| answer.contains(s))
            {
                self.shared
                    .log
                    .ifh(|| format!("*** ELM set timeout invalid response: '{answer}'"));
                self.timeout = -1;
                return Ok(false);
            }
        }
        self.timeout = timeout;
        if !self.leave_data_mode(COMMAND_TIMEOUT)? {
            self.data_mode = false;
            self.timeout = -1;
            return Ok(false);
        }
        self.flush()?;
        let line = hex(data);
        self.shared.log.ifh(|| format!("ELM CAN send: '{line}'"));
        self.stream.write(format!("{line}\r").as_bytes())?;
        self.data_mode = expect_response;
        Ok(true)
    }

    /// `Elm327ReceiveCanTelegram`
    fn receive_can(&mut self, timeout: Duration) -> Option<Frame> {
        if !self.data_mode {
            return None;
        }
        let answer = if self.transport != Transport::Standard {
            self.full_answer(timeout).ok()?
        } else {
            let a = self.receive_answer(timeout, true).ok()?;
            if !self.data_mode {
                // switch to monitor mode
                if !self.command("ATMA", false) {
                    return None;
                }
                self.data_mode = true;
            }
            a
        };
        let answer = answer.replace(' ', "");
        if answer.len() % 2 == 0
            || !(3..=19).contains(&answer.len())
            || !answer.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return None;
        }
        let value = |r: std::ops::Range<usize>| i32::from_str_radix(&answer[r], 16).unwrap_or(0);
        Some((
            value(0..3),
            (3..answer.len())
                .step_by(2)
                .map(|i| value(i..i + 2) as u8)
                .collect(),
        ))
    }

    /// Splits a BMW-FAST telegram: target, source and data
    fn split(tel: &[u8]) -> Option<(u8, u8, &[u8])> {
        let at = |i: usize| tel.get(i).map(|&b| b as usize);
        let (offset, len) = match tel[0] & 0x3F {
            0 if tel[3] == 0 => (6, (at(4)? << 8) + at(5)?),
            0 => (4, at(3)?),
            n => (3, n as usize),
        };
        Some((tel[1], tel[2], tel.get(offset..offset + len)?))
    }

    fn set_header(&mut self, source: u8, flow_control: bool) -> bool {
        let header = 0x600 | source as i32;
        if self.can_header == header {
            return true;
        }
        for cmd in ["ATSH", "ATFCSH"]
            .iter()
            .take(if flow_control { 2 } else { 1 })
        {
            if !self.command(&format!("{cmd}{header:03X}"), true) {
                self.can_header = -1;
                return false;
            }
        }
        self.can_header = header;
        true
    }

    /// `Elm327CanSenderFull`
    fn send_full(&mut self) {
        let entry = {
            let s = &self.shared;
            let mut b = lock(&s.buffers);
            if b.requests.is_empty() {
                if let Some(tel) = b.request.take().filter(|t| t.len() >= 4) {
                    if tel[0] & 0xC0 == 0xC0 {
                        let addr = lock(&s.functional).clone();
                        s.log.ifh(|| {
                            format!("Functional address replacement list size: {}", addr.len())
                        });
                        if addr.is_empty() {
                            s.log.text("Ignoring functional address request");
                        }
                        for a in addr {
                            let mut t = tel.clone();
                            t[0] = t[0] & !0xC0 | 0x80;
                            t[1] = a;
                            b.requests.push_back((t, Some(DATA_FULL_FUNC_TIMEOUT)));
                        }
                    } else {
                        b.requests.push_back((tel, None));
                    }
                }
            }
            b.requests.pop_front()
        };
        let Some((tel, timeout)) = entry else { return };
        let Some((target, source, data)) = Self::split(&tel) else {
            return;
        };
        let sep_time = if self.transport == Transport::Carly {
            0x02
        } else {
            0x00
        };
        let _ = self.set_header(source, true)
            && self.command(&format!("ATFCSD{target:02X}3000{sep_time:02X}"), true)
            && self.command(&format!("ATCEA{target:02X}"), true)
            && self.command("ATFCSM1", true)
            && self.send_can(data, true, timeout);
    }

    /// `Elm327CanSender`
    fn send_standard(&mut self) {
        let Some(tel) = lock(&self.shared.buffers)
            .request
            .take()
            .filter(|t| t.len() >= 4)
        else {
            return;
        };
        let Some((target, source, data)) = Self::split(&tel) else {
            return;
        };
        if !self.set_header(source, false) {
            return;
        }
        let frame = |head: &[u8], data: &[u8]| {
            let mut f = [0; 8];
            f[0] = target;
            f[1..=head.len()].copy_from_slice(head);
            f[head.len() + 1..][..data.len()].copy_from_slice(data);
            f
        };
        if data.len() <= 6 {
            self.log("Send SF");
            self.send_can(&frame(&[data.len() as u8], data), true, None);
            return;
        }
        self.log("Send FF");
        let (first, mut rest) = data.split_at(5);
        if !self.send_can(
            &frame(
                &[0x10 | (data.len() >> 8) as u8 & 0x0F, data.len() as u8],
                first,
            ),
            true,
            None,
        ) {
            return;
        }
        let (mut block_size, mut sep_time) = (0u8, 0u8);
        let mut wait_fc = true;
        let mut count = 1u8;
        loop {
            if wait_fc {
                let Some(fc) = self.wait_flow_control(target, source, (block_size, sep_time))
                else {
                    return;
                };
                (block_size, sep_time) = fc;
            }
            wait_fc = block_size == 1;
            block_size = block_size.saturating_sub(1);
            self.log("Send CF");
            let expect = wait_fc || rest.len() <= 6;
            let (part, tail) = rest.split_at(rest.len().min(6));
            rest = tail;
            let f = frame(&[0x20 | count & 0x0F], part);
            count = count.wrapping_add(1);
            if !self.send_can(&f, expect, None) || rest.is_empty() {
                return;
            }
            if !wait_fc {
                sleep_ms(sep_time.max(50) as i64);
            }
            if self.aborted() {
                return;
            }
        }
    }

    /// Waits for permission to send the next block: block size and separation time
    fn wait_flow_control(&mut self, target: u8, source: u8, old: (u8, u8)) -> Option<(u8, u8)> {
        self.log("Wait for FC");
        let mut wait = false;
        let mut result = old;
        loop {
            let Some((id, d)) = self.receive_can(DATA_TIMEOUT) else {
                self.log("*** FC timeout");
                return None;
            };
            if d.len() >= 4 && id == 0x600 | target as i32 && d[0] == source && d[1] & 0xF0 == 0x30
            {
                match d[1] & 0x0F {
                    0 => wait = false,
                    1 => {
                        self.log("Wait for next FC");
                        wait = true;
                    }
                    n => {
                        self.log(&format!("*** Invalid FC: {n:01X}"));
                        return None;
                    }
                }
                result = (d[2], d[3]);
                self.progress();
                self.shared.log.ifh(|| format!("BS={} ST={}", d[2], d[3]));
            }
            if self.aborted() {
                return None;
            }
            if !wait {
                return Some(result);
            }
        }
    }

    /// `Elm327CanReceiver`
    fn receive(&mut self) {
        let (mut count, mut fc_count) = (0u8, 0u8);
        let (mut source, mut target) = (0u8, 0u8);
        let mut len = 0;
        let mut data: Option<Vec<u8>> = None;
        loop {
            if len == 0
                && self.transport == Transport::Standard
                && !self.stream.available().unwrap_or(false)
            {
                return;
            }
            let Some((id, d)) = self.receive_can(DATA_TIMEOUT) else {
                return;
            };
            if d.len() < 2 {
                if self.aborted() {
                    return;
                }
                continue;
            }
            let kind = d[1] >> 4;
            if len == 0 {
                (source, target) = (id as u8, d[0]);
                match kind {
                    0 => {
                        self.log("Rec SF");
                        let n = (d[1] & 0x0F) as usize;
                        let Some(part) = d.get(2..2 + n) else {
                            self.log("Invalid length");
                            continue;
                        };
                        data = Some(part.to_vec());
                        len = n;
                        self.progress();
                    }
                    1 => {
                        self.log("Rec FF");
                        if d.len() < 8 {
                            self.log("Invalid length");
                            continue;
                        }
                        let mut b = vec![0; ((d[1] & 0x0F) as usize) << 8 | d[2] as usize];
                        if b.len() < 5 {
                            // the original ends with an exception
                            return;
                        }
                        b[..5].copy_from_slice(&d[3..8]);
                        len = 5;
                        count = 1;
                        if self.transport == Transport::Carly
                            && lock(&self.shared.buffers).lines.is_empty()
                        {
                            self.log("Carly aborted transmission, creating dummy response");
                            len = b.len();
                            data = Some(b);
                            if !self.send_can(&[0x00], true, None) {
                                return;
                            }
                        } else {
                            data = Some(b);
                            if self.transport == Transport::Standard {
                                fc_count = CAN_BLOCK_SIZE;
                                if !self.send_flow_control(source) {
                                    return;
                                }
                            }
                        }
                        self.progress();
                    }
                    n => {
                        self.log(&format!("*** Rec invalid frame {n:01X}"));
                        continue;
                    }
                }
            } else if let Some(b) = data
                .as_mut()
                .filter(|_| kind == 2 && source == id as u8 && target == d[0])
            {
                let (a, e) = (d[1] & 0x0F, count & 0x0F);
                if a != e {
                    self.log(&format!("Invalid block count: {a} {e}"));
                    continue;
                }
                self.log("Rec CF");
                let n = (b.len() - len).min(6);
                let Some(part) = d.get(2..2 + n) else {
                    self.log("Invalid length");
                    continue;
                };
                b[len..len + n].copy_from_slice(part);
                len += n;
                count = count.wrapping_add(1);
                if self.transport == Transport::Standard && fc_count > 0 && len < b.len() {
                    fc_count -= 1;
                    if fc_count == 0 {
                        self.log("(Rec) Send FC");
                        fc_count = CAN_BLOCK_SIZE;
                        if !self.send_flow_control(source) {
                            return;
                        }
                    }
                }
                self.progress();
            }
            if data.as_ref().is_some_and(|b| len >= b.len()) {
                break;
            }
            if self.aborted() {
                return;
            }
        }
        let data = data.unwrap_or_default();
        self.shared.log.ifh(|| format!("Received length: {len}"));
        let n = data.len();
        let mut tel = match n {
            0x100.. => vec![0x80, target, source, 0x00, (n >> 8) as u8, n as u8],
            0x40.. => vec![0x80, target, source, n as u8],
            _ => vec![0x80 | n as u8, target, source],
        };
        tel.extend(data);
        tel.push(checksum_sum(&tel));
        lock(&self.shared.buffers).responses.extend(tel);
        self.shared.response.set();
    }

    fn send_flow_control(&mut self, source: u8) -> bool {
        self.send_can(
            &[source, 0x30, CAN_BLOCK_SIZE, CAN_SEP_TIME, 0, 0, 0, 0],
            true,
            None,
        )
    }

    /// `Elm327ThreadFunc`
    fn run(mut self) -> Self {
        while !self.shared.terminate.load(SeqCst) {
            if self.transport != Transport::Standard {
                self.send_full();
            } else {
                self.send_standard();
            }
            self.receive();
            self.shared.request.wait(Duration::from_millis(10));
        }
        self
    }
}

struct Running {
    shared: Arc<Shared>,
    full_transport: bool,
    thread: JoinHandle<Elm>,
}

/// `EdElmWifiInterface`
pub(crate) struct ElmWifi {
    log: Log,
    control: Arc<Control>,
    port: String,
    functional: Vec<u8>,
    elm: Option<Running>,
}

impl ElmWifi {
    pub fn new(log: Log) -> Self {
        ElmWifi {
            log,
            control: Arc::default(),
            port: String::new(),
            functional: Vec::new(),
            elm: None,
        }
    }

    /// `None`: failed, the reason is in the trace
    fn open(&mut self, port: &str) -> io::Result<bool> {
        self.log.ifh(|| format!("WiFi ELM connect: '{port}'"));
        let (mut ip, mut tcp_port) = (DEFAULT_IP, DEFAULT_PORT);
        if let Some(f) = port_fields(port, PORT_ID) {
            ip = f[0].trim_matches(is_white);
            if let Some(p) = f.get(1) {
                let Some(p) = to_i32_dec(p.trim_matches(is_white)) else {
                    self.log
                        .ifh(|| format!("Connecting: Invalid port parameters: '{port}'"));
                    return Ok(false);
                };
                tcp_port = p;
            }
        }
        self.log.ifh(|| format!("Connecting to: '{ip}':{tcp_port}"));
        let stream = NetStream::connect(ip, tcp_port)?;
        let shared = Arc::new(Shared {
            log: self.log.clone(),
            control: self.control.clone(),
            buffers: Mutex::default(),
            functional: Mutex::new(self.functional.clone()),
            receiving: AtomicBool::new(false),
            terminate: AtomicBool::new(false),
            failure: AtomicBool::new(false),
            request: Event::default(),
            response: Event::default(),
            started: Mutex::new(Instant::now()),
        });
        let mut elm = Elm {
            shared: shared.clone(),
            stream,
            threaded: false,
            data_mode: false,
            transport: Transport::Standard,
            multiplier: 1,
            binary: false,
            can_header: 0x6F1,
            timeout: -1,
        };
        if !elm.init()? {
            self.log.text("Connecting: Elm327Init failed");
            return Ok(false);
        }
        shared.failure.store(false, SeqCst);
        elm.threaded = true;
        let full_transport = elm.transport != Transport::Standard;
        let thread = std::thread::Builder::new()
            .name("ediabas-elm".into())
            .spawn(move || elm.run())?;
        self.elm = Some(Running {
            shared,
            full_transport,
            thread,
        });
        self.control.set_open(true);
        Ok(true)
    }

    fn close(&mut self) {
        if let Some(e) = self.elm.take() {
            e.shared.terminate.store(true, SeqCst);
            e.shared.request.set();
            if let Ok(mut elm) = e.thread.join() {
                elm.threaded = false;
                let _ = elm.leave_data_mode(COMMAND_TIMEOUT);
            }
        }
        self.control.set_open(false);
    }
}

impl Running {
    /// `ReceiverBusy`
    fn busy(&self) -> bool {
        self.full_transport
            && (self.shared.receiving.load(SeqCst) || {
                let b = lock(&self.shared.buffers);
                !b.requests.is_empty() || !b.lines.is_empty()
            })
    }
}

impl Adapter for ElmWifi {
    fn attach(&mut self, log: Log) {
        self.log = log;
    }

    fn set_functional_addresses(&mut self, addr: Vec<u8>) {
        if let Some(e) = &self.elm {
            lock(&e.shared.functional).clone_from(&addr);
        }
        self.functional = addr;
    }

    fn connect(&mut self, port: &str) -> bool {
        if self.elm.is_some() {
            return true;
        }
        self.control.set_cancel(false);
        self.port = port.into();
        if !starts_with_ignore_case(port, PORT_ID) {
            self.log
                .ifh(|| format!("Connecting: Invalid port id: '{port}'"));
            return false;
        }
        self.open(port).unwrap_or_else(|e| {
            log_failure(&self.log, "Connecting: Exception", &e);
            false
        })
    }

    fn disconnect(&mut self) -> bool {
        self.close();
        true
    }

    fn set_config(&mut self, c: LineConfig) -> bool {
        self.elm.is_some() && c == LineConfig::new(LineProtocol::Uart, 115200, false)
    }
    fn set_interbyte_time(&mut self, _time: Duration) {}
    fn set_can_ids(&mut self, _tx: i32, _rx: i32, _flags: u8) {}

    fn purge(&mut self) -> bool {
        let Some(e) = &self.elm else { return false };
        lock(&e.shared.buffers).responses.clear();
        true
    }

    fn send(&mut self, data: &[u8], _set_dtr: bool) -> bool {
        if self
            .elm
            .as_ref()
            .is_some_and(|e| e.shared.failure.load(SeqCst))
        {
            self.log.text("Reconnecting");
            self.close();
            let port = self.port.clone();
            if !self.connect(&port) {
                return false;
            }
        }
        let Some(e) = &self.elm else { return false };
        let mut b = lock(&e.shared.buffers);
        if b.request.is_some() {
            return false;
        }
        b.request = Some(data.to_vec());
        drop(b);
        e.shared.request.set();
        true
    }

    fn receive(&mut self, data: &mut [u8], t: Timeouts, _log: bool) -> bool {
        let Some(e) = &self.elm else { return false };
        let timeout = t.first + READ_TIMEOUT_OFFSET;
        *lock(&e.shared.started) = Instant::now();
        loop {
            {
                let mut b = lock(&e.shared.buffers);
                let n = data.len();
                if b.responses.len() >= n {
                    for (d, r) in data.iter_mut().zip(b.responses.drain(..n)) {
                        *d = r;
                    }
                    return true;
                }
            }
            if e.busy() {
                *lock(&e.shared.started) = Instant::now();
            } else if lock(&e.shared.started).elapsed() > timeout {
                self.log.text("*** Receive timeout");
                return false;
            }
            e.shared.response.wait(timeout);
        }
    }

    fn send_pulse(&mut self, _: u64, _: i32, _: i32, _: bool, _: bool, _: Duration) -> bool {
        false
    }
    fn has_auto_baud_rate(&self) -> bool {
        false
    }
    fn has_auto_kwp1281(&mut self) -> bool {
        false
    }
    fn has_ignition_status(&self) -> bool {
        false
    }
    fn control(&self) -> Arc<Control> {
        self.control.clone()
    }
}
