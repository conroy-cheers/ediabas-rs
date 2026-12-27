//! Communication parameters.  A program describes the protocol of its control unit with a list of
//! numbers, the first of which is the "concept".  Here they become types, without side effects.

use super::{Failure, IFH};
use std::time::Duration;

pub(crate) const DEFAULT_ANSWER_TIME: Duration = Duration::from_secs(60);
/// Longest telegram in the parameters of concept 0x010C
const MAX_TELEGRAM: i32 = 11;

/// What to do if the control unit asks for more time
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Retry {
    pub time: Duration,
    pub count: u32,
}

impl Retry {
    fn new(time: u32, count: u32) -> Self {
        Retry {
            time: ms(time),
            count: (count as i32).max(0) as u32,
        }
    }

    const fn times(count: u32, ms: u64) -> Self {
        Retry {
            time: Duration::from_millis(ms),
            count,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Timing {
    /// Until the answer begins
    pub answer: Duration,
    /// Between two bytes of the answer
    pub end: Duration,
    /// Between two bytes of the request
    pub interbyte: Duration,
    /// Between an answer and the next request
    pub regeneration: Duration,
    /// Negative response 0x78: the answer follows later.
    pub pending: Retry,
    /// Negative response 0x21: the request has to be repeated.
    pub busy: Retry,
    /// Negative response 0x23: the request has to be repeated.
    pub incomplete: Retry,
}

/// Telegram that keeps a connection alive
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct KeepAlive {
    pub interval: Duration,
    pub telegram: Vec<u8>,
}

/// `ParTransmitFunc`
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Protocol {
    Ds2,
    /// Concept 2
    Kwp1281 {
        wake: u8,
    },
    Concept3 {
        wake: u8,
    },
    Kwp2000Bmw {
        start: Vec<u8>,
        keep_alive: KeepAlive,
    },
    /// KWP2000*
    Kwp2000S,
    BmwFast,
    /// Concept 0: the interface is told with telegrams of its own what to do.
    Edic(Transport),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Transport {
    /// KWP2000 or KWP1281, whatever the control unit answers
    KLine,
    Tp16,
    Tp20,
    IsoTp,
    Unsupported,
}

/// Who calculates the checksums
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Checksum {
    /// The interface adds it to the requests.
    pub append: bool,
    /// The interface checks it in the answers.
    pub verify: bool,
}

impl Default for Checksum {
    fn default() -> Self {
        Checksum {
            append: true,
            verify: true,
        }
    }
}

/// Setting of the line until the first transmission
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct LineSetup {
    pub baud: i32,
    pub even_parity: bool,
    pub dtr: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Parameters {
    pub protocol: Option<Protocol>,
    pub timing: Timing,
    pub line: LineSetup,
    /// DTR switches the transmitter.
    pub send_dtr: bool,
    pub checksum: Checksum,
    /// Length of the answers until the program sets another one
    pub answer_len: i16,
    pub has_key_bytes: bool,
    pub supports_frequent: bool,
    /// There is nothing to do to establish a connection.
    pub connected: bool,
}

/// What the parameters depend on
#[derive(Clone, Copy, Debug)]
pub(crate) struct Adapter {
    pub edic: bool,
    /// The interface receives what it sends.
    pub echo: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Problem {
    /// Only an EDIC knows concept 0.
    NoEdic,
    EdicTooShort(usize),
    TooShort,
    TelegramTooLong,
    /// The concept needs an ADS adapter.
    NoAds,
    /// Longer than the original demands, but shorter than what it reads: an exception there
    Truncated,
    /// Concept 0x010B
    StandardKwp2000,
    UnknownConcept(u32),
}

impl From<Problem> for Failure {
    fn from(p: Problem) -> Self {
        match p {
            Problem::NoEdic | Problem::StandardKwp2000 | Problem::UnknownConcept(_) => {
                IFH(14).into()
            }
            Problem::EdicTooShort(_) | Problem::TooShort | Problem::TelegramTooLong => {
                IFH(41).into()
            }
            Problem::NoAds => IFH(6).into(),
            Problem::Truncated => Failure::Malformed,
        }
    }
}

impl Problem {
    /// Text for the trace
    pub fn message(self) -> Option<String> {
        Some(match self {
            Problem::NoEdic => "*** No EDIC simulation mode".into(),
            Problem::EdicTooShort(n) => format!("*** Concept 0 parameter length too short: {n}"),
            Problem::StandardKwp2000 => "*** Concept KWP2000 standard not implemented".into(),
            Problem::UnknownConcept(c) => format!("*** Concept not implemented: {c:04X}"),
            Problem::TooShort | Problem::TelegramTooLong | Problem::NoAds | Problem::Truncated => {
                return None
            }
        })
    }
}

/// A program can go on after an error.  Then the parameters that were read before the mistake count.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Rejected {
    pub problem: Problem,
    pub parameters: Box<Parameters>,
}

/// Times are signed numbers in the original; there are no negative ones here.
fn ms(value: u32) -> Duration {
    super::millis(value as i32)
}

fn telegram(words: &[u32]) -> Vec<u8> {
    words.iter().map(|&w| w as u8).collect()
}

impl Parameters {
    /// `CommParameter` of OBD, EDIC and ADS.  `timing` is what the previous parameters have left over
    /// for an EDIC.
    pub fn parse(words: &[u32], adapter: Adapter, timing: Timing) -> Result<Self, Rejected> {
        let mut p = Parameters {
            timing,
            ..Default::default()
        };
        match p.read(words, adapter) {
            Ok(()) => Ok(p),
            Err(problem) => Err(Rejected {
                problem,
                parameters: Box::new(p),
            }),
        }
    }

    fn read(&mut self, w: &[u32], Adapter { edic, echo }: Adapter) -> Result<(), Problem> {
        let n = w.len();
        let long_enough = |min: usize| {
            if n < min {
                Err(Problem::TooShort)
            } else {
                Ok(())
            }
        };
        self.line.baud = w.get(1).map_or(0, |&v| v as i32);
        match *w.first().ok_or(Problem::TooShort)? {
            0x0000 => {
                if !edic {
                    return Err(Problem::NoEdic);
                }
                if n < 5 {
                    return Err(Problem::EdicTooShort(n));
                }
                self.protocol = Some(Protocol::Edic(match w[4] {
                    0x81 => Transport::KLine,
                    0xA4 => Transport::Tp16,
                    0xA5 => Transport::Tp20,
                    0xAA => Transport::IsoTp,
                    _ => Transport::Unsupported,
                }));
                self.send_dtr = true;
                self.has_key_bytes = true;
                self.supports_frequent = true;
            }
            concept @ 1..=3 => {
                if echo {
                    return Err(Problem::NoAds);
                }
                long_enough(7)?;
                self.read_checksum(w, 9);
                let wake = w[2] as u8;
                let (protocol, answer_len) = match concept {
                    1 => (Protocol::Ds2, -2),
                    2 => (Protocol::Kwp1281 { wake }, 1),
                    _ => (Protocol::Concept3 { wake }, 52),
                };
                self.protocol = Some(protocol);
                self.answer_len = answer_len;
                if concept == 1 {
                    self.line.even_parity = true;
                } else {
                    self.line.baud = 9600;
                    self.send_dtr = true;
                }
                self.read_times(w)?;
                self.supports_frequent = concept != 2;
                self.connected = concept == 1;
                self.has_key_bytes = concept != 1;
            }
            concept @ (5 | 6) => {
                long_enough(8)?;
                self.read_checksum(w, 9);
                self.protocol = Some(Protocol::Ds2);
                self.answer_len = -1;
                self.line.even_parity = true;
                self.read_times(w)?;
                self.timing.interbyte = w.get(8).map_or(Duration::ZERO, |&v| ms(v));
                self.send_dtr = concept == 6 && !echo;
                self.supports_frequent = true;
                self.connected = true;
            }
            0x010B => return Err(Problem::StandardKwp2000),
            0x010C => {
                long_enough(33)?;
                self.read_checksum(w, 33);
                self.read_kwp_times(w);
                self.timing.pending = Retry::new(w[7], w[6]);
                let mut keep_alive = KeepAlive {
                    interval: ms(w[8]),
                    telegram: Vec::new(),
                };
                let part = |at: usize| match w[at] as i32 {
                    len if len > MAX_TELEGRAM => Err(Problem::TelegramTooLong),
                    len => Ok(telegram(&w[at + 1..][..len.max(0) as usize])),
                };
                let first = part(9).map(|t| keep_alive.telegram = t);
                let start = first.and_then(|()| part(21));
                self.protocol = Some(Protocol::Kwp2000Bmw {
                    start: start.clone().unwrap_or_default(),
                    keep_alive,
                });
                start?;
                self.send_dtr = !echo;
                self.supports_frequent = true;
                self.connected = true;
            }
            0x010D => {
                long_enough(7)?;
                self.read_checksum(w, 21);
                self.protocol = Some(Protocol::Kwp2000S);
                self.line.even_parity = true;
                self.send_dtr = !echo;
                self.read_kwp_times(w);
                self.timing.pending = Retry::new(*w.get(7).ok_or(Problem::Truncated)?, w[6]);
            }
            0x010F => {
                long_enough(7)?;
                self.read_checksum(w, 7);
                self.protocol = Some(Protocol::BmwFast);
                self.line.dtr = echo;
                self.send_dtr = !echo;
                self.timing = Timing {
                    answer: ms(w[2]),
                    regeneration: ms(w[3]),
                    end: ms(w[4]),
                    pending: Retry::new(w[6], w[5]),
                    ..Default::default()
                };
            }
            0x0110 => {
                long_enough(30)?;
                self.protocol = Some(Protocol::BmwFast);
                self.line = LineSetup {
                    baud: 115200,
                    even_parity: false,
                    dtr: echo,
                };
                self.send_dtr = !echo;
                self.timing = Timing {
                    answer: ms(w[7]),
                    regeneration: ms(w[8]),
                    end: Duration::from_millis(10),
                    pending: Retry::new(w[9], w[10]),
                    ..Default::default()
                };
            }
            concept => return Err(Problem::UnknownConcept(concept)),
        }
        Ok(())
    }

    /// `EvalChecksumPar` for an optional parameter
    fn read_checksum(&mut self, w: &[u32], at: usize) {
        if let Some(v) = w.get(at) {
            self.checksum = Checksum {
                append: v & 1 != 0,
                verify: v & 2 == 0,
            };
        }
    }

    /// Concepts 1, 2, 3, 5 and 6
    fn read_times(&mut self, w: &[u32]) -> Result<(), Problem> {
        self.timing.answer = ms(w[5]);
        self.timing.regeneration = ms(w[6]);
        self.timing.end = ms(*w.get(7).ok_or(Problem::Truncated)?);
        Ok(())
    }

    /// Concepts 0x010C and 0x010D
    fn read_kwp_times(&mut self, w: &[u32]) {
        self.timing.answer = ms(w[2]);
        self.timing.regeneration = ms(w[3]);
        self.timing.end = ms(w[4]);
        self.timing.interbyte = ms(w[5]);
    }

    /// These protocols need a time.  Tells if the default is used because there is none.
    pub fn default_time(&mut self) -> bool {
        let missing = self.timing.answer.is_zero()
            && matches!(
                self.protocol,
                Some(Protocol::Ds2 | Protocol::Kwp1281 { .. } | Protocol::Concept3 { .. })
            );
        if missing {
            self.timing.answer = DEFAULT_ANSWER_TIME;
        }
        missing
    }

    pub fn transport(&self) -> Option<Transport> {
        match self.protocol {
            Some(Protocol::Edic(t)) => Some(t),
            _ => None,
        }
    }
}

/// Tester present telegram in the parameters of an EDIC command
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct TesterPresent {
    len: usize,
    /// Shorter than `len` if the parameters end before
    bytes: Vec<u8>,
}

impl TesterPresent {
    /// `w` starts with the first byte, the length is a byte somewhere before.
    fn new(w: &[u32], len: u32) -> Self {
        let len = len as u8 as usize;
        TesterPresent {
            len,
            bytes: telegram(&w[..len.min(w.len())]),
        }
    }

    /// Replaces the telegram in use.  If this one is cut off that is an error, but what is there takes
    /// effect; the rest is left from before.
    pub fn store(self, telegram: &mut Vec<u8>) -> Result<(), Failure> {
        telegram.resize(self.len, 0);
        telegram[..self.bytes.len()].copy_from_slice(&self.bytes);
        if self.bytes.len() < self.len {
            return Err(Failure::Malformed);
        }
        Ok(())
    }
}

/// Commands to an EDIC in the place of telegrams, selected by the second answer length
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum EdicCommand {
    /// The telegram goes to the control unit.
    Transmit,
    KLine {
        tester: u8,
        ecu: u8,
        /// W1 to W3, W4a, W4, W5 of ISO 14230
        w: [Duration; 6],
        /// P1 to P4 of ISO 14230
        p: [Duration; 4],
        interval: Duration,
        telegram: TesterPresent,
    },
    WakeAddress(u8),
    Tp20 {
        wake: u8,
        tester: u8,
        ecu: u8,
    },
    IsoTp {
        /// CAN identifiers
        tester: u16,
        ecu: u16,
        /// P2 of ISO 14229
        answer: Duration,
        /// Extended P2
        pending: Duration,
        interval: Duration,
        telegram: TesterPresent,
    },
    /// Without a function here
    Other,
}

impl EdicCommand {
    /// `w`: the parameters, `send`: the telegram that contains the command
    pub fn parse(command: u16, w: &[u32], send: &[u8]) -> Result<Self, Failure> {
        let is = |len: usize, transport: u32| w.len() >= len && w[4] == transport;
        let word = |i: usize| w[i].wrapping_add(w[i + 1] << 8);
        let long = |i: usize| {
            word(i)
                .wrapping_add(w[i + 2] << 16)
                .wrapping_add(w[i + 3] << 24)
        };
        Ok(match command {
            1 if is(89, 0x81) => EdicCommand::KLine {
                tester: w[88] as u8,
                ecu: w[5] as u8,
                w: std::array::from_fn(|i| ms(word(23 + 2 * i))),
                p: std::array::from_fn(|i| ms(word(35 + 2 * i))),
                interval: ms(word(60)),
                telegram: TesterPresent::new(&w[49..], w[47]),
            },
            2 if is(6, 0x81) => {
                let wake = w[5] as u8 & 0x7F;
                // odd parity
                EdicCommand::WakeAddress(if wake.count_ones().is_multiple_of(2) {
                    wake | 0x80
                } else {
                    wake
                })
            }
            4 if is(74, 0xA5) => EdicCommand::Tp20 {
                wake: w[5] as u8,
                tester: w[70] as u8,
                ecu: w[71] as u8,
            },
            0x91 if is(86, 0xAA) && send.len() >= 15 && send[1] == 0xAA => EdicCommand::IsoTp {
                tester: u16::from_le_bytes([send[14], *send.get(15).ok_or(Failure::Malformed)?]),
                ecu: u16::from_le_bytes([send[10], send[11]]),
                answer: ms(long(48)),
                pending: ms(long(56)),
                interval: ms(word(72)),
                telegram: TesterPresent::new(&w[77..], w[76]),
            },
            0 | 0x10 | 0x82 | 0x84 => EdicCommand::Transmit,
            _ => EdicCommand::Other,
        })
    }

    /// Times that belong to a command
    pub fn timing(&self) -> Option<Timing> {
        match *self {
            EdicCommand::KLine {
                p: [p1, p2, p3, p4],
                ..
            } => Some(Timing {
                answer: p2,
                end: p1,
                interbyte: p4,
                regeneration: p3,
                pending: Retry::times(50, 5000),
                busy: Retry::times(240, 500),
                incomplete: Retry::times(240, 500),
            }),
            EdicCommand::Tp20 { .. } => Some(Timing {
                answer: Duration::from_millis(600),
                end: Duration::from_millis(200),
                pending: Retry::times(50, 2000),
                busy: Retry::times(240, 1),
                incomplete: Retry::times(240, 1),
                ..Default::default()
            }),
            _ => None,
        }
    }
}

/// `CommParameter` of ENET: time of an answer and what happens if it is delayed
pub(crate) fn bmw_fast_times(w: &[u32]) -> Option<(Duration, Retry)> {
    match w.first() {
        Some(0x010F) if w.len() >= 7 => Some((ms(w[2]), Retry::new(w[6], w[5]))),
        Some(0x0110) if w.len() >= 30 => Some((ms(w[7]), Retry::new(w[9], w[10]))),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const OBD: Adapter = Adapter {
        edic: false,
        echo: true,
    };
    const ADS: Adapter = Adapter {
        edic: false,
        echo: false,
    };
    const EDIC: Adapter = Adapter {
        edic: true,
        echo: false,
    };

    fn millis(n: u64) -> Duration {
        Duration::from_millis(n)
    }

    fn parse(w: &[u32], a: Adapter) -> Result<Parameters, Rejected> {
        Parameters::parse(w, a, Timing::default())
    }

    fn problem(w: &[u32], a: Adapter) -> Problem {
        parse(w, a).unwrap_err().problem
    }

    #[test]
    fn reads_bmw_fast() {
        let p = parse(&[0x10F, 115200, 300, 30, 20, 2, 200], OBD).unwrap();
        assert_eq!(p.protocol, Some(Protocol::BmwFast));
        assert_eq!(p.timing.answer, millis(300));
        assert_eq!(p.timing.regeneration, millis(30));
        assert_eq!(p.timing.end, millis(20));
        assert_eq!(p.timing.pending, Retry::times(2, 200));
        assert_eq!((p.line.baud, p.line.dtr, p.send_dtr), (115200, true, false));
        assert_eq!(p.checksum, Checksum::default());
        assert!(!p.connected);
        let w = [0x10F, 115200, u32::MAX, 30, 20, u32::MAX, 200, 2];
        let p = parse(&w, ADS).unwrap();
        assert_eq!(p.timing.answer, Duration::ZERO);
        assert_eq!(p.timing.pending.count, 0);
        assert_eq!((p.line.dtr, p.send_dtr), (false, true));
        let none = Checksum {
            append: false,
            verify: false,
        };
        assert_eq!(p.checksum, none);
    }

    #[test]
    fn reads_the_protocols_with_a_wake_address() {
        let w = [2, 1200, 0x44, 0, 0, 0, 0, 20];
        assert_eq!(problem(&w, OBD), Problem::NoAds);
        let mut p = parse(&w, ADS).unwrap();
        assert_eq!(p.protocol, Some(Protocol::Kwp1281 { wake: 0x44 }));
        assert_eq!((p.line.baud, p.answer_len), (9600, 1));
        assert!(p.default_time());
        assert_eq!(p.timing.answer, DEFAULT_ANSWER_TIME);
        assert!(!p.default_time());
    }

    #[test]
    fn keeps_what_comes_before_a_mistake() {
        let r = parse(&[1, 9600, 0, 0, 0, 250, 10], ADS).unwrap_err();
        assert_eq!(r.problem, Problem::Truncated);
        assert_eq!(r.parameters.protocol, Some(Protocol::Ds2));
        assert_eq!(r.parameters.timing.answer, millis(250));
        assert!(!r.parameters.connected);
        let mut w = [0; 33];
        (w[0], w[9], w[10], w[21]) = (0x10C, 1, 0x3E, 12);
        let r = parse(&w, OBD).unwrap_err();
        assert_eq!(r.problem, Problem::TelegramTooLong);
        let Some(Protocol::Kwp2000Bmw { start, keep_alive }) = r.parameters.protocol else {
            panic!()
        };
        assert_eq!((start, keep_alive.telegram), (vec![], vec![0x3E]));
    }

    #[test]
    fn rejects_what_is_not_there() {
        assert_eq!(problem(&[], OBD), Problem::TooShort);
        assert_eq!(problem(&[0, 0, 0, 0, 0xA5], OBD), Problem::NoEdic);
        assert_eq!(problem(&[0, 0], EDIC), Problem::EdicTooShort(2));
        assert_eq!(problem(&[0x10B], OBD), Problem::StandardKwp2000);
        assert_eq!(problem(&[7], OBD), Problem::UnknownConcept(7));
        assert_eq!(problem(&[0x110; 29], OBD), Problem::TooShort);
    }

    #[test]
    fn an_edic_keeps_its_times() {
        let old = Timing {
            answer: millis(77),
            ..Default::default()
        };
        let p = Parameters::parse(&[0, 0, 0, 0, 0xAA], EDIC, old).unwrap();
        assert_eq!(p.timing, old);
        assert_eq!(p.transport(), Some(Transport::IsoTp));
    }

    #[test]
    fn reads_edic_commands() {
        let mut w = [0; 100];
        (w[4], w[5], w[60], w[61]) = (0x81, 0x44, 0x10, 0x01);
        (w[37], w[47], w[49], w[50], w[88]) = (25, 2, 0x3E, 0x01, 0xF1);
        let c = EdicCommand::parse(1, &w, &[]).unwrap();
        assert_eq!(c.timing().unwrap().answer, millis(25));
        let EdicCommand::KLine {
            tester: 0xF1,
            ecu: 0x44,
            interval,
            telegram,
            ..
        } = c
        else {
            panic!("{c:?}")
        };
        assert_eq!(interval, millis(0x110));
        let mut used = vec![1; 60];
        assert_eq!(telegram.store(&mut used), Ok(()));
        assert_eq!(used, [0x3E, 0x01]);
        assert_eq!(
            EdicCommand::parse(2, &w, &[]),
            Ok(EdicCommand::WakeAddress(0xC4))
        );
        assert_eq!(EdicCommand::parse(4, &w, &[]), Ok(EdicCommand::Other));
        assert_eq!(EdicCommand::parse(0x82, &w, &[]), Ok(EdicCommand::Transmit));
        w[47] = 60;
        let c = EdicCommand::parse(1, &w, &[]).unwrap();
        let EdicCommand::KLine { telegram, .. } = c else {
            panic!("{c:?}")
        };
        // the parameters end after 51 bytes
        assert_eq!(telegram.store(&mut used), Err(Failure::Malformed));
        assert_eq!((used.len(), &used[..3]), (60, &[0x3E, 0x01, 0][..]));
        w[4] = 0xAA;
        let send = [0xAA; 15];
        assert_eq!(EdicCommand::parse(0x91, &w, &send), Err(Failure::Malformed));
    }
}
