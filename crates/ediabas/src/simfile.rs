//! `EdSimFile.cs`: recorded ECU answers (`.sim` files).

use crate::dotnet::{ends_with_ignore_case, is_white, upper};
use crate::ini::IniFile;

pub const DEFAULT_VOLTAGE: i32 = 12000;

/// A request is too short for the calculations of the answer that belongs to it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Malformed;

impl std::fmt::Display for Malformed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Malformed telegram")
    }
}

impl std::error::Error for Malformed {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Op {
    And,
    Or,
    Xor,
    Plus,
    Minus,
    Multiply,
    Divide,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Source {
    Request,
    EcuAddr,
    Checksum,
}

#[derive(Clone, Debug)]
struct Item {
    value: u8,
    mask: Option<u8>,
    op: Option<Op>,
    source: Option<Source>,
    op_value: Option<u8>,
    op_index: Option<u32>,
}

impl Item {
    /// `DataItem.Equals`, which ignores the kind of the operator data
    fn same(&self, o: &Item) -> bool {
        self.value == o.value
            && self.mask == o.mask
            && self.op == o.op
            && self.op_value == o.op_value
            && self.op_index == o.op_index
    }
}

#[derive(Clone, Debug)]
struct Items {
    list: Vec<Item>,
    var_length: bool,
}

#[derive(Debug)]
struct Response {
    request: Items,
    answers: Vec<Items>,
    addr: i32,
    next: usize,
}

impl Response {
    fn advance(&mut self) -> &Items {
        let i = self.next;
        self.next = if i + 1 >= self.answers.len() {
            0
        } else {
            i + 1
        };
        &self.answers[i]
    }
}

/// Addresses used to select answers.
#[derive(Clone, Copy, Debug, Default)]
pub struct SimAddr {
    pub ecu: Option<i32>,
    pub wake: Option<i32>,
}

impl SimAddr {
    pub fn is_some(self) -> bool {
        self.ecu.is_some() || self.wake.is_some()
    }
    fn key(self) -> i32 {
        self.wake.or(self.ecu).unwrap_or(-1)
    }
}

#[derive(Debug)]
pub struct SimFile {
    pub valid: bool,
    pub ubat_volt: i32,
    pub ubat_current: i32,
    pub ubat_history: i32,
    pub ignition_volt: i32,
    pub ignition_current: i32,
    pub ignition_history: i32,
    responses: Vec<Response>,
    key_bytes: Vec<Response>,
}

/// `uint.TryParse(s, NumberStyles.HexNumber)`
fn hex_u32(s: &str) -> Option<u32> {
    let t = s.trim_matches(|c: char| matches!(c, ' ' | '\t'..='\r'));
    if t.is_empty() || !t.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let t = t.trim_start_matches('0');
    if t.is_empty() {
        Some(0)
    } else {
        u32::from_str_radix(t, 16).ok()
    }
}

fn hex_u8(s: &str) -> Option<u8> {
    hex_u32(s).and_then(|v| v.try_into().ok())
}

/// `ParseHexString`
fn parse_items(text: &str, request: bool) -> Option<Items> {
    let mut out = Items {
        list: Vec::new(),
        var_length: false,
    };
    if text.is_empty() {
        return None;
    }
    let text = text.trim_matches(is_white);
    if text.is_empty() || text == "_" {
        return Some(out);
    }
    let parts: Vec<&str> = text.split(',').filter(|p| !p.is_empty()).collect();
    if parts.is_empty() {
        return None;
    }
    for part in parts {
        let p: Vec<char> = upper(part).trim_matches(is_white).chars().collect();
        if p.len() < 2 {
            return None;
        }
        let mut mask = 0xFFu8;
        let mut digits = [p[0], p[1]];
        if request {
            if digits == ['.', '.'] {
                out.var_length = true;
                break;
            }
            if digits[0] == 'X' {
                mask &= 0x0F;
                digits[0] = '0';
            }
            if digits[1] == 'X' {
                mask &= 0xF0;
                digits[1] = '0';
            }
        }
        let mut item = Item {
            value: hex_u8(&digits.iter().collect::<String>())?,
            mask: (mask != 0xFF).then_some(mask),
            op: None,
            source: None,
            op_value: None,
            op_index: None,
        };
        if p.len() >= 4 {
            item.op = Some(match p[2] {
                '|' => Op::Or,
                '&' => Op::And,
                '^' => Op::Xor,
                '+' => Op::Plus,
                '-' => Op::Minus,
                '*' => Op::Multiply,
                '/' => Op::Divide,
                _ => return None,
            });
            let arg: String = p[3..].iter().collect();
            let indexed = |text: &str, source| Some((Some(source), Some(hex_u32(text)?)));
            (item.source, item.op_index) =
                if let Some(r) = arg.strip_prefix('[').filter(|r| r.ends_with(']')) {
                    indexed(&r[..r.len() - 1], Source::Request)?
                } else if let Some(r) = arg.strip_prefix('#') {
                    indexed(r, Source::EcuAddr)?
                } else if let Some(r) = arg.strip_prefix('$') {
                    indexed(r, Source::Checksum)?
                } else {
                    item.op_value = Some(hex_u8(&arg)?);
                    (None, None)
                };
        }
        out.list.push(item);
    }
    if out.var_length && out.list.is_empty() {
        return None;
    }
    Some(out)
}

fn apply(op: Op, a: u8, b: u8) -> Option<u8> {
    Some(match op {
        Op::And => a & b,
        Op::Or => a | b,
        Op::Xor => a ^ b,
        Op::Plus => a.wrapping_add(b),
        Op::Minus => a.wrapping_sub(b),
        Op::Multiply => a.wrapping_mul(b),
        Op::Divide => return a.checked_div(b),
    })
}

/// `ConvertData`: `None` if an operator cannot be evaluated
fn convert(
    items: &Items,
    input: Option<&[u8]>,
    request: Option<&[u8]>,
    addr: SimAddr,
) -> Result<Option<Vec<u8>>, Malformed> {
    let mut out: Vec<u8> = Vec::new();
    for (i, item) in items.list.iter().enumerate() {
        let mut v = input.and_then(|d| d.get(i).copied()).unwrap_or(item.value);
        if let Some(m) = item.mask {
            v &= m;
        }
        if let Some(op) = item.op {
            let operand = match (item.op_index, item.source) {
                (Some(idx), Some(Source::Request)) => match request {
                    Some(r) if r.len() as u64 >= idx as u64 => {
                        // upstream checks `Count < index`, so index == Count throws
                        Some(*r.get(idx as usize).ok_or(Malformed)?)
                    }
                    _ => return Ok(None),
                },
                (Some(idx), Some(Source::EcuAddr)) => match (addr.ecu, idx) {
                    (Some(a), 0) => Some(a as u8),
                    (Some(a), 1) => Some((a >> 8) as u8),
                    _ => return Ok(None),
                },
                (Some(idx), Some(Source::Checksum)) => {
                    let n = if idx > 0 {
                        (idx as usize).min(out.len())
                    } else {
                        out.len()
                    };
                    if !matches!(op, Op::Xor | Op::Plus) {
                        return Ok(None);
                    }
                    v = out[..n].iter().fold(v, |s, &b| {
                        if op == Op::Xor {
                            s ^ b
                        } else {
                            s.wrapping_add(b)
                        }
                    });
                    None
                }
                _ => match item.op_value {
                    Some(b) => Some(b),
                    None => return Ok(None),
                },
            };
            if let Some(b) = operand {
                match apply(op, v, b) {
                    Some(r) => v = r,
                    None => return Ok(None),
                }
            }
        }
        out.push(v);
    }
    Ok(Some(out))
}

/// `ParseSectionEcuAddr`
fn section_addr(prefix: &str) -> i32 {
    match prefix.strip_suffix('.') {
        Some(n) if !n.is_empty() => hex_u32(n).map_or(-1, |v| v as i32),
        _ => -1,
    }
}

/// Sections ending in `suffix` with their prefix.
fn sections<'a>(ini: &'a IniFile, suffix: &'a str) -> impl Iterator<Item = (&'a str, &'a str)> {
    ini.sections()
        .filter(move |s| ends_with_ignore_case(s, suffix))
        .map(move |s| {
            (
                s,
                &s[..s.len()
                    - s.chars()
                        .rev()
                        .take(suffix.len())
                        .map(char::len_utf8)
                        .sum::<usize>()],
            )
        })
}

impl SimFile {
    /// Fails only if the file exists but cannot be read; bad content clears `valid`.
    pub fn load(path: &str) -> std::io::Result<Self> {
        let ini = IniFile::load(path)?;
        const POWER: &str = "POWERSUPPLY";
        const IGN: &str = "IGNITION";
        let mut f = SimFile {
            valid: false,
            ubat_volt: ini.get_int(POWER, "UBatt", DEFAULT_VOLTAGE),
            ubat_current: ini.get_int(POWER, "UBATTCURRENT", -1),
            ubat_history: ini.get_int(POWER, "UBATTHISTORY", -1),
            ignition_volt: ini.get_int(IGN, "Ignition", DEFAULT_VOLTAGE),
            ignition_current: ini.get_int(IGN, "IGNITIONCURRENT", -1),
            ignition_history: ini.get_int(IGN, "IGNITIONHISTORY", -1),
            responses: Vec::new(),
            key_bytes: Vec::new(),
        };
        f.valid = f.parse(&ini).is_some();
        Ok(f)
    }

    fn parse(&mut self, ini: &IniFile) -> Option<()> {
        for (section, prefix) in sections(ini, "REQUEST") {
            let addr = section_addr(prefix);
            for key in ini.keys(section) {
                let request = parse_items(ini.get(section, key)?, true)?;
                let answer = parse_items(ini.get(&format!("{prefix}RESPONSE"), key)?, false)?;
                let known = self.responses.iter_mut().find(|r| {
                    r.addr == addr
                        && r.request.list.len() == request.list.len()
                        && r.request
                            .list
                            .iter()
                            .zip(&request.list)
                            .all(|(a, b)| a.same(b))
                });
                match known {
                    Some(r) => r.answers.push(answer),
                    None => self.responses.push(Response {
                        request,
                        answers: vec![answer],
                        addr,
                        next: 0,
                    }),
                }
            }
        }
        for (section, prefix) in sections(ini, "KEYBYTES") {
            let addr = section_addr(prefix);
            for key in ini.keys(section) {
                let text = ini.get(section, key).unwrap_or("");
                if text.is_empty() {
                    continue;
                }
                let bytes = parse_items(text, true)?;
                match self.key_bytes.iter_mut().find(|r| r.addr == addr) {
                    Some(r) => r.answers.push(bytes),
                    None => {
                        let request = Items {
                            list: Vec::new(),
                            var_length: false,
                        };
                        self.key_bytes.push(Response {
                            request,
                            answers: vec![bytes],
                            addr,
                            next: 0,
                        });
                    }
                }
            }
        }
        Some(())
    }

    /// `GetResponse`: exact requests are preferred over patterns
    pub fn response(
        &mut self,
        request: &[u8],
        addr: SimAddr,
    ) -> Result<Option<Vec<u8>>, Malformed> {
        for exact in [true, false] {
            for r in &mut self.responses {
                let n = r.request.list.len();
                let var = n > 0 && r.request.var_length;
                if r.addr != addr.key() || request.len() < n || (request.len() != n && !var) {
                    continue;
                }
                if exact
                    && (var
                        || r.request
                            .list
                            .iter()
                            .any(|i| i.mask.is_some() || i.op.is_some()))
                {
                    continue;
                }
                let Some(want) = convert(&r.request, None, Some(request), addr)? else {
                    continue;
                };
                let Some(have) = convert(&r.request, Some(request), Some(request), addr)? else {
                    continue;
                };
                if want == have {
                    return convert(r.advance(), None, Some(request), addr);
                }
            }
        }
        Ok(None)
    }

    /// `GetKeyBytes`
    pub fn keybytes(&mut self, addr: SimAddr) -> Result<Option<Vec<u8>>, Malformed> {
        match self.key_bytes.iter_mut().find(|r| r.addr == addr.key()) {
            Some(r) => convert(r.advance(), None, None, addr),
            None => Ok(None),
        }
    }
}
