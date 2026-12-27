//! Value parsing helpers and `FormatResult`.

use crate::dotnet::*;
use crate::error::{Error, Result};
use std::fmt;

/// `EdiabasNet.ResultType`
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResultType {
    B,
    W,
    D,
    C,
    I,
    L,
    R,
    S,
    Y,
    Q,
    LL,
}

impl fmt::Display for ResultType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Type{self:?}")
    }
}

/// Payload of a result.
#[derive(Clone, Debug, PartialEq)]
pub enum Value {
    Int(i64),
    Float(f64),
    Str(String),
    Bin(Vec<u8>),
}

/// `EdiabasNet.ResultData`
#[derive(Clone, Debug, PartialEq)]
pub struct ResultData {
    pub res_type: ResultType,
    pub name: String,
    pub data: Value,
}

impl ResultData {
    pub fn new(res_type: ResultType, name: impl Into<String>, data: Value) -> Self {
        ResultData {
            res_type,
            name: name.into(),
            data,
        }
    }
    pub fn str(name: &str, value: impl Into<String>) -> Self {
        Self::new(ResultType::S, name, Value::Str(value.into()))
    }
    pub fn int(res_type: ResultType, name: &str, value: i64) -> Self {
        Self::new(res_type, name, Value::Int(value))
    }
}

/// `StringToValue`: value and validity
pub fn string_to_value(number: &str) -> (i64, bool) {
    let local = number.trim_end_matches(is_white);
    if local.is_empty() {
        return (0, false);
    }
    let low = lower(local);
    let parsed = if let Some(rest) = low.strip_prefix("0x") {
        match rest.chars().next() {
            Some(c) if is_digit(c) || ('a'..='f').contains(&c) => to_i64(rest, 16),
            _ => None,
        }
    } else if let Some(rest) = low.strip_prefix("0y") {
        to_i64(rest, 2)
    } else if low == "-" || low == "--" || low.chars().next().is_some_and(char::is_alphabetic) {
        None
    } else {
        let conv = local.trim_start_matches(is_white);
        to_i64(conv.split(['.', ',']).next().unwrap_or(""), 10)
    };
    parsed.map_or((0, false), |v| (v, true))
}

fn is_digit(c: char) -> bool {
    c.is_ascii_digit()
}

/// `StringToFloat`: value and validity
pub fn string_to_float(number: &str) -> (f64, bool) {
    if !number.is_ascii() {
        return (0.0, false);
    }
    parse_f64(&number.replace(',', ".")).map_or((0.0, false), |v| (v, true))
}

/// `HexToByteArray`: an odd trailing digit is dropped, any error yields an empty array
pub fn hex_to_bytes(s: &str) -> Vec<u8> {
    let c: Vec<char> = s.chars().collect();
    c.as_chunks::<2>()
        .0
        .iter()
        .map(|p| to_byte_hex(&p.iter().collect::<String>()))
        .collect::<Option<_>>()
        .unwrap_or_default()
}

/// `RoundToSignificantDigits`
pub fn round_significant(value: f64, digits: u32) -> Result<f64> {
    if value == 0.0 {
        return Ok(0.0);
    }
    let scale = 10f64.powf(value.abs().log10().floor() + 1.0);
    let r = math_round(value / scale, digits as i32).ok_or_else(|| {
        Error::arg(
            "digits",
            "Rounding digits must be between 0 and 15, inclusive.",
        )
    })?;
    Ok(scale * r)
}

/// `ValueToBcd`
pub fn value_to_bcd(v: u8) -> String {
    [v >> 4, v & 15]
        .iter()
        .map(|&n| if n > 9 { '*' } else { (b'0' + n) as char })
        .collect()
}

struct Spec {
    left: bool,
    zero: bool,
    len1: i32,
    len2: i32,
    conv: char,
    exponent: Option<char>,
}

fn parse_spec(format: &str) -> Option<Spec> {
    let mut s: Vec<char> = format.chars().filter(|&c| !is_white(c)).collect();
    let mut spec = Spec {
        left: false,
        zero: false,
        len1: -1,
        len2: -1,
        conv: 'T',
        exponent: None,
    };
    if s.is_empty() {
        return Some(spec);
    }
    if s[0] == '-' {
        spec.left = true;
        s.remove(0);
    }
    spec.conv = s.pop()?;
    if spec.conv == 'R' && matches!(s.last(), Some('E' | 'e')) {
        spec.exponent = s.pop();
    }
    if s.is_empty() {
        return Some(spec);
    }
    let text: String = s.into_iter().collect();
    let words: Vec<&str> = text.split('.').collect();
    if words.len() > 2 {
        return None;
    }
    if !words[0].is_empty() {
        spec.len1 = to_i32_dec(words[0])?;
        spec.zero = words[0].starts_with('0');
    }
    if words.len() > 1 && !words[1].is_empty() {
        spec.len2 = to_i32_dec(words[1])?;
    }
    Some(spec)
}

/// Longest string/precision .NET accepts before it throws (alignment limit of composite formatting).
const ALIGN_LIMIT: i32 = 1_000_000;
const PRECISION_LIMIT: i32 = 999_999_999;

/// `EdiabasNet.FormatResult`; `None` where the original returns `null`
pub fn format_result(result: &ResultData, format: &str, cast: FloatCast) -> Option<String> {
    let mut f = parse_spec(format)?;
    let (int, float, text): (i64, Option<f64>, Option<&str>) = match &result.data {
        Value::Int(v) => (*v, None, None),
        Value::Float(v) => (0, Some(*v), None),
        Value::Str(s) => (0, None, Some(s)),
        Value::Bin(_) => return None,
    };
    let mut float = float;
    let mut valid = true;
    if let Some(s) = text {
        if f.conv != 'T' {
            float = Some(string_to_float(s).0);
            valid = string_to_value(s).1;
        }
    }
    if !valid && f.conv != 'R' {
        return None;
    }
    let narrow = |i: fn(i64) -> i64, d: &dyn Fn(f64) -> i64| match float {
        Some(v) => d(v),
        None => i(int),
    };
    let mut hex = false;
    let conv = match f.conv {
        'C' => narrow(|v| v as i8 as i64, &|v| cast.to_i32(v) as i8 as i64),
        'B' => narrow(|v| v as u8 as i64, &|v| cast.to_i32(v) as u8 as i64),
        'I' => narrow(|v| v as i16 as i64, &|v| cast.to_i32(v) as i16 as i64),
        'W' => narrow(|v| v as u16 as i64, &|v| cast.to_i32(v) as u16 as i64),
        'L' => narrow(|v| v as i32 as i64, &|v| cast.to_i32(v) as i64),
        'D' => narrow(|v| v as u32 as i64, &|v| cast.to_u32(v) as i64),
        'X' => {
            hex = true;
            narrow(|v| v as u32 as i64, &|v| cast.to_u32(v) as i64)
        }
        'R' => {
            float = Some(float.unwrap_or(int as f64));
            0
        }
        'T' => {
            if let Some(s) = text {
                let mut u: Vec<u16> = s.encode_utf16().collect();
                if f.len2 >= 0 {
                    u.truncate(f.len2 as usize);
                }
                return Some(pad(
                    String::from_utf16_lossy(&u),
                    f.len1.max(0) as usize,
                    f.left,
                ));
            }
            if float.is_some() {
                f.exponent = Some('E');
            }
            int
        }
        _ => return None,
    };
    if let (Some(v), 'R' | 'T') = (float, f.conv) {
        let decimals = if f.len2 > 0 {
            f.len2 as usize
        } else if f.len2 == 0 || f.len1 >= 0 {
            0
        } else {
            6
        };
        return Some(pad(
            format_custom(v, decimals, f.exponent),
            f.len1.max(0) as usize,
            f.left,
        ));
    }
    if f.len1 >= ALIGN_LIMIT {
        return None;
    }
    let body = if hex {
        if f.len1 >= 0 && f.zero {
            if f.len1 > PRECISION_LIMIT {
                return None;
            }
            format!("{:0w$X}", conv, w = f.len1 as usize)
        } else {
            format!("{conv:X}")
        }
    } else if f.len2 > 0 {
        let digits = format!("{:0w$}", conv.unsigned_abs(), w = f.len2 as usize);
        if conv < 0 {
            format!("-{digits}")
        } else {
            digits
        }
    } else {
        conv.to_string()
    };
    Some(pad(body, f.len1.max(0) as usize, f.left))
}
