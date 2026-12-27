//! The subset of .NET base class library behaviour that EdiabasLib results depend on.
//!
//! Reference is .NET 10 on x86-64 Linux.  Where the .NET Framework differs, see [`FloatCast`].

use crate::tables::{CP1252_DECODE, CP1252_ENCODE, TO_LOWER, TO_UPPER};

fn lookup<T: Copy>(table: &[(u16, T)], c: char) -> Option<T> {
    let key = u16::try_from(c as u32).ok()?;
    table
        .binary_search_by_key(&key, |e| e.0)
        .ok()
        .map(|i| table[i].1)
}

/// `Encoding.GetEncoding(1252).GetString`.
pub fn cp1252_decode(data: &[u8]) -> String {
    data.iter()
        .map(|&b| char::from_u32(CP1252_DECODE[b as usize] as u32).unwrap_or('\u{FFFD}'))
        .collect()
}

/// `Encoding.GetEncoding(1252).GetBytes` including the best fit fallback.
pub fn cp1252_encode(s: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len());
    for c in s.chars() {
        if c.is_ascii() {
            out.push(c as u8);
        } else {
            out.push(lookup(&CP1252_ENCODE, c).unwrap_or(b'?'));
            if c.len_utf16() == 2 {
                out.push(b'?'); // one replacement per surrogate
            }
        }
    }
    out
}

fn map_case(table: &[(u16, u16)], c: char) -> char {
    lookup(table, c)
        .and_then(|u| char::from_u32(u as u32))
        .unwrap_or(c)
}

/// `char.ToUpper(c, InvariantCulture)`.
pub fn char_upper(c: char) -> char {
    if c.is_ascii() {
        c.to_ascii_uppercase()
    } else {
        map_case(&TO_UPPER, c)
    }
}

/// `s.ToUpper(InvariantCulture)`.
pub fn upper(s: &str) -> String {
    s.chars().map(char_upper).collect()
}

/// `s.ToLower(InvariantCulture)`.
pub fn lower(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_ascii() {
                c.to_ascii_lowercase()
            } else {
                map_case(&TO_LOWER, c)
            }
        })
        .collect()
}

/// `string.Compare(a, b, StringComparison.OrdinalIgnoreCase) == 0`.
pub fn eq_ignore_case(a: &str, b: &str) -> bool {
    a.chars().map(char_upper).eq(b.chars().map(char_upper))
}

/// `s.StartsWith(prefix, OrdinalIgnoreCase)`.
pub fn starts_with_ignore_case(s: &str, prefix: &str) -> bool {
    let mut it = s.chars().map(char_upper);
    prefix.chars().map(char_upper).all(|p| it.next() == Some(p))
}

/// `s.EndsWith(suffix, OrdinalIgnoreCase)`.
pub fn ends_with_ignore_case(s: &str, suffix: &str) -> bool {
    let mut it = s.chars().rev().map(char_upper);
    suffix
        .chars()
        .rev()
        .map(char_upper)
        .all(|p| it.next() == Some(p))
}

/// Length in UTF-16 units.
pub fn len16(s: &str) -> usize {
    s.chars().map(char::len_utf16).sum()
}

// ---------------------------------------------------------------------------------------------
// integers

/// `Convert.ToInt64(s, radix)`; `None` stands for any exception.
pub fn to_i64(s: &str, radix: u32) -> Option<i64> {
    parse_number(s, radix, u64::MAX, i64::MAX as u64).map(|v| v as i64)
}

/// `Convert.ToInt32(s, 10)`.
pub fn to_i32_dec(s: &str) -> Option<i32> {
    parse_number(s, 10, u32::MAX as u64, i32::MAX as u64).map(|v| v as i32)
}

/// `Convert.ToByte(s, 16)`.
pub fn to_byte_hex(s: &str) -> Option<u8> {
    parse_number(s, 16, u32::MAX as u64, i32::MAX as u64).and_then(|v| u8::try_from(v).ok())
}

/// `System.ParseNumbers`: decimal numbers are signed, everything else fills all bits.
fn parse_number(s: &str, radix: u32, max_unsigned: u64, max_signed: u64) -> Option<u64> {
    let b = s.as_bytes();
    let mut i = 0;
    let mut negative = false;
    match b.first()? {
        b'-' if radix != 10 => return None,
        b'-' => {
            negative = true;
            i = 1;
        }
        b'+' => i = 1,
        _ => {}
    }
    if radix == 16 && i + 1 < b.len() && b[i] == b'0' && (b[i + 1] | 0x20) == b'x' {
        i += 2;
    }
    if i == b.len() {
        return None;
    }
    let limit = if radix == 10 {
        max_signed + negative as u64
    } else {
        max_unsigned
    };
    let mut value: u64 = 0;
    for &c in &b[i..] {
        let digit = (c as char).to_digit(radix)? as u64;
        value = value.checked_mul(radix as u64)?.checked_add(digit)?;
        if value > limit {
            return None;
        }
    }
    Some(if negative {
        value.wrapping_neg()
    } else {
        value
    })
}

/// `int.Parse(s, NumberStyles.Any, InvariantCulture)`; `None` for any exception.
pub fn parse_int_any(s: &str) -> Option<i32> {
    let v = parse_decimal(s, true)?;
    // value must be integral and in range
    let (neg, digits, exp10) = v;
    let trimmed: &[u8] = {
        let mut end = digits.len();
        while end > 0 && digits[end - 1] == 0 {
            end -= 1;
        }
        &digits[..end]
    };
    let point = digits.len() as i64 + exp10; // number of integral digits
    if trimmed.is_empty() {
        return Some(0);
    }
    if point < trimmed.len() as i64 || point > 40 {
        return None;
    }
    let mut value: i128 = 0;
    for i in 0..point {
        value = value * 10 + *trimmed.get(i as usize).unwrap_or(&0) as i128;
    }
    i32::try_from(if neg { -value } else { value }).ok()
}

/// Lexer shared by `double.Parse` (`Float | AllowThousands`) and `int.Parse(NumberStyles.Any)`.
/// Returns sign, digits and the decimal exponent of the last digit.
fn parse_decimal(s: &str, any: bool) -> Option<(bool, Vec<u8>, i64)> {
    let b = s.as_bytes();
    let ws = |c: u8| c == 0x20 || (0x09..=0x0D).contains(&c);
    let mut i = 0;
    let mut neg = false;
    let mut sign = false;
    let mut paren = false;
    while i < b.len() {
        match b[i] {
            c if ws(c) && !sign => {}
            b'-' if !sign => {
                neg = true;
                sign = true;
            }
            b'+' if !sign => sign = true,
            b'(' if any && !sign => {
                neg = true;
                sign = true;
                paren = true;
            }
            _ => break,
        }
        i += 1;
    }
    let mut digits: Vec<u8> = Vec::new();
    let mut exp: i64 = 0;
    let mut seen = false;
    let mut point = false;
    while i < b.len() {
        match b[i] {
            c @ b'0'..=b'9' => {
                seen = true;
                if !(digits.is_empty() && c == b'0') {
                    digits.push(c - b'0');
                }
                if point {
                    exp -= 1;
                }
            }
            b'.' if !point => point = true,
            b',' if !point && seen => {}
            _ => break,
        }
        i += 1;
    }
    if !seen {
        return None;
    }
    if i < b.len() && (b[i] | 0x20) == b'e' {
        let mut j = i + 1;
        let mut eneg = false;
        if j < b.len() && (b[j] == b'-' || b[j] == b'+') {
            eneg = b[j] == b'-';
            j += 1;
        }
        if j < b.len() && b[j].is_ascii_digit() {
            let mut e: i64 = 0;
            while j < b.len() && b[j].is_ascii_digit() {
                e = (e * 10 + (b[j] - b'0') as i64).min(1_000_000_000);
                j += 1;
            }
            exp += if eneg { -e } else { e };
            i = j;
        }
    }
    while i < b.len() {
        match b[i] {
            c if ws(c) => {}
            b'-' | b'+' if any && !sign => {
                neg = b[i] == b'-';
                sign = true;
            }
            b')' if paren => paren = false,
            _ => break,
        }
        i += 1;
    }
    if paren || b[i..].iter().any(|&c| c != 0) {
        return None;
    }
    Some((neg, digits, exp))
}

/// `double.Parse(s, InvariantCulture)`; `None` for any exception.
pub fn parse_f64(s: &str) -> Option<f64> {
    if let Some((neg, digits, exp)) = parse_decimal(s, false) {
        let mut text: String = digits.iter().map(|d| (b'0' + d) as char).collect();
        if text.is_empty() {
            text.push('0');
        }
        let v: f64 = format!("{text}e{exp}").parse().ok()?;
        return Some(if neg { -v } else { v });
    }
    let t = s.trim_matches(char::is_whitespace);
    let (neg, body) = match t.as_bytes().first() {
        Some(b'-') => (true, &t[1..]),
        Some(b'+') => (false, &t[1..]),
        _ => (false, t),
    };
    if eq_ignore_case(body, "Infinity") {
        Some(if neg {
            f64::NEG_INFINITY
        } else {
            f64::INFINITY
        })
    } else if eq_ignore_case(body, "NaN") {
        Some(dotnet_nan())
    } else {
        None
    }
}

/// `double.NaN` has the sign bit set in .NET.
pub fn dotnet_nan() -> f64 {
    f64::from_bits(0xFFF8_0000_0000_0000)
}

// ---------------------------------------------------------------------------------------------
// floating point

/// How `(uint)double` and friends treat values outside the target range.
///
/// C# leaves this unspecified and the runtimes disagree: .NET 9 and later saturate, the 32/64 bit .NET
/// Framework truncates to 64 bits first.  `rtoi(-1.0)` is `0` with the first and `0xFFFFFFFF` with
/// the second, so the choice is observable for negative ECU values.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum FloatCast {
    /// .NET 9+ semantics (the runtime this port is tested against).
    #[default]
    Saturating,
    /// x86-64 .NET Framework semantics: convert to `i64`, then keep the low bits.
    Framework,
}

impl FloatCast {
    pub fn to_i64(self, v: f64) -> i64 {
        match self {
            FloatCast::Saturating => v as i64,
            FloatCast::Framework => {
                if (-9223372036854775808.0..9223372036854775808.0).contains(&v) {
                    v as i64
                } else {
                    i64::MIN
                }
            }
        }
    }
    pub fn to_i32(self, v: f64) -> i32 {
        match self {
            FloatCast::Saturating => v as i32,
            FloatCast::Framework => {
                if v > -2147483649.0 && v < 2147483648.0 {
                    v as i32
                } else {
                    i32::MIN
                }
            }
        }
    }
    pub fn to_u32(self, v: f64) -> u32 {
        match self {
            FloatCast::Saturating => v as u32,
            FloatCast::Framework => self.to_i64(v) as u32,
        }
    }
}

fn special(v: f64) -> Option<&'static str> {
    if v.is_nan() {
        Some("NaN")
    } else if v.is_infinite() {
        Some(if v > 0.0 { "Infinity" } else { "-Infinity" })
    } else {
        None
    }
}

/// Decimal digits and position of the decimal point (`0.d1d2.. * 10^scale`) from Rust's `e` notation.
fn split_exp(text: &str) -> (Vec<u8>, i32) {
    let (mant, exp) = text.split_once('e').unwrap_or((text, "0"));
    let mut digits: Vec<u8> = mant
        .bytes()
        .filter(u8::is_ascii_digit)
        .map(|c| c - b'0')
        .collect();
    while digits.last() == Some(&0) {
        digits.pop();
    }
    let scale = if digits.is_empty() {
        0
    } else {
        exp.parse::<i32>().unwrap_or(0) + 1
    };
    (digits, scale)
}

/// `value.ToString(InvariantCulture)`: shortest round trip digits, `G` layout.
pub fn format_f64(v: f64) -> String {
    if let Some(s) = special(v) {
        return s.to_string();
    }
    let mut out = String::new();
    if v.is_sign_negative() {
        out.push('-');
    }
    let (mut digits, scale) = split_exp(&format!("{:e}", v.abs()));
    // Rust rounds an exact tie in the last shortest digit up, .NET to even.  Below a power of two the
    // even digits can belong to the next smaller number, then there is no choice.
    if digits.len() >= 15 && digits.last().is_some_and(|d| d % 2 == 1) {
        let (exact, _) = split_exp(&format!("{:.60e}", v.abs()));
        let n = digits.len();
        if exact.len() == n + 1 && exact[n] == 5 && exact[..n] != digits[..] {
            let text: String = exact[..n].iter().map(|d| (b'0' + d) as char).collect();
            if format!("{text}e{}", scale - n as i32).parse() == Ok(v.abs()) {
                digits = exact[..n].to_vec();
            }
        }
    }
    if digits.is_empty() {
        out.push('0');
        return out;
    }
    let digit = |i: usize| (b'0' + digits.get(i).copied().unwrap_or(0)) as char;
    if !(-3..=17).contains(&scale) {
        out.push(digit(0));
        if digits.len() > 1 {
            out.push('.');
            out.extend((1..digits.len()).map(digit));
        }
        let e = scale - 1;
        out.push_str(&format!("E{}{:02}", if e < 0 { '-' } else { '+' }, e.abs()));
    } else if scale <= 0 {
        out.push_str("0.");
        out.extend(std::iter::repeat_n('0', -scale as usize));
        out.extend((0..digits.len()).map(digit));
    } else {
        out.extend((0..scale as usize).map(digit));
        if digits.len() > scale as usize {
            out.push('.');
            out.extend((scale as usize..digits.len()).map(digit));
        }
    }
    out
}

/// Custom format `0`, `0.00..` and optionally `E+000` (15 significant digits, then half-up).
pub fn format_custom(v: f64, decimals: usize, exponent: Option<char>) -> String {
    if let Some(s) = special(v) {
        return s.to_string();
    }
    let (mut digits, mut scale) = split_exp(&format!("{:.14e}", v.abs()));
    // position (in digits) after which is rounded
    let keep = if exponent.is_some() {
        1 + decimals as i64
    } else {
        scale as i64 + decimals as i64
    };
    if keep < digits.len() as i64 {
        let up = keep >= 0 && digits[keep as usize] >= 5;
        digits.truncate(keep.max(0) as usize);
        if up {
            loop {
                match digits.pop() {
                    Some(9) => {}
                    Some(d) => {
                        digits.push(d + 1);
                        break;
                    }
                    None => {
                        digits.push(1);
                        scale += 1;
                        break;
                    }
                }
            }
        }
        while digits.last() == Some(&0) {
            digits.pop();
        }
    }
    if digits.is_empty() {
        scale = 0;
    }
    let digit = |i: i64| {
        if i >= 0 && (i as usize) < digits.len() {
            (b'0' + digits[i as usize]) as char
        } else {
            '0'
        }
    };
    let mut out = String::new();
    if v.is_sign_negative() {
        out.push('-');
    }
    let int_digits: i64 = if exponent.is_some() {
        1
    } else {
        scale.max(1) as i64
    };
    let first: i64 = if exponent.is_some() {
        0
    } else {
        scale as i64 - int_digits
    };
    out.extend((0..int_digits).map(|i| digit(first + i)));
    if decimals > 0 {
        out.push('.');
        out.extend((0..decimals as i64).map(|i| digit(first + int_digits + i)));
    }
    if let Some(e) = exponent {
        let x = if digits.is_empty() { 0 } else { scale - 1 };
        out.push(e);
        out.push_str(&format!("{}{:03}", if x < 0 { '-' } else { '+' }, x.abs()));
    }
    out
}

/// `Math.Round(value, digits)`; `None` if `digits` is out of range (exception).
pub fn math_round(value: f64, digits: i32) -> Option<f64> {
    const P: [f64; 16] = [
        1e0, 1e1, 1e2, 1e3, 1e4, 1e5, 1e6, 1e7, 1e8, 1e9, 1e10, 1e11, 1e12, 1e13, 1e14, 1e15,
    ];
    let p = *P.get(usize::try_from(digits).ok()?)?;
    Some(if value.abs() < 1e16 {
        (value * p).round_ties_even() / p
    } else {
        value
    })
}

/// `s.Trim()` / `TrimEnd()` character class.
pub fn is_white(c: char) -> bool {
    c.is_whitespace()
}

/// Left (`right == false`) or right padding to `width` characters.
pub fn pad(s: String, width: usize, left_align: bool) -> String {
    let n = len16(&s);
    if n >= width {
        return s;
    }
    let fill = " ".repeat(width - n);
    if left_align {
        s + &fill
    } else {
        fill + &s
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn doubles() {
        assert_eq!(format_f64(1e16), "10000000000000000");
        assert_eq!(format_f64(1e17), "1E+17");
        assert_eq!(format_f64(0.0001), "0.0001");
        assert_eq!(format_custom(1.5, 2, Some('E')), "1.50E+000");
        assert_eq!(format_custom(0.0000005, 6, None), "0.000001");
        assert_eq!(parse_f64(" 1.5e1 "), Some(15.0));
        assert_eq!(parse_f64("1e"), None);
    }

    #[test]
    fn integers() {
        assert_eq!(to_i64("-9223372036854775808", 10), Some(i64::MIN));
        assert_eq!(to_i64("9223372036854775808", 10), None);
        assert_eq!(to_i64("ffffffffffffffff", 16), Some(-1));
        assert_eq!(to_byte_hex("+5"), Some(5));
    }

    #[test]
    fn text() {
        assert_eq!(cp1252_encode("€A\u{100}"), [0x80, b'A', b'A']);
        assert!(eq_ignore_case("Größe", "GRÖßE"));
    }
}
