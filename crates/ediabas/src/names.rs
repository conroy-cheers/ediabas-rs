//! Path helpers with .NET (Unix) semantics and the encoded SGBD file names.

use crate::dotnet::{ends_with_ignore_case, lower, upper};
use std::path::Path;
use std::sync::Mutex;

pub const PRG_EXT: &str = ".prg";
pub const GRP_EXT: &str = ".grp";
pub const ENCODED_EXT: &str = ".enc0";

/// `EdiabasNet.EncodeFileNameKey` (process wide, like the original).
static ENCODE_KEY: Mutex<Option<String>> = Mutex::new(None);

pub fn encode_file_name_key() -> Option<String> {
    ENCODE_KEY.lock().unwrap_or_else(|e| e.into_inner()).clone()
}

pub fn set_encode_file_name_key(key: Option<String>) {
    *ENCODE_KEY.lock().unwrap_or_else(|e| e.into_inner()) = key;
}

/// `Path.GetFileName`
pub fn file_name(p: &str) -> &str {
    p.rsplit('/').next().unwrap_or("")
}

/// `Path.GetFileNameWithoutExtension`
pub fn file_stem(p: &str) -> &str {
    let n = file_name(p);
    n.rfind('.').map_or(n, |i| &n[..i])
}

/// `Path.GetExtension` (with the dot)
pub fn extension(p: &str) -> &str {
    let n = file_name(p);
    match n.rfind('.') {
        Some(i) if i + 1 < n.len() => &n[i..],
        _ => "",
    }
}

/// `Path.GetDirectoryName`; `null` maps to an empty string
pub fn dir_name(p: &str) -> &str {
    match p.rfind('/') {
        Some(0) if p.len() > 1 => "/",
        Some(i) => p[..i].trim_end_matches('/'),
        None => "",
    }
}

/// `Path.Combine`
pub fn combine(a: &str, b: &str) -> String {
    if b.is_empty() {
        a.to_string()
    } else if a.is_empty() || b.starts_with('/') {
        b.to_string()
    } else if a.ends_with('/') {
        format!("{a}{b}")
    } else {
        format!("{a}/{b}")
    }
}

/// `MemoryStreamReader.GetRealFileName`: exact name, encoded name, then a case-insensitive match.
pub fn real_file_name(path: &str, name_encoding: bool) -> Option<String> {
    let is_file = |p: &str| Path::new(p).is_file();
    if is_file(path) {
        return Some(path.to_string());
    }
    if name_encoding {
        let enc = encode_file_path(path);
        if !enc.is_empty() && is_file(&enc) {
            return Some(enc);
        }
    }
    let (name, dir) = (file_name(path), dir_name(path));
    if name.is_empty() || dir.is_empty() {
        return None;
    }
    let key = upper(name);
    for e in std::fs::read_dir(dir).ok()?.flatten() {
        if let Some(n) = e.file_name().to_str() {
            if upper(n) == key {
                let real = combine(dir, n);
                if is_file(&real) {
                    return Some(real);
                }
            }
        }
    }
    None
}

/// `System.Random(seed)`: the subtractive generator that .NET keeps for seeded instances.
struct NetRandom {
    a: [i32; 56],
    next: usize,
    nextp: usize,
}

impl NetRandom {
    fn new(seed: i32) -> Self {
        let mut a = [0i32; 56];
        let mut mj = 161_803_398i32.wrapping_sub(seed.checked_abs().unwrap_or(i32::MAX));
        a[55] = mj;
        let mut mk = 1i32;
        let mut ii = 0usize;
        for _ in 1..55 {
            ii += 21;
            if ii >= 55 {
                ii -= 55;
            }
            a[ii] = mk;
            mk = mj.wrapping_sub(mk);
            if mk < 0 {
                mk = mk.wrapping_add(i32::MAX);
            }
            mj = a[ii];
        }
        for _ in 1..5 {
            for i in 1..56 {
                let mut n = i + 30;
                if n >= 55 {
                    n -= 55;
                }
                a[i] = a[i].wrapping_sub(a[1 + n]);
                if a[i] < 0 {
                    a[i] = a[i].wrapping_add(i32::MAX);
                }
            }
        }
        NetRandom {
            a,
            next: 0,
            nextp: 21,
        }
    }

    /// `Next(0, max)`
    fn below(&mut self, max: usize) -> usize {
        self.next = if self.next + 1 >= 56 {
            1
        } else {
            self.next + 1
        };
        self.nextp = if self.nextp + 1 >= 56 {
            1
        } else {
            self.nextp + 1
        };
        let mut v = self.a[self.next].wrapping_sub(self.a[self.nextp]);
        if v == i32::MAX {
            v -= 1;
        }
        if v < 0 {
            v = v.wrapping_add(i32::MAX);
        }
        self.a[self.next] = v;
        (v as f64 * (1.0 / i32::MAX as f64) * max as f64) as i32 as usize
    }
}

fn hash_code(s: &str) -> i32 {
    let u: Vec<u16> = s.encode_utf16().collect();
    if u.is_empty() {
        return 0;
    }
    let mut h1: i32 = (5381 << 16) + 5381;
    let mut h2 = h1;
    for pair in u.chunks(2) {
        h1 = h1.wrapping_shl(5).wrapping_add(h1) ^ pair[0] as i32;
        if let Some(&c) = pair.get(1) {
            h2 = h2.wrapping_shl(5).wrapping_add(h2) ^ c as i32;
        }
    }
    h1.wrapping_add(h2.wrapping_mul(1_566_083_941))
}

fn swaps(len: usize, key: &str) -> Option<Vec<usize>> {
    let mut r = NetRandom::new(hash_code(key).checked_abs()?);
    Some((0..len).map(|_| r.below(len)).collect())
}

/// `ScrambleString`
pub fn scramble(s: &str, key: &str) -> String {
    let mut c: Vec<u16> = s.encode_utf16().collect();
    if key.is_empty() || c.is_empty() {
        return s.to_string();
    }
    let Some(sw) = swaps(c.len(), key) else {
        return s.to_string();
    };
    for (i, &r) in sw.iter().enumerate() {
        c.swap(i, r);
    }
    String::from_utf16_lossy(&c)
}

/// `UnscrambleString`
pub fn unscramble(s: &str, key: &str) -> String {
    let mut c: Vec<u16> = s.encode_utf16().collect();
    if key.is_empty() || c.is_empty() {
        return s.to_string();
    }
    let Some(sw) = swaps(c.len(), key) else {
        return s.to_string();
    };
    for (i, &r) in sw.iter().enumerate().rev() {
        c.swap(i, r);
    }
    String::from_utf16_lossy(&c)
}

fn url_encode(s: &str) -> String {
    let mut o = String::new();
    for b in s.bytes() {
        match b {
            b'0'..=b'9'
            | b'a'..=b'z'
            | b'A'..=b'Z'
            | b'-'
            | b'_'
            | b'.'
            | b'!'
            | b'*'
            | b'('
            | b')' => o.push(b as char),
            b' ' => o.push('+'),
            _ => o.push_str(&format!("%{b:02X}")),
        }
    }
    o
}

fn url_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut o = Vec::with_capacity(b.len());
    let hex = |c: u8| (c as char).to_digit(16).map(|d| d as u8);
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let (Some(h), Some(l)) = (hex(b[i + 1]), hex(b[i + 2])) {
                o.push(h << 4 | l);
                i += 3;
                continue;
            }
        }
        o.push(if b[i] == b'+' { b' ' } else { b[i] });
        i += 1;
    }
    String::from_utf8_lossy(&o).into_owned()
}

// Crockford Base 32, after EdBase32.cs, Copyright (c) 2019 Atif Aziz (MIT license, see NOTICE.md).
const SYMBOLS: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

fn base32_encode(data: &[u8]) -> String {
    let mut o = String::new();
    let (mut bb, mut bits) = (0u16, 0u32);
    for &b in data {
        bb |= ((b as u32) << (8 - bits)) as u16;
        bits += 8;
        while bits >= 5 {
            o.push(SYMBOLS[(bb >> 11) as usize] as char);
            bb <<= 5;
            bits -= 5;
        }
    }
    if bits > 0 {
        o.push(SYMBOLS[(bb >> 11) as usize] as char);
    }
    o
}

fn base32_decode(s: &str) -> Option<Vec<u8>> {
    let mut o = Vec::new();
    let (mut bb, mut bits) = (0u16, 0u32);
    for c in s.bytes().filter(|&c| c != b'-') {
        let v = match c.to_ascii_uppercase() {
            b'I' | b'L' => 1,
            b'O' => 0,
            u => SYMBOLS.iter().position(|&x| x == u)? as u16,
        };
        bb |= v << (11 - bits);
        bits += 5;
        if bits >= 8 {
            o.push((bb >> 8) as u8);
            bits -= 8;
            bb <<= 8;
        }
    }
    Some(o)
}

/// `EncodeFileName`; empty on failure
pub fn encode_file_name(name: &str) -> String {
    if name.is_empty() {
        return String::new();
    }
    let mut n = lower(name);
    if let Some(k) = encode_file_name_key() {
        n = scramble(&n, &k);
    }
    lower(&base32_encode(url_encode(&n).as_bytes())) + ENCODED_EXT
}

/// `DecodeFileName`; empty on failure
pub fn decode_file_name(name: &str) -> String {
    let base = file_stem(name);
    let ext = extension(name);
    if base.is_empty() || ext.len() != ENCODED_EXT.len() || !ends_with_ignore_case(ext, ENCODED_EXT)
    {
        return String::new();
    }
    match base32_decode(base) {
        Some(d) if !d.is_empty() => {
            let n = url_decode(&String::from_utf8_lossy(&d));
            match encode_file_name_key() {
                Some(k) => unscramble(&n, &k),
                None => n,
            }
        }
        _ => String::new(),
    }
}

/// `EncodeFilePath`; empty on failure
pub fn encode_file_path(path: &str) -> String {
    let enc = encode_file_name(file_name(path));
    if enc.is_empty() {
        enc
    } else {
        combine(dir_name(path), &enc)
    }
}

/// `DecodeFilePath`; the unchanged path if it is not an encoded name
pub fn decode_file_path(path: &str) -> String {
    let dec = decode_file_name(file_name(path));
    if dec.is_empty() {
        path.to_string()
    } else {
        combine(dir_name(path), &dec)
    }
}
