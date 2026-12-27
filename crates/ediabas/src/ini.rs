//! `IniFile.cs` (read access).

use crate::dotnet::{is_white, parse_int_any, upper};
use indexmap::IndexMap;

/// Sections and keys in file order; the first occurrence of each wins, names ignore case.
#[derive(Debug, Default)]
pub struct IniFile {
    sections: IndexMap<String, (String, Keys)>,
}

/// Upper case key -> original key and value
type Keys = IndexMap<String, (String, String)>;

/// `StreamReader` with byte order mark detection
fn decode(b: &[u8]) -> String {
    let utf16 = |b: &[u8], f: fn([u8; 2]) -> u16| {
        String::from_utf16_lossy(
            &b.as_chunks::<2>()
                .0
                .iter()
                .map(|c| f([c[0], c[1]]))
                .collect::<Vec<_>>(),
        )
    };
    match b {
        [0xEF, 0xBB, 0xBF, rest @ ..] => String::from_utf8_lossy(rest).into_owned(),
        [0xFF, 0xFE, rest @ ..] => utf16(rest, u16::from_le_bytes),
        [0xFE, 0xFF, rest @ ..] => utf16(rest, u16::from_be_bytes),
        _ => String::from_utf8_lossy(b).into_owned(),
    }
}

impl IniFile {
    /// A missing file yields an empty instance.
    pub fn load(path: &str) -> std::io::Result<Self> {
        match std::fs::read(path) {
            Ok(b) => Ok(Self::parse(&decode(&b))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(e),
        }
    }

    pub fn parse(text: &str) -> Self {
        let mut ini = Self::default();
        let mut current: Option<String> = None;
        for line in text.split(['\r', '\n']) {
            let s = line.trim_matches(is_white);
            if s.starts_with('[') && s.ends_with(']') && s.chars().count() >= 3 {
                let name = &s[1..s.len() - 1];
                let key = upper(name);
                current = if ini.sections.contains_key(&key) {
                    None
                } else {
                    ini.sections
                        .insert(key.clone(), (name.to_string(), IndexMap::new()));
                    Some(key)
                };
            } else if let (Some(section), Some((key, value))) = (&current, s.split_once('=')) {
                let key = key.trim_matches(is_white);
                if !key.is_empty() {
                    ini.sections[section]
                        .1
                        .entry(upper(key))
                        .or_insert_with(|| {
                            (key.to_string(), value.trim_matches(is_white).to_string())
                        });
                }
            }
        }
        ini
    }

    pub fn sections(&self) -> impl Iterator<Item = &str> {
        self.sections.values().map(|s| s.0.as_str())
    }

    pub fn keys(&self, section: &str) -> Vec<&str> {
        self.sections
            .get(&upper(section))
            .map_or(Vec::new(), |s| s.1.values().map(|v| v.0.as_str()).collect())
    }

    pub fn get(&self, section: &str, key: &str) -> Option<&str> {
        Some(
            self.sections
                .get(&upper(section))?
                .1
                .get(&upper(key))?
                .1
                .as_str(),
        )
    }

    pub fn get_int(&self, section: &str, key: &str, default: i32) -> i32 {
        self.get(section, key)
            .map_or(default, |v| parse_int_any(v).unwrap_or(default))
    }
}
