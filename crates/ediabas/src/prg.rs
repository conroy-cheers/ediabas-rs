//! Reader for compiled SGBDs (`.prg`, `.grp`).

use crate::dotnet::{cp1252_decode, starts_with_ignore_case, upper};
use crate::error::{Error, Result};
use crate::format::string_to_value;
use crate::names;
use indexmap::IndexMap;
use std::cell::Cell;
use std::collections::HashMap;
use std::rc::Rc;

/// Contents of an open SGBD.  Everything except the header words is XORed with 0xF7.
pub(crate) struct PrgFile {
    data: Vec<u8>,
    disposed: Cell<bool>,
}

fn eof(what: &str) -> Error {
    Error::msg(what)
}

impl PrgFile {
    /// `MemoryStreamReader.OpenRead`; empty files cannot be mapped and fail as well
    pub fn open(path: &str, name_encoding: bool) -> Option<Rc<Self>> {
        let data = std::fs::read(names::real_file_name(path, name_encoding)?).ok()?;
        (!data.is_empty()).then(|| {
            Rc::new(PrgFile {
                data,
                disposed: Cell::new(false),
            })
        })
    }

    pub fn dispose(&self) {
        self.disposed.set(true);
    }

    fn plain(&self, pos: usize, len: usize, what: &str) -> Result<&[u8]> {
        if self.disposed.get() {
            return Err(Error::null_ref());
        }
        pos.checked_add(len)
            .and_then(|end| self.data.get(pos..end))
            .ok_or_else(|| eof(what))
    }

    fn word(&self, pos: usize, what: &str) -> Result<i32> {
        let b = self.plain(pos, 4, what)?;
        Ok(i32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    /// `ReadAndDecryptBytes`
    pub fn read(&self, pos: usize, len: usize) -> Result<Vec<u8>> {
        Ok(self
            .plain(pos, len, "ReadAndDecryptBytes")?
            .iter()
            .map(|b| b ^ 0xF7)
            .collect())
    }

    /// Decrypted bytes up to the terminating zero (or 1024) and the position behind them.
    fn item(&self, pos: usize) -> Result<(String, usize)> {
        const LIMIT: usize = 1024;
        let tail = self.plain(
            pos.min(self.data.len()),
            self.data.len() - pos.min(self.data.len()),
            "",
        )?;
        let window = &tail[..tail.len().min(LIMIT)];
        let (len, next) = match window.iter().position(|&b| b == 0xF7) {
            Some(n) => (n, n + 1),
            None if window.len() == LIMIT => (LIMIT, LIMIT),
            None => return Err(eof("ReadAndDecryptBytes")),
        };
        let raw: Vec<u8> = window[..len].iter().map(|b| b ^ 0xF7).collect();
        Ok((cp1252_decode(&raw), pos + next))
    }
}

fn fixed_string(b: &[u8]) -> String {
    cp1252_decode(b).trim_end_matches('\0').to_string()
}

fn le32(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

fn count(n: i32) -> Result<usize> {
    usize::try_from(n).map_err(|_| Error::overflow())
}

/// `GetFileType` payload: 0 for group files
pub(crate) fn file_type(f: &PrgFile) -> Result<u32> {
    Ok(f.word(0x10, "GetFileType")? as u32)
}

/// `ReadAllUses`
pub(crate) fn read_uses(f: &PrgFile) -> Result<Vec<String>> {
    let offset = f.word(0x7C, "ReadAllUses")?;
    if offset < 0 {
        return Ok(Vec::new());
    }
    let offset = offset as usize;
    let n = count(f.word(offset, "ReadInt32")?)?;
    (0..n)
        .map(|i| Ok(fixed_string(&f.read(offset + 4 + i * 0x100, 0x100)?)))
        .collect()
}

#[derive(Clone, Debug, Default)]
pub(crate) struct VersionInfo {
    pub bip: i64,
    pub author: String,
    pub revision: String,
    pub from: String,
    pub package: i64,
}

/// `ReadVersionInfos`
pub(crate) fn read_version(f: &PrgFile) -> Result<VersionInfo> {
    let offset = f.word(0x94, "ReadVersionInfos")?;
    if offset < 0 {
        return Ok(VersionInfo::default());
    }
    let b = f.read(offset as usize, 0x6C)?;
    let i16_at = |i: usize| i16::from_le_bytes([b[i], b[i + 1]]);
    Ok(VersionInfo {
        bip: (b[2] as i64) << 16 | (b[1] as i64) << 8 | b[0] as i64,
        author: fixed_string(&b[0x08..0x48]),
        revision: format!("{}.{}", i16_at(6), i16_at(4)),
        from: fixed_string(&b[0x48..0x68]),
        package: le32(&b, 0x68) as i32 as i64,
    })
}

#[derive(Clone, Debug)]
pub(crate) struct Descriptions {
    pub global: Option<Rc<Vec<String>>>,
    pub jobs: HashMap<String, Rc<Vec<String>>>,
}

/// `ReadDescriptions`
pub(crate) fn read_descriptions(f: &PrgFile) -> Result<Descriptions> {
    let mut d = Descriptions {
        global: None,
        jobs: HashMap::new(),
    };
    let offset = f.word(0x90, "ReadDescriptions")?;
    if offset < 0 {
        return Ok(d);
    }
    let n = f.word(offset as usize, "ReadInt32")?.max(0) as usize;
    let mut list = Vec::new();
    let mut job: Option<String> = None;
    let mut record: Vec<u8> = Vec::new();
    let mut store = |job: &Option<String>, list: Vec<String>| match job {
        None => d.global = Some(Rc::new(list)),
        Some(j) => {
            d.jobs.entry(j.clone()).or_insert_with(|| Rc::new(list));
        }
    };
    for i in 0..n {
        record.push(f.plain(offset as usize + 4 + i, 1, "ReadAndDecryptBytes")?[0] ^ 0xF7);
        if record.len() >= 1098 {
            record.push(b'\n');
        }
        if record.last() == Some(&b'\n') {
            record.pop();
            let comment = cp1252_decode(&record);
            if starts_with_ignore_case(&comment, "JOBNAME:") {
                store(&job, std::mem::take(&mut list));
                job = Some(comment.chars().skip(8).collect());
            }
            list.push(comment);
            record.clear();
        }
    }
    store(&job, list);
    Ok(d)
}

#[derive(Clone, Debug)]
pub(crate) struct JobInfo {
    pub name: String,
    pub offset: u32,
    pub array_size: u32,
    /// base file, if the job is inherited
    pub uses: Option<String>,
}

/// `GetJobList`
pub(crate) fn read_jobs(f: &PrgFile, uses: Option<&str>) -> Result<Vec<JobInfo>> {
    let array_size = match f.word(0x18, "GetJobList")? {
        0 => 1024,
        n => n as u32,
    };
    let offset = f.word(0x88, "GetJobList")?;
    if offset < 0 {
        return Ok(Vec::new());
    }
    let offset = offset as usize;
    let n = f.word(offset, "ReadInt32")?.max(0) as usize;
    (0..n)
        .map(|i| {
            let b = f.read(offset + 4 + i * 0x44, 0x44)?;
            Ok(JobInfo {
                name: fixed_string(&b[..0x40]),
                offset: le32(&b, 0x40),
                array_size,
                uses: uses.map(String::from),
            })
        })
        .collect()
}

struct TableIndex {
    columns: HashMap<String, usize>,
    /// file positions, `[row][column]`, row 0 is the header
    entries: Vec<Vec<usize>>,
    by_string: HashMap<usize, HashMap<String, u32>>,
    by_value: HashMap<usize, HashMap<u32, u32>>,
}

pub(crate) struct Table {
    pub name: String,
    column_offset: u32,
    pub columns: u32,
    pub rows: u32,
    index: Option<TableIndex>,
}

/// Tables of one file (`TableInfos` plus the stream they belong to).
pub(crate) struct TableSet {
    pub file: Rc<PrgFile>,
    pub tables: Vec<Table>,
    names: IndexMap<String, usize>,
}

impl TableSet {
    /// `ReadAllTables`
    pub fn read(file: &Rc<PrgFile>) -> Result<TableSet> {
        let mut set = TableSet {
            file: file.clone(),
            tables: Vec::new(),
            names: IndexMap::new(),
        };
        let offset = file.word(0x84, "ReadAllTables")?;
        if offset < 0 {
            return Ok(set);
        }
        let offset = offset as usize;
        let n = count(le32(&file.read(offset, 4)?, 0) as i32)?;
        for i in 0..n {
            let b = file.read(offset + 4 + i * 0x50, 0x50)?;
            let t = Table {
                name: fixed_string(&b[..0x40]),
                column_offset: le32(&b, 0x40),
                columns: le32(&b, 0x48),
                rows: le32(&b, 0x4C),
                index: None,
            };
            if set.names.insert(upper(&t.name), i).is_some() {
                return Err(Error::msg(
                    "An item with the same key has already been added.",
                ));
            }
            set.tables.push(t);
        }
        Ok(set)
    }

    pub fn index_of(&self, name: &str) -> Option<usize> {
        self.names.get(&upper(name)).copied()
    }

    /// `IndexTable`
    pub fn index_table(&mut self, idx: usize) -> Result<()> {
        let t = &self.tables[idx];
        if t.index.is_some() {
            return Ok(());
        }
        let rows = t.rows.wrapping_add(1);
        if rows as usize > 0x7FFF_FFC7 {
            return Err(Error::msg("Array dimensions exceeded supported range."));
        }
        let mut pos = t.column_offset as usize;
        let mut ix = TableIndex {
            columns: HashMap::new(),
            entries: Vec::new(),
            by_string: HashMap::new(),
            by_value: HashMap::new(),
        };
        for row in 0..rows {
            let mut line = Vec::new();
            for col in 0..t.columns {
                line.push(pos);
                let (text, next) = self.file.item(pos)?;
                pos = next;
                if row == 0 && ix.columns.insert(upper(&text), col as usize).is_some() {
                    return Err(Error::msg(
                        "An item with the same key has already been added.",
                    ));
                }
            }
            ix.entries.push(line);
        }
        self.tables[idx].index = Some(ix);
        Ok(())
    }

    /// All rows including the header; the table must be indexed.
    pub fn lines(&self, idx: usize) -> Result<Vec<Vec<String>>> {
        let ix = self.tables[idx]
            .index
            .as_ref()
            .ok_or_else(Error::null_ref)?;
        ix.entries
            .iter()
            .map(|r| r.iter().map(|&p| Ok(self.file.item(p)?.0)).collect())
            .collect()
    }

    pub fn get(&self, idx: i32) -> Option<&Table> {
        self.tables.get(usize::try_from(idx).ok()?)
    }

    pub fn column(&self, idx: i32, name: &str) -> Option<usize> {
        self.get(idx)?
            .index
            .as_ref()?
            .columns
            .get(&upper(name))
            .copied()
    }

    /// `GetTableEntry` once table, row and column are known to be valid
    pub fn entry(&self, idx: i32, row: i32, column: usize) -> Result<String> {
        let ix = self
            .get(idx)
            .and_then(|t| t.index.as_ref())
            .ok_or_else(Error::null_ref)?;
        Ok(self.file.item(ix.entries[row as usize + 1][column])?.0)
    }

    /// `SeekTable`: `(row, found)`
    pub fn seek(&mut self, idx: i32, column: &str, key: Seek) -> Result<(i32, bool)> {
        let Some(col) = self.column(idx, column) else {
            return Ok((-1, false));
        };
        let file = self.file.clone();
        let t = &mut self.tables[idx as usize];
        let last = t.rows.wrapping_sub(1) as i32;
        let ix = t.index.as_mut().ok_or_else(Error::null_ref)?;
        let row_text =
            |(i, r): (usize, &Vec<usize>)| Ok::<_, Error>((i as u32, file.item(r[col])?.0));
        let rows = || ix.entries.iter().skip(1).enumerate().map(row_text);
        let hit = match key {
            Seek::Text(s) => {
                if let std::collections::hash_map::Entry::Vacant(e) = ix.by_string.entry(col) {
                    let mut m = HashMap::new();
                    for r in rows() {
                        let (i, text) = r?;
                        m.entry(upper(&text)).or_insert(i);
                    }
                    e.insert(m);
                }
                ix.by_string[&col].get(&upper(s)).copied()
            }
            Seek::Value(v) => {
                if let std::collections::hash_map::Entry::Vacant(e) = ix.by_value.entry(col) {
                    let mut m = HashMap::new();
                    for r in rows() {
                        let (i, text) = r?;
                        m.entry(string_to_value(&text).0 as u32).or_insert(i);
                    }
                    e.insert(m);
                }
                ix.by_value[&col].get(&v).copied()
            }
        };
        Ok(hit.map_or((last, false), |r| (r as i32, true)))
    }
}

pub(crate) enum Seek<'a> {
    Text(&'a str),
    Value(u32),
}
