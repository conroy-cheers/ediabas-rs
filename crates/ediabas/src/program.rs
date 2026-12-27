//! Reader for compiled SGBDs (`.prg`, `.grp`).

use crate::dotnet::{cp1252_decode, eq_ignore_case, starts_with_ignore_case, upper};
use crate::error::FileError;
use crate::format::string_to_value;
use crate::names::{self, FileNames};
use indexmap::IndexMap;
use std::collections::HashMap;
use std::sync::Arc;

pub(crate) const JOB_INIT: &str = "INITIALISIERUNG";
pub(crate) const JOB_EXIT: &str = "ENDE";
pub(crate) const JOB_IDENT: &str = "IDENTIFIKATION";

type Result<T> = std::result::Result<T, FileError>;

/// Contents of an SGBD file.  Everything except the header words is XORed with 0xF7.
pub(crate) struct Program {
    data: Vec<u8>,
}

impl Program {
    /// `MemoryStreamReader.OpenRead`; empty files cannot be mapped and fail as well
    pub fn open(path: &str, names: &FileNames) -> Option<Arc<Self>> {
        let data = std::fs::read(names::real_file_name(path, names)?).ok()?;
        (!data.is_empty()).then(|| Arc::new(Program { data }))
    }

    fn plain(&self, pos: usize, len: usize) -> Result<&[u8]> {
        pos.checked_add(len)
            .and_then(|end| self.data.get(pos..end))
            .ok_or(FileError::Truncated)
    }

    fn word(&self, pos: usize) -> Result<i32> {
        let b = self.plain(pos, 4)?;
        Ok(i32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    /// `ReadAndDecryptBytes`
    pub fn read(&self, pos: usize, len: usize) -> Result<Vec<u8>> {
        Ok(self.plain(pos, len)?.iter().map(|b| b ^ 0xF7).collect())
    }

    /// Decrypted bytes up to the terminating zero (or 1024) and the position behind them.
    fn item(&self, pos: usize) -> Result<(String, usize)> {
        const LIMIT: usize = 1024;
        let tail = self.plain(
            pos.min(self.data.len()),
            self.data.len() - pos.min(self.data.len()),
        )?;
        let window = &tail[..tail.len().min(LIMIT)];
        let (len, next) = match window.iter().position(|&b| b == 0xF7) {
            Some(n) => (n, n + 1),
            None if window.len() == LIMIT => (LIMIT, LIMIT),
            None => return Err(FileError::Truncated),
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
    usize::try_from(n).map_err(|_| FileError::InvalidCount)
}

/// `GetFileType` payload: 0 for group files
pub(crate) fn file_type(f: &Program) -> Result<u32> {
    Ok(f.word(0x10)? as u32)
}

/// `ReadAllUses`
pub(crate) fn read_uses(f: &Program) -> Result<Vec<String>> {
    let offset = f.word(0x7C)?;
    if offset < 0 {
        return Ok(Vec::new());
    }
    let offset = offset as usize;
    let n = count(f.word(offset)?)?;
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
pub(crate) fn read_version(f: &Program) -> Result<VersionInfo> {
    let offset = f.word(0x94)?;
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

/// Comment lines of the file and of its jobs
#[derive(Debug, Default)]
pub(crate) struct Descriptions {
    pub global: Vec<String>,
    pub jobs: HashMap<String, Vec<String>>,
}

/// `ReadDescriptions`
fn read_descriptions(f: &Program) -> Result<Descriptions> {
    let mut d = Descriptions::default();
    let offset = f.word(0x90)?;
    if offset < 0 {
        return Ok(d);
    }
    let n = f.word(offset as usize)?.max(0) as usize;
    let mut list = Vec::new();
    let mut job: Option<String> = None;
    let mut record: Vec<u8> = Vec::new();
    let mut store = |job: &Option<String>, list: Vec<String>| match job {
        None => d.global = list,
        Some(j) => {
            d.jobs.entry(j.clone()).or_insert(list);
        }
    };
    for i in 0..n {
        record.push(f.plain(offset as usize + 4 + i, 1)?[0] ^ 0xF7);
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
    pub base: Option<String>,
}

/// The jobs of a file and its base files
#[derive(Debug, Default)]
pub(crate) struct Jobs {
    pub list: Vec<JobInfo>,
    index: HashMap<String, usize>,
}

impl Jobs {
    /// The first job of a name counts.  Standard jobs are not inherited.
    pub fn new(list: Vec<JobInfo>) -> Self {
        let mut index = HashMap::new();
        for (i, j) in list.iter().enumerate() {
            let standard = [JOB_INIT, JOB_EXIT]
                .iter()
                .any(|n| eq_ignore_case(&j.name, n));
            if j.base.is_none() || !standard {
                index.entry(upper(&j.name)).or_insert(i);
            }
        }
        Jobs { list, index }
    }

    pub fn get(&self, name: &str) -> Option<&JobInfo> {
        Some(&self.list[*self.index.get(&upper(name))?])
    }
}

/// The open SGBD
pub(crate) struct Loaded {
    pub program: Arc<Program>,
    pub version: VersionInfo,
    pub jobs: Jobs,
    pub tables: TableSet,
    /// Has INITIALISIERUNG been executed successfully?
    pub initialized: bool,
    /// The file has been closed.  Its data stay available for a job that goes on after a failed
    /// INITIALISIERUNG.
    pub closed: bool,
    descriptions: Option<Descriptions>,
}

impl Loaded {
    /// Reads the file.  `base` returns the jobs of a base file.
    pub fn read(program: Arc<Program>, mut base: impl FnMut(&str) -> Vec<JobInfo>) -> Result<Self> {
        let uses = read_uses(&program)?;
        let version = read_version(&program)?;
        let mut jobs = read_jobs(&program, None)?;
        for name in uses {
            jobs.extend(base(&name));
        }
        Ok(Loaded {
            tables: TableSet::read(&program)?,
            program,
            version,
            jobs: Jobs::new(jobs),
            initialized: false,
            closed: false,
            descriptions: None,
        })
    }

    pub fn descriptions(&mut self) -> Result<&Descriptions> {
        let d = match self.descriptions.take() {
            Some(d) => d,
            None => read_descriptions(&self.program)?,
        };
        Ok(self.descriptions.insert(d))
    }

    /// `GetTableLines`: header and rows of a table
    pub fn table_lines(&mut self, name: &str) -> Result<Option<Vec<Vec<String>>>> {
        let Some(i) = self.tables.index_of(name) else {
            return Ok(None);
        };
        self.tables.lines(i).map(Some)
    }
}

/// `GetJobList`
pub(crate) fn read_jobs(f: &Program, base: Option<&str>) -> Result<Vec<JobInfo>> {
    let array_size = match f.word(0x18)? {
        0 => 1024,
        n => n as u32,
    };
    let offset = f.word(0x88)?;
    if offset < 0 {
        return Ok(Vec::new());
    }
    let offset = offset as usize;
    let n = f.word(offset)?.max(0) as usize;
    (0..n)
        .map(|i| {
            let b = f.read(offset + 4 + i * 0x44, 0x44)?;
            Ok(JobInfo {
                name: fixed_string(&b[..0x40]),
                offset: le32(&b, 0x40),
                array_size,
                base: base.map(String::from),
            })
        })
        .collect()
}

pub(crate) struct TableIndex {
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
    pub file: Arc<Program>,
    pub tables: Vec<Table>,
    names: IndexMap<String, usize>,
}

impl TableSet {
    /// `ReadAllTables`
    pub fn read(file: &Arc<Program>) -> Result<TableSet> {
        let mut set = TableSet {
            file: file.clone(),
            tables: Vec::new(),
            names: IndexMap::new(),
        };
        let offset = file.word(0x84)?;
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
                return Err(FileError::DuplicateName);
            }
            set.tables.push(t);
        }
        Ok(set)
    }

    pub fn index_of(&self, name: &str) -> Option<usize> {
        self.names.get(&upper(name)).copied()
    }

    /// `IndexTable`
    pub fn index_table(&mut self, idx: usize) -> Result<&mut TableIndex> {
        let index = match self.tables[idx].index.take() {
            Some(i) => i,
            None => self.read_index(idx)?,
        };
        Ok(self.tables[idx].index.insert(index))
    }

    fn read_index(&self, idx: usize) -> Result<TableIndex> {
        let t = &self.tables[idx];
        let rows = t.rows.wrapping_add(1);
        if rows as usize > 0x7FFF_FFC7 {
            return Err(FileError::TooLarge);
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
                    return Err(FileError::DuplicateName);
                }
            }
            ix.entries.push(line);
        }
        Ok(ix)
    }

    /// All rows including the header
    pub fn lines(&mut self, idx: usize) -> Result<Vec<Vec<String>>> {
        let file = self.file.clone();
        let rows = self.index_table(idx)?.entries.iter();
        rows.map(|r| r.iter().map(|&p| Ok(file.item(p)?.0)).collect())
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
    pub fn entry(&mut self, idx: i32, row: i32, column: usize) -> Result<String> {
        let pos = self.index_table(idx as usize)?.entries[row as usize + 1][column];
        Ok(self.file.item(pos)?.0)
    }

    /// `SeekTable`: `(row, found)`
    pub fn seek(&mut self, idx: i32, column: &str, key: Seek) -> Result<(i32, bool)> {
        let Some(col) = self.column(idx, column) else {
            return Ok((-1, false));
        };
        let file = self.file.clone();
        let last = self.tables[idx as usize].rows.wrapping_sub(1) as i32;
        let ix = self.index_table(idx as usize)?;
        let row_text =
            |(i, r): (usize, &Vec<usize>)| Ok::<_, FileError>((i as u32, file.item(r[col])?.0));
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
