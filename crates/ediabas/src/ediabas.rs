//! Job execution (`EdiabasNet.cs`).

use crate::ctx::{hex_list, Ctx, LogLevel, VariantInfo};
use crate::dotnet::{
    char_upper, cp1252_decode, cp1252_encode, eq_ignore_case, lower, upper, FloatCast,
};
use crate::error::{Error, ErrorCode, Result};
use crate::format::{string_to_value, ResultData, ResultType, Value};
use crate::iface::{EdInterface, Simulation};
use crate::ini::IniFile;
use crate::names::{self, combine, file_stem, GRP_EXT, PRG_EXT};
use crate::prg::{self, Descriptions, JobInfo, PrgFile, TableSet, VersionInfo};
use crate::vm::Regs;
use indexmap::IndexMap;
use std::collections::HashMap;
use std::path::Path;
use std::rc::Rc;
use std::sync::Mutex;
use std::time::Duration;

const JOB_INIT: &str = "INITIALISIERUNG";
const JOB_EXIT: &str = "ENDE";
const JOB_IDENT: &str = "IDENTIFIKATION";
const VJOBS: [&str; 7] = [
    "_JOBS",
    "_JOBCOMMENTS",
    "_ARGUMENTS",
    "_RESULTS",
    "_VERSIONINFO",
    "_TABLES",
    "_TABLE",
];

/// EDIABAS version reported by this library.
pub const EDIABAS_VERSION: &str = "7.7.3";
/// BIP version supported by the interpreter (`EdiabasVersion` in BCD-like form)
const BIP_VERSION: i64 = 0x07_07_03;

/// One set of results; keys are upper case names in insertion order.
pub type ResultSet = IndexMap<String, ResultData>;

/// `None` until something is stored
type SharedData = Option<HashMap<String, Vec<u8>>>;

/// `SharedDataDict` with `_instanceCount`: shared memory of all instances in the process.
pub(crate) static SHARED: Mutex<(usize, SharedData)> = Mutex::new((0, None));

/// `ArgInfo`
#[derive(Default)]
struct Args {
    bin: Vec<u8>,
    strings: Vec<String>,
}

impl Args {
    fn set(&mut self, bin: Vec<u8>) {
        let s = cp1252_decode(&bin);
        self.strings = if s.is_empty() {
            Vec::new()
        } else {
            s.split(';').map(String::from).collect()
        };
        self.bin = bin;
    }
}

/// Open user file of a job (`fopen` ...).
pub(crate) struct UserFile {
    pub data: Vec<u8>,
    pub pos: u64,
}

pub(crate) struct Progress {
    pub range: i64,
    pub pos: i64,
    pub text: String,
}

impl Progress {
    fn percent(&self) -> i32 {
        if self.pos < 0 || self.range <= 0 {
            -1
        } else {
            (self.pos * 100 / self.range) as i32
        }
    }
}

/// Table file selected by `tabset`/`tabsetex` instead of the main file.
pub(crate) struct TableExt {
    pub file: Rc<PrgFile>,
    pub is_base: bool,
    pub tables: Option<TableSet>,
}

type ProgressFn = Box<dyn FnMut(i32, &str)>;
type AbortFn = Box<dyn FnMut() -> bool>;

/// An EDIABAS instance (`EdiabasNet`).
pub struct Ediabas {
    pub(crate) ctx: Ctx,
    pub(crate) iface: Option<Box<dyn EdInterface>>,
    pub(crate) r: Regs,
    pub(crate) name_encoding: bool,
    /// Conversion of out-of-range floating point numbers, see [`FloatCast`].
    pub float_cast: FloatCast,
    /// `NoInitForVJobs`: virtual jobs do not run INITIALISIERUNG
    pub no_init_for_vjobs: bool,
    pub(crate) clock: Box<dyn Fn() -> chrono::NaiveDateTime>,
    pub(crate) sleep: Box<dyn FnMut(Duration)>,
    progress_fn: Option<ProgressFn>,
    abort_fn: Option<AbortFn>,

    args: Args,
    args_std: Args,
    job_std: bool,
    pub(crate) requests: Vec<String>,
    sets: Option<Vec<ResultSet>>,
    pub(crate) sets_temp: Vec<ResultSet>,
    pub(crate) results: ResultSet,
    pub(crate) sys_results: ResultSet,
    pub(crate) job_status: String,
    pub(crate) progress: Progress,

    group_name: String,
    family_name: String,
    sgbd: Option<Rc<PrgFile>>,
    base: Option<Rc<PrgFile>>,
    uses: Option<Vec<String>>,
    version: Option<VersionInfo>,
    descriptions: Option<Descriptions>,
    jobs: Option<(Vec<JobInfo>, HashMap<String, usize>)>,
    pub(crate) tables: Option<TableSet>,
    pub(crate) table_ext: Option<TableExt>,
    pub(crate) table_index: i32,
    pub(crate) table_row: i32,
    pub(crate) files: [Option<UserFile>; 5],

    pub(crate) request_init: bool,
    pub(crate) job_end: bool,
    pub(crate) pc: u32,
    pub(crate) stack: Vec<u8>,
    pub(crate) token_separator: String,
    pub(crate) token_index: u32,
    pub(crate) float_precision: u32,
}

/// Reads `/configuration/appSettings/add` entries.
fn read_xml_settings(text: &str) -> Option<Vec<(String, String)>> {
    let opt = roxmltree::ParsingOptions {
        allow_dtd: true,
        ..Default::default()
    };
    let doc = roxmltree::Document::parse_with_options(text, opt).ok()?;
    let named = |n: &roxmltree::Node, name: &str| n.is_element() && n.tag_name().name() == name;
    let root = Some(doc.root_element()).filter(|n| named(n, "configuration"));
    let settings = root.and_then(|r| r.children().find(|n| named(n, "appSettings")));
    Some(settings.map_or(Vec::new(), |s| {
        s.children()
            .filter(|n| n.is_element() && eq_ignore_case(n.tag_name().name(), "add"))
            .filter_map(|n| {
                Some((
                    n.attribute("key")?.to_string(),
                    n.attribute("value")?.to_string(),
                ))
            })
            .collect()
    }))
}

impl Ediabas {
    /// `config` is either a list `key=value;key=value` or `@` and the path of a configuration file.
    pub fn new(config: Option<&str>) -> Self {
        let mut shared = SHARED.lock().unwrap_or_else(|e| e.into_inner());
        shared.0 += 1;
        drop(shared);
        let mut e = Ediabas {
            ctx: Ctx::new(),
            iface: None,
            r: Regs::new(),
            name_encoding: names::encode_file_name_key().is_some(),
            float_cast: FloatCast::default(),
            no_init_for_vjobs: false,
            clock: Box::new(|| chrono::Local::now().naive_local()),
            sleep: Box::new(std::thread::sleep),
            progress_fn: None,
            abort_fn: None,
            args: Args::default(),
            args_std: Args::default(),
            job_std: false,
            requests: Vec::new(),
            sets: None,
            sets_temp: Vec::new(),
            results: ResultSet::new(),
            sys_results: ResultSet::new(),
            job_status: String::new(),
            progress: Progress {
                range: 0,
                pos: 0,
                text: String::new(),
            },
            group_name: String::new(),
            family_name: String::new(),
            sgbd: None,
            base: None,
            uses: None,
            version: None,
            descriptions: None,
            jobs: None,
            tables: None,
            table_ext: None,
            table_index: -1,
            table_row: -1,
            files: Default::default(),
            request_init: true,
            job_end: false,
            pc: 0,
            stack: Vec::new(),
            token_separator: String::new(),
            token_index: 0,
            float_precision: 4,
        };
        e.init_config(config);
        e
    }

    fn init_config(&mut self, config: Option<&str>) {
        for (k, v) in [
            ("EdiabasVersion", EDIABAS_VERSION),
            ("Simulation", "0"),
            ("BipDebugLevel", "0"),
            ("ApiTrace", "0"),
            ("IfhTrace", "0"),
            ("TraceBuffering", "0"),
            ("IfhTraceBuffering", "1"),
            ("AppendTrace", "0"),
            ("LockTrace", "0"),
            ("CompatMode", "1"),
            ("UbattHandling", "0"),
            ("IgnitionHandling", "0"),
            ("ClampHandling", "0"),
            ("RetryComm", "1"),
            ("SystemResults", "1"),
            ("TaskPriority", "0"),
            ("EdicApiHandle", "0"),
        ] {
            let _ = self.ctx.set_config(k, Some(v));
        }
        let dir = std::env::current_exe()
            .ok()
            .and_then(|p| Some(p.parent()?.to_str()?.to_string()))
            .unwrap_or_default();
        let _ = self.ctx.set_config("EcuPath", Some(&dir));
        let config = config.unwrap_or("");
        let file = config.strip_prefix('@');
        let config_file = file.map_or_else(|| combine(&dir, "EdiabasLib.config"), String::from);
        let mut log = Vec::new();
        let ini = combine(&dir, "EDIABAS.INI");
        if Path::new(&ini).is_file() {
            self.read_ini_settings(&ini, &mut log);
            self.ctx.ini_file = Some(ini);
        }
        if Path::new(&config_file).is_file() {
            if let Some(list) = std::fs::read_to_string(&config_file)
                .ok()
                .and_then(|t| read_xml_settings(t.trim_start_matches('\u{FEFF}')))
            {
                let _ = self
                    .ctx
                    .set_config("EdiabasIniPath", Some(names::dir_name(&config_file)));
                for (k, v) in list {
                    log.push(format!(
                        "ReadAllSettingsProperties: Property={k}, Value={v}"
                    ));
                    let _ = self.ctx.set_config(&k, Some(&v));
                }
            }
        }
        self.ctx.ecu_path_default = self.ctx.ecu_path.clone();
        if self.ctx.config_value("LockTrace") != 0 {
            self.ctx.lock_trace = true;
        }
        if file.is_none() {
            for word in config.split(';') {
                if let Some((k, v)) = word.split_once('=') {
                    let _ = self.ctx.set_config(k, Some(v));
                }
            }
        }
        self.ctx
            .log(LogLevel::Ifh, || format!("EDIABAS assembly path: '{dir}'"));
        if let Some(i) = self.ctx.ini_file.clone() {
            self.ctx
                .log(LogLevel::Ifh, || format!("EDIABAS ini file: '{i}'"));
        }
        if !config_file.is_empty() {
            self.ctx.log(LogLevel::Ifh, || {
                format!("EDIABAS config file: '{config_file}'")
            });
        }
        for l in log {
            self.ctx.log(LogLevel::Ifh, || l);
        }
    }

    /// `ReadIniSettings`
    fn read_ini_settings(&mut self, path: &str, log: &mut Vec<String>) {
        let Ok(ini) = IniFile::load(path) else { return };
        for p in [
            "Interface",
            "EcuPath",
            "ApiTrace",
            "IfhTrace",
            "TraceBuffering",
        ] {
            let v = ini.get("Configuration", p).unwrap_or("");
            if !v.is_empty() {
                log.push(format!("SetConfigPropertyFromIni: Property={p}, Value={v}"));
                let _ = self.ctx.set_config(p, Some(v));
            }
        }
    }

    // ---- public properties -------------------------------------------------------------------

    fn check_idle(&self, name: &str) -> Result<()> {
        if self.ctx.job_running {
            return Err(Error::arg(
                "JobRunning",
                format_args!("{name}: Job is running"),
            ));
        }
        Ok(())
    }

    /// `EdInterfaceClass` setter
    pub fn set_interface(&mut self, mut iface: Box<dyn EdInterface>) -> Result<()> {
        self.check_idle("EdInterfaceClass")?;
        iface.configure(&mut self.ctx);
        self.ctx
            .set_config("Interface", Some(&iface.interface_name()))?;
        self.ctx
            .set_config("IfhVersion", Some(iface.interface_ver_name()))?;
        self.iface = Some(iface);
        Ok(())
    }

    pub fn interface_mut(&mut self) -> Option<&mut (dyn EdInterface + 'static)> {
        self.iface.as_deref_mut()
    }

    pub fn interface(&self) -> Option<&dyn EdInterface> {
        self.iface.as_deref()
    }

    pub fn config(&self, name: &str) -> Option<&str> {
        self.ctx.config(name)
    }

    pub fn set_config(&mut self, name: &str, value: Option<&str>) -> Result<()> {
        self.ctx.set_config(name, value)
    }

    /// Configuration, error state and trace file.
    pub fn ctx(&mut self) -> &mut Ctx {
        &mut self.ctx
    }

    /// `ErrorRaisedFunc`
    pub fn on_error(&mut self, f: impl FnMut(ErrorCode) + 'static) {
        self.ctx.error_raised = Some(Box::new(f));
    }

    /// `ProgressJobFunc`, called with the percentage (-1 if unknown) and the progress text
    pub fn on_progress(&mut self, f: impl FnMut(i32, &str) + 'static) {
        self.progress_fn = Some(Box::new(f));
    }

    /// `AbortJobFunc`, asked before every instruction
    pub fn on_abort(&mut self, f: impl FnMut() -> bool + 'static) {
        self.abort_fn = Some(Box::new(f));
    }

    /// Replaces the wall clock seen by `date`, `time` and `ticks`.
    pub fn set_clock(&mut self, f: impl Fn() -> chrono::NaiveDateTime + 'static) {
        self.clock = Box::new(f);
    }

    /// Replaces the sleep function used by `wait` and `waitex`.
    pub fn set_sleep(&mut self, f: impl FnMut(Duration) + 'static) {
        self.sleep = Box::new(f);
    }

    pub fn set_arg_string(&mut self, s: &str) -> Result<()> {
        self.check_idle("ArgString")?;
        if !s.is_empty() {
            self.ctx.log(LogLevel::Ifh, || format!("ArgString: '{s}'"));
        }
        self.args.set(cp1252_encode(s));
        Ok(())
    }

    pub fn set_arg_binary(&mut self, b: &[u8]) -> Result<()> {
        self.check_idle("ArgBinary")?;
        if !b.is_empty() {
            self.ctx.log_data(LogLevel::Ifh, b, "ArgBinary");
        }
        self.args.set(b.to_vec());
        Ok(())
    }

    /// Arguments of the standard jobs (INITIALISIERUNG, IDENTIFIKATION, ENDE)
    pub fn set_arg_string_std(&mut self, s: &str) -> Result<()> {
        self.check_idle("ArgStringStd")?;
        if !s.is_empty() {
            self.ctx
                .log(LogLevel::Ifh, || format!("ArgStringStd: '{s}'"));
        }
        self.args_std.set(cp1252_encode(s));
        Ok(())
    }

    pub fn set_arg_binary_std(&mut self, b: &[u8]) -> Result<()> {
        self.check_idle("ArgBinaryStd")?;
        if !b.is_empty() {
            self.ctx.log_data(LogLevel::Ifh, b, "ArgBinaryStd");
        }
        self.args_std.set(b.to_vec());
        Ok(())
    }

    /// `ResultsRequests`: names separated by `;`, duplicates are an error
    pub fn set_results_requests(&mut self, s: &str) -> Result<()> {
        self.requests.clear();
        for w in s.split(';').filter(|w| !w.is_empty()) {
            let key = upper(w);
            if self.requests.contains(&key) {
                return Err(Error::msg(format!(
                    "An item with the same key has already been added. Key: {key}"
                )));
            }
            self.requests.push(key);
        }
        Ok(())
    }

    /// Set 0 contains the system results.  `None` before the first job.
    pub fn result_sets(&self) -> Option<&[ResultSet]> {
        self.sets.as_deref()
    }

    pub fn error_code_last(&self) -> ErrorCode {
        self.ctx.error_last
    }

    pub fn group_name(&self) -> &str {
        &self.group_name
    }

    pub fn family_name(&self) -> &str {
        &self.family_name
    }

    pub fn sgbd_file_name(&self) -> &str {
        &self.ctx.sgbd_name
    }

    pub fn set_sgbd_file_name(&mut self, name: &str) -> Result<()> {
        self.check_idle("SgbdFileName")?;
        if !eq_ignore_case(&self.ctx.sgbd_name, name) {
            self.ctx.close_sgbd = true;
            self.ctx.sgbd_name = name.to_string();
        }
        Ok(())
    }

    /// `EnableFileNameEncoding`
    pub fn set_file_name_encoding(&mut self, on: bool) {
        self.name_encoding = on;
    }

    /// `CloseSgbd`: the file is closed before the next job
    pub fn close_sgbd(&mut self) {
        self.ctx.close_sgbd = true;
    }

    // ---- helpers for the opcodes ---------------------------------------------------------------

    fn active_args(&self) -> &Args {
        if self.job_std {
            &self.args_std
        } else {
            &self.args
        }
    }

    pub(crate) fn arg_strings(&self) -> &[String] {
        &self.active_args().strings
    }

    pub(crate) fn arg_binary(&self) -> &[u8] {
        &self.active_args().bin
    }

    /// `JobProgressInform`
    pub(crate) fn inform_progress(&mut self) {
        if let Some(f) = &mut self.progress_fn {
            f(self.progress.percent(), &self.progress.text);
        }
    }

    /// `CloseTableFs`
    pub(crate) fn close_table_file(&mut self) {
        if let Some(t) = self.table_ext.take() {
            if !t.is_base {
                t.file.dispose();
            }
        }
        self.table_index = -1;
        self.table_row = -1;
    }

    /// `SetTableFs`; the file stays selected even if its tables cannot be read
    pub(crate) fn set_table_file(&mut self, file: Rc<PrgFile>, is_base: bool) -> Result<()> {
        self.table_ext = Some(TableExt {
            file: file.clone(),
            is_base,
            tables: None,
        });
        let tables = TableSet::read(&file)?;
        if let Some(t) = &mut self.table_ext {
            t.tables = Some(tables);
        }
        Ok(())
    }

    /// `GetTableInfos(GetTableFs())`
    pub(crate) fn table_set(&mut self) -> Option<&mut TableSet> {
        match &mut self.table_ext {
            Some(t) => t.tables.as_mut(),
            None => self.tables.as_mut(),
        }
    }

    pub(crate) fn base_file(&self) -> Option<Rc<PrgFile>> {
        self.base.clone()
    }

    // ---- SGBD handling -------------------------------------------------------------------------

    /// `OpenSgbdFs`
    fn open_sgbd(&mut self) -> Result<bool> {
        if self.sgbd.is_some() {
            return Ok(true);
        }
        let path = combine(&self.ctx.ecu_path, &self.ctx.sgbd_name);
        let Some(f) = PrgFile::open(&path, self.name_encoding) else {
            self.ctx.log(LogLevel::Error, || {
                format!("OpenSgbdFs file not found: {path}")
            });
            return Ok(false);
        };
        self.sgbd = Some(f.clone());
        // a read error leaves the file open and the remaining infos unchanged, as in the original
        self.uses = Some(prg::read_uses(&f)?);
        self.version = Some(prg::read_version(&f)?);
        self.descriptions = None;
        self.jobs = Some(self.read_all_jobs(&f)?);
        self.tables = Some(TableSet::read(&f)?);
        self.request_init = true;
        if self.ctx.simulation {
            if let Some(i) = &mut self.iface {
                let name = self.ctx.sgbd_name.clone();
                i.sim_mut().load_sgbd(&mut self.ctx, &name);
            }
        }
        Ok(true)
    }

    fn read_all_jobs(&mut self, f: &PrgFile) -> Result<(Vec<JobInfo>, HashMap<String, usize>)> {
        let mut jobs = prg::read_jobs(f, None)?;
        for u in self.uses.clone().unwrap_or_default() {
            let path = combine(&self.ctx.ecu_path, &(lower(&u) + PRG_EXT));
            match PrgFile::open(&path, self.name_encoding) {
                Some(b) => match prg::read_jobs(&b, Some(&u)) {
                    Ok(list) => jobs.extend(list),
                    Err(e) => self
                        .ctx
                        .log(LogLevel::Error, || format!("ReadAllJobs exception: {e}")),
                },
                None => self.ctx.log(LogLevel::Error, || {
                    format!("ReadAllJobs file not found: {path}")
                }),
            }
        }
        let mut index = HashMap::new();
        for (i, j) in jobs.iter().enumerate() {
            let key = upper(&j.name);
            if j.uses.is_none()
                || (!eq_ignore_case(&key, JOB_INIT) && !eq_ignore_case(&key, JOB_EXIT))
            {
                index.entry(key).or_insert(i);
            }
        }
        Ok((jobs, index))
    }

    fn job_info(&self, name: &str) -> Result<Option<JobInfo>> {
        let (jobs, index) = self.jobs.as_ref().ok_or_else(Error::null_ref)?;
        Ok(index.get(&upper(name)).map(|&i| jobs[i].clone()))
    }

    /// `IsJobExisting`
    pub fn is_job_existing(&self, name: &str) -> bool {
        self.sgbd.is_some() && matches!(self.job_info(name), Ok(Some(_)))
    }

    /// `CloseSgbdFs`
    fn close_sgbd_file(&mut self) -> Result<()> {
        if self.sgbd.is_some() {
            let r = if self.request_init {
                Ok(())
            } else {
                self.exit_job()
            };
            if let Some(f) = self.sgbd.take() {
                f.dispose();
            }
            r?;
        }
        if let Some(i) = &mut self.iface {
            i.sim_mut().unload_interface();
        }
        Ok(())
    }

    /// `GetTableLines`: header and rows of a table of the open SGBD
    pub fn table_lines(&mut self, name: &str) -> Result<Option<Vec<Vec<String>>>> {
        let t = self.tables.as_mut().ok_or_else(Error::null_ref)?;
        let Some(i) = t.index_of(name) else {
            return Ok(None);
        };
        t.index_table(i)?;
        t.lines(i).map(Some)
    }

    /// ECU addresses that replace functional addresses for some ELM327 adapters: column `ADR` of the
    /// table `GROBNAME`
    pub(crate) fn functional_addresses(&mut self) -> Vec<u8> {
        let Ok(Some(lines)) = self.table_lines("GROBNAME") else {
            return Vec::new();
        };
        let Some(i) = lines
            .first()
            .and_then(|l| l.iter().position(|n| eq_ignore_case(n, "ADR")))
        else {
            return Vec::new();
        };
        let values = lines[1..]
            .iter()
            .filter_map(|l| l.get(i))
            .map(|v| string_to_value(v));
        values.filter(|v| v.1).map(|v| v.0 as u8).collect()
    }

    // ---- group resolution ------------------------------------------------------------------------

    /// `GetFileType`: 0 for group files
    pub fn file_type(&mut self, file: &str) -> Result<u32> {
        let dir = names::dir_name(file);
        let stem = file_stem(file);
        let exists = |ext: &str| {
            let p = combine(dir, &format!("{stem}{ext}"));
            names::real_file_name(&p, self.name_encoding)
                .is_some_and(|r| Path::new(&r).is_file())
                .then_some(p)
        };
        let Some(path) = exists(PRG_EXT).or_else(|| exists(GRP_EXT)) else {
            self.ctx.log(LogLevel::Error, || {
                format!("GetFileType file not found: '{file}'")
            });
            return Err(Error::arg(file, "GetFileType: File not found"));
        };
        let r = PrgFile::open(&path, self.name_encoding)
            .ok_or_else(|| Error::msg("open"))
            .and_then(|f| prg::file_type(&f));
        r.map_err(|e| {
            self.ctx
                .log(LogLevel::Error, || format!("GetFileType Exception: '{e}'"));
            self.ctx.log(LogLevel::Error, || {
                format!("GetFileType file not found: '{file}'->'{path}'")
            });
            Error::arg(file, "GetFileType: Unable to read file")
        })
    }

    /// `ResolveSgbdFile`: selects an SGBD; group files are resolved by running their identification
    pub fn resolve_sgbd_file(&mut self, file: &str) -> Result<()> {
        self.ctx
            .log(LogLevel::Info, || format!("ResolveSgbdFile: '{file}'"));
        self.check_idle("ResolveSgbdFile")?;
        let stem = lower(file_stem(file));
        if self.ctx.resolve_last != stem {
            if let Err(e) = self.resolve(file, &stem) {
                self.ctx
                    .log(LogLevel::Info, || format!("ResolveSgbdFile Exception: {e}"));
                self.group_name.clear();
                self.family_name.clear();
                self.ctx.sgbd_name.clear();
                self.ctx.resolve_last.clear();
                return Err(e);
            }
        }
        let name = self.ctx.sgbd_name.clone();
        self.ctx.log(LogLevel::Info, || {
            format!("ResolveSgbdFile resolved: '{name}'")
        });
        self.ctx.resolve_last = stem;
        Ok(())
    }

    fn resolve(&mut self, file: &str, stem: &str) -> Result<()> {
        let path = combine(&self.ctx.ecu_path, file);
        if self.file_type(&path)? != 0 {
            self.group_name.clear();
            self.family_name.clear();
            return self.set_sgbd_file_name(&format!("{stem}{PRG_EXT}"));
        }
        let (variant, family) = match self.ctx.group_mapping.get(stem) {
            Some(v) if !v.variant.is_empty() => (v.variant.clone(), v.family.clone()),
            _ => {
                self.set_sgbd_file_name(&format!("{stem}{GRP_EXT}"))?;
                let (variant, family) = self.ident_job()?;
                let variant = lower(&variant);
                if variant.is_empty() {
                    self.ctx.log(LogLevel::Error, || {
                        "ResolveSgbdFile: No variant found".into()
                    });
                    return Err(Error::arg(
                        "variantName",
                        "ResolveSgbdFile: No variant found",
                    ));
                }
                // the original remembers the file name instead of the family
                let info = VariantInfo {
                    variant: variant.clone(),
                    family: file.to_string(),
                };
                self.ctx.group_mapping.insert(stem.to_string(), info);
                (variant, lower(&family))
            }
        };
        self.group_name = stem.to_string();
        self.family_name = family;
        self.set_sgbd_file_name(&format!("{variant}{PRG_EXT}"))
    }

    // ---- standard jobs ---------------------------------------------------------------------------

    /// Runs `f` as standard job and restores the job state afterwards.
    fn as_std_job<T>(&mut self, f: impl FnOnce(&mut Self) -> Result<T>) -> Result<T> {
        let old = (self.ctx.job_running, self.job_std);
        self.ctx.job_running = true;
        self.job_std = true;
        let r = f(self);
        (self.ctx.job_running, self.job_std) = old;
        r
    }

    fn set_one(&self) -> Result<Option<&ResultSet>> {
        Ok(self.sets.as_ref().ok_or_else(Error::null_ref)?.get(1))
    }

    /// `ExecuteInitJob`
    fn init_job(&mut self) -> Result<()> {
        self.as_std_job(|e| {
            if let Err(x) = e.run_job(JOB_INIT, true) {
                e.ctx
                    .log(LogLevel::Error, || format!("executeInitJob Exception: {x}"));
                e.close_sgbd_file()?;
                return Err(x);
            }
            if e.set_one()?
                .and_then(|s| s.get("DONE"))
                .is_some_and(|r| r.data == Value::Int(1))
            {
                e.request_init = false;
                e.ctx.log(LogLevel::Info, || "executeInitJob ok".into());
                return Ok(());
            }
            e.ctx
                .log(LogLevel::Error, || "executeInitJob failed".into());
            e.close_sgbd_file()?;
            e.ctx.set_error(ErrorCode::sys(10))
        })
    }

    /// `ExecuteExitJob`
    fn exit_job(&mut self) -> Result<()> {
        let r = self.as_std_job(|e| {
            e.ctx.job_std_exit = true;
            let r = e.job_info(JOB_EXIT).and_then(|j| {
                if j.is_some() {
                    e.run_job(JOB_EXIT, false)
                } else {
                    Ok(())
                }
            });
            r.map_err(|x| {
                e.ctx
                    .log(LogLevel::Error, || format!("ExecuteExitJob Exception: {x}"));
                if x.is_ediabas() {
                    x
                } else {
                    Error::wrap("ExecuteExitJob", x)
                }
            })
        });
        self.ctx.job_std_exit = false;
        r
    }

    /// `ExecuteIdentJob`: variant and family
    fn ident_job(&mut self) -> Result<(String, String)> {
        self.as_std_job(|e| {
            e.results.clear();
            e.run_job(JOB_IDENT, false).map_err(|x| {
                e.ctx.log(LogLevel::Error, || {
                    format!("executeIdentJob Exception: {x}")
                });
                if x.is_ediabas() {
                    x
                } else {
                    Error::wrap("executeIdentJob", x)
                }
            })?;
            let text = |k: &str| {
                Ok::<_, Error>(match e.set_one()?.and_then(|s| s.get(k)).map(|r| &r.data) {
                    Some(Value::Str(s)) => Some(s.clone()),
                    _ => None,
                })
            };
            let (family, variant) = (text("FAMILIE")?, text("VARIANTE")?);
            if let Some(f) = &family {
                e.ctx
                    .log(LogLevel::Info, || format!("executeIdentJob family: {f}"));
            }
            match &variant {
                Some(v) => e
                    .ctx
                    .log(LogLevel::Info, || format!("executeIdentJob ok: {v}")),
                None => e
                    .ctx
                    .log(LogLevel::Error, || "executeIdentJob failed".into()),
            }
            Ok((variant.unwrap_or_default(), family.unwrap_or_default()))
        })
    }

    // ---- job execution -----------------------------------------------------------------------------

    /// `ExecuteJob`.  Results are available from [`Ediabas::result_sets`], also after an error.
    pub fn execute_job(&mut self, name: &str) -> Result<()> {
        self.check_idle("ExecuteJob")?;
        self.ctx.job_running = true;
        self.job_std = false;
        self.ctx.job_std_exit = false;
        let r = self.run_job(name, false);
        self.args = Args::default();
        self.args_std = Args::default();
        self.job_std = false;
        self.ctx.job_std_exit = false;
        self.ctx.job_running = false;
        r
    }

    /// `ExecuteJobPrivate(jobName, recursive)`
    fn run_job(&mut self, name: &str, recursive: bool) -> Result<()> {
        if self.ctx.log_enabled(LogLevel::Ifh) {
            let a = self.active_args();
            let args = if !a.strings.is_empty() {
                // empty leading arguments do not get a separator
                let joined = a.strings.iter().fold(String::new(), |s, w| {
                    if s.is_empty() {
                        w.clone()
                    } else {
                        s + ", " + w
                    }
                });
                format!("'{joined}'")
            } else if !a.bin.is_empty() {
                format!("[{}]", hex_list(&a.bin))
            } else {
                "''".into()
            };
            let sgbd = self.ctx.sgbd_name.clone();
            self.ctx.log(LogLevel::Ifh, || {
                format!("executeJob('{sgbd}'): '{name}' {args}")
            });
        }
        if self.ctx.close_sgbd {
            self.ctx.close_sgbd = false;
            self.close_sgbd_file()?;
        }
        if !self.open_sgbd()? {
            return Err(Error::arg(
                "OpenSgbdFs",
                "ExecuteJobPrivate: Open SGBD failed",
            ));
        }
        let bip = self.version.as_ref().ok_or_else(Error::null_ref)?.bip;
        self.ctx.log(LogLevel::Info, || {
            format!("Version BIP={bip:08X}, EDIABAS={bip:08X}")
        });
        if bip > BIP_VERSION {
            return self.ctx.set_error(ErrorCode::bip(9));
        }
        let Some(job) = self.job_info(name)? else {
            if let Some(v) = VJOBS.into_iter().find(|v| eq_ignore_case(v, name)) {
                self.run_vjob(v)?;
                self.ctx
                    .log(LogLevel::Info, || "executeJob successfull".into());
                return Ok(());
            }
            return self.ctx.set_error(ErrorCode::sys(8));
        };
        if let Some(u) = &job.uses {
            let path = combine(&self.ctx.ecu_path, &(lower(u) + PRG_EXT));
            let r = match PrgFile::open(&path, self.name_encoding) {
                None => Err(Error::msg("open")),
                Some(f) => {
                    self.base = Some(f.clone());
                    let r = self.interpret(&f, &job, recursive).map_err(|e| {
                        self.ctx.log(LogLevel::Error, || {
                            format!("executeJob base job exception: {e}")
                        });
                        e
                    });
                    f.dispose();
                    r
                }
            };
            let r = r.map_err(|e| {
                self.ctx.log(LogLevel::Error, || {
                    format!("ExecuteJobPrivate file not found: {path}")
                });
                if e.is_ediabas() {
                    e
                } else {
                    Error::arg(
                        "fileName",
                        format_args!("ExecuteJobPrivate: SGBD not found: {path}"),
                    )
                }
            });
            self.close_table_file();
            self.base = None;
            r?;
        } else {
            let f = self.sgbd.clone().ok_or_else(Error::null_ref)?;
            self.interpret(&f, &job, recursive)?;
        }
        self.ctx
            .log(LogLevel::Info, || "executeJob successfull".into());
        Ok(())
    }

    /// `ExecuteJobPrivate(fs, jobInfo, recursive)`
    fn interpret(&mut self, file: &PrgFile, job: &JobInfo, recursive: bool) -> Result<()> {
        if self.request_init && !recursive {
            self.init_job()?;
        }
        if let Some(i) = &mut self.iface {
            i.transmit_cancel(&mut self.ctx, false);
        }
        self.sets_temp = Vec::new();
        self.sets = None;
        self.results.clear();
        self.sys_results.clear();
        self.stack.clear();
        let stem = file_stem(&self.ctx.sgbd_name).to_string();
        self.ctx.set_config("BipEcuFile", Some(&stem))?;
        self.r.flags = Default::default();
        for s in &mut self.r.strings {
            s.buf.fill(0);
            s.len = 0;
        }
        self.ctx.trap_bit = -1;
        self.ctx.trap_mask = 0;
        self.ctx.error_last = ErrorCode::NONE;
        self.progress = Progress {
            range: -1,
            pos: -1,
            text: String::new(),
        };
        self.job_status.clear();
        self.r.set_array_size(job.array_size);
        self.pc = job.offset;
        self.close_table_file();
        self.files = Default::default();
        self.job_end = false;

        let r = self.interpret_loop(file).map_err(|e| {
            self.ctx
                .log(LogLevel::Error, || format!("executeJob Exception: {e}"));
            if e.is_ediabas() {
                e
            } else {
                Error::wrap("executeJob", e)
            }
        });
        self.close_table_file();
        self.files = Default::default();
        self.publish_results(&job.name, job.uses.as_deref());
        r
    }

    fn interpret_loop(&mut self, file: &PrgFile) -> Result<()> {
        while !self.job_end {
            let step = self.decode(file)?;
            if self.abort_fn.as_mut().is_some_and(|f| f()) {
                if let Some(i) = &mut self.iface {
                    i.transmit_cancel(&mut self.ctx, true);
                }
                return Err(Error::msg("executeJob aborted"));
            }
            self.step(step)?;
        }
        if !self.results.is_empty() {
            self.sets_temp.push(std::mem::take(&mut self.results));
        }
        Ok(())
    }

    /// Adds the system results as set 0 and makes the results of the job available.
    fn publish_results(&mut self, job: &str, uses: Option<&str>) {
        let system = self.system_results(job, uses, self.sets_temp.len());
        let mut sets = std::mem::take(&mut self.sets_temp);
        sets.insert(0, system);
        self.sets = Some(sets);
        let _ = self.ctx.set_config("BipEcuFile", None);
    }

    /// `CreateSystemResultDict`
    fn system_results(&self, job: &str, uses: Option<&str>, count: usize) -> ResultSet {
        let stem = file_stem(&self.ctx.sgbd_name);
        let mut set = ResultSet::new();
        let mut add = |r: ResultData| {
            set.insert(r.name.clone(), r);
        };
        add(ResultData::str("VARIANTE", upper(stem)));
        add(ResultData::str("GRUPPE", lower(&self.group_name)));
        add(ResultData::str("FAMILIE", lower(&self.family_name)));
        add(ResultData::str("OBJECT", uses.unwrap_or(stem)));
        add(ResultData::str("JOBNAME", job));
        add(ResultData::int(ResultType::W, "SAETZE", count as i64));
        if self
            .ctx
            .config("SystemResults")
            .map_or(0, |v| string_to_value(v).0)
            != 0
        {
            add(ResultData::str("JOBSTATUS", self.job_status.clone()));
            let sim = self
                .iface
                .as_ref()
                .filter(|_| Simulation::active(&self.ctx))
                .map(|i| i.sim().status());
            let none = [
                "UBATTCURRENT",
                "UBATTHISTORY",
                "IGNITIONCURRENT",
                "IGNITIONHISTORY",
            ]
            .map(|n| (n, -1));
            for (n, v) in sim.unwrap_or(none) {
                add(ResultData::int(ResultType::I, n, v));
            }
        }
        for (k, v) in &self.sys_results {
            set.entry(k.clone()).or_insert_with(|| v.clone());
        }
        set
    }

    // ---- virtual jobs ------------------------------------------------------------------------------

    /// `ExecuteVJob`
    fn run_vjob(&mut self, name: &str) -> Result<()> {
        if self.request_init && !self.no_init_for_vjobs {
            self.init_job()?;
        }
        self.sets_temp = Vec::new();
        self.sets = None;
        let stem = file_stem(&self.ctx.sgbd_name).to_string();
        self.ctx.set_config("BipEcuFile", Some(&stem))?;
        let r = self.vjob(name).map_err(|e| {
            self.ctx
                .log(LogLevel::Error, || format!("executeVJob Exception: {e}"));
            if e.is_ediabas() {
                e
            } else {
                Error::wrap("executeVJob", e)
            }
        });
        self.publish_results(name, None);
        r
    }

    fn vjob(&mut self, name: &str) -> Result<()> {
        let arg = self.arg_strings().first().cloned();
        match name {
            "_JOBS" => {
                let all = arg.is_some_and(|a| eq_ignore_case(&a, "ALL"));
                let mut seen = std::collections::HashSet::new();
                for j in &self.jobs.as_ref().ok_or_else(Error::null_ref)?.0 {
                    let key = upper(&j.name);
                    if j.uses.is_none() || (all && !seen.contains(&key)) {
                        self.sets_temp
                            .push(single(ResultData::str("JOBNAME", j.name.clone())));
                        if !seen.insert(key.clone()) {
                            let m = format!(
                                "An item with the same key has already been added. Key: {key}"
                            );
                            return Err(Error::msg(m));
                        }
                    }
                }
            }
            "_JOBCOMMENTS" => {
                let Some(list) = self.job_description(arg)? else {
                    return Ok(());
                };
                let mut set = ResultSet::new();
                let mut n = 0;
                for (k, v) in list.iter().filter_map(|l| l.split_once(':')) {
                    if eq_ignore_case(k, "JOBCOMMENT") {
                        add_numbered(&mut set, k, &mut n, v);
                    }
                }
                if !set.is_empty() {
                    self.sets_temp.push(set);
                }
            }
            "_ARGUMENTS" => self.vjob_group(arg, "ARG")?,
            "_RESULTS" => self.vjob_group(arg, "RESULT")?,
            "_VERSIONINFO" => {
                let d = self.read_descriptions()?.global.clone();
                let v = self.version.as_ref().ok_or_else(Error::null_ref)?;
                let bip = format!(
                    "{}.{}.{}",
                    v.bip >> 16 & 0xFF,
                    v.bip >> 8 & 0xFF,
                    v.bip & 0xFF
                );
                let mut set = ResultSet::new();
                for r in [
                    ResultData::str("BIP_VERSION", bip),
                    ResultData::str("AUTHOR", v.author.clone()),
                    ResultData::str("REVISION", v.revision.clone()),
                    ResultData::str("FROM", v.from.clone()),
                    ResultData::int(ResultType::L, "PACKAGE", v.package),
                ] {
                    set.insert(r.name.clone(), r);
                }
                let (mut comments, mut uses) = (0, 0);
                for (k, v) in d
                    .iter()
                    .flat_map(|l| l.iter())
                    .filter_map(|l| l.split_once(':'))
                {
                    if eq_ignore_case(k, "ECUCOMMENT") {
                        add_numbered(&mut set, k, &mut comments, v);
                    } else if eq_ignore_case(k, "USES") {
                        add_numbered(&mut set, k, &mut uses, v);
                    } else {
                        set.entry(k.to_string())
                            .or_insert_with(|| ResultData::str(k, v));
                    }
                }
                self.sets_temp.push(set);
            }
            "_TABLES" => {
                for t in &self.tables.as_ref().ok_or_else(Error::null_ref)?.tables {
                    self.sets_temp
                        .push(single(ResultData::str("TABLE", t.name.clone())));
                }
            }
            _ => {
                let Some(table) = arg else { return Ok(()) };
                for row in self.table_lines(&table)?.unwrap_or_default() {
                    let set: ResultSet = row
                        .into_iter()
                        .enumerate()
                        .map(|(i, v)| {
                            (
                                format!("COLUMN{i}"),
                                ResultData::str(&format!("COLUMN{i}"), v),
                            )
                        })
                        .collect();
                    if !set.is_empty() {
                        self.sets_temp.push(set);
                    }
                }
            }
        }
        Ok(())
    }

    /// `_ARGUMENTS` and `_RESULTS`: one set per `ARG:`/`RESULT:` line
    fn vjob_group(&mut self, arg: Option<String>, kind: &str) -> Result<()> {
        let Some(list) = self.job_description(arg)? else {
            return Ok(());
        };
        let mut current: Option<ResultSet> = None;
        let mut n = 0;
        for (k, v) in list.iter().filter_map(|l| l.split_once(':')) {
            if eq_ignore_case(k, kind) {
                self.sets_temp.extend(current.take());
                current = Some(ResultSet::new());
                n = 0;
            }
            let Some(set) = &mut current else { continue };
            if eq_ignore_case(k, kind) || eq_ignore_case(k, &format!("{kind}TYPE")) {
                set.entry(k.to_string())
                    .or_insert_with(|| ResultData::str(k, v));
            } else if eq_ignore_case(k, &format!("{kind}COMMENT")) {
                add_numbered(set, k, &mut n, v);
            }
        }
        self.sets_temp.extend(current);
        Ok(())
    }

    fn read_descriptions(&mut self) -> Result<&Descriptions> {
        if self.descriptions.is_none() {
            let f = self.sgbd.clone().ok_or_else(Error::null_ref)?;
            self.descriptions = Some(prg::read_descriptions(&f)?);
        }
        self.descriptions.as_ref().ok_or_else(Error::null_ref)
    }

    fn job_description(&mut self, job: Option<String>) -> Result<Option<Rc<Vec<String>>>> {
        let Some(job) = job else { return Ok(None) };
        let key: String = job.chars().map(char_upper).collect();
        Ok(self.read_descriptions()?.jobs.get(&key).cloned())
    }
}

fn single(r: ResultData) -> ResultSet {
    ResultSet::from([(r.name.clone(), r)])
}

/// Adds `<key><n>` if it does not exist and increments `n`.
fn add_numbered(set: &mut ResultSet, key: &str, n: &mut u32, value: &str) {
    let k = format!("{key}{n}");
    *n += 1;
    let r = ResultData::str(&k, value);
    set.entry(k).or_insert(r);
}

/// Runs the exit job like `Dispose`; errors are ignored.
impl Drop for Ediabas {
    fn drop(&mut self) {
        self.abort_fn = None;
        let _ = self.close_sgbd_file();
        self.close_table_file();
        if let Some(mut i) = self.iface.take() {
            let _ = i.disconnect(&mut self.ctx);
        }
        self.ctx.close_log();
        let mut s = SHARED.lock().unwrap_or_else(|e| e.into_inner());
        s.0 -= 1;
        if s.0 == 0 {
            s.1 = None;
        }
    }
}
