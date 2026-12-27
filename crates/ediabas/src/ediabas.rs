//! An EDIABAS instance: selection of the SGBD and execution of its jobs (`EdiabasNet.cs`).

use crate::config::Config;
use crate::dotnet::{cp1252_decode, cp1252_encode, eq_ignore_case, lower, upper, FloatCast};
use crate::env::Environment;
use crate::error::{Error, ErrorCode, Fault, FileError, Location, ProgramError, Result};
use crate::format::{string_to_value, ResultData, ResultType, Value};
use crate::iface::{self, AdapterInfo, EdInterface, Failure, Interface, Session};
use crate::job::{Args, Ecu, Request};
use crate::log::{hex_list, Log, LogLevel};
use crate::names::{self, combine, file_stem, FileNames, GRP_EXT, PRG_EXT};
use crate::program::{self, JobInfo, Loaded, Program, TableSet, JOB_EXIT, JOB_IDENT, JOB_INIT};
use crate::results::{ResultSet, Results};
use crate::settings::{Settings, Sources};
use crate::traps::Traps;
use crate::vjobs;
use crate::vm::Machine;
use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

/// BIP version supported by the interpreter (`EdiabasVersion` in BCD-like form)
const BIP_VERSION: i64 = 0x07_07_03;

/// Arguments as the opcodes see them (`ArgInfo`)
#[derive(Default)]
pub(crate) struct ParsedArgs {
    pub bin: Vec<u8>,
    pub strings: Vec<String>,
}

impl ParsedArgs {
    fn new(args: &Args) -> Self {
        let bin = match args {
            Args::Text(list) => cp1252_encode(&list.join(";")),
            Args::Binary(b) => b.clone(),
        };
        let s = cp1252_decode(&bin);
        let strings = if s.is_empty() {
            Vec::new()
        } else {
            s.split(';').map(String::from).collect()
        };
        ParsedArgs { bin, strings }
    }
}

impl std::fmt::Display for ParsedArgs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.strings.is_empty() {
            return match &self.bin[..] {
                [] => f.write_str("''"),
                b => write!(f, "[{}]", hex_list(b)),
            };
        }
        // empty leading arguments do not get a separator
        let start = self.strings.iter().position(|s| !s.is_empty());
        let list = &self.strings[start.unwrap_or(self.strings.len())..];
        write!(f, "'{}'", list.join(", "))
    }
}

/// What the caller has passed for the current job
#[derive(Default)]
pub(crate) struct Inputs {
    args: ParsedArgs,
    /// for INITIALISIERUNG, IDENTIFIKATION and ENDE
    standard_args: ParsedArgs,
    /// Upper case names of the wanted results; empty: all.  They stay until the next job for an ENDE
    /// in between.
    pub results: Vec<String>,
    /// Is a standard job running?
    standard: bool,
}

impl Inputs {
    fn new(r: &Request) -> Self {
        Inputs {
            args: ParsedArgs::new(&r.args),
            standard_args: ParsedArgs::new(&r.standard_args),
            results: r.results.iter().map(|n| upper(n)).collect(),
            standard: false,
        }
    }

    /// The arguments are used up.
    fn finish(&mut self) {
        self.args = ParsedArgs::default();
        self.standard_args = ParsedArgs::default();
    }

    /// Arguments of the running job
    pub fn active(&self) -> &ParsedArgs {
        if self.standard {
            &self.standard_args
        } else {
            &self.args
        }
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

/// The file whose tables are used
#[derive(Default)]
pub(crate) enum TableFile {
    #[default]
    Main,
    /// Selected by `tabset`/`tabsetex`; `None` if its tables cannot be read
    Other(Option<TableSet>),
}

/// Everything that starts anew with a job.  Virtual jobs take over what the last job has left.
pub(crate) struct Run {
    /// Finished result sets and the one that is being filled
    pub sets: Vec<ResultSet>,
    pub results: ResultSet,
    pub sys_results: ResultSet,
    pub status: String,
    pub progress: Progress,
    pub table_file: TableFile,
    pub table_index: i32,
    pub table_row: i32,
    pub files: [Option<UserFile>; 5],
    pub end: bool,
}

impl Default for Run {
    fn default() -> Self {
        Run {
            sets: Vec::new(),
            results: ResultSet::new(),
            sys_results: ResultSet::new(),
            status: String::new(),
            progress: Progress {
                range: -1,
                pos: -1,
                text: String::new(),
            },
            table_file: TableFile::Main,
            table_index: -1,
            table_row: -1,
            files: Default::default(),
            end: false,
        }
    }
}

type ProgressFn = Box<dyn FnMut(i32, &str) + Send>;
type AbortFn = Box<dyn FnMut() -> bool + Send>;

/// The variant of a control unit that a group file has identified
struct Variant {
    name: String,
    family: String,
}

/// The selected SGBD
#[derive(Default)]
struct Selection {
    /// `SgbdFileName`
    file: String,
    group: String,
    family: String,
    /// Another file was selected than the one that is loaded.
    changed: bool,
    /// The name that was resolved last, empty after an error
    resolved: String,
    /// Known results of group files
    variants: HashMap<String, Variant>,
}

/// An EDIABAS instance: settings, the interface to the vehicle and the interpreter.
///
/// [`load`](Self::load) selects the SGBD of a control unit, whose jobs can then be run.
pub struct Ediabas {
    pub(crate) env: Environment,
    pub(crate) config: Config,
    pub(crate) log: Log,
    sgbd: Selection,
    pub(crate) traps: Traps,
    pub(crate) iface: Option<Box<dyn EdInterface>>,
    pub(crate) vm: Machine,
    pub(crate) job: Run,
    pub(crate) inputs: Inputs,
    pub(crate) loaded: Option<Loaded>,
    /// The file of the running job, if it is inherited
    pub(crate) base: Option<Arc<Program>>,
    published: Option<Results>,

    pub(crate) file_names: FileNames,
    pub(crate) float_cast: FloatCast,
    init_for_virtual_jobs: bool,
    pub(crate) clock: Box<dyn Fn() -> chrono::NaiveDateTime + Send>,
    pub(crate) sleep: Box<dyn FnMut(Duration) + Send>,
    progress_fn: Option<ProgressFn>,
    abort_fn: Option<AbortFn>,
}

impl Environment {
    /// Creates an instance that shares memory and connections with the others of this environment.
    ///
    /// ```
    /// use ediabas::{Environment, Obd, Port, Settings};
    ///
    /// let settings = Settings {
    ///     ecu_path: Some("/path/to/ecu".into()),
    ///     ..Default::default()
    /// };
    /// let mut ed = Environment::new().open(settings, Obd::new(Port::Serial("/dev/ttyUSB0".into())))?;
    /// # Ok::<(), ediabas::Error>(())
    /// ```
    pub fn open(&self, settings: Settings, interface: impl Into<Interface>) -> Result<Ediabas> {
        Ediabas::open(self, settings, interface.into())
    }
}

impl Ediabas {
    fn open(env: &Environment, settings: Settings, interface: Interface) -> Result<Self> {
        let Sources {
            mut config,
            ini_file,
            report,
        } = Sources::read(&settings)?;
        interface.write(&mut |name, value| config.set(name, Some(&value)))?;
        let log = Log::new(env);
        config.start(log.clone(), settings.trace.info);
        for line in report {
            log.ifh(|| line);
        }
        let simulation = config.simulation_path().map(String::from);
        let simulation = simulation.map(iface::Simulation::new);
        let session = Session::new(log.clone(), env.clone());
        let iface = interface.create(session, &config, ini_file.as_deref(), simulation);
        if let Some(i) = &iface {
            config.set("Interface", Some(&i.interface_name()));
            config.set("IfhVersion", Some(i.interface_ver_name()));
        }
        Ok(Ediabas {
            env: env.clone(),
            config,
            traps: Traps::new(log.clone()),
            log,
            iface,
            sgbd: Selection::default(),
            vm: Machine::new(),
            job: Run::default(),
            inputs: Inputs::default(),
            loaded: None,
            base: None,
            published: None,
            file_names: settings.file_names,
            float_cast: settings.float_cast,
            init_for_virtual_jobs: settings.init_for_virtual_jobs,
            clock: Box::new(|| chrono::Local::now().naive_local()),
            sleep: Box::new(std::thread::sleep),
            progress_fn: None,
            abort_fn: None,
        })
    }

    // ---- settings ------------------------------------------------------------------------------

    /// The interface after it has been told about changed settings
    pub(crate) fn iface(&mut self) -> Option<&mut (dyn EdInterface + 'static)> {
        let i = self.iface.as_deref_mut()?;
        i.session().update(self.traps.mask, self.config.live());
        Some(i)
    }

    /// Calls a function of the interface and raises its error.  If the program handles that itself,
    /// it is returned as inner error.
    pub(crate) fn call<T>(
        &mut self,
        f: impl FnOnce(&mut (dyn EdInterface + 'static)) -> iface::Result<T>,
    ) -> Result<Result<T, ErrorCode>, Fault> {
        let i = self.iface().ok_or(ProgramError::NoInterface)?;
        let r = f(i);
        if let Err(Failure::Code(e)) = r {
            i.session().log_once(e);
        }
        for e in i.session().take_noted() {
            // only for the trap bit and the callback, the interface has gone on already
            let _ = self.traps.apply(e);
        }
        match r {
            Ok(v) => Ok(Ok(v)),
            Err(Failure::Code(e)) => {
                self.traps.apply(e)?;
                Ok(Err(e))
            }
            Err(Failure::Malformed) => Err(ProgramError::Malformed.into()),
        }
    }

    /// Text of a setting, also of one that a program has stored
    pub fn setting(&self, name: &str) -> Option<&str> {
        self.config.get(name)
    }

    /// Details of an adapter, if it is connected and has the replacement firmware
    pub fn adapter_info(&mut self) -> AdapterInfo {
        let i = self.iface.as_mut();
        i.map_or_else(AdapterInfo::default, |i| i.adapter_info())
    }

    /// Is the connection to a control unit established?  Always `false` with Ethernet.
    pub fn ecu_connected(&self) -> bool {
        self.iface.as_ref().is_some_and(|i| i.ecu_connected())
    }

    /// Called for every error that is raised by a job
    pub fn on_error(&mut self, f: impl FnMut(ErrorCode) + Send + 'static) {
        self.traps.on_error = Some(Box::new(f));
    }

    /// Called with the percentage (-1 if unknown) and the text of a job that reports its progress
    pub fn on_progress(&mut self, f: impl FnMut(i32, &str) + Send + 'static) {
        self.progress_fn = Some(Box::new(f));
    }

    /// Asked before every instruction; `true` ends the job.
    pub fn on_abort(&mut self, f: impl FnMut() -> bool + Send + 'static) {
        self.abort_fn = Some(Box::new(f));
    }

    /// Replaces the wall clock seen by `date`, `time` and `ticks`.
    pub fn set_clock(&mut self, f: impl Fn() -> chrono::NaiveDateTime + Send + 'static) {
        self.clock = Box::new(f);
    }

    /// Replaces the sleep function used by `wait` and `waitex`.
    pub fn set_sleep(&mut self, f: impl FnMut(Duration) + Send + 'static) {
        self.sleep = Box::new(f);
    }

    // ---- jobs ----------------------------------------------------------------------------------

    /// Selects the SGBD of a control unit.  A group file is resolved by its identification job.
    pub fn load(&mut self, name: &str) -> Result<Ecu<'_>> {
        self.select(name, &Request::default())?;
        Ok(Ecu { ed: self })
    }

    /// Like [`load`](Self::load) with the arguments and the requested results of `request`, which
    /// apply to the identification job as well.
    pub fn select(&mut self, name: &str, request: &Request) -> Result<()> {
        request.check()?;
        for (name, args) in [
            ("ArgString", &request.args),
            ("ArgStringStd", &request.standard_args),
        ] {
            match args {
                Args::Text(list) if !list.is_empty() => self
                    .log
                    .write(LogLevel::Ifh, || format!("{name}: '{}'", list.join(";"))),
                Args::Binary(b) if !b.is_empty() => {
                    let name = name.replace("String", "Binary");
                    self.log.data(b, &name);
                }
                _ => {}
            }
        }
        self.inputs = Inputs::new(request);
        let r = self.resolve_sgbd_file(name);
        self.inputs.finish();
        r
    }

    /// Runs a job of the selected SGBD, see [`Ecu::job`].
    pub fn execute(&mut self, request: &Request) -> Result<Results> {
        request.check()?;
        self.inputs = Inputs::new(request);
        let r = self.run_job(&request.job, false);
        self.inputs.finish();
        r?;
        Ok(self.published.clone().unwrap_or_default())
    }

    /// The results of the job that ended last, also if it failed.  Standard jobs like
    /// INITIALISIERUNG count as well, if the job itself was not started.
    pub fn last_results(&self) -> Option<&Results> {
        self.published.as_ref()
    }

    /// The error raised last; it is reset at the start of a job.
    pub fn last_error(&self) -> ErrorCode {
        self.traps.last_error
    }

    /// The selected group file, empty if the SGBD was selected directly
    pub fn group_name(&self) -> &str {
        &self.sgbd.group
    }

    pub fn family_name(&self) -> &str {
        &self.sgbd.family
    }

    pub fn sgbd_file_name(&self) -> &str {
        &self.sgbd.file
    }

    fn set_sgbd_file_name(&mut self, name: String) {
        if !eq_ignore_case(&self.sgbd.file, &name) {
            self.sgbd.changed = true;
            self.sgbd.file = name;
            self.tell_sgbd();
        }
    }

    /// The interface looks for simulation data by the name of the SGBD.
    fn tell_sgbd(&mut self) {
        if let Some(i) = &mut self.iface {
            i.session().sgbd_name.clone_from(&self.sgbd.file);
        }
    }

    // ---- helpers for the opcodes ---------------------------------------------------------------

    /// `JobProgressInform`
    pub(crate) fn inform_progress(&mut self) {
        if let Some(f) = &mut self.progress_fn {
            f(self.job.progress.percent(), &self.job.progress.text);
        }
    }

    /// `CloseTableFs`
    pub(crate) fn close_table_file(&mut self) {
        self.job.table_file = TableFile::Main;
        self.job.table_index = -1;
        self.job.table_row = -1;
    }

    /// `SetTableFs`; the file stays selected even if its tables cannot be read
    pub(crate) fn set_table_file(&mut self, file: &Arc<Program>) -> Result<(), FileError> {
        self.job.table_file = TableFile::Other(None);
        self.job.table_file = TableFile::Other(Some(TableSet::read(file)?));
        Ok(())
    }

    /// `GetTableInfos(GetTableFs())`
    pub(crate) fn table_set(&mut self) -> Option<&mut TableSet> {
        match &mut self.job.table_file {
            TableFile::Other(t) => t.as_mut(),
            TableFile::Main => self.loaded.as_mut().map(|l| &mut l.tables),
        }
    }

    /// ECU addresses that replace functional addresses for some ELM327 adapters: column `ADR` of the
    /// table `GROBNAME`
    pub(crate) fn functional_addresses(&mut self) -> Vec<u8> {
        let lines = self.loaded.as_mut().map(|l| l.table_lines("GROBNAME"));
        let Some(Ok(Some(lines))) = lines else {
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

    // ---- SGBD handling -------------------------------------------------------------------------

    /// Opens the selected SGBD, after closing another one.
    pub(crate) fn open_sgbd(&mut self) -> Result<&mut Loaded> {
        if std::mem::take(&mut self.sgbd.changed) {
            self.close_sgbd()?;
        }
        if self.loaded.as_ref().is_none_or(|l| l.closed) {
            let loaded = self.read_sgbd()?;
            self.loaded = Some(loaded);
            if let Some(e) = self.iface.as_mut().and_then(|i| i.load_simulation()) {
                // the job starts nevertheless
                let _ = self.traps.report(e);
            }
        }
        self.loaded.as_mut().ok_or(Error::NotInitialized)
    }

    fn read_sgbd(&mut self) -> Result<Loaded> {
        let path = combine(self.config.ecu_path(), &self.sgbd.file);
        let Some(f) = Program::open(&path, &self.file_names) else {
            self.log.write(LogLevel::Error, || {
                format!("OpenSgbdFs file not found: {path}")
            });
            return Err(Error::file(path, FileError::NotFound));
        };
        let base = |name: &str| {
            let path = combine(self.config.ecu_path(), &(lower(name) + PRG_EXT));
            let jobs = match Program::open(&path, &self.file_names) {
                Some(b) => program::read_jobs(&b, Some(name)).map_err(|e| e.to_string()),
                None => Err(format!("file not found: {path}")),
            };
            jobs.unwrap_or_else(|e| {
                self.log
                    .write(LogLevel::Error, || format!("ReadAllJobs {e}"));
                Vec::new()
            })
        };
        Loaded::read(f, base).map_err(|e| Error::file(path.clone(), e))
    }

    /// `CloseSgbdFs`: runs ENDE if the SGBD has been initialized
    fn close_sgbd(&mut self) -> Result<()> {
        let r = if self.initialized() {
            self.exit_job()
        } else {
            Ok(())
        };
        if let Some(l) = &mut self.loaded {
            l.initialized = false;
            l.closed = true;
        }
        r?;
        if let Some(i) = &mut self.iface {
            if let Some(s) = i.simulation() {
                s.unload_interface();
            }
        }
        Ok(())
    }

    // ---- group resolution ------------------------------------------------------------------------

    /// `GetFileType`: 0 for group files
    fn file_type(&mut self, file: &str) -> Result<u32> {
        let dir = names::dir_name(file);
        let stem = file_stem(file);
        let exists = |ext: &str| {
            let p = combine(dir, &format!("{stem}{ext}"));
            names::real_file_name(&p, &self.file_names)
                .is_some_and(|r| Path::new(&r).is_file())
                .then_some(p)
        };
        let Some(path) = exists(PRG_EXT).or_else(|| exists(GRP_EXT)) else {
            self.log.write(LogLevel::Error, || {
                format!("GetFileType file not found: '{file}'")
            });
            return Err(Error::file(file, FileError::NotFound));
        };
        let r = Program::open(&path, &self.file_names)
            .ok_or(FileError::Unreadable)
            .and_then(|f| program::file_type(&f));
        r.map_err(|e| {
            self.log
                .write(LogLevel::Error, || format!("GetFileType Exception: '{e}'"));
            self.log.write(LogLevel::Error, || {
                format!("GetFileType file not found: '{file}'->'{path}'")
            });
            Error::file(path, e)
        })
    }

    /// `ResolveSgbdFile`: selects an SGBD; group files are resolved by running their identification
    fn resolve_sgbd_file(&mut self, file: &str) -> Result<()> {
        self.log
            .write(LogLevel::Info, || format!("ResolveSgbdFile: '{file}'"));
        let stem = lower(file_stem(file));
        if std::mem::take(&mut self.traps.occurred) {
            self.sgbd.resolved.clear();
        }
        if self.sgbd.resolved != stem {
            if let Err(e) = self.resolve(file, &stem) {
                self.log
                    .write(LogLevel::Info, || format!("ResolveSgbdFile Exception: {e}"));
                self.sgbd.group.clear();
                self.sgbd.family.clear();
                self.sgbd.file.clear();
                self.sgbd.resolved.clear();
                self.tell_sgbd();
                return Err(e);
            }
        }
        let name = self.sgbd.file.clone();
        self.log.write(LogLevel::Info, || {
            format!("ResolveSgbdFile resolved: '{name}'")
        });
        self.sgbd.resolved = stem;
        self.traps.occurred = false;
        Ok(())
    }

    fn resolve(&mut self, file: &str, stem: &str) -> Result<()> {
        let path = combine(self.config.ecu_path(), file);
        if self.file_type(&path)? != 0 {
            self.sgbd.group.clear();
            self.sgbd.family.clear();
            self.set_sgbd_file_name(format!("{stem}{PRG_EXT}"));
            return Ok(());
        }
        let (variant, family) = match self.sgbd.variants.get(stem) {
            Some(v) => (v.name.clone(), v.family.clone()),
            _ => {
                self.set_sgbd_file_name(format!("{stem}{GRP_EXT}"));
                let (variant, family) = self.ident_job()?;
                let variant = lower(&variant);
                if variant.is_empty() {
                    self.log.write(LogLevel::Error, || {
                        "ResolveSgbdFile: No variant found".into()
                    });
                    return Err(Error::NoVariant { group: stem.into() });
                }
                // the original remembers the file name instead of the family
                let known = Variant {
                    name: variant.clone(),
                    family: file.to_string(),
                };
                self.sgbd.variants.insert(stem.to_string(), known);
                (variant, lower(&family))
            }
        };
        self.sgbd.group = stem.to_string();
        self.sgbd.family = family;
        self.set_sgbd_file_name(format!("{variant}{PRG_EXT}"));
        Ok(())
    }

    // ---- standard jobs ---------------------------------------------------------------------------

    /// Runs `f` as standard job.
    fn as_std_job<T>(&mut self, f: impl FnOnce(&mut Self) -> Result<T>) -> Result<T> {
        let old = std::mem::replace(&mut self.inputs.standard, true);
        let r = f(self);
        self.inputs.standard = old;
        r
    }

    /// A result of the standard job that has just been executed
    fn std_result(&self, name: &str) -> Result<Option<&Value>> {
        let sets = self.published.as_ref().ok_or(Error::NotInitialized)?;
        Ok(sets
            .as_slice()
            .get(1)
            .and_then(|s| s.get(name))
            .map(|r| &r.data))
    }

    /// `ExecuteInitJob`
    fn init_job(&mut self) -> Result<()> {
        self.as_std_job(|e| {
            if let Err(x) = e.run_job(JOB_INIT, true) {
                e.log
                    .write(LogLevel::Error, || format!("executeInitJob Exception: {x}"));
                e.close_sgbd()?;
                return Err(x);
            }
            if e.std_result("DONE")? == Some(&Value::Int(1)) {
                if let Some(l) = &mut e.loaded {
                    l.initialized = true;
                }
                e.log.write(LogLevel::Info, || "executeInitJob ok".into());
                return Ok(());
            }
            e.log
                .write(LogLevel::Error, || "executeInitJob failed".into());
            e.close_sgbd()?;
            Ok(e.traps.report(ErrorCode::sys(10))?)
        })
    }

    /// `ExecuteExitJob`
    fn exit_job(&mut self) -> Result<()> {
        let exists = |l: &Loaded| l.jobs.get(JOB_EXIT).is_some();
        if !self.loaded.as_ref().is_some_and(exists) {
            return Ok(());
        }
        let r = self.as_std_job(|e| {
            e.traps.exit_job = true;
            e.run_job(JOB_EXIT, false).map_err(|x| {
                e.log
                    .write(LogLevel::Error, || format!("ExecuteExitJob Exception: {x}"));
                x
            })
        });
        self.traps.exit_job = false;
        r
    }

    /// `ExecuteIdentJob`: variant and family
    fn ident_job(&mut self) -> Result<(String, String)> {
        self.as_std_job(|e| {
            e.run_job(JOB_IDENT, false).map_err(|x| {
                e.log.write(LogLevel::Error, || {
                    format!("executeIdentJob Exception: {x}")
                });
                x
            })?;
            let text = |k: &str| {
                Ok::<_, Error>(match e.std_result(k)? {
                    Some(Value::Str(s)) => Some(s.clone()),
                    _ => None,
                })
            };
            let (family, variant) = (text("FAMILIE")?, text("VARIANTE")?);
            if let Some(f) = &family {
                e.log
                    .write(LogLevel::Info, || format!("executeIdentJob family: {f}"));
            }
            match &variant {
                Some(v) => e
                    .log
                    .write(LogLevel::Info, || format!("executeIdentJob ok: {v}")),
                None => e
                    .log
                    .write(LogLevel::Error, || "executeIdentJob failed".into()),
            }
            Ok((variant.unwrap_or_default(), family.unwrap_or_default()))
        })
    }

    // ---- job execution -----------------------------------------------------------------------------

    /// `ExecuteJobPrivate(jobName, recursive)`
    fn run_job(&mut self, name: &str, recursive: bool) -> Result<()> {
        if self.log.enabled(LogLevel::Ifh) {
            let (args, sgbd) = (self.inputs.active().to_string(), &self.sgbd.file);
            let text = format!("executeJob('{sgbd}'): '{name}' {args}");
            self.log.write(LogLevel::Ifh, || text);
        }
        let l = self.open_sgbd()?;
        let bip = l.version.bip;
        let (program, job) = (l.program.clone(), l.jobs.get(name).cloned());
        self.log.write(LogLevel::Info, || {
            format!("Version BIP={bip:08X}, EDIABAS={bip:08X}")
        });
        if bip > BIP_VERSION {
            return Ok(self.traps.report(ErrorCode::bip(9))?);
        }
        match job {
            None => match vjobs::find(name) {
                Some(v) => self.run_vjob(v)?,
                None => return Ok(self.traps.report(ErrorCode::sys(8))?),
            },
            Some(job) => match &job.base {
                Some(base) => self.run_inherited(base, &job, recursive)?,
                None => self.interpret(&program, &job, recursive)?,
            },
        }
        self.log
            .write(LogLevel::Info, || "executeJob successfull".into());
        Ok(())
    }

    fn run_inherited(&mut self, base: &str, job: &JobInfo, recursive: bool) -> Result<()> {
        let path = combine(self.config.ecu_path(), &(lower(base) + PRG_EXT));
        let r = match Program::open(&path, &self.file_names) {
            None => Err(Error::file(path.clone(), FileError::BaseNotFound)),
            Some(f) => {
                self.base = Some(f.clone());
                self.interpret(&f, job, recursive).map_err(|e| {
                    self.log.write(LogLevel::Error, || {
                        format!("executeJob base job exception: {e}")
                    });
                    e
                })
            }
        };
        self.close_table_file();
        self.base = None;
        if r.is_err() {
            self.log.write(LogLevel::Error, || {
                format!("ExecuteJobPrivate file not found: {path}")
            });
        }
        r
    }

    fn initialized(&self) -> bool {
        self.loaded.as_ref().is_some_and(|l| l.initialized)
    }

    /// `ExecuteJobPrivate(fs, jobInfo, recursive)`
    fn interpret(&mut self, program: &Program, job: &JobInfo, recursive: bool) -> Result<()> {
        if !self.initialized() && !recursive {
            self.init_job()?;
        }
        self.cancel_transmission(false);
        self.published = None;
        self.job = Run::default();
        let stem = file_stem(&self.sgbd.file).to_string();
        self.config.set("BipEcuFile", Some(&stem));
        self.traps.reset();
        self.vm.start(job.offset, job.array_size);

        let r = self.interpret_loop(program, job);
        if let Err(e) = &r {
            self.log
                .write(LogLevel::Error, || format!("executeJob Exception: {e}"));
        }
        self.close_table_file();
        self.job.files = Default::default();
        self.publish_results(&job.name, job.base.as_deref());
        r
    }

    fn cancel_transmission(&mut self, cancel: bool) {
        if let Some(i) = self.iface() {
            i.transmit_cancel(cancel);
        }
    }

    fn interpret_loop(&mut self, program: &Program, job: &JobInfo) -> Result<()> {
        if job.base.is_none() && self.loaded.as_ref().is_none_or(|l| l.closed) {
            // INITIALISIERUNG failed with an error that it had masked itself
            return Err(Error::NotInitialized);
        }
        while !self.job.end {
            let address = self.vm.pc;
            let at = || Location {
                job: job.name.clone(),
                base: job.base.clone(),
                address,
            };
            let step = self.vm.decode(program).map_err(|e| e.at(at))?;
            if self.abort_fn.as_mut().is_some_and(|f| f()) {
                self.cancel_transmission(true);
                return Err(Error::Aborted);
            }
            self.step(step).map_err(|e| e.at(at))?;
        }
        if !self.job.results.is_empty() {
            self.job.sets.push(std::mem::take(&mut self.job.results));
        }
        Ok(())
    }

    /// Adds the system results as set 0 and makes the results of the job available.
    fn publish_results(&mut self, job: &str, base: Option<&str>) {
        let system = self.system_results(job, base, self.job.sets.len());
        let mut sets = vec![system];
        sets.append(&mut self.job.sets);
        self.published = Some(Results::new(sets));
        self.config.set("BipEcuFile", None);
    }

    /// `CreateSystemResultDict`
    fn system_results(&mut self, job: &str, base: Option<&str>, count: usize) -> ResultSet {
        let sim = self
            .iface()
            .and_then(|i| i.simulation())
            .map(|s| s.status());
        let stem = file_stem(&self.sgbd.file);
        let mut set = ResultSet::new();
        let mut add = |r: ResultData| {
            set.insert(r.name.clone(), r);
        };
        add(ResultData::str("VARIANTE", upper(stem)));
        add(ResultData::str("GRUPPE", lower(&self.sgbd.group)));
        add(ResultData::str("FAMILIE", lower(&self.sgbd.family)));
        add(ResultData::str("OBJECT", base.unwrap_or(stem)));
        add(ResultData::str("JOBNAME", job));
        add(ResultData::int(ResultType::W, "SAETZE", count as i64));
        if self.config.value("SystemResults") == Some(true) {
            add(ResultData::str("JOBSTATUS", self.job.status.clone()));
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
        for (k, v) in &self.job.sys_results {
            set.entry(k.clone()).or_insert_with(|| v.clone());
        }
        set
    }

    /// `ExecuteVJob`
    fn run_vjob(&mut self, name: &str) -> Result<()> {
        if !self.initialized() && self.init_for_virtual_jobs {
            self.init_job()?;
        }
        self.job.sets.clear();
        self.published = None;
        let stem = file_stem(&self.sgbd.file).to_string();
        self.config.set("BipEcuFile", Some(&stem));
        let arg = self.inputs.active().strings.first();
        let r = match &mut self.loaded {
            Some(l) => vjobs::run(l, name, arg.map(String::as_str), &mut self.job.sets)
                .map_err(|e| Error::file(self.sgbd.file.clone(), e)),
            None => Err(Error::NotInitialized),
        };
        if let Err(e) = &r {
            self.log
                .write(LogLevel::Error, || format!("executeVJob Exception: {e}"));
        }
        self.publish_results(name, None);
        r
    }
}

/// Runs the exit job; errors are ignored.
impl Drop for Ediabas {
    fn drop(&mut self) {
        self.abort_fn = None;
        let _ = self.close_sgbd();
        if self.iface.is_some() {
            let _ = self.call(|i| i.disconnect());
        }
        self.log.close();
    }
}
