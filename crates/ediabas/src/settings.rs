//! Settings of an instance and their text form.
//!
//! The original keeps all settings as text, and programs read and change them by name.  Here the
//! text is only the outer form: [`Settings`] and the structures of the interfaces have a field with
//! a proper type for each setting, and the names are listed once, next to the field.

use crate::config::Config;
use crate::dotnet::{eq_ignore_case, format_f64, FloatCast};
use crate::error::{Error, Result};
use crate::format::{string_to_float, string_to_value};
use crate::iface::Interface;
use crate::ini::IniFile;
use crate::log::LogLevel;
use crate::names::{self, combine, FileNames};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// EDIABAS version reported by this library.
pub const EDIABAS_VERSION: &str = "7.7.3";

/// A type with a text form.  Like in the original, unreadable text is 0 or the default.
pub(crate) trait Setting: Sized {
    fn parse(text: &str) -> Self;
    fn text(&self) -> Result<String>;
}

fn number(text: &str) -> i32 {
    string_to_value(text).0 as i32
}

macro_rules! numbers {
    ($($t:ty),*) => {$(
        impl Setting for $t {
            fn parse(text: &str) -> Self {
                number(text) as $t
            }
            fn text(&self) -> Result<String> {
                Ok(self.to_string())
            }
        }
        /// Negative numbers stand for `None`.
        impl Setting for Option<$t> {
            fn parse(text: &str) -> Self {
                Some(number(text)).filter(|v| *v >= 0).map(|v| v as $t)
            }
            fn text(&self) -> Result<String> {
                Ok(self.map_or("-1".into(), |v| v.to_string()))
            }
        }
    )*};
}
numbers!(u8, u16, i32);

impl Setting for bool {
    fn parse(text: &str) -> Self {
        string_to_value(text).0 != 0
    }
    fn text(&self) -> Result<String> {
        Ok(if *self { "1" } else { "0" }.into())
    }
}

impl Setting for f64 {
    fn parse(text: &str) -> Self {
        string_to_float(text).0
    }
    fn text(&self) -> Result<String> {
        Ok(format_f64(*self))
    }
}

/// Milliseconds; there are no negative times.
impl Setting for Duration {
    fn parse(text: &str) -> Self {
        crate::iface::millis(number(text))
    }
    fn text(&self) -> Result<String> {
        Ok(self.as_millis().to_string())
    }
}

impl Setting for String {
    fn parse(text: &str) -> Self {
        text.into()
    }
    fn text(&self) -> Result<String> {
        Ok(self.clone())
    }
}

impl Setting for PathBuf {
    fn parse(text: &str) -> Self {
        text.into()
    }
    fn text(&self) -> Result<String> {
        Ok(path_text(self)?.into())
    }
}

impl Setting for Option<PathBuf> {
    fn parse(text: &str) -> Self {
        Some(text.into())
    }
    fn text(&self) -> Result<String> {
        self.as_ref().map_or(Ok(String::new()), Setting::text)
    }
}

impl Setting for Option<LogLevel> {
    fn parse(text: &str) -> Self {
        match number(text) {
            ..=0 => None,
            1 => Some(LogLevel::Ifh),
            2 => Some(LogLevel::Error),
            _ => Some(LogLevel::Info),
        }
    }
    fn text(&self) -> Result<String> {
        Ok(self.map_or(0, |l| l as i32).to_string())
    }
}

pub(crate) fn path_text(path: &Path) -> Result<&str> {
    path.to_str()
        .ok_or_else(|| Error::invalid(format!("Path is not valid Unicode: {}", path.display())))
}

/// Defines a structure whose fields have a default and the names of a setting.  The first name with
/// a value counts, the last one is used for writing.
macro_rules! settings {
    ($(#[$meta:meta])* pub struct $name:ident {$(
        $(#[$doc:meta])* $field:ident: $type:ty = $default:expr $(, [$($key:literal),+])?;
    )*}) => {
        $(#[$meta])*
        #[derive(Clone, Debug)]
        pub struct $name {
            $($(#[$doc])* pub $field: $type,)*
        }

        impl Default for $name {
            fn default() -> Self {
                $name { $($field: $default,)* }
            }
        }

        impl $name {
            /// Passes on the fields that are not at their default.
            pub(crate) fn write(
                &self,
                set: &mut dyn FnMut(&str, String),
            ) -> $crate::error::Result<()> {
                let std = Self::default();
                $($(if self.$field != std.$field {
                    let name = [$($key),+].last().unwrap_or(&"");
                    set(name, $crate::settings::Setting::text(&self.$field)?);
                })?)*
                Ok(())
            }

            /// Fields that are at their default take the value of the setting, if there is one.
            pub(crate) fn read(&mut self, get: &dyn Fn(&str) -> Option<String>) {
                let std = Self::default();
                $($(if self.$field == std.$field {
                    if let Some(text) = [$($key),+].iter().find_map(|k| get(k)) {
                        self.$field = $crate::settings::Setting::parse(&text);
                    }
                })?)*
            }
        }
    };
}
pub(crate) use settings;

settings! {
    /// The trace file, which has the format of the original.
    pub struct Trace {
        /// `None` turns the trace off.
        level: Option<LogLevel> = None, ["IfhTrace"];
        /// Directory of the file; there is no trace without it.
        dir: Option<PathBuf> = None, ["TracePath"];
        file_name: String = "ifh.trc".into(), ["IfhTraceName"];
        /// Continues an existing file, if it is not older than an hour.
        append: bool = false, ["AppendTrace"];
        /// Faster, but the last lines are missing after a crash.
        buffered: bool = true, ["IfhTraceBuffering"];
        /// Additional line in the header of the file
        info: Option<String> = None;
    }
}

impl Trace {
    /// Names of the settings that cannot be changed with `LockTrace=1`
    pub(crate) const NAMES: [&str; 7] = [
        "APITRACE",
        "IFHTRACE",
        "TRACEPATH",
        "TRACEBUFFERING",
        "APPENDTRACE",
        "IFHTRACENAME",
        "APITRACENAME",
    ];
}

/// Settings of a new [`Ediabas`](crate::Ediabas) instance.
///
/// A value comes from the first of these places that has one:
///
/// 1. a field of this structure, or of the interface, that is not at its default
/// 2. [`set`](Self::set)
/// 3. the configuration file
/// 4. `EDIABAS.INI` in the directory of the running program
///
/// ```
/// # use ediabas::{LogLevel, Settings, Trace};
/// let mut settings = Settings {
///     ecu_path: Some("/path/to/ecu".into()),
///     trace: Trace {
///         level: Some(LogLevel::Ifh),
///         dir: Some("/tmp/trace".into()),
///         ..Default::default()
///     },
///     ..Default::default()
/// };
/// settings.set("EnetTimeoutConnect", "2000");
/// ```
#[derive(Clone, Debug)]
pub struct Settings {
    /// Configuration in the XML format of the original.  The default is `EdiabasLib.config` in the
    /// directory of the running program, if it exists.
    pub config_file: Option<PathBuf>,
    /// Directory of the `.prg` and `.grp` files; the default is that of the running program.
    pub ecu_path: Option<PathBuf>,
    /// Directory with `.sim` files, which give the answers instead of a vehicle
    pub simulation: Option<PathBuf>,
    /// Names of the files for the interface, tried before that of the interface itself.  They can
    /// contain `*`.
    pub simulation_interfaces: Vec<String>,
    pub trace: Trace,
    /// Repeats telegrams without an answer as often as the program asks for.
    pub retries: bool,
    /// Adds the status of the job and of the voltages to the system results.
    pub system_results: bool,
    /// How the names of the program files are stored
    pub file_names: FileNames,
    /// Conversion of numbers that are out of range
    pub float_cast: FloatCast,
    /// Runs INITIALISIERUNG before virtual jobs like `_JOBS` as well.
    pub init_for_virtual_jobs: bool,
    /// Other settings of the original by their names, see [`set`](Self::set)
    pub others: Vec<(String, String)>,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            config_file: None,
            ecu_path: None,
            simulation: None,
            simulation_interfaces: Vec::new(),
            trace: Trace::default(),
            retries: true,
            system_results: true,
            file_names: FileNames::default(),
            float_cast: FloatCast::default(),
            init_for_virtual_jobs: true,
            others: Vec::new(),
        }
    }
}

impl Settings {
    /// Either a list `name=value;name=value` or `@` and the path of a configuration file, like the
    /// constructor of the original takes it
    pub fn parse(text: &str) -> Self {
        let mut s = Settings::default();
        if let Some(file) = text.strip_prefix('@') {
            s.config_file = Some(file.into());
        } else {
            for (name, value) in text.split(';').filter_map(|w| w.split_once('=')) {
                s.set(name, value);
            }
        }
        s
    }

    /// Any setting of the original by its name.  Names that are not known are available to the
    /// programs.  A configuration file with `LockTrace=1` keeps its settings of the trace.
    pub fn set(&mut self, name: impl Into<String>, value: impl Into<String>) -> &mut Self {
        self.others.push((name.into(), value.into()));
        self
    }

    /// The interface that is selected by the setting `Interface`; `STD:OBD` without it
    pub fn interface(&self) -> Result<Interface> {
        match Sources::read(self)?.config.get("Interface") {
            None | Some("") => Ok(Interface::default()),
            Some(name) => name.parse(),
        }
    }

    /// Passes on the fields that are not at their default.
    fn write(&self, set: &mut dyn FnMut(&str, String)) -> Result<()> {
        self.trace.write(set)?;
        if let Some(p) = &self.ecu_path {
            set("EcuPath", p.text()?);
        }
        if let Some(p) = &self.simulation {
            set("SimulationPath", p.text()?);
            set("Simulation", true.text()?);
        }
        if !self.simulation_interfaces.is_empty() {
            set("SimulationInterfaces", self.simulation_interfaces.join(","));
        }
        for (name, on) in [
            ("RetryComm", self.retries),
            ("SystemResults", self.system_results),
        ] {
            if !on {
                set(name, on.text()?);
            }
        }
        Ok(())
    }
}

/// The configuration that results from [`Settings`] and the files
pub(crate) struct Sources {
    pub config: Config,
    /// Path of EDIABAS.INI, if there is one
    pub ini_file: Option<String>,
    /// Where the configuration comes from, for the trace
    pub report: Vec<String>,
}

impl Sources {
    pub fn read(settings: &Settings) -> Result<Self> {
        let mut config = Config::default();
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
            config.set(k, Some(v));
        }
        let dir = std::env::current_exe()
            .ok()
            .and_then(|p| Some(p.parent()?.to_str()?.to_string()))
            .unwrap_or_default();
        config.set("EcuPath", Some(&dir));
        let file = match &settings.config_file {
            Some(f) => path_text(f)?.to_string(),
            None => combine(&dir, "EdiabasLib.config"),
        };
        let mut details = Vec::new();
        let mut report = vec![format!("EDIABAS assembly path: '{dir}'")];
        let ini_file = Some(combine(&dir, "EDIABAS.INI")).filter(|i| Path::new(i).is_file());
        if let Some(path) = &ini_file {
            for (name, value) in read_ini(path) {
                details.push(format!(
                    "SetConfigPropertyFromIni: Property={name}, Value={value}"
                ));
                config.set(name, Some(&value));
            }
            report.push(format!("EDIABAS ini file: '{path}'"));
        }
        if let Some(list) = read_xml(&file) {
            config.set("EdiabasIniPath", Some(names::dir_name(&file)));
            for (name, value) in list {
                details.push(format!(
                    "ReadAllSettingsProperties: Property={name}, Value={value}"
                ));
                config.set(&name, Some(&value));
            }
        }
        if !file.is_empty() {
            report.push(format!("EDIABAS config file: '{file}'"));
        }
        report.append(&mut details);
        config.end_of_files();
        for (name, value) in &settings.others {
            config.set(name, Some(value));
        }
        settings.write(&mut |name, value| config.set(name, Some(&value)))?;
        Ok(Sources {
            config,
            ini_file,
            report,
        })
    }
}

/// `ReadIniSettings`
fn read_ini(path: &str) -> Vec<(&'static str, String)> {
    let Ok(ini) = IniFile::load(path) else {
        return Vec::new();
    };
    let names = [
        "Interface",
        "EcuPath",
        "ApiTrace",
        "IfhTrace",
        "TraceBuffering",
    ];
    names
        .into_iter()
        .filter_map(|n| Some((n, ini.get("Configuration", n)?.to_string())))
        .filter(|(_, v)| !v.is_empty())
        .collect()
}

/// The `/configuration/appSettings/add` entries of a configuration file
fn read_xml(path: &str) -> Option<Vec<(String, String)>> {
    if !Path::new(path).is_file() {
        return None;
    }
    let text = std::fs::read_to_string(path).ok()?;
    let opt = roxmltree::ParsingOptions {
        allow_dtd: true,
        ..Default::default()
    };
    let text = text.trim_start_matches('\u{FEFF}');
    let doc = roxmltree::Document::parse_with_options(text, opt).ok()?;
    let named = |n: &roxmltree::Node, name: &str| n.is_element() && n.tag_name().name() == name;
    let root = Some(doc.root_element()).filter(|n| named(n, "configuration"));
    let settings = root.and_then(|r| r.children().find(|n| named(n, "appSettings")));
    let entry = |n: roxmltree::Node| {
        let get = |name| n.attribute(name).map(String::from);
        Some((get("key")?, get("value")?))
    };
    Some(settings.map_or(Vec::new(), |s| {
        s.children()
            .filter(|n| n.is_element() && eq_ignore_case(n.tag_name().name(), "add"))
            .filter_map(entry)
            .collect()
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::iface::{Enet, Obd, Port};

    /// Every value that is not a default survives as text.
    #[test]
    fn text_form_keeps_the_values() {
        type Write<'a> = &'a dyn Fn(&mut dyn FnMut(&str, String)) -> Result<()>;
        let texts = |write: Write| {
            let mut list: Vec<(String, String)> = Vec::new();
            write(&mut |k, v| list.push((k.into(), v))).unwrap();
            list
        };
        let get = |list: &[(String, String)], name: &str| {
            Some(list.iter().find(|t| t.0 == name)?.1.clone())
        };
        let obd = Obd {
            port: Port::DeepObdWifi(Some("10.0.0.1".into())),
            battery_voltage: 11000,
            disabled_concepts: vec![2, 0x10C],
            add_receive_timeout: Duration::from_millis(35),
            dtr_time_com: 0.75,
            dtc_status_override: Some(0x2C),
            ..Default::default()
        };
        let list = texts(&|set| obd.write(set));
        assert_eq!(list.len(), 6);
        let mut read = Obd::default();
        read.read(&|n| get(&list, n));
        assert_eq!(format!("{read:?}"), format!("{obd:?}"));

        assert!(texts(&|set| Enet::default().write(set)).is_empty());
        let trace = Trace {
            level: Some(LogLevel::Error),
            dir: Some("x".into()),
            append: true,
            ..Default::default()
        };
        let list = texts(&|set| trace.write(set));
        let mut read = Trace::default();
        read.read(&|n| get(&list, n));
        assert_eq!(format!("{read:?}"), format!("{trace:?}"));
    }

    #[test]
    fn fields_take_precedence() {
        let mut s = Settings::parse("EcuPath=/a;Name=1;RetryComm=0;AppendTrace=1");
        let config = |s: &Settings| Sources::read(s).unwrap().config;
        assert_eq!(config(&s).get("EcuPath"), Some("/a"));
        assert_eq!(config(&s).get("NAME"), Some("1"));
        assert_eq!(config(&s).get("RetryComm"), Some("0"));
        s.ecu_path = Some("/b".into());
        s.trace.level = Some(LogLevel::Info);
        assert_eq!(config(&s).get("EcuPath"), Some("/b"));
        assert_eq!(config(&s).get("IfhTrace"), Some("3"));
    }

    #[test]
    fn unreadable_text_is_zero() {
        assert_eq!(<u16 as Setting>::parse("x"), 0);
        assert_eq!(<Option<u16> as Setting>::parse("-1"), None);
        assert_eq!(<Option<u16> as Setting>::parse("0x7E0"), Some(0x7E0));
        assert_eq!(<Duration as Setting>::parse("-5"), Duration::ZERO);
        assert_eq!(
            <Option<LogLevel> as Setting>::parse("7"),
            Some(LogLevel::Info)
        );
    }
}
