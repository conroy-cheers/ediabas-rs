//! Typed layer over [`Ediabas`]: a builder for the settings, a builder for jobs and typed results.
//!
//! It only calls the public functions of [`Ediabas`], which follow the original; both can be mixed.
//!
//! ```no_run
//! use ediabas::{Ediabas, Interface, Port};
//!
//! # fn main() -> ediabas::Result<()> {
//! let mut ed = Ediabas::builder()
//!     .ecu_path("/path/to/ecu")
//!     .interface(Interface::Obd(Port::Serial("/dev/ttyUSB0".into())))
//!     .build()?;
//! ed.resolve_sgbd_file("d_motor")?;
//! let results = ed.job("STATUS_MOTORDREHZAHL").run()?;
//! let speed: f64 = results.get("STAT_MOTORDREHZAHL_WERT")?;
//! # Ok(())
//! # }
//! ```

use crate::dotnet::upper;
use crate::ediabas::{Ediabas, ResultSet};
use crate::env::Environment;
use crate::error::{Error, Result};
use crate::format::{ResultData, ResultType, Value};
use crate::iface::enet::EnetInterface;
use crate::iface::obd::{Kind, LineFeatures, ObdInterface};
use crate::iface::s29::CertificateSource;
use std::fmt;
use std::path::{Path, PathBuf};

/// What an OBD, EDIC or ADS interface is connected to (`ObdComPort`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum Port {
    /// The setting `ObdComPort` of the configuration, if there is one; sufficient for a simulation.
    #[default]
    Configured,
    /// Serial port, for example `/dev/ttyUSB0` or `COM3`
    Serial(String),
    /// Adapter with the replacement firmware at a Bluetooth serial port, for example `/dev/rfcomm0`
    Bluetooth(String),
    /// Adapter with the replacement firmware in the network: `<ip>` or `<ip>:<port>`.  `None` stands
    /// for an adapter this computer has a direct wireless connection to: `192.168.4.1` in the
    /// network of an ESP-Link module, `192.168.0.10` otherwise.
    DeepObdWifi(Option<String>),
    /// ELM327 compatible adapter in the network: `<ip>` or `<ip>:<port>`.  `None` stands for the
    /// address `192.168.0.10`, which these adapters usually have.
    Elm327Wifi(Option<String>),
}

fn with_address(kind: &str, address: Option<&str>) -> String {
    address.map_or(kind.into(), |a| format!("{kind}:{a}"))
}

impl Port {
    fn setting(&self) -> Option<String> {
        match self {
            Port::Configured => None,
            Port::Serial(p) => Some(p.clone()),
            Port::Bluetooth(p) => Some(format!("BLUETOOTH:{p}")),
            Port::DeepObdWifi(a) => Some(with_address("DEEPOBDWIFI", a.as_deref())),
            Port::Elm327Wifi(a) => Some(with_address("ELM327WIFI", a.as_deref())),
        }
    }
}

/// The interface between the interpreter and the vehicle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Interface {
    /// `STD:OBD`
    Obd(Port),
    /// `EDIC`
    Edic(Port),
    /// `ADS`
    Ads(Port),
    /// `ENET` with the setting `EnetRemoteHost`: an address, or `auto` to search the vehicle.
    /// `None` leaves the setting to the configuration.
    Enet(Option<String>),
}

impl Default for Interface {
    fn default() -> Self {
        Interface::Obd(Port::Configured)
    }
}

/// Settings of a new [`Ediabas`] instance, see [`Ediabas::builder`].
#[derive(Clone, Debug, Default)]
#[must_use]
pub struct Builder {
    env: Environment,
    config_file: Option<PathBuf>,
    ecu_path: Option<PathBuf>,
    simulation: Option<PathBuf>,
    settings: Vec<(String, String)>,
    interface: Interface,
    line_features: Option<LineFeatures>,
    certificate_source: Option<CertificateSource>,
}

fn path_text(path: &Path) -> Result<&str> {
    path.to_str()
        .ok_or_else(|| Error::msg(format!("Path is not valid Unicode: {}", path.display())))
}

impl Builder {
    /// Shares memory and connections with the other instances of this environment.  Without it the
    /// instance is on its own.
    pub fn environment(mut self, env: &Environment) -> Self {
        self.env = env.clone();
        self
    }

    /// Directory of the `.prg` and `.grp` files
    pub fn ecu_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.ecu_path = Some(path.into());
        self
    }

    /// Answers come from the `.sim` files in this directory instead of a vehicle.
    pub fn simulation(mut self, path: impl Into<PathBuf>) -> Self {
        self.simulation = Some(path.into());
        self
    }

    /// Reads an `EdiabasLib.config` file.  The other settings take precedence over it.
    pub fn config_file(mut self, path: impl Into<PathBuf>) -> Self {
        self.config_file = Some(path.into());
        self
    }

    /// Any setting of the original by its name, for example `("IfhTrace", "3")`.  The settings with
    /// a function of their own take precedence.
    pub fn config(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.settings.push((name.into(), value.into()));
        self
    }

    /// The default is [`Interface::Obd`] with [`Port::Configured`].
    pub fn interface(mut self, interface: Interface) -> Self {
        self.interface = interface;
        self
    }

    /// Abilities of the cable at a serial port.  The default is that of the original, which does not
    /// suit plain K-line cables for protocols with a 5 baud initialization.
    pub fn line_features(mut self, features: LineFeatures) -> Self {
        self.line_features = Some(features);
        self
    }

    /// Issues the certificates for the authentication by service 29 while a connection is made, if
    /// the setting `selectCertificate` is empty.  Only for [`Interface::Enet`].
    pub fn certificate_source(mut self, source: CertificateSource) -> Self {
        self.certificate_source = Some(source);
        self
    }

    pub fn build(self) -> Result<Ediabas> {
        let config = match &self.config_file {
            Some(f) => Some(format!("@{}", path_text(f)?)),
            None => None,
        };
        let mut ed = Ediabas::new(&self.env, config.as_deref());
        for (name, value) in &self.settings {
            ed.set_config(name, Some(value))?;
        }
        if let Some(p) = &self.ecu_path {
            ed.set_config("EcuPath", Some(path_text(p)?))?;
        }
        if let Some(p) = &self.simulation {
            ed.set_config("SimulationPath", Some(path_text(p)?))?;
            ed.set_config("Simulation", Some("1"))?;
        }
        let (kind, port) = match self.interface {
            Interface::Obd(p) => (Kind::Obd, p),
            Interface::Edic(p) => (Kind::Edic, p),
            Interface::Ads(p) => (Kind::Ads, p),
            Interface::Enet(host) => {
                if self.line_features.is_some() {
                    return Err(Error::msg("Line features need a serial interface"));
                }
                if let Some(h) = host {
                    ed.set_config("EnetRemoteHost", Some(&h))?;
                }
                let mut interface = EnetInterface::new();
                interface.set_certificate_source(self.certificate_source);
                ed.set_interface(Box::new(interface))?;
                return Ok(ed);
            }
        };
        if self.certificate_source.is_some() {
            return Err(Error::msg("Certificates need an Ethernet interface"));
        }
        if let Some(p) = port.setting() {
            ed.set_config("ObdComPort", Some(&p))?;
        }
        let mut interface = ObdInterface::new(kind);
        if let Some(f) = self.line_features {
            interface.set_line_features(f);
        }
        ed.set_interface(Box::new(interface))?;
        Ok(ed)
    }
}

/// A job with its arguments, see [`Ediabas::job`].
#[must_use = "a job does nothing until `run` is called"]
pub struct Job<'a> {
    ed: &'a mut Ediabas,
    name: &'a str,
    args: Args,
    results: Vec<String>,
}

enum Args {
    Text(Vec<String>),
    Binary(Vec<u8>),
}

impl<'a> Job<'a> {
    /// Adds an argument.  It must not contain `;`, which separates arguments.  Characters outside
    /// code page 1252 are lost.  Replaces a binary argument.
    pub fn arg(mut self, arg: impl fmt::Display) -> Self {
        let arg = arg.to_string();
        match &mut self.args {
            Args::Text(list) => list.push(arg),
            Args::Binary(_) => self.args = Args::Text(vec![arg]),
        }
        self
    }

    /// Passes these bytes instead of text arguments.
    pub fn binary_arg(mut self, data: impl Into<Vec<u8>>) -> Self {
        self.args = Args::Binary(data.into());
        self
    }

    /// Asks for this result; without a request the job returns all of its results.
    pub fn result(mut self, name: impl Into<String>) -> Self {
        self.results.push(name.into());
        self
    }

    /// Executes the job in the current SGBD.
    pub fn run(self) -> Result<Results<'a>> {
        if let Some(r) = self.results.iter().find(|r| r.contains(';')) {
            return Err(Error::msg(format!("Result name contains ';': '{r}'")));
        }
        match &self.args {
            Args::Binary(data) => self.ed.set_arg_binary(data)?,
            Args::Text(list) => {
                if let Some(a) = list.iter().find(|a| a.contains(';')) {
                    return Err(Error::msg(format!("Argument contains ';': '{a}'")));
                }
                self.ed.set_arg_string(&list.join(";"))?;
            }
        }
        let done = self
            .ed
            .set_results_requests(&self.results.join(";"))
            .and_then(|()| self.ed.execute_job(self.name));
        // the requests belong to this job, not to later calls of `execute_job`
        self.ed.set_results_requests("")?;
        done?;
        Ok(Results {
            sets: self.ed.result_sets().unwrap_or_default(),
        })
    }
}

/// The results of a job.
#[derive(Clone, Copy, Debug)]
pub struct Results<'a> {
    sets: &'a [ResultSet],
}

impl<'a> Results<'a> {
    /// The system results: `VARIANTE`, `JOBNAME`, `SAETZE` ...
    pub fn system(&self) -> Option<Record<'a>> {
        self.sets.first().map(Record)
    }

    /// The result sets of the job
    pub fn sets(&self) -> impl ExactSizeIterator<Item = Record<'a>> + 'a {
        self.sets.get(1..).unwrap_or_default().iter().map(Record)
    }

    /// A value of the first result set that has a result of this name
    pub fn get<T: FromResult<'a>>(&self, name: &str) -> Result<T, ResultError> {
        self.sets()
            .find(|s| s.raw(name).is_some())
            .ok_or_else(|| ResultError::Missing(name.into()))?
            .get(name)
    }
}

/// One result set.  Names ignore case.
#[derive(Clone, Copy, Debug)]
pub struct Record<'a>(&'a ResultSet);

impl<'a> Record<'a> {
    pub fn raw(&self, name: &str) -> Option<&'a ResultData> {
        self.0.get(&upper(name))
    }

    pub fn get<T: FromResult<'a>>(&self, name: &str) -> Result<T, ResultError> {
        let data = self
            .raw(name)
            .ok_or_else(|| ResultError::Missing(name.into()))?;
        T::from_result(data).ok_or_else(|| ResultError::Type {
            name: name.into(),
            found: data.res_type,
            wanted: std::any::type_name::<T>(),
        })
    }

    /// All results in the order in which the job wrote them
    pub fn iter(&self) -> impl ExactSizeIterator<Item = &'a ResultData> + 'a {
        self.0.values()
    }
}

/// Types that a result can be read as.  There is no conversion between numbers and text or between
/// integers and floating point numbers; integers have to fit.
pub trait FromResult<'a>: Sized {
    fn from_result(result: &'a ResultData) -> Option<Self>;
}

macro_rules! integers {
    ($($t:ty)*) => {$(
        impl FromResult<'_> for $t {
            fn from_result(result: &ResultData) -> Option<Self> {
                match (result.res_type, &result.data) {
                    // the only unsigned type that uses all bits of the `i64`
                    (ResultType::Q, Value::Int(v)) => v.cast_unsigned().try_into().ok(),
                    (_, Value::Int(v)) => (*v).try_into().ok(),
                    _ => None,
                }
            }
        }
    )*};
}
integers!(i8 i16 i32 i64 u8 u16 u32 u64);

macro_rules! from_variant {
    ($($t:ty: $variant:ident($v:ident) => $e:expr;)*) => {$(
        impl<'a> FromResult<'a> for $t {
            fn from_result(result: &'a ResultData) -> Option<Self> {
                match &result.data {
                    Value::$variant($v) => Some($e),
                    _ => None,
                }
            }
        }
    )*};
}
from_variant! {
    f64: Float(v) => *v;
    &'a str: Str(v) => v;
    String: Str(v) => v.clone();
    &'a [u8]: Bin(v) => v;
    Vec<u8>: Bin(v) => v.clone();
}

/// Why a result cannot be read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ResultError {
    Missing(String),
    Type {
        name: String,
        found: ResultType,
        wanted: &'static str,
    },
}

impl fmt::Display for ResultError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ResultError::Missing(name) => write!(f, "No result '{name}'"),
            ResultError::Type {
                name,
                found,
                wanted,
            } => write!(f, "Result '{name}' ({found}) does not fit into {wanted}"),
        }
    }
}

impl std::error::Error for ResultError {}

impl From<ResultError> for Error {
    fn from(e: ResultError) -> Self {
        Error::msg(e.to_string())
    }
}

impl Ediabas {
    /// Typed alternative to [`Ediabas::new`] and [`Ediabas::set_interface`]
    pub fn builder() -> Builder {
        Builder::default()
    }

    /// Prepares a job, see [`Job::run`].
    pub fn job<'a>(&'a mut self, name: &'a str) -> Job<'a> {
        Job {
            ed: self,
            name,
            args: Args::Text(Vec::new()),
            results: Vec::new(),
        }
    }
}
