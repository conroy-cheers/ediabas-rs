//! Settings of a new instance.

use crate::ediabas::Ediabas;
use crate::env::Environment;
use crate::error::{Error, Result};
use crate::iface::enet::EnetInterface;
use crate::iface::obd::{Kind, LineFeatures, ObdInterface};
use crate::iface::s29::CertificateSource;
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
        .ok_or_else(|| Error::invalid(format!("Path is not valid Unicode: {}", path.display())))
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
            ed.set_config(name, Some(value));
        }
        if let Some(p) = &self.ecu_path {
            ed.set_config("EcuPath", Some(path_text(p)?));
        }
        if let Some(p) = &self.simulation {
            ed.set_config("SimulationPath", Some(path_text(p)?));
            ed.set_config("Simulation", Some("1"));
        }
        let (kind, port) = match self.interface {
            Interface::Obd(p) => (Kind::Obd, p),
            Interface::Edic(p) => (Kind::Edic, p),
            Interface::Ads(p) => (Kind::Ads, p),
            Interface::Enet(host) => {
                if self.line_features.is_some() {
                    return Err(Error::invalid("Line features need a serial interface"));
                }
                if let Some(h) = host {
                    ed.set_config("EnetRemoteHost", Some(&h));
                }
                let mut interface = EnetInterface::new();
                interface.set_certificate_source(self.certificate_source);
                ed.set_interface(Box::new(interface));
                return Ok(ed);
            }
        };
        if self.certificate_source.is_some() {
            return Err(Error::invalid("Certificates need an Ethernet interface"));
        }
        if let Some(p) = port.setting() {
            ed.set_config("ObdComPort", Some(&p));
        }
        let mut interface = ObdInterface::new(kind);
        if let Some(f) = self.line_features {
            interface.set_line_features(f);
        }
        ed.set_interface(Box::new(interface));
        Ok(ed)
    }
}

impl Ediabas {
    pub fn builder() -> Builder {
        Builder::default()
    }
}
