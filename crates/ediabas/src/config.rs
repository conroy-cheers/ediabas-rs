//! The settings of a running instance as the programs see and change them.

use crate::dotnet::{eq_ignore_case, upper};
use crate::error::ProgramError;
use crate::iface::Live;
use crate::log::Log;
use crate::settings::{Setting, Trace};
use indexmap::IndexMap;
use std::path::Path;

/// Text form of all settings, by upper case name
#[derive(Default)]
pub(crate) struct Config {
    texts: IndexMap<String, Option<String>>,
    /// `LockTrace`
    lock_trace: bool,
    /// Used if `EcuPath` is empty
    ecu_path_default: String,
    /// `EcuPath` and the simulation do not change any more after the start.
    ecu_path: String,
    simulation: bool,
    /// The process ends (`EdiabasUnload`), connections must not be kept open.
    unloading: bool,
    /// [`Live`] has changed since it was read
    live_changed: bool,
    log: Log,
    trace_info: Option<String>,
}

impl Config {
    /// `GetConfigProperty`
    pub fn get(&self, name: &str) -> Option<&str> {
        self.texts.get(&upper(name))?.as_deref()
    }

    pub fn value<T: Setting>(&self, name: &str) -> Option<T> {
        self.get(name).map(T::parse)
    }

    /// `GetConfigProperty(name, CallSource.EdiabasOperation)`: programs do not notice a simulation.
    pub fn get_for_program(&self, name: &str) -> Option<&str> {
        let hidden = eq_ignore_case(name, "Simulation")
            && self.simulation
            && self.value("SimulationCompat") != Some(true);
        if hidden {
            Some("0")
        } else {
            self.get(name)
        }
    }

    /// `SetConfigProperty`; `None` or empty text removes the setting
    pub fn set(&mut self, name: &str, value: Option<&str>) {
        let key = upper(name);
        let is_trace = Trace::NAMES.contains(&key.as_str());
        if self.lock_trace && is_trace {
            return;
        }
        let mut old = None;
        if let Some(text) = self.texts.get_mut(&key) {
            old = text.take();
            if value.is_some_and(|v| !v.is_empty()) {
                *text = value.map(String::from);
            } else {
                self.texts.shift_remove(&key);
            }
        } else {
            self.texts.insert(key.clone(), value.map(String::from));
        }
        self.live_changed = true;
        if is_trace || key == "IFHTRACEBUFFERING" {
            self.configure_log();
        }
        match key.as_str() {
            "EDIABASUNLOAD" => self.unloading |= value.is_some_and(bool::parse),
            "TRACEPATH" | "IFHTRACE" | "IFHTRACENAME"
                if old.as_deref().unwrap_or("") != value.unwrap_or("") =>
            {
                self.log.close();
            }
            _ => {}
        }
    }

    /// A program changes a setting.  Those that select files are stored, but have no effect.
    pub fn set_from_program(&mut self, name: &str, value: &str) -> Result<(), ProgramError> {
        self.set(name, Some(value));
        let locked = ["ECUPATH", "SIMULATION", "SIMULATIONPATH"];
        if locked.contains(&upper(name).as_str()) {
            return Err(ProgramError::SettingLocked);
        }
        Ok(())
    }

    /// What follows does not come from the configuration files.
    pub fn end_of_files(&mut self) {
        self.ecu_path_default = self.get("EcuPath").unwrap_or("").into();
        self.lock_trace = self.value("LockTrace") == Some(true);
    }

    /// Ends the configuration of a new instance, whose trace is written from now on.
    pub fn start(&mut self, log: Log, trace_info: Option<String>) {
        self.ecu_path = match self.get("EcuPath") {
            None | Some("") => self.ecu_path_default.clone(),
            Some(p) => p.into(),
        };
        self.simulation = self.value("Simulation") == Some(true);
        (self.log, self.trace_info) = (log, trace_info);
        self.configure_log();
    }

    fn configure_log(&self) {
        let mut trace = Trace::default();
        trace.read(&|name| self.get(name).map(String::from));
        trace.info = self.trace_info.clone();
        self.log.configure(trace);
    }

    pub fn ecu_path(&self) -> &str {
        &self.ecu_path
    }

    /// Directory with the simulation files, if there is a simulation and the directory exists
    pub fn simulation_path(&self) -> Option<&str> {
        self.get("SimulationPath")
            .filter(|p| self.simulation && Path::new(p).is_dir())
    }

    /// Settings with an effect on an interface that is in use, if they have changed
    pub fn live(&mut self) -> Option<Live> {
        std::mem::take(&mut self.live_changed).then(|| Live {
            retries: self.value("RetryComm") != Some(false),
            keep_open: (!self.unloading)
                .then(|| self.value("ObdKeepConnectionOpen").unwrap_or(false)),
            simulation_interfaces: self.get("SimulationInterfaces").unwrap_or("").into(),
        })
    }
}
