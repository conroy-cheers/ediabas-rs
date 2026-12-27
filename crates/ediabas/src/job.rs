//! Jobs of a control unit.

use crate::ediabas::Ediabas;
use crate::error::{Error, ErrorCode, Result};
use crate::format::hex_to_bytes;
use crate::results::Results;
use std::fmt;
use std::str::FromStr;

/// The arguments of a job
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Args {
    /// Must not contain `;`, which separates them.  Characters outside code page 1252 are lost.
    Text(Vec<String>),
    Binary(Vec<u8>),
}

impl Default for Args {
    fn default() -> Self {
        Args::Text(Vec::new())
    }
}

impl Args {
    fn push(&mut self, arg: impl fmt::Display) {
        let arg = arg.to_string();
        match self {
            Args::Text(list) => list.push(arg),
            Args::Binary(_) => *self = Args::Text(vec![arg]),
        }
    }

    /// `<arg>;<arg>` or `|<hex digits>`
    fn parse(text: &str) -> Self {
        match text.strip_prefix('|') {
            Some(h) => Args::Binary(hex_to_bytes(h)),
            None if text.is_empty() => Args::default(),
            None => Args::Text(text.split(';').map(String::from).collect()),
        }
    }
}

/// A job with its arguments
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Request {
    pub job: String,
    pub args: Args,
    /// Wanted results; empty: all
    pub results: Vec<String>,
    /// Arguments of INITIALISIERUNG, IDENTIFIKATION and ENDE, should they run before the job
    pub standard_args: Args,
}

impl Request {
    pub fn new(job: impl Into<String>) -> Self {
        Request {
            job: job.into(),
            ..Default::default()
        }
    }

    pub(crate) fn check(&self) -> Result<()> {
        for args in [&self.args, &self.standard_args] {
            if let Args::Text(list) = args {
                if let Some(a) = list.iter().find(|a| a.contains(';')) {
                    return Err(Error::invalid(format!("Argument contains ';': '{a}'")));
                }
            }
        }
        match self.results.iter().find(|r| r.contains(';')) {
            Some(r) => Err(Error::invalid(format!("Result name contains ';': '{r}'"))),
            None => Ok(()),
        }
    }
}

/// `<job>#<arguments>#<results>#<standard arguments>` like in the original command line tool.  Lists
/// are separated by `;`, binary arguments are `|` and hexadecimal digits.
impl FromStr for Request {
    type Err = Error;

    fn from_str(text: &str) -> Result<Self> {
        let mut parts = text.split('#');
        let mut next = || parts.next().unwrap_or_default();
        let mut r = Request::new(next());
        r.args = Args::parse(next());
        for name in next().split(';').filter(|n| !n.is_empty()) {
            let key = crate::dotnet::upper(name);
            if r.results.contains(&key) {
                return Err(Error::invalid(format!(
                    "Result name occurs twice: '{name}'"
                )));
            }
            r.results.push(key);
        }
        r.standard_args = Args::parse(next());
        Ok(r)
    }
}

/// The selected SGBD of an [`Ediabas`] instance, see [`Ediabas::load`].
pub struct Ecu<'a> {
    pub(crate) ed: &'a mut Ediabas,
}

impl Ecu<'_> {
    /// Prepares a job, see [`Job::run`].
    pub fn job(&mut self, name: impl Into<String>) -> Job<'_> {
        Job {
            ed: self.ed,
            request: Request::new(name),
        }
    }

    pub fn execute(&mut self, request: &Request) -> Result<Results> {
        self.ed.execute(request)
    }

    /// Does the SGBD or one of its base files have this job?
    pub fn has_job(&mut self, name: &str) -> Result<bool> {
        Ok(self.ed.open_sgbd()?.jobs.get(name).is_some())
    }

    /// Header and rows of a table
    pub fn table(&mut self, name: &str) -> Result<Option<Vec<Vec<String>>>> {
        let loaded = self.ed.open_sgbd()?;
        let lines = loaded.table_lines(name);
        lines.map_err(|e| Error::file(self.ed.sgbd_file_name(), e))
    }

    /// The file name of the SGBD
    pub fn name(&self) -> &str {
        self.ed.sgbd_file_name()
    }

    /// See [`Ediabas::last_results`]
    pub fn last_results(&self) -> Option<&Results> {
        self.ed.last_results()
    }

    /// See [`Ediabas::last_error`]
    pub fn last_error(&self) -> ErrorCode {
        self.ed.last_error()
    }
}

/// A job that is being prepared, see [`Ecu::job`].
#[must_use = "a job does nothing until `run` is called"]
pub struct Job<'a> {
    ed: &'a mut Ediabas,
    request: Request,
}

impl Job<'_> {
    /// Adds an argument.  It must not contain `;`, which separates arguments.  Characters outside
    /// code page 1252 are lost.  Replaces a binary argument.
    pub fn arg(mut self, arg: impl fmt::Display) -> Self {
        self.request.args.push(arg);
        self
    }

    /// Passes these bytes instead of text arguments.
    pub fn binary_arg(mut self, data: impl Into<Vec<u8>>) -> Self {
        self.request.args = Args::Binary(data.into());
        self
    }

    /// Adds an argument for INITIALISIERUNG, should it run before the job.
    pub fn standard_arg(mut self, arg: impl fmt::Display) -> Self {
        self.request.standard_args.push(arg);
        self
    }

    /// Asks for this result; without a request the job returns all of its results.
    pub fn result(mut self, name: impl Into<String>) -> Self {
        self.request.results.push(name.into());
        self
    }

    /// Executes the job.  Results of a job that fails are available from [`Ecu::last_results`].
    pub fn run(self) -> Result<Results> {
        self.ed.execute(&self.request)
    }
}
