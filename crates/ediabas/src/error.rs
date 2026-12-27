//! Error codes and the exception model.

use crate::results::ResultError;
use crate::tables::ERROR_NAMES;
use std::fmt;

/// `EdiabasNet.ErrorCodes`.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub struct ErrorCode(pub u32);

impl ErrorCode {
    pub const NONE: ErrorCode = ErrorCode(0);
    /// `EDIABAS_ERROR_LAST`
    pub const LAST: ErrorCode = ErrorCode(399);

    pub const fn ifh(n: u32) -> Self {
        ErrorCode(if n < 50 { 10 + n } else { 150 + n })
    }
    pub const fn bip(n: u32) -> Self {
        ErrorCode(60 + n)
    }
    pub const fn sys(n: u32) -> Self {
        ErrorCode(90 + n)
    }
    pub const fn run(n: u32) -> Self {
        ErrorCode(250 + n)
    }
    pub const fn sec(n: u32) -> Self {
        ErrorCode(350 + n)
    }

    fn entry(self) -> Option<&'static (u32, &'static str, &'static str)> {
        ERROR_NAMES
            .binary_search_by_key(&self.0, |e| e.0)
            .ok()
            .map(|i| &ERROR_NAMES[i])
    }

    /// `EdiabasNet.GetErrorDescription`, e.g. `IFH-0009: NO RESPONSE FROM CONTROLUNIT`.
    pub fn description(self) -> &'static str {
        self.entry().map_or("", |e| e.2)
    }
}

impl fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.entry() {
            Some(e) => f.write_str(e.1),
            None => write!(f, "{}", self.0),
        }
    }
}

impl fmt::Debug for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

/// Why an instruction of a program cannot be executed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ProgramError {
    UnknownOpcode(u8),
    /// An instruction that the original does not implement either
    Unsupported(&'static str),
    InvalidRegister(u8),
    MissingOperand,
    OperandType,
    OperandLength,
    /// Access outside of a buffer
    OutOfRange,
    /// Less bytes than the number consists of
    TooShort,
    /// More digits than a floating point number has
    Digits,
    WaitingTime,
    NoInterface,
    /// The setting cannot be changed while a job is running.
    SettingLocked,
    /// A telegram or communication parameters that are too short for their own structure
    Malformed,
    File(FileError),
}

impl fmt::Display for ProgramError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            ProgramError::UnknownOpcode(op) => return write!(f, "unknown opcode 0x{op:02X}"),
            ProgramError::Unsupported(name) => {
                return write!(f, "unsupported instruction '{name}'")
            }
            ProgramError::InvalidRegister(r) => return write!(f, "invalid register 0x{r:02X}"),
            ProgramError::MissingOperand => "missing operand",
            ProgramError::OperandType => "operand of the wrong type",
            ProgramError::OperandLength => "operand of the wrong length",
            ProgramError::OutOfRange => "access outside of a buffer",
            ProgramError::TooShort => "data too short for a number",
            ProgramError::Digits => "invalid number of digits",
            ProgramError::WaitingTime => "invalid waiting time",
            ProgramError::NoInterface => "no interface",
            ProgramError::SettingLocked => "setting is locked while a job is running",
            ProgramError::Malformed => "malformed telegram or communication parameters",
            ProgramError::File(e) => return e.fmt(f),
        })
    }
}

/// Why an SGBD cannot be read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum FileError {
    NotFound,
    /// The file that contains an inherited job does not exist.
    BaseNotFound,
    Unreadable,
    Truncated,
    /// A negative number of entries
    InvalidCount,
    DuplicateName,
    TooLarge,
}

impl fmt::Display for FileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            FileError::NotFound => "file not found",
            FileError::BaseNotFound => "base file not found",
            FileError::Unreadable => "file cannot be read",
            FileError::Truncated => "unexpected end of file",
            FileError::InvalidCount => "invalid number of entries",
            FileError::DuplicateName => "duplicate name",
            FileError::TooLarge => "table too large",
        })
    }
}

/// Position in a program
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Location {
    pub job: String,
    /// The file with the job, if it is inherited
    pub base: Option<String>,
    pub address: u32,
}

impl fmt::Display for Location {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Job '{}'", self.job)?;
        if let Some(b) = &self.base {
            write!(f, " of base file '{b}'")?;
        }
        write!(f, ", address 0x{:08X}", self.address)
    }
}

/// Everything that can go wrong
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// An EDIABAS error that the program has not handled
    Ediabas(ErrorCode),
    /// The program is damaged or uses something that does not exist.
    Program {
        at: Location,
        kind: ProgramError,
    },
    File {
        path: String,
        kind: FileError,
    },
    /// Ended by [`Ediabas::on_abort`](crate::Ediabas::on_abort)
    Aborted,
    /// The identification job of the group file has not found a control unit.
    NoVariant {
        group: String,
    },
    /// INITIALISIERUNG has failed.
    NotInitialized,
    /// A standard job was not started.
    NoResults {
        job: String,
    },
    /// A setting or a request that cannot be used
    Invalid(String),
    Result(ResultError),
}

pub type Result<T, E = Error> = std::result::Result<T, E>;

impl Error {
    pub(crate) fn file(path: impl Into<String>, kind: FileError) -> Self {
        Error::File {
            path: path.into(),
            kind,
        }
    }
    pub(crate) fn invalid(message: impl Into<String>) -> Self {
        Error::Invalid(message.into())
    }
    pub fn code(&self) -> Option<ErrorCode> {
        match self {
            Error::Ediabas(c) => Some(*c),
            _ => None,
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Ediabas(c) => write!(f, "Error occurred: {c}"),
            Error::Program { at, kind } => write!(f, "{at}: {kind}"),
            Error::File { path, kind } => write!(f, "{path}: {kind}"),
            Error::Aborted => f.write_str("Job aborted"),
            Error::NoVariant { group } => write!(f, "No variant found for group '{group}'"),
            Error::NotInitialized => f.write_str("Initialization has failed"),
            Error::NoResults { job } => write!(f, "No results of job '{job}'"),
            Error::Invalid(m) => f.write_str(m),
            Error::Result(e) => e.fmt(f),
        }
    }
}

impl std::error::Error for Error {}

impl From<ErrorCode> for Error {
    fn from(e: ErrorCode) -> Self {
        Error::Ediabas(e)
    }
}

impl From<ResultError> for Error {
    fn from(e: ResultError) -> Self {
        Error::Result(e)
    }
}

/// How an instruction fails.  The interpreter adds the position.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Fault {
    Raised(ErrorCode),
    Invalid(ProgramError),
}

impl Fault {
    pub fn at(self, location: impl FnOnce() -> Location) -> Error {
        match self {
            Fault::Raised(c) => Error::Ediabas(c),
            Fault::Invalid(kind) => Error::Program {
                at: location(),
                kind,
            },
        }
    }
}

impl From<ErrorCode> for Fault {
    fn from(e: ErrorCode) -> Self {
        Fault::Raised(e)
    }
}

impl From<ProgramError> for Fault {
    fn from(e: ProgramError) -> Self {
        Fault::Invalid(e)
    }
}

impl From<FileError> for Fault {
    fn from(e: FileError) -> Self {
        Fault::Invalid(ProgramError::File(e))
    }
}
