//! Error codes and the exception model.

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

/// Everything the C# library reports by throwing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    /// `EdiabasNetException`: an EDIABAS error code was raised.
    Ediabas(ErrorCode),
    /// Any other exception, with the message chain of the original.
    Other {
        message: String,
        inner: Option<Box<Error>>,
    },
}

pub type Result<T, E = Error> = std::result::Result<T, E>;

impl Error {
    pub fn msg(message: impl Into<String>) -> Self {
        Error::Other {
            message: message.into(),
            inner: None,
        }
    }
    /// `ArgumentOutOfRangeException(param, message)`
    pub fn arg(param: &str, message: impl fmt::Display) -> Self {
        Error::msg(format!("{message} (Parameter '{param}')"))
    }
    /// `new Exception(message, inner)`
    pub fn wrap(message: &str, inner: Error) -> Self {
        Error::Other {
            message: message.into(),
            inner: Some(Box::new(inner)),
        }
    }
    /// Tells where another exception happened; EDIABAS errors stay as they are.
    pub(crate) fn context(self, message: &str) -> Self {
        if self.is_ediabas() {
            self
        } else {
            Error::wrap(message, self)
        }
    }
    pub fn null_ref() -> Self {
        Error::msg("Object reference not set to an instance of an object.")
    }
    pub fn overflow() -> Self {
        Error::msg("Arithmetic operation resulted in an overflow.")
    }
    pub fn code(&self) -> Option<ErrorCode> {
        match self {
            Error::Ediabas(c) => Some(*c),
            Error::Other { .. } => None,
        }
    }
    pub fn is_ediabas(&self) -> bool {
        matches!(self, Error::Ediabas(_))
    }
}

/// Same text as `EdiabasNet.GetExceptionText` without the stack trace.
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Ediabas(c) => write!(f, "Error occurred: {c}"),
            Error::Other { message, inner } => {
                f.write_str(message)?;
                if let Some(i) = inner {
                    write!(f, "\r\n{i}")?;
                }
                Ok(())
            }
        }
    }
}

impl std::error::Error for Error {}
