//! The results of a job and their conversion to Rust types.

use crate::dotnet::upper;
use crate::error::{Error, Result};
use crate::format::{ResultData, ResultType, Value};
use indexmap::IndexMap;
use std::fmt;
use std::sync::Arc;

/// One set of results; keys are upper case names in insertion order.
pub type ResultSet = IndexMap<String, ResultData>;

/// The results of a job.  Copies share the data.
#[derive(Clone, Debug, Default)]
pub struct Results(Arc<[ResultSet]>);

impl Results {
    pub(crate) fn new(sets: Vec<ResultSet>) -> Self {
        Results(sets.into())
    }

    /// The sets as they were stored: the system results and those of the job, by upper case names
    pub fn as_slice(&self) -> &[ResultSet] {
        &self.0
    }

    /// The system results: `VARIANTE`, `JOBNAME`, `SAETZE` ...
    pub fn system(&self) -> Option<Record<'_>> {
        self.0.first().map(Record)
    }

    /// The result sets of the job
    pub fn sets(&self) -> impl ExactSizeIterator<Item = Record<'_>> {
        self.0.get(1..).unwrap_or_default().iter().map(Record)
    }

    /// A value of the first result set that has a result of this name
    pub fn get<'a, T: FromResult<'a>>(&'a self, name: &str) -> Result<T, ResultError> {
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
