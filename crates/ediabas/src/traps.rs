//! Error state of the interpreter: the trap mask of the running program and the last error.

use crate::error::ErrorCode;
use crate::log::Log;

/// Insertion order matters: `eerr` raises the first match.
const BITS: [(ErrorCode, i32); 23] = [
    (ErrorCode::bip(2), 2),
    (ErrorCode::bip(6), 6),
    (ErrorCode::bip(9), 9),
    (ErrorCode::bip(10), 10),
    (ErrorCode::ifh(1), 11),
    (ErrorCode::ifh(2), 12),
    (ErrorCode::ifh(3), 13),
    (ErrorCode::ifh(4), 14),
    (ErrorCode::ifh(5), 15),
    (ErrorCode::ifh(6), 16),
    (ErrorCode::ifh(7), 17),
    (ErrorCode::ifh(8), 18),
    (ErrorCode::ifh(9), 19),
    (ErrorCode::ifh(10), 20),
    (ErrorCode::ifh(11), 21),
    (ErrorCode::ifh(12), 22),
    (ErrorCode::ifh(13), 23),
    (ErrorCode::ifh(14), 24),
    (ErrorCode::ifh(15), 25),
    (ErrorCode::ifh(16), 26),
    (ErrorCode::bip(11), 8),
    (ErrorCode::ifh(69), 28),
    (ErrorCode::ifh(74), 29),
];

fn bit(error: ErrorCode) -> i32 {
    BITS.iter().find(|t| t.0 == error).map_or(0, |t| t.1)
}

/// The errors that a program handles itself.  One bit stands for one or more error codes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TrapMask(pub u32);

impl TrapMask {
    /// Does the program go on after this error?
    pub fn ignores(self, error: ErrorCode) -> bool {
        self.0 & 1 << bit(error) != 0
    }
}

type ErrorFn = Box<dyn FnMut(ErrorCode) + Send>;

pub(crate) struct Traps {
    log: Log,
    pub mask: TrapMask,
    /// Bit of the last error, -1: none
    pub bit: i32,
    pub last_error: ErrorCode,
    /// ENDE is running, all of its errors are reported as SYS-0018.
    pub exit_job: bool,
    pub on_error: Option<ErrorFn>,
    /// An error has occurred since this was reset, also a masked one.
    pub occurred: bool,
}

impl Traps {
    pub fn new(log: Log) -> Self {
        Traps {
            log,
            mask: TrapMask::default(),
            bit: -1,
            last_error: ErrorCode::NONE,
            exit_job: false,
            on_error: None,
            occurred: false,
        }
    }

    /// Start of a job
    pub fn reset(&mut self) {
        self.mask = TrapMask::default();
        self.bit = -1;
        self.last_error = ErrorCode::NONE;
    }

    /// `SetError`: remembers the error and raises it unless it is masked.
    pub fn report(&mut self, error: ErrorCode) -> Result<(), ErrorCode> {
        self.log.error(error);
        self.apply(error)
    }

    /// The same for an error that is in the trace already
    pub fn apply(&mut self, error: ErrorCode) -> Result<(), ErrorCode> {
        if error == ErrorCode::NONE {
            self.bit = -1;
            return Ok(());
        }
        self.bit = bit(error);
        self.occurred = true;
        if self.mask.ignores(error) {
            Ok(())
        } else {
            self.raise(error)
        }
    }

    /// `RaiseError`: always fails.
    pub fn raise<T>(&mut self, error: ErrorCode) -> Result<T, ErrorCode> {
        let code = if self.exit_job {
            ErrorCode::sys(18)
        } else {
            error
        };
        self.last_error = code;
        if let Some(f) = &mut self.on_error {
            f(code);
        }
        Err(code)
    }

    /// `eerr`: raises the last error again
    pub fn raise_last(&mut self) -> Result<(), ErrorCode> {
        if self.bit < 0 {
            return Ok(());
        }
        let code = BITS.iter().find(|t| t.1 == self.bit);
        self.raise(code.map_or(ErrorCode::bip(0), |t| t.0))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;

    fn traps(mask: u32) -> Traps {
        let mut t = Traps::new(Log::none());
        t.mask = TrapMask(mask);
        t
    }

    #[test]
    fn masked_errors_only_set_the_bit() {
        let mut t = traps(1 << 19);
        assert_eq!(t.report(ErrorCode::ifh(9)), Ok(()));
        assert_eq!((t.bit, t.last_error), (19, ErrorCode::NONE));
        assert_eq!(t.report(ErrorCode::ifh(3)), Err(ErrorCode::ifh(3)));
        assert_eq!((t.bit, t.last_error), (13, ErrorCode::ifh(3)));
    }

    #[test]
    fn errors_without_a_bit_share_the_first_one() {
        assert_eq!(traps(1).report(ErrorCode::sys(8)), Ok(()));
        let e = ErrorCode::sys(8);
        assert_eq!(traps(!1).report(e), Err(e));
    }

    #[test]
    fn exit_job_reports_one_code() {
        let (to, seen) = mpsc::channel();
        let mut t = traps(0);
        t.exit_job = true;
        t.on_error = Some(Box::new(move |e| to.send(e).unwrap()));
        assert_eq!(t.report(ErrorCode::ifh(9)), Err(ErrorCode::sys(18)));
        assert_eq!(seen.try_recv(), Ok(ErrorCode::sys(18)));
    }

    #[test]
    fn raises_the_last_error_again() {
        let mut t = traps(u32::MAX);
        assert_eq!(t.raise_last(), Ok(()));
        t.report(ErrorCode::bip(10)).unwrap();
        assert_eq!(t.raise_last(), Err(ErrorCode::bip(10)));
        t.report(ErrorCode::NONE).unwrap();
        assert_eq!(t.raise_last(), Ok(()));
    }
}
