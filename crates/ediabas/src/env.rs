//! What several [`Ediabas`](crate::Ediabas) instances have in common.

use crate::iface::LineStore;
use std::collections::HashMap;
use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::sync::{Arc, Mutex, PoisonError};

/// Shared memory of the SGBD programs and connections to adapters that are kept open.
///
/// Clones share the same state, separate environments do not know each other.  Nothing in this
/// library is global to the process.
#[derive(Clone, Default)]
pub struct Environment(Arc<State>);

#[derive(Default)]
struct State {
    /// `SharedDataDict`
    memory: Mutex<HashMap<String, Vec<u8>>>,
    lines: LineStore,
    /// Has an instance written to its trace file?
    traced: AtomicBool,
}

impl Environment {
    pub fn new() -> Self {
        Self::default()
    }

    /// Forgets the data that programs have stored with `shmset`.
    pub fn clear_shared_memory(&self) {
        self.memory().clear();
    }

    pub(crate) fn shared_memory(&self, key: &str) -> Option<Vec<u8>> {
        self.memory().get(key).cloned()
    }

    pub(crate) fn set_shared_memory(&self, key: String, data: Vec<u8>) {
        self.memory().insert(key, data);
    }

    pub(crate) fn lines(&self) -> &LineStore {
        &self.0.lines
    }

    /// The first trace file replaces an older one, later ones continue it.
    pub(crate) fn traced(&self) -> bool {
        self.0.traced.load(SeqCst)
    }

    pub(crate) fn set_traced(&self) {
        self.0.traced.store(true, SeqCst);
    }

    fn memory(&self) -> std::sync::MutexGuard<'_, HashMap<String, Vec<u8>>> {
        self.0.memory.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl fmt::Debug for Environment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Environment").finish_non_exhaustive()
    }
}
