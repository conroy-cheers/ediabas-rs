//! The communication thread.  It owns the protocol state and the line and gets its work as messages.
//! Between them it keeps the connection to the control unit alive.

use super::comm::Comm;
use std::io;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::mpsc::{channel, Receiver, RecvTimeoutError, Sender};
use std::thread::JoinHandle;
use std::time::Duration;

/// Pause between two actions while there is nothing else to do
const IDLE_PAUSE: Duration = Duration::from_millis(10);

type Job = Box<dyn FnOnce(&mut Comm) + Send>;

struct Thread {
    jobs: Sender<Job>,
    handle: JoinHandle<Box<Comm>>,
}

/// Protocol state that is here or lent to the thread
pub(crate) struct Worker {
    /// `None` as long as the thread has it
    comm: Option<Box<Comm>>,
    thread: Option<Thread>,
    /// The thread has ended because of a malformed telegram and nobody knows yet.
    crashed: bool,
}

impl Worker {
    pub fn new(comm: Comm) -> Self {
        Worker {
            comm: Some(Box::new(comm)),
            thread: None,
            crashed: false,
        }
    }

    pub fn is_running(&self) -> bool {
        self.thread.is_some() || self.crashed
    }

    /// `StartCommThread`
    pub fn start(&mut self) -> io::Result<()> {
        if self.is_running() {
            return Ok(());
        }
        let (jobs, work) = channel::<Job>();
        // is passed on separately, because it would be lost if the thread cannot be started
        let (give, take) = channel::<Box<Comm>>();
        let handle = std::thread::Builder::new()
            .name("ediabas-comm".into())
            .spawn(move || run(take.recv().expect("sent below"), &work))?;
        let _ = give.send(self.comm.take().expect("there is no thread"));
        self.thread = Some(Thread { jobs, handle });
        Ok(())
    }

    /// `StopCommThread`: the thread ends the communication with the control unit.
    pub fn stop(&mut self) {
        self.join();
        self.crashed = false;
    }

    fn join(&mut self) {
        if let Some(Thread { jobs, handle }) = self.thread.take() {
            drop(jobs);
            match handle.join() {
                Ok(c) => self.comm = Some(c),
                Err(e) => std::panic::resume_unwind(e),
            }
        }
    }

    /// Does something with the protocol state without waiting for it.
    pub fn cast(&mut self, f: impl FnOnce(&mut Comm) + Send + 'static) {
        let mut job: Job = Box::new(f);
        if let Some(t) = &self.thread {
            match t.jobs.send(job) {
                Ok(()) => return,
                Err(e) => job = e.0,
            }
            self.crashed = true;
            self.join();
        }
        job(self.comm.as_mut().expect("there is no thread"));
    }

    /// Does something with the protocol state and waits for the result.  `None`: the thread has died,
    /// which ends the process in the original.
    pub fn call<T: Send + 'static>(
        &mut self,
        f: impl FnOnce(&mut Comm) -> T + Send + 'static,
    ) -> Option<T> {
        let Some(t) = &self.thread else {
            return Some(f(self.comm.as_mut().expect("there is no thread")));
        };
        let (reply, answer) = channel();
        let job: Job = Box::new(move |c| {
            let _ = reply.send(f(c));
        });
        // without the thread nobody has the other end of the channel
        let r = t.jobs.send(job).ok().and_then(|()| answer.recv().ok());
        if r.is_none() {
            self.crashed = true;
            self.join();
        }
        r
    }

    /// Like [`call`](Self::call), but reports a thread that has died before.
    pub fn request<T: Send + 'static>(
        &mut self,
        f: impl FnOnce(&mut Comm) -> T + Send + 'static,
    ) -> Option<T> {
        let r = if self.crashed { None } else { self.call(f) };
        self.crashed = false;
        r
    }
}

/// `CommThreadFunc`
fn run(mut comm: Box<Comm>, work: &Receiver<Job>) -> Box<Comm> {
    comm.busy = false;
    let end = catch_unwind(AssertUnwindSafe(|| loop {
        let job = if comm.busy {
            work.recv_timeout(IDLE_PAUSE)
        } else {
            work.recv().map_err(RecvTimeoutError::from)
        };
        match job {
            Ok(job) => job(&mut comm),
            Err(RecvTimeoutError::Timeout) => comm.idle(),
            Err(RecvTimeoutError::Disconnected) => return comm.finish_trans(),
        }
    }));
    if end.is_err() {
        comm.repair();
    }
    comm
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::iface::obd::{Kind, Obd};
    use crate::log::Log;
    use std::sync::Arc;

    fn worker() -> Worker {
        let comm = Comm::new(Kind::Obd, Log::none(), Obd::default(), Arc::default());
        Worker::new(comm)
    }

    #[test]
    fn lends_the_state_to_the_thread() {
        let mut w = worker();
        w.cast(|c| c.baud = 1);
        w.start().unwrap();
        assert!(w.comm.is_none());
        w.cast(|c| c.baud += 1);
        assert_eq!(w.call(|c| c.baud), Some(2));
        w.stop();
        assert_eq!(w.comm.as_ref().map(|c| c.baud), Some(2));
    }

    #[test]
    fn survives_a_crash() {
        let mut w = worker();
        for lost in [false, true] {
            w.start().unwrap();
            w.cast(|c| c.baud = 5);
            if lost {
                // like a crash between two requests
                w.cast(|_| panic!("expected by the test"));
                while w.thread.as_ref().is_some_and(|t| !t.handle.is_finished()) {
                    std::thread::yield_now();
                }
                w.cast(|c| c.baud = 6);
                assert_eq!(w.request(|c| c.baud), None);
                assert_eq!(w.request(|c| c.baud), Some(6));
            } else {
                assert_eq!(w.request(|_| panic!("expected by the test")), None::<()>);
                assert_eq!(w.request(|c| c.baud), Some(5));
            }
            w.stop();
        }
    }
}
