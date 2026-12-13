// Copyright (c) 2026, NOFire AI
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! What wakes a device's worker thread.

use std::io;
#[cfg(target_os = "macos")]
use std::io::{Read, Write};
#[cfg(unix)]
use std::os::fd::{AsFd, AsRawFd, BorrowedFd};
#[cfg(target_os = "windows")]
use std::os::windows::io::{AsHandle, BorrowedHandle};
#[cfg(any(target_os = "macos", target_os = "windows"))]
use std::sync::Arc;
#[cfg(any(target_os = "macos", target_os = "windows"))]
use std::task::Wake;
#[cfg(any(target_os = "macos", target_os = "windows"))]
use std::time::Duration;
use std::time::Instant;

#[cfg(target_os = "linux")]
use vmm_sys_util::eventfd::EventFd;

#[cfg(target_os = "windows")]
use crate::poll::Source;
use crate::poll::{AsSource, Interest, Poll};
use crate::teardown::StopToken;
#[cfg(target_os = "windows")]
use crate::win32::Event;

/// What wakes a device's worker thread.
///
/// Signals that arrive before the worker waits count as one.
///
/// On Linux it is an eventfd. KVM can signal it for a guest's notification with
/// no exit to hvi, and the worker waits on it beside the I/O threads' stop
/// token.
#[cfg(target_os = "linux")]
pub(crate) struct WorkerWake(EventFd);

/// What wakes a device's worker thread.
///
/// Signals that arrive before the worker waits count as one.
///
/// macOS has no eventfd, so it is a pipe. The worker waits on its read end
/// beside the I/O threads' stop token.
#[cfg(target_os = "macos")]
pub(crate) struct WorkerWake {
    /// The end the worker polls and clears.
    read: io::PipeReader,
    /// The end a signal writes one byte to.
    write: io::PipeWriter,
}

/// What wakes a device's worker thread.
///
/// Signals that arrive before the worker waits count as one.
///
/// On Windows it is a manual-reset event. A signal sets it and it stays set
/// until the worker clears it, as an eventfd keeps its count until the read, so
/// a poll reports it on every wait until then. The worker waits on it beside
/// the I/O threads' stop token.
#[cfg(target_os = "windows")]
pub(crate) struct WorkerWake(Event);

#[cfg(target_os = "linux")]
impl WorkerWake {
    /// Returns a wake with no signal pending.
    ///
    /// # Errors
    ///
    /// Errors if the eventfd cannot be created.
    pub(crate) fn new() -> io::Result<Self> {
        EventFd::new(libc::EFD_NONBLOCK).map(Self)
    }

    /// Returns the eventfd, which a write signals.
    pub(crate) fn eventfd(&self) -> &EventFd {
        &self.0
    }

    /// Wakes the worker.
    ///
    /// It can be called whether or not the worker waits. A worker that is not
    /// waiting returns from its next wait at once.
    pub(crate) fn signal(&self) {
        // A write fails only when the count would overflow, and the worker is
        // woken then anyway.
        let _ = self.0.write(1);
    }

    /// Takes the signals that arrived, so they wake the worker once.
    pub(crate) fn clear(&self) {
        // The read clears the count.
        let _ = self.0.read();
    }
}

#[cfg(target_os = "linux")]
impl AsFd for WorkerWake {
    fn as_fd(&self) -> BorrowedFd<'_> {
        // SAFETY: the eventfd is open for as long as `self` lives, which
        // outlives the borrow.
        unsafe { BorrowedFd::borrow_raw(self.0.as_raw_fd()) }
    }
}

#[cfg(target_os = "macos")]
impl WorkerWake {
    /// Returns a wake with no signal pending.
    ///
    /// # Errors
    ///
    /// Errors if the pipe cannot be created or one of its ends cannot be made
    /// nonblocking.
    pub(crate) fn new() -> io::Result<Self> {
        let (read, write) = io::pipe()?;
        for fd in [read.as_raw_fd(), write.as_raw_fd()] {
            // SAFETY: `fd` is an open end of the pipe, which `read` or `write`
            // owns, and `F_GETFL` and `F_SETFL` only read and set its status
            // flags.
            let set = unsafe {
                let flags = libc::fcntl(fd, libc::F_GETFL);
                flags >= 0 && libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) == 0
            };
            if !set {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(Self { read, write })
    }

    /// Wakes the worker.
    ///
    /// It can be called whether or not the worker waits. A worker that is not
    /// waiting returns from its next wait at once.
    pub(crate) fn signal(&self) {
        // A full pipe already holds a signal, so the write's error is dropped.
        let _ = (&self.write).write(&[1]);
    }

    /// Takes every signal that arrived, so they wake the worker once.
    ///
    /// An edge-triggered poll does not report a signal again once a clear has
    /// left it in the pipe.
    pub(crate) fn clear(&self) {
        let mut signals = [0u8; 512];
        while (&self.read)
            .read(&mut signals)
            .is_ok_and(|taken| taken == signals.len())
        {}
    }
}

#[cfg(target_os = "macos")]
impl AsFd for WorkerWake {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.read.as_fd()
    }
}

impl WorkerWake {
    /// Blocks until the next signal.
    ///
    /// It returns `false` once `stop` is requested.
    ///
    /// # Panics
    ///
    /// Panics if the wait fails, since the device would no longer be served.
    pub(crate) fn wait(&self, stop: &StopToken) -> bool {
        self.wait_deadline(stop, None)
    }

    /// Blocks like [`wait`](Self::wait), for at most `timeout`.
    ///
    /// When the timeout passes, it returns as if signaled.
    ///
    /// # Panics
    ///
    /// Panics if the wait fails, since the device would no longer be served.
    #[cfg(any(target_os = "macos", target_os = "windows"))]
    pub(crate) fn wait_timeout(&self, stop: &StopToken, timeout: Duration) -> bool {
        self.wait_deadline(stop, Some(Instant::now() + timeout))
    }

    /// Blocks until the next signal, or until `deadline` when there is one, and
    /// clears the signal.
    ///
    /// It returns `false` once `stop` is requested.
    fn wait_deadline(&self, stop: &StopToken, deadline: Option<Instant>) -> bool {
        let mut poll = Poll::with_stop(stop);
        let signal = poll.add(self.as_source(), Interest::READABLE);
        let ready = poll
            .wait_deadline(deadline)
            .unwrap_or_else(|e| panic!("waiting for a worker's wake: {e}"));
        if ready.is_stop_requested() {
            return false;
        }
        if ready.is_readable(signal) {
            self.clear();
            return true;
        }
        assert!(
            !ready.is_error(signal),
            "waiting for a worker's wake: cannot be read anymore"
        );
        true
    }
}

#[cfg(any(target_os = "macos", target_os = "windows"))]
impl Wake for WorkerWake {
    fn wake(self: Arc<Self>) {
        self.signal();
    }
}

#[cfg(target_os = "windows")]
impl WorkerWake {
    /// Returns a wake with no signal pending.
    ///
    /// # Errors
    ///
    /// Errors if the event cannot be created.
    pub(crate) fn new() -> io::Result<Self> {
        Event::manual().map(Self)
    }

    /// Wakes the worker.
    ///
    /// It can be called whether or not the worker waits. A worker that is not
    /// waiting returns from its next wait at once.
    pub(crate) fn signal(&self) {
        self.0.set();
    }

    /// Takes the signals that arrived, so they wake the worker once.
    pub(crate) fn clear(&self) {
        self.0.reset();
    }
}

#[cfg(target_os = "windows")]
impl AsHandle for WorkerWake {
    fn as_handle(&self) -> BorrowedHandle<'_> {
        self.0.as_handle()
    }
}

#[cfg(target_os = "windows")]
impl AsSource for WorkerWake {
    fn as_source(&self) -> Source<'_> {
        Source::Handle(self.0.as_handle())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::teardown::StopSource;

    #[test]
    fn signals_before_a_wait_wake_it_once() {
        let wake = WorkerWake::new().unwrap();
        let source = StopSource::new().unwrap();
        let stop = source.token();
        wake.signal();
        wake.signal();
        assert!(wake.wait(&stop));

        let mut poll = Poll::with_stop(&stop);
        let signal = poll.add(wake.as_source(), Interest::READABLE);
        let soon = Instant::now() + std::time::Duration::from_millis(20);
        let ready = poll.wait_deadline(Some(soon)).unwrap();
        assert!(!ready.is_readable(signal), "the wait took both signals");

        source.request_stop();
        assert!(!wake.wait(&stop), "a stop ends the wait and says so");
    }

    // A pipe the clear left full would drop the next signal.
    #[test]
    fn one_clear_takes_every_signal() {
        let wake = WorkerWake::new().unwrap();
        for _ in 0..20_000 {
            wake.signal();
        }
        wake.clear();
        let mut poll = Poll::new();
        let signal = poll.add(wake.as_source(), Interest::READABLE);
        let ready = poll.wait_deadline(Some(Instant::now())).unwrap();
        assert!(!ready.is_readable(signal), "the clear left signals");

        wake.signal();
        let mut poll = Poll::new();
        let signal = poll.add(wake.as_source(), Interest::READABLE);
        let ready = poll.wait_deadline(Some(Instant::now())).unwrap();
        assert!(
            ready.is_readable(signal),
            "a signal after the clear is lost"
        );
    }

    #[cfg(any(target_os = "macos", target_os = "windows"))]
    #[test]
    fn timed_wait_ends_at_its_deadline_or_at_a_signal_or_a_stop() {
        let wake = WorkerWake::new().unwrap();
        let source = StopSource::new().unwrap();
        let stop = source.token();
        let start = Instant::now();
        assert!(
            wake.wait_timeout(&stop, Duration::from_millis(20)),
            "a deadline is not a stop"
        );
        assert!(start.elapsed() >= Duration::from_millis(20));

        wake.signal();
        wake.signal();
        let start = Instant::now();
        assert!(wake.wait_timeout(&stop, Duration::from_secs(10)));
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "a pending signal ends the wait at once"
        );
        let start = Instant::now();
        assert!(wake.wait_timeout(&stop, Duration::from_millis(20)));
        assert!(
            start.elapsed() >= Duration::from_millis(20),
            "the wait took both signals"
        );

        source.request_stop();
        assert!(
            !wake.wait_timeout(&stop, Duration::from_secs(10)),
            "a stop ends the timed wait and says so"
        );
        assert!(!wake.wait(&stop), "a stop ends the wait and says so");
    }
}
