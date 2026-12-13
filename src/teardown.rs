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

//! Shutdown of the host-side helper threads when the run stops.
//!
//! `IoThreads` starts threads that block on host descriptors: the console
//! reader and the devices' workers. Each polls its own descriptor beside a
//! [`StopToken`]. `IoThreads::stop` requests the stop through its
//! [`StopSource`] once the vCPU threads have exited or been left running, every
//! poll returns, and it joins the threads before `boot` returns. Some helpers
//! need more than the poll. A macOS virtio-fs device's readahead workers wait
//! on no descriptor; each parks on a condition variable, and a stop action that
//! `IoThreads::stop` runs wakes it. The console reader reads stdin, which the
//! whole process shares, so a byte another reader took between the poll and the
//! read would leave it blocked; `IoThreads::stop` sends it the kick signal
//! until it has finished, with `IoThread::kick_until_finished`.
//!
//! Every join is bounded by [`STOP_TIMEOUT`]. A helper that has not exited by
//! the deadline is left running and `boot` returns an error naming it, since a
//! wait `boot` cannot interrupt must not keep `boot` from returning. Each I/O
//! thread notes on a `FinishCount` as it ends, so `IoThreads::stop` waits until
//! the last one has or the deadline passes.
//!
//! The stop is per OS, in `unix` and `windows`. On Unix the request shuts
//! down the write half of a socket pair, which leaves the read half readable
//! for every token from then on. Dropping the `StopSource` closes the write
//! half with the same effect, so a token also reports the stop when `boot`
//! unwinds past it. The pair is created before any filter installs. Windows
//! has no `poll` over arbitrary handles, so there the stop is a manual-reset
//! event: the request sets it, and it stays set. A helper waits on its own
//! handle and the event together, and dropping the `StopSource` sets the
//! event too.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

#[cfg(unix)]
mod unix;
#[cfg(windows)]
mod windows;

#[cfg(unix)]
pub(crate) use unix::sleep_step;
#[cfg(unix)]
pub use unix::{StopSource, StopToken, Waitable};
#[cfg(windows)]
pub(crate) use windows::sleep_step;
#[cfg(windows)]
pub use windows::{StopSource, StopToken, Waitable};

/// How long the stop waits for the vCPU threads, then for the helper threads,
/// and then for the ledger, after it is requested.
///
/// The waits the stop cannot interrupt are a plugin blocking in `on_request`,
/// in `on_safepoint` or on a thread it started with `VmHandle::spawn`, a
/// virtio-fs worker waiting on a host file lock, and a ledger write that blocks
/// in the kernel.
pub const STOP_TIMEOUT: Duration = Duration::from_secs(1);

/// A count of the helper threads that have finished.
#[derive(Default)]
pub(crate) struct FinishCount {
    /// The number of threads that have noted they finished.
    count: Mutex<u32>,
    /// The condition variable notified at each note.
    changed: Condvar,
}

impl FinishCount {
    /// Records that one more thread has finished.
    pub(crate) fn note(&self) {
        *self.count.lock().unwrap() += 1;
        self.changed.notify_all();
    }

    /// Returns the number of threads that have finished.
    pub(crate) fn finished(&self) -> u32 {
        *self.count.lock().unwrap()
    }

    /// Returns whether `count` threads have finished by `deadline`.
    ///
    /// It blocks until they have or until `deadline` passes.
    pub(crate) fn wait_for(&self, count: u32, deadline: Instant) -> bool {
        let timeout = deadline.saturating_duration_since(Instant::now());
        let noted = self.count.lock().unwrap();
        let (noted, _) = self
            .changed
            .wait_timeout_while(noted, timeout, |noted| *noted < count)
            .unwrap();
        *noted >= count
    }
}

/// A guard that marks its thread finished when it is dropped.
///
/// The drop sets the thread's own flag and then notes on the [`FinishCount`]
/// the threads share. It runs on a panic as on a return, so a thread that
/// panics is counted too.
pub(crate) struct FinishGuard {
    /// The flag of the thread that holds the guard.
    pub(crate) finished: Arc<AtomicBool>,
    /// The count the threads share.
    pub(crate) count: Arc<FinishCount>,
}

impl Drop for FinishGuard {
    fn drop(&mut self) {
        self.finished.store(true, Ordering::SeqCst);
        self.count.note();
    }
}
