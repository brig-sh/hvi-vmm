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

//! The signals hvi handles: the stop signals a binary can turn into a stop
//! request, and the signal hvi kicks its own threads with.
//!
//! [`stop_on_signals`] makes `SIGTERM`, `SIGINT` and `SIGHUP` request a stop on
//! a [`StopHandle`], and a binary that wants that calls it before `boot`. The
//! next `boot` installs the handlers and starts a thread of their own that
//! receives the signals, so what a signal does runs as ordinary code rather
//! than in a signal handler. A second one that arrives
//! [`STOP_TIMEOUT`](crate::teardown::STOP_TIMEOUT) or more
//! after the first ends the process at once. Once `boot` has returned, the
//! binary calls [`exit_by_signal`] with the handle's
//! [`signal`](StopHandle::signal), so the process ends the way the signal would
//! have ended it. [`StopOnSignals`] does both for a binary that ends with its
//! run.
//!
//! A kick ends a blocking call on the thread it is sent to: `KVM_RUN` on a KVM
//! vCPU thread, and the console reader's read of stdin on every Unix backend.
//!
//! Windows has no signals to deliver to a process or a thread. There the stop
//! signals are console control events, which a handler routine receives on a
//! thread the system starts for each event: Ctrl+C stands for `SIGINT`, and
//! Ctrl+Break and the close, logoff and shutdown events for `SIGTERM`. A
//! Windows run has no kick signal: a vCPU is cancelled through WHP, and the
//! console reader's read through `CancelSynchronousIo`.
//!
//! Each OS has its half in a submodule, `unix` and `windows`.

use std::io;

use crate::config::{BootError, Stop};
use crate::run::{StopHandle, StopRegistration};

#[cfg(unix)]
mod unix;
#[cfg(windows)]
mod windows;

#[cfg(unix)]
pub(crate) use unix::{
    action, install_kick_handler, kick_signal, kick_thread, raise_with_default_action, set_action,
    start_stop_signal_thread,
};
#[cfg(unix)]
pub use unix::{exit_by_signal, stop_on_signals, STOP_SIGNALS};
#[cfg(all(windows, test))]
pub(crate) use windows::install_kick_handler;
#[cfg(windows)]
pub use windows::{exit_by_signal, stop_on_signals, STOP_SIGNALS};
#[cfg(windows)]
pub(crate) use windows::{kick_thread, start_stop_signal_thread};

/// A binary's stop on the stop signals, from before `boot` to the end of the
/// process.
///
/// [`new`](Self::new) makes the stop signals request a stop on a new pair, as
/// [`stop_on_signals`] does, and returns the registration a run takes in
/// [`BootConfig::stop`](crate::config::BootConfig::stop). Once `boot` has
/// returned, [`finish`](Self::finish) prints how the run ended and ends the
/// process, by the stop signal if one asked for the stop.
pub struct StopOnSignals {
    /// The handle the stop signals request the stop on.
    handle: StopHandle,
}

impl StopOnSignals {
    /// Returns a `StopOnSignals` and the registration a run takes to be stopped
    /// by the stop signals.
    ///
    /// # Errors
    ///
    /// Errors if the pipe the stop request is written to cannot be created, or
    /// as [`stop_on_signals`] does.
    pub fn new() -> io::Result<(StopOnSignals, StopRegistration)> {
        let (handle, registration) = StopHandle::new_pair()?;
        stop_on_signals(&handle)?;
        Ok((StopOnSignals { handle }, registration))
    }

    /// Prints how the run ended and ends the process.
    ///
    /// The line on stderr is `guest stopped: <stop>` or `hvi: <error>`, and a
    /// failed write is ignored, since stderr can be a closed pipe or, after
    /// `SIGHUP`, a terminal that hung up. A write to a closed pipe fails only
    /// while `SIGPIPE` is ignored, as the Rust runtime sets it before `main`;
    /// under its default action the write ends the process. When a stop signal
    /// asked for the stop, the process then ends by that signal, as
    /// [`exit_by_signal`] ends it, whether the run stopped or failed. Otherwise
    /// it exits with status 0 after a stop and 1 after a failure. Once a panic
    /// hook has started in a binary built with `panic = "abort"`, it waits for
    /// the abort to end the process, as
    /// [`wait_for_panic_abort`](crate::run::wait_for_panic_abort) does.
    pub fn finish(self, result: Result<Stop, BootError>) -> ! {
        crate::run::wait_for_panic_abort();
        match &result {
            Ok(stop) => stderrln!("guest stopped: {stop:?}"),
            Err(e) => stderrln!("hvi: {e}"),
        }
        if let Some(signal) = self.handle.signal() {
            exit_by_signal(signal);
        }
        std::process::exit(i32::from(result.is_err()))
    }
}
