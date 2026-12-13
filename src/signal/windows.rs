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

//! The stop signals on Windows, which are console control events, and the
//! kick, which is `CancelSynchronousIo`.

use std::io;
use std::os::windows::io::AsRawHandle;
use std::sync::Mutex;
use std::thread::JoinHandle;
use std::time::Instant;

use windows_sys::core::BOOL;
use windows_sys::Win32::System::Console::{
    SetConsoleCtrlHandler, CTRL_BREAK_EVENT, CTRL_CLOSE_EVENT, CTRL_C_EVENT, CTRL_LOGOFF_EVENT,
    CTRL_SHUTDOWN_EVENT,
};

use crate::run::StopHandle;
use crate::teardown::STOP_TIMEOUT;

/// The signals [`stop_on_signals`] turns into a stop request: the ones the
/// console control events stand for on Windows.
pub const STOP_SIGNALS: [libc::c_int; 2] = [libc::SIGINT, libc::SIGTERM];

/// Makes [`STOP_SIGNALS`] request a stop on `handle`, as the Unix arm does,
/// through the console control events.
///
/// The control handler routine is installed by the next `boot`, once, and is
/// never removed. A later call moves the events to another handle and releases
/// the one before. A second event that arrives [`STOP_TIMEOUT`] or more after
/// the first restores the terminal and ends the process, as
/// [`exit_by_signal`] ends it; one that arrives sooner has no effect.
///
/// # Errors
///
/// Never errors: `boot` installs the handler routine and reports a failure
/// to install it. The `Result` matches the Unix arm.
pub fn stop_on_signals(handle: &StopHandle) -> io::Result<()> {
    let mut state = WINDOWS_STOP.lock().unwrap();
    state.target = Some(handle.clone());
    state.first = None;
    // A call made after a run has started finds the routine installed, and
    // the new target is all it has to set.
    Ok(())
}

/// The state [`stop_on_signals`] and `boot` share with the console control
/// handler routine.
struct WindowsStop {
    /// The stop the events request, from the latest [`stop_on_signals`].
    target: Option<StopHandle>,
    /// When the first stop event for `target` arrived.
    first: Option<Instant>,
    /// Whether the routine is installed. It never is removed.
    installed: bool,
}

/// What the console control handler routine acts on.
static WINDOWS_STOP: Mutex<WindowsStop> = Mutex::new(WindowsStop {
    target: None,
    first: None,
    installed: false,
});

/// Installs the console control handler routine, once, when
/// [`stop_on_signals`] has been called.
///
/// The routine maps `CTRL_C_EVENT` to `SIGINT` and `CTRL_BREAK_EVENT`,
/// `CTRL_CLOSE_EVENT`, `CTRL_LOGOFF_EVENT` and `CTRL_SHUTDOWN_EVENT` to
/// `SIGTERM`, requests the stop on the registered handle with
/// `request_stop_by`, and returns `TRUE`, so the default handler, which ends
/// the process, does not run. Unlike the Unix arm it starts no thread: the
/// system runs the routine on a thread of its own for each event.
///
/// Unverified: whether Ctrl+Break still reaches the routine once raw mode is
/// on, and how long the system lets the routine run for a close, logoff or
/// shutdown event before it ends the process.
///
/// # Errors
///
/// Errors if `SetConsoleCtrlHandler` fails.
pub(crate) fn start_stop_signal_thread() -> io::Result<()> {
    let mut state = WINDOWS_STOP.lock().unwrap();
    if state.target.is_none() || state.installed {
        return Ok(());
    }
    // SAFETY: `control_routine` has the signature of a `HandlerRoutine` and
    // lives for the life of the process.
    if unsafe { SetConsoleCtrlHandler(Some(control_routine), 1) } == 0 {
        return Err(crate::win32::last_error("SetConsoleCtrlHandler"));
    }
    state.installed = true;
    watch_stop_event();
    Ok(())
}

/// In a copy that an outer hvi started in an AppContainer, waits on the event
/// the outer sets to stop it and acts on it as on Ctrl+Break.
///
/// The copy has a console of its own, so the console events the outer gets,
/// from a user or from `hull stop`, do not reach it. The outer passes the
/// event's handle in `sandbox::appcontainer::STOP_EVENT_ENV`; another process
/// sees nothing there and starts no thread.
fn watch_stop_event() {
    use std::os::windows::io::BorrowedHandle;

    let Some(raw) = std::env::var(crate::sandbox::appcontainer::STOP_EVENT_ENV)
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .filter(|_| crate::sandbox::appcontainer::in_appcontainer().unwrap_or(false))
    else {
        return;
    };
    // SAFETY: an inherited event handle, open for the life of the process.
    let event = unsafe { BorrowedHandle::borrow_raw(raw as _) };
    std::thread::spawn(move || {
        if crate::win32::wait_any(&[event], None).is_ok() {
            // SAFETY: the routine only reads shared state and requests a stop.
            unsafe { control_routine(CTRL_BREAK_EVENT) };
        }
    });
}

/// How long the control routine holds a close, logoff or shutdown event back
/// for the stop to finish.
const CLOSE_WAIT: std::time::Duration = std::time::Duration::from_secs(4);

/// The console control handler routine: acts on a stop event and returns
/// `TRUE`, or returns `FALSE` for an event that is not one.
///
/// The first event for a target requests its stop. A later one restores the
/// console and ends the process, unless it arrives within [`STOP_TIMEOUT`] of
/// the first.
///
/// For a close, logoff or shutdown event the system ends the process as soon
/// as the routine returns, so the routine does not return: it waits for the
/// run to finish, which ends the process from `finish`, for at most
/// [`CLOSE_WAIT`] after the first event, and then restores the console and
/// ends the process as [`exit_by_signal`] does.
unsafe extern "system" fn control_routine(event: u32) -> BOOL {
    let (signal, ends_process) = match event {
        CTRL_C_EVENT => (libc::SIGINT, false),
        CTRL_BREAK_EVENT => (libc::SIGTERM, false),
        CTRL_CLOSE_EVENT | CTRL_LOGOFF_EVENT | CTRL_SHUTDOWN_EVENT => (libc::SIGTERM, true),
        _ => return 0,
    };
    let (first, escalate) = {
        let mut state = WINDOWS_STOP.lock().unwrap();
        let Some(target) = state.target.clone() else {
            return 0;
        };
        match state.first {
            None => {
                let now = Instant::now();
                state.first = Some(now);
                target.request_stop_by(signal);
                (now, false)
            }
            Some(first) => (first, first.elapsed() >= STOP_TIMEOUT),
        }
    };
    if ends_process && !escalate {
        // Returning ends the process before the stop has run, so wait here.
        // A finished run ends the process while this thread sleeps. The stop
        // takes up to STOP_TIMEOUT for each of its stages (the vCPUs, the
        // helper threads, the ledger), so the wait is longer than one stage,
        // and shorter than the 5 s Windows gives a close event.
        while first.elapsed() < CLOSE_WAIT {
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        crate::terminal::RawTerm::restore_saved();
        exit_by_signal(signal);
    }
    if escalate {
        crate::terminal::RawTerm::restore_saved();
        exit_by_signal(signal);
    }
    1
}

/// Ends the process by `signal`.
///
/// Windows has no default action to raise, so the process exits with status
/// `128 + signal`, the status a Unix shell reports for a process a signal
/// ended.
pub fn exit_by_signal(signal: libc::c_int) -> ! {
    std::process::exit(128 + signal)
}

/// Leaves the kick as it is, for the tests that install the Unix handler:
/// Windows ends a thread's blocking read with `CancelSynchronousIo`, which
/// needs no handler.
#[cfg(test)]
pub(crate) fn install_kick_handler() {}

/// Cancels the synchronous I/O of the thread of `handle`, which ends a
/// blocking `ReadFile` on it with `ERROR_OPERATION_ABORTED`.
///
/// The call fails with `ERROR_NOT_FOUND` when the thread has no synchronous
/// I/O to cancel, which is no error here: a cancel sent before the read
/// blocks is lost, so the caller sends it again.
pub(crate) fn kick_thread<T>(handle: &JoinHandle<T>) {
    use windows_sys::Win32::System::IO::CancelSynchronousIo;
    // SAFETY: the handle has not been joined, so it is open.
    let _ = unsafe { CancelSynchronousIo(handle.as_raw_handle()) };
}
