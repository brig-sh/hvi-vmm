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

//! The confinement hvi enters before it serves guest I/O.
//!
//! The virtio devices parse guest-controlled data in the same process as the
//! vCPU threads, so hvi confines that process. `seccomp` installs seccomp-bpf
//! allowlists on Linux, one per thread, and `seatbelt` enters a Seatbelt
//! profile on macOS. Each has a selftest that checks the confinement holds, run
//! as `hvi seccomp-selftest` and `hvi sandbox-selftest`.
//!
//! Windows has no sandbox yet. A run there keeps the host authority of the
//! process, so `check_run` refuses a run that asks for the sandbox, and the
//! caller has to say `--no-sandbox` to boot unconfined.

#[cfg(target_os = "macos")]
pub mod seatbelt;
#[cfg(target_os = "linux")]
pub mod seccomp;

/// Which seccomp filter a thread installs on itself on Linux.
///
/// macOS has no filter per thread, since the Seatbelt profile covers the whole
/// process, and Windows has no confinement at all.
///
/// A kind of thread that gets a filter of its own adds a variant, so a `match`
/// on this outside the crate takes a wildcard arm.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Thread {
    /// The thread that calls `boot` and the host-side I/O threads.
    Vmm,
    /// A vCPU thread: KVM plus the device models it services inline.
    Vcpu,
    /// A disk's worker thread, which runs the disk's requests against its
    /// backing file.
    Block,
    /// The NIC's worker thread, which moves the guest's frames to and from the
    /// tap, the gateway or the built-in stack.
    Net,
    /// The vsock device's worker thread, which accepts the connections on the
    /// agent socket and relays each to the guest's agent.
    Vsock,
}

/// Confines the calling host-side I/O thread with `filter`.
///
/// On Linux the thread installs the seccomp filter `filter` names on itself.
/// On macOS the Seatbelt profile already covers the whole process. On Windows
/// it does nothing.
pub(crate) fn confine_io_thread(filter: Thread) {
    #[cfg(test)]
    CONFINED.set(Some(filter));
    #[cfg(target_os = "linux")]
    seccomp::install_thread(filter);
    #[cfg(not(target_os = "linux"))]
    let _ = filter;
}

#[cfg(test)]
thread_local! {
    /// The filter the calling thread last confined itself with, for a test
    /// that cannot install a filter in the test process.
    static CONFINED: std::cell::Cell<Option<Thread>> = const { std::cell::Cell::new(None) };
}

/// Returns the filter the calling thread last confined itself with, or `None`
/// when it did not.
#[cfg(test)]
pub(crate) fn confined() -> Option<Thread> {
    CONFINED.get()
}

/// Checks that a run can start in this process with the sandbox as `sandbox`
/// asks.
///
/// Once the sandbox is on, it stays on for the life of the process, since a
/// seccomp filter cannot be removed from a thread and a Seatbelt profile cannot
/// be left. On Linux a later run with the sandbox on is refused only from a
/// thread that [`check_thread`] refuses. On macOS the profile refuses what a
/// later run sets up, such as its guest RAM, so every later run is refused.
/// Windows has no sandbox, so there a run that asks for it is refused, and a
/// run without it starts.
///
/// # Errors
///
/// Errors with the reason when the sandbox is on and the run cannot start, or
/// on Windows when the run asks for the sandbox.
pub(crate) fn check_run(sandbox: bool) -> Result<(), &'static str> {
    #[cfg(target_os = "linux")]
    {
        if seccomp::is_entered() && !sandbox {
            return Err("cannot start a run with the sandbox off once it is on");
        }
        check_thread()?;
    }
    #[cfg(target_os = "macos")]
    {
        // Every later run is refused, with the sandbox on or off.
        let _ = sandbox;
        if seatbelt::is_entered() {
            return Err("cannot start a later run once the sandbox is on");
        }
    }
    #[cfg(target_os = "windows")]
    if sandbox {
        return Err("hvi has no sandbox on Windows; re-run with --no-sandbox");
    }
    Ok(())
}

/// Checks that a run can start from the calling thread.
///
/// On Linux a thread that installed a filter, such as the one that called a
/// sandboxed `boot`, cannot start a run, since the filter stays on the thread
/// and does not allow the syscalls a run's setup makes. That holds under
/// `HVI_SECCOMP=log` too: a glibc build still refuses the run's opens, and a
/// musl build would log its whole setup as denials. A filtered thread can start
/// another only under `HVI_SECCOMP=log`. The check passes on such a thread,
/// which inherits the filter, since nothing on that thread records it.
///
/// # Errors
///
/// Errors with the reason when the thread installed a filter.
pub(crate) fn check_thread() -> Result<(), &'static str> {
    #[cfg(target_os = "linux")]
    if seccomp::is_thread_filtered() {
        return Err("cannot start a run from a thread the sandbox filters");
    }
    Ok(())
}

/// Returns whether a syscall outside the allowlists ends the process.
///
/// On Linux it does once the seccomp filters are armed, outside log mode. On
/// macOS the Seatbelt profile refuses such a call with an error, so it never
/// does, and on Windows nothing filters a call.
pub(crate) fn is_trapping() -> bool {
    #[cfg(target_os = "linux")]
    let trapping = seccomp::is_trapping();
    #[cfg(not(target_os = "linux"))]
    let trapping = false;
    trapping
}

// The negative test of the Windows refusal: a run that asks for the sandbox
// is denied, and only a run without it starts. Compiled under the Windows
// cross-lint; it has never run.
#[cfg(all(test, target_os = "windows"))]
mod windows_tests {
    use super::*;

    #[test]
    fn a_run_that_asks_for_the_sandbox_is_refused() {
        let error = check_run(true).expect_err("Windows has no sandbox");
        assert!(error.contains("--no-sandbox"), "{error}");
        assert_eq!(check_run(false), Ok(()));
    }
}
