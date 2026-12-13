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

//! The Win32 pieces the Windows host layer shares, one copy each: an error
//! with what failed in front of it, NUL-terminated UTF-16 strings, waits on
//! handles and events.
//!
//! Each is the smallest owner of a handle that its callers need. The standard
//! library's `OwnedHandle` closes what they hold.

use std::ffi::OsStr;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsHandle, AsRawHandle, BorrowedHandle, FromRawHandle, OwnedHandle};
use std::ptr::{null, null_mut};
use std::time::{Duration, Instant};

use windows_sys::core::HRESULT;
use windows_sys::Win32::Foundation::{
    GetLastError, HANDLE, INVALID_HANDLE_VALUE, WAIT_FAILED, WAIT_OBJECT_0, WAIT_TIMEOUT,
    WIN32_ERROR,
};
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAG_BACKUP_SEMANTICS, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
    OPEN_EXISTING,
};
use windows_sys::Win32::System::Threading::{
    CreateEventW, ResetEvent, SetEvent, WaitForMultipleObjects, INFINITE,
};

/// Returns the calling thread's last error with `what` in front of it.
pub(crate) fn last_error(what: &str) -> io::Error {
    let error = io::Error::last_os_error();
    io::Error::new(error.kind(), format!("{what}: {error}"))
}

/// Returns `Ok` for a successful `hr`, and otherwise an error that names
/// `what` and the `HRESULT`.
///
/// # Errors
///
/// Errors when `hr` is negative, as a failed `HRESULT` is.
pub(crate) fn check_hresult(hr: HRESULT, what: &str) -> io::Result<()> {
    if hr < 0 {
        // The cast shows the HRESULT in the hex form Windows documents it in.
        return Err(io::Error::other(format!(
            "{what}: HRESULT {:#010x}",
            hr as u32
        )));
    }
    Ok(())
}

/// Returns the calling thread's last error code, for a caller that maps the
/// code itself.
pub(crate) fn last_code() -> WIN32_ERROR {
    // SAFETY: `GetLastError` reads the calling thread's own error code.
    unsafe { GetLastError() }
}

/// Returns `s` as a NUL-terminated UTF-16 string, as the `W` calls take it.
pub(crate) fn wide(s: impl AsRef<OsStr>) -> Vec<u16> {
    s.as_ref().encode_wide().chain(Some(0)).collect()
}

/// Opens the existing file or directory at `path` for `access`, with
/// `FILE_FLAG_BACKUP_SEMANTICS` and `flags`, sharing it with every other open.
///
/// # Errors
///
/// Errors as `CreateFileW` does.
pub(crate) fn open_existing(
    path: impl AsRef<OsStr>,
    access: u32,
    flags: u32,
) -> io::Result<OwnedHandle> {
    let path = wide(path);
    // SAFETY: `path` is NUL-terminated; the security attributes and the
    // template are null.
    let handle = unsafe {
        CreateFileW(
            path.as_ptr(),
            access,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | flags,
            null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a fresh handle that nothing else owns.
    Ok(unsafe { OwnedHandle::from_raw_handle(handle) })
}

/// Returns `timeout` in the whole milliseconds a wait takes, rounded up so a
/// wait shorter than one still sleeps, and `INFINITE` for `None`. A finite
/// timeout stays below `INFINITE`.
pub(crate) fn millis(timeout: Option<Duration>) -> u32 {
    timeout.map_or(INFINITE, |t| {
        u32::try_from(t.as_nanos().div_ceil(1_000_000))
            .map_or(INFINITE - 1, |m| m.min(INFINITE - 1))
    })
}

/// Returns the time left until `deadline`, for [`millis`], or `None` for no
/// deadline.
pub(crate) fn until(deadline: Option<Instant>) -> Option<Duration> {
    deadline.map(|d| d.saturating_duration_since(Instant::now()))
}

/// Waits until one of `handles` is signaled or `timeout` passes, and returns
/// the index of the lowest one signaled, or `None` at the timeout.
///
/// A wait on Windows ends on a timer tick, which can come before the timeout
/// has passed on the clock `Instant` reads, so a wait that times out early
/// waits again for what is left.
///
/// # Errors
///
/// Errors if `WaitForMultipleObjects` fails, such as for a handle that is not
/// waitable.
///
/// # Panics
///
/// Panics on more than `MAXIMUM_WAIT_OBJECTS` (64) handles.
pub(crate) fn wait_any(
    handles: &[BorrowedHandle<'_>],
    timeout: Option<Duration>,
) -> io::Result<Option<usize>> {
    assert!(handles.len() <= 64, "a wait takes at most 64 handles");
    // `BorrowedHandle` is a transparent `HANDLE`, so the slice is the array
    // of handles the call takes.
    let raw = handles.as_ptr().cast::<HANDLE>();
    let deadline = timeout.and_then(|t| Instant::now().checked_add(t));
    let ret = loop {
        let left = if timeout.is_some() {
            Some(until(deadline).unwrap_or(Duration::MAX))
        } else {
            None
        };
        // SAFETY: the handles are borrowed, so open for the call, and the
        // count says how many there are.
        let ret = unsafe { WaitForMultipleObjects(handles.len() as u32, raw, 0, millis(left)) };
        if ret != WAIT_TIMEOUT || left.is_none_or(|left| left.is_zero()) {
            break ret;
        }
    };
    match ret {
        WAIT_TIMEOUT => Ok(None),
        WAIT_FAILED => Err(io::Error::last_os_error()),
        signaled if signaled.wrapping_sub(WAIT_OBJECT_0) < handles.len() as u32 => {
            Ok(Some((signaled - WAIT_OBJECT_0) as usize))
        }
        other => Err(io::Error::other(format!(
            "WaitForMultipleObjects returned {other:#x}"
        ))),
    }
}

/// An unnamed event.
///
/// A manual-reset event stays set until it is reset, so every wait on it
/// returns while it is set. An auto-reset one is reset by the wait that finds
/// it set, so sets that come before the wait count as one.
pub(crate) struct Event(OwnedHandle);

impl Event {
    /// Returns a manual-reset event that is not set.
    ///
    /// # Errors
    ///
    /// Errors if `CreateEventW` fails.
    pub(crate) fn manual() -> io::Result<Self> {
        Self::create(true)
    }

    /// Returns an auto-reset event that is not set.
    ///
    /// # Errors
    ///
    /// Errors if `CreateEventW` fails.
    pub(crate) fn auto() -> io::Result<Self> {
        Self::create(false)
    }

    /// Creates the event.
    fn create(manual: bool) -> io::Result<Self> {
        let attributes = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: null_mut(),
            bInheritHandle: 0,
        };
        // SAFETY: `attributes` is live for the call and the event has no name.
        let raw = unsafe { CreateEventW(&attributes, i32::from(manual), 0, null()) };
        if raw.is_null() {
            return Err(last_error("CreateEventW"));
        }
        // SAFETY: a new handle that nothing else owns.
        Ok(Self(unsafe { OwnedHandle::from_raw_handle(raw) }))
    }

    /// Sets the event. A set that fails leaves nothing to do.
    pub(crate) fn set(&self) {
        // SAFETY: the event `self` owns.
        let _ = unsafe { SetEvent(self.0.as_raw_handle()) };
    }

    /// Resets the event. A reset that fails leaves the event set, which costs
    /// a waiter one more turn.
    pub(crate) fn reset(&self) {
        // SAFETY: the event `self` owns.
        let _ = unsafe { ResetEvent(self.0.as_raw_handle()) };
    }

    /// Returns whether the event is set, without waiting. On an auto-reset
    /// event the look takes the set.
    pub(crate) fn is_set(&self) -> bool {
        matches!(self.wait(Some(Duration::ZERO)), Ok(true))
    }

    /// Waits until the event is set or `timeout` passes, and returns whether
    /// it was set.
    ///
    /// # Errors
    ///
    /// Errors if the wait fails.
    pub(crate) fn wait(&self, timeout: Option<Duration>) -> io::Result<bool> {
        wait_any(&[self.as_handle()], timeout).map(|signaled| signaled.is_some())
    }
}

impl AsHandle for Event {
    fn as_handle(&self) -> BorrowedHandle<'_> {
        self.0.as_handle()
    }
}

impl AsRawHandle for Event {
    fn as_raw_handle(&self) -> std::os::windows::io::RawHandle {
        self.0.as_raw_handle()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_failed_hresult_names_the_call() {
        assert!(check_hresult(0, "WHvSetupPartition").is_ok());
        let error = check_hresult(0x8007_0005_u32 as HRESULT, "WHvCreatePartition").unwrap_err();
        assert_eq!(error.to_string(), "WHvCreatePartition: HRESULT 0x80070005");
    }

    #[test]
    fn a_wait_rounds_up_and_stays_finite() {
        assert_eq!(millis(None), INFINITE);
        assert_eq!(millis(Some(Duration::ZERO)), 0);
        assert_eq!(millis(Some(Duration::from_micros(1))), 1);
        assert_eq!(millis(Some(Duration::from_millis(7))), 7);
        assert_eq!(millis(Some(Duration::MAX)), INFINITE - 1);
    }

    #[test]
    fn a_manual_event_stays_set_and_an_auto_one_does_not() {
        let manual = Event::manual().unwrap();
        assert!(!manual.is_set());
        manual.set();
        assert!(manual.is_set() && manual.is_set(), "a look leaves it set");
        manual.reset();
        assert!(!manual.is_set());

        let auto = Event::auto().unwrap();
        auto.set();
        auto.set();
        assert!(auto.is_set(), "two sets count as one");
        assert!(!auto.is_set(), "the look took it");
    }

    // A timed wait that finds nothing lasts its whole timeout on the clock
    // `Instant` reads, whatever the timer tick.
    #[test]
    fn a_timed_wait_is_never_short() {
        let idle = Event::manual().unwrap();
        for millis in [1, 5, 15, 16, 20] {
            for _ in 0..5 {
                let start = Instant::now();
                let timeout = Duration::from_millis(millis);
                assert_eq!(wait_any(&[idle.as_handle()], Some(timeout)).unwrap(), None);
                assert!(start.elapsed() >= timeout, "{millis} ms");
            }
        }
    }

    #[test]
    fn wait_any_names_the_lowest_signaled_handle_or_the_timeout() {
        let (a, b) = (Event::manual().unwrap(), Event::manual().unwrap());
        let handles = [a.as_handle(), b.as_handle()];
        let start = Instant::now();
        assert_eq!(
            wait_any(&handles, Some(Duration::from_millis(20))).unwrap(),
            None
        );
        assert!(start.elapsed() >= Duration::from_millis(20));
        b.set();
        assert_eq!(wait_any(&handles, None).unwrap(), Some(1));
        a.set();
        assert_eq!(wait_any(&handles, None).unwrap(), Some(0));
    }
}
