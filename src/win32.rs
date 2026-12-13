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
//! handles, events, job objects, the process token and SIDs.
//!
//! Each is the smallest owner of a handle or a buffer that its callers need.
//! The standard library's `OwnedHandle` closes what they hold, and a buffer
//! Windows allocates for the caller is freed by [`Local`].

use std::ffi::{c_void, OsStr, OsString};
use std::io;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::io::{AsHandle, AsRawHandle, BorrowedHandle, FromRawHandle, OwnedHandle};
use std::ptr::{null, null_mut};
use std::time::{Duration, Instant};

use windows_sys::core::HRESULT;
use windows_sys::Win32::Foundation::{
    GetLastError, LocalFree, HANDLE, INVALID_HANDLE_VALUE, WAIT_FAILED, WAIT_OBJECT_0,
    WAIT_TIMEOUT, WIN32_ERROR,
};
use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
#[cfg(test)]
use windows_sys::Win32::Security::Authorization::ConvertStringSidToSidW;
use windows_sys::Win32::Security::{
    CopySid, CreateWellKnownSid, EqualSid, GetLengthSid, GetTokenInformation, TokenElevation,
    TokenIsAppContainer, TokenUser, PSID, SECURITY_ATTRIBUTES, SECURITY_MAX_SID_SIZE,
    TOKEN_ELEVATION, TOKEN_INFORMATION_CLASS, TOKEN_QUERY, TOKEN_USER, WELL_KNOWN_SID_TYPE,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAG_BACKUP_SEMANTICS, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
    OPEN_EXISTING,
};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JobObjectBasicUIRestrictions,
    JobObjectExtendedLimitInformation, QueryInformationJobObject, SetInformationJobObject,
    JOBOBJECT_BASIC_UI_RESTRICTIONS, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
};
use windows_sys::Win32::System::Threading::{
    CreateEventW, GetCurrentProcess, OpenProcessToken, ResetEvent, SetEvent,
    WaitForMultipleObjects, INFINITE,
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

/// Returns the NUL-terminated UTF-16 string at `p`.
///
/// # Safety
///
/// `p` points at a NUL-terminated UTF-16 string that stays live for the call.
pub(crate) unsafe fn from_wide(p: *const u16) -> OsString {
    // SAFETY: the caller guarantees a NUL within the string.
    let len = (0..).take_while(|&i| unsafe { *p.add(i) } != 0).count();
    // SAFETY: the `len` units before the NUL are the string.
    OsString::from_wide(unsafe { std::slice::from_raw_parts(p, len) })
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

/// A buffer Windows allocated for the caller to free with `LocalFree`, such as
/// a string SID or a security descriptor; it is freed on drop.
pub(crate) struct Local<T>(*mut T);

impl<T> Local<T> {
    /// Takes `ptr`, which Windows allocated with `LocalAlloc`, or null.
    ///
    /// # Safety
    ///
    /// `ptr` is null, or a `LocalAlloc` allocation nothing else frees.
    pub(crate) unsafe fn new(ptr: *mut T) -> Self {
        Self(ptr)
    }

    /// Returns the pointer, which stays valid while `self` lives.
    pub(crate) fn as_ptr(&self) -> *mut T {
        self.0
    }
}

impl<T> Drop for Local<T> {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: a `LocalAlloc` allocation this value owns, freed once.
            unsafe { LocalFree(self.0.cast()) };
        }
    }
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
        Self::create(true, false)
    }

    /// Returns an auto-reset event that is not set.
    ///
    /// # Errors
    ///
    /// Errors if `CreateEventW` fails.
    pub(crate) fn auto() -> io::Result<Self> {
        Self::create(false, false)
    }

    /// Returns a manual-reset event that is not set and whose handle a child
    /// process can inherit.
    ///
    /// # Errors
    ///
    /// Errors if `CreateEventW` fails.
    pub(crate) fn inheritable() -> io::Result<Self> {
        Self::create(true, true)
    }

    /// Creates the event.
    fn create(manual: bool, inheritable: bool) -> io::Result<Self> {
        let attributes = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: null_mut(),
            bInheritHandle: i32::from(inheritable),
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

/// An unnamed job object, closed on drop.
pub(crate) struct Job(OwnedHandle);

impl Job {
    /// Returns a job with no limit and no process.
    ///
    /// # Errors
    ///
    /// Errors if `CreateJobObjectW` fails.
    pub(crate) fn new() -> io::Result<Self> {
        // SAFETY: default security and no name.
        let raw = unsafe { CreateJobObjectW(null(), null()) };
        if raw.is_null() {
            return Err(last_error("CreateJobObjectW"));
        }
        // SAFETY: a new handle that nothing else owns.
        Ok(Self(unsafe { OwnedHandle::from_raw_handle(raw) }))
    }

    /// Sets the job's `LimitFlags` to `flags`, and its active-process limit to
    /// `active_processes`, which counts when `flags` carries
    /// `JOB_OBJECT_LIMIT_ACTIVE_PROCESS`.
    ///
    /// # Errors
    ///
    /// Errors if `SetInformationJobObject` fails.
    pub(crate) fn limit(&self, flags: u32, active_processes: u32) -> io::Result<()> {
        // SAFETY: plain data, for which all zeroes is valid.
        let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
        info.BasicLimitInformation.LimitFlags = flags;
        info.BasicLimitInformation.ActiveProcessLimit = active_processes;
        self.set(JobObjectExtendedLimitInformation, &info)
    }

    /// Sets the job's user-interface restrictions to `class`, a mask of
    /// `JOB_OBJECT_UILIMIT_*` bits.
    ///
    /// # Errors
    ///
    /// Errors if `SetInformationJobObject` fails.
    pub(crate) fn restrict_ui(&self, class: u32) -> io::Result<()> {
        let restrictions = JOBOBJECT_BASIC_UI_RESTRICTIONS {
            UIRestrictionsClass: class,
        };
        self.set(JobObjectBasicUIRestrictions, &restrictions)
    }

    /// Sets one class of the job's information to `info`.
    fn set<T>(
        &self,
        class: windows_sys::Win32::System::JobObjects::JOBOBJECTINFOCLASS,
        info: &T,
    ) -> io::Result<()> {
        // SAFETY: `info` is the structure `class` names, by size.
        let ok = unsafe {
            SetInformationJobObject(
                self.0.as_raw_handle(),
                class,
                std::ptr::from_ref(info).cast::<c_void>(),
                size_of::<T>() as u32,
            )
        };
        if ok == 0 {
            return Err(last_error("SetInformationJobObject"));
        }
        Ok(())
    }

    /// Puts the process behind `process` in the job.
    ///
    /// # Errors
    ///
    /// Errors if `AssignProcessToJobObject` fails, as for a process already in
    /// a job that refuses this one as a nested job.
    pub(crate) fn assign(&self, process: BorrowedHandle<'_>) -> io::Result<()> {
        // SAFETY: both handles are open for the call.
        if unsafe { AssignProcessToJobObject(self.0.as_raw_handle(), process.as_raw_handle()) } == 0
        {
            return Err(last_error("AssignProcessToJobObject"));
        }
        Ok(())
    }

    /// Puts this process in the job, and keeps the job's handle open for the
    /// life of the process, so the job holds it to the end.
    ///
    /// # Errors
    ///
    /// Errors as [`assign`](Self::assign) does.
    pub(crate) fn hold_this_process(self) -> io::Result<()> {
        // SAFETY: the pseudo handle of this process, always valid.
        let this = unsafe { BorrowedHandle::borrow_raw(GetCurrentProcess()) };
        self.assign(this)?;
        // The handle is not closed: the job lives as long as the process.
        std::mem::forget(self);
        Ok(())
    }

    /// Returns the `LimitFlags` of the innermost job this process is in.
    ///
    /// # Errors
    ///
    /// Errors if the process is in no job, or the query fails.
    pub(crate) fn this_process_limits() -> io::Result<u32> {
        // SAFETY: plain data, for which all zeroes is valid.
        let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
        // SAFETY: a null job is the innermost one of this process, and `info`
        // is the structure the class names, by size.
        let ok = unsafe {
            QueryInformationJobObject(
                null_mut(),
                JobObjectExtendedLimitInformation,
                (&raw mut info).cast(),
                size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
                null_mut(),
            )
        };
        if ok == 0 {
            return Err(last_error("QueryInformationJobObject"));
        }
        Ok(info.BasicLimitInformation.LimitFlags)
    }
}

/// This process's access token.
pub(crate) struct Token(OwnedHandle);

impl Token {
    /// Opens this process's token for `access`.
    ///
    /// # Errors
    ///
    /// Errors if `OpenProcessToken` fails.
    pub(crate) fn this_process(access: u32) -> io::Result<Self> {
        let mut token: HANDLE = null_mut();
        // SAFETY: the pseudo handle is always valid and `token` is live.
        if unsafe { OpenProcessToken(GetCurrentProcess(), access, &mut token) } == 0 {
            return Err(last_error("OpenProcessToken"));
        }
        // SAFETY: a new handle that nothing else owns.
        Ok(Self(unsafe { OwnedHandle::from_raw_handle(token) }))
    }

    /// Reads the information of class `class` into an 8-aligned buffer.
    ///
    /// # Errors
    ///
    /// Errors if `GetTokenInformation` fails.
    pub(crate) fn information(&self, class: TOKEN_INFORMATION_CLASS) -> io::Result<Vec<u64>> {
        let mut len = 0u32;
        // SAFETY: a null buffer of length 0 asks for the size, which `len`
        // takes.
        unsafe { GetTokenInformation(self.0.as_raw_handle(), class, null_mut(), 0, &mut len) };
        let mut buffer = vec![0u64; (len as usize).div_ceil(8).max(1)];
        // SAFETY: the buffer is at least `len` bytes and 8-aligned.
        let ok = unsafe {
            GetTokenInformation(
                self.0.as_raw_handle(),
                class,
                buffer.as_mut_ptr().cast::<c_void>(),
                len,
                &mut len,
            )
        };
        if ok == 0 {
            return Err(last_error("GetTokenInformation"));
        }
        Ok(buffer)
    }

    /// Reads a class whose information is one `DWORD`.
    fn dword(&self, class: TOKEN_INFORMATION_CLASS) -> io::Result<u32> {
        Ok(self.information(class)?[0] as u32)
    }

    /// Returns whether the token is elevated.
    ///
    /// # Errors
    ///
    /// Errors if the token cannot be read.
    pub(crate) fn is_elevated(&self) -> io::Result<bool> {
        const _: () = assert!(size_of::<TOKEN_ELEVATION>() == size_of::<u32>());
        Ok(self.dword(TokenElevation)? != 0)
    }

    /// Returns whether the token is an AppContainer's.
    ///
    /// # Errors
    ///
    /// Errors if the token cannot be read.
    pub(crate) fn is_app_container(&self) -> io::Result<bool> {
        Ok(self.dword(TokenIsAppContainer)? != 0)
    }

    /// Returns the SID of the token's user.
    ///
    /// # Errors
    ///
    /// Errors if the token cannot be read.
    pub(crate) fn user(&self) -> io::Result<Sid> {
        let buffer = self.information(TokenUser)?;
        // SAFETY: Windows filled the buffer with a TOKEN_USER whose SID points
        // into the same buffer, which lives for the copy.
        unsafe { Sid::copy_from((*buffer.as_ptr().cast::<TOKEN_USER>()).User.Sid) }
    }
}

impl AsHandle for Token {
    fn as_handle(&self) -> BorrowedHandle<'_> {
        self.0.as_handle()
    }
}

/// A security identifier, in a buffer of its own aligned as Windows wants.
pub(crate) struct Sid(Vec<u64>);

impl Sid {
    /// Returns a copy of the SID at `sid`.
    ///
    /// # Errors
    ///
    /// Errors if `CopySid` fails.
    ///
    /// # Safety
    ///
    /// `sid` points at a valid SID for the call.
    pub(crate) unsafe fn copy_from(sid: PSID) -> io::Result<Self> {
        // SAFETY: the caller guarantees a valid SID.
        let len = unsafe { GetLengthSid(sid) };
        let mut buffer = vec![0u64; (len as usize).div_ceil(8)];
        // SAFETY: the buffer holds `len` bytes and `sid` is valid.
        if unsafe { CopySid(len, buffer.as_mut_ptr().cast(), sid) } == 0 {
            return Err(last_error("CopySid"));
        }
        Ok(Self(buffer))
    }

    /// Returns the well-known SID `kind`, such as `WinLocalSystemSid`.
    ///
    /// # Errors
    ///
    /// Errors if `CreateWellKnownSid` fails, as for a kind that needs a domain.
    pub(crate) fn well_known(kind: WELL_KNOWN_SID_TYPE) -> io::Result<Self> {
        let mut buffer = vec![0u64; (SECURITY_MAX_SID_SIZE as usize).div_ceil(8)];
        let mut len = SECURITY_MAX_SID_SIZE;
        // SAFETY: the buffer holds `len` bytes; no domain is passed.
        if unsafe { CreateWellKnownSid(kind, null_mut(), buffer.as_mut_ptr().cast(), &mut len) }
            == 0
        {
            return Err(last_error("CreateWellKnownSid"));
        }
        Ok(Self(buffer))
    }

    /// Returns the SID whose string form is `s`, such as `S-1-5-18`.
    ///
    /// # Errors
    ///
    /// Errors if `ConvertStringSidToSidW` refuses the string.
    #[cfg(test)]
    pub(crate) fn parse(s: &str) -> io::Result<Self> {
        let s = wide(s);
        let mut sid = null_mut();
        // SAFETY: a NUL-terminated string; Windows allocates `sid` for the
        // caller to free with LocalFree.
        if unsafe { ConvertStringSidToSidW(s.as_ptr(), &mut sid) } == 0 {
            return Err(last_error("ConvertStringSidToSidW"));
        }
        // SAFETY: allocated by ConvertStringSidToSidW for LocalFree.
        let sid = unsafe { Local::new(sid) };
        // SAFETY: a valid SID that `sid` keeps live for the copy.
        unsafe { Self::copy_from(sid.as_ptr()) }
    }

    /// Returns the SID of the user this process runs as.
    ///
    /// # Errors
    ///
    /// Errors if the token cannot be read.
    pub(crate) fn current_user() -> io::Result<Self> {
        Token::this_process(TOKEN_QUERY)?.user()
    }

    /// Returns the SID as Windows takes it; it is valid while `self` lives.
    pub(crate) fn as_psid(&self) -> PSID {
        self.0.as_ptr().cast_mut().cast()
    }
}

impl PartialEq for Sid {
    fn eq(&self, other: &Self) -> bool {
        // SAFETY: both are valid SIDs that outlive the call.
        unsafe { EqualSid(self.as_psid(), other.as_psid()) != 0 }
    }
}

impl std::fmt::Display for Sid {
    /// Writes the string form, `S-1-5-21-...`.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut out = null_mut();
        // SAFETY: a valid SID; Windows allocates `out` for the caller to free
        // with LocalFree.
        if unsafe { ConvertSidToStringSidW(self.as_psid(), &mut out) } == 0 {
            return f.write_str("an unreadable SID");
        }
        // SAFETY: allocated by ConvertSidToStringSidW for LocalFree.
        let out = unsafe { Local::new(out) };
        // SAFETY: a NUL-terminated string that `out` keeps live.
        f.write_str(&unsafe { from_wide(out.as_ptr()) }.to_string_lossy())
    }
}

impl std::fmt::Debug for Sid {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(self, f)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::Security::{WinBuiltinAdministratorsSid, WinLocalSystemSid};

    #[test]
    fn a_failed_hresult_names_the_call() {
        assert!(check_hresult(0, "WHvSetupPartition").is_ok());
        let error = check_hresult(0x8007_0005_u32 as HRESULT, "WHvCreatePartition").unwrap_err();
        assert_eq!(error.to_string(), "WHvCreatePartition: HRESULT 0x80070005");
    }

    #[test]
    fn a_wide_string_ends_in_one_nul_and_reads_back() {
        let w = wide("hvi.exe");
        assert_eq!(w.last(), Some(&0));
        assert_eq!(w.iter().filter(|&&u| u == 0).count(), 1);
        // SAFETY: `w` is NUL-terminated and live.
        assert_eq!(unsafe { from_wide(w.as_ptr()) }, "hvi.exe");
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
    fn well_known_sids_read_as_their_string_forms() {
        let system = Sid::well_known(WinLocalSystemSid).unwrap();
        assert_eq!(system.to_string(), "S-1-5-18");
        let admins = Sid::well_known(WinBuiltinAdministratorsSid).unwrap();
        assert_eq!(admins.to_string(), "S-1-5-32-544");
        assert!(system != admins);
        // SAFETY: a valid SID that outlives the copy.
        assert!(unsafe { Sid::copy_from(system.as_psid()) }.unwrap() == system);
        assert!(Sid::current_user()
            .unwrap()
            .to_string()
            .starts_with("S-1-5-"));
        let user = Sid::parse("S-1-5-21-1-2-3-1001").unwrap();
        assert_eq!(user.to_string(), "S-1-5-21-1-2-3-1001");
        assert!(Sid::parse("not a SID").is_err());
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

    // A process in a kill-on-close job ends when the job's last handle
    // closes, which is how an AppContainer copy ends with the hvi that
    // started it.
    #[test]
    fn closing_a_kill_on_close_job_ends_its_process() {
        use std::os::windows::io::AsHandle as _;
        use windows_sys::Win32::System::JobObjects::JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        let mut child = std::process::Command::new("cmd.exe")
            .args(["/c", "ping -n 30 127.0.0.1 >nul"])
            .spawn()
            .unwrap();
        let job = Job::new().unwrap();
        job.limit(JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, 0).unwrap();
        job.assign(child.as_handle()).unwrap();
        let start = Instant::now();
        drop(job);
        child.wait().unwrap();
        assert!(
            start.elapsed() < Duration::from_secs(10),
            "the child outlived its job"
        );
    }
}
