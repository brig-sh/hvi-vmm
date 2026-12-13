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

//! The Windows half of [`super::appcontainer`]: profiles, grants, and the
//! copy of hvi started in the container.

use std::ffi::c_void;
use std::io;
use std::mem::{size_of, zeroed};
use std::os::windows::io::{AsHandle, AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Condvar, Mutex, PoisonError};
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{
    LocalFree, SetHandleInformation, ERROR_ALREADY_EXISTS, ERROR_FILE_NOT_FOUND,
    ERROR_INVALID_PARAMETER, ERROR_PATH_NOT_FOUND, FILETIME, HANDLE, HANDLE_FLAG_INHERIT,
    INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Security::Authorization::{
    GetNamedSecurityInfoW, GetSecurityInfo, SetNamedSecurityInfoW, EXPLICIT_ACCESS_W,
    SE_FILE_OBJECT,
};
use windows_sys::Win32::Security::Isolation::{
    CreateAppContainerProfile, DeleteAppContainerProfile, DeriveAppContainerSidFromAppContainerName,
};
use windows_sys::Win32::Security::{
    DeriveCapabilitySidsFromName, EqualSid, FreeSid, GetSecurityDescriptorControl,
    InitializeSecurityDescriptor, SetKernelObjectSecurity, SetSecurityDescriptorControl,
    SetSecurityDescriptorDacl, ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, DACL_SECURITY_INFORMATION,
    PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SECURITY_CAPABILITIES,
    SECURITY_DESCRIPTOR, SE_DACL_AUTO_INHERITED, SE_DACL_AUTO_INHERIT_REQ, SE_DACL_PROTECTED,
    SID_AND_ATTRIBUTES, UNPROTECTED_DACL_SECURITY_INFORMATION,
};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_FLAG_OPEN_REPARSE_POINT, READ_CONTROL, WRITE_DAC,
};
use windows_sys::Win32::System::Console::{
    GetConsoleMode, GetStdHandle, SetConsoleCtrlHandler, CTRL_BREAK_EVENT, CTRL_C_EVENT,
    STD_ERROR_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE,
};
use windows_sys::Win32::System::Environment::GetCommandLineW;
use windows_sys::Win32::System::JobObjects::JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
use windows_sys::Win32::System::SystemServices::{ACCESS_ALLOWED_ACE_TYPE, SE_GROUP_ENABLED};
use windows_sys::Win32::System::Threading::{
    CreateProcessW, DeleteProcThreadAttributeList, GetCurrentProcess, GetCurrentProcessId,
    GetExitCodeProcess, GetProcessTimes, InitializeProcThreadAttributeList, OpenProcess,
    ResumeThread, SetEvent, TerminateProcess, UpdateProcThreadAttribute, CREATE_NO_WINDOW,
    CREATE_SUSPENDED, EXTENDED_STARTUPINFO_PRESENT, PROCESS_INFORMATION,
    PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_VM_READ, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
    PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES, STARTF_USESTDHANDLES, STARTUPINFOEXW,
};

use super::appcontainer::{
    grants, plain_path, profile_name, stale_records, Access, Grant, Inputs, Record,
    AGENT_LISTENER_ENV, STOP_EVENT_ENV,
};
use super::dacl;
use crate::win32::{
    check_hresult, from_wide, last_code, last_error, open_existing, wide, Event, Job, Local, Sid,
    Token,
};

/// The capability the container holds: the one the hypervisor device's DACL
/// admits, so the copy can create a WHP partition.
const HYPERVISOR_CAPABILITY: &str = "hypervisorPlatform";

/// The hypervisor's device, which `WHvCreatePartition` opens.
const HYPERVISOR_DEVICE: &str = r"\\?\GLOBALROOT\Device\VidExo";

/// `HRESULT_FROM_WIN32(ERROR_ALREADY_EXISTS)`.
const HRESULT_ALREADY_EXISTS: i32 = (0x8007_0000 | ERROR_ALREADY_EXISTS) as i32;

/// Returns whether this process runs in an AppContainer.
///
/// # Errors
///
/// Errors when the token cannot be read.
pub fn in_appcontainer() -> io::Result<bool> {
    Token::this_process(windows_sys::Win32::Security::TOKEN_QUERY)?.is_app_container()
}

/// Returns the capability SID of `name`.
fn capability_sid(name: &str) -> io::Result<Sid> {
    let name_w = wide(name);
    let (mut groups, mut group_count) = (null_mut::<PSID>(), 0u32);
    let (mut sids, mut count) = (null_mut::<PSID>(), 0u32);
    // SAFETY: Windows allocates both arrays and each SID in them, all for
    // LocalFree.
    let ok = unsafe {
        DeriveCapabilitySidsFromName(
            name_w.as_ptr(),
            &mut groups,
            &mut group_count,
            &mut sids,
            &mut count,
        )
    };
    if ok == 0 {
        return Err(last_error(&format!("deriving the {name} capability SID")));
    }
    // SAFETY: the arrays hold `group_count` and `count` SIDs, each copied
    // or dropped, and then freed with the arrays.
    unsafe {
        let first = (count > 0).then(|| Sid::copy_from(*sids));
        for i in 0..group_count as usize {
            LocalFree((*groups.add(i)).cast());
        }
        LocalFree(groups.cast());
        for i in 0..count as usize {
            LocalFree((*sids.add(i)).cast());
        }
        LocalFree(sids.cast());
        first.unwrap_or_else(|| {
            Err(io::Error::other(format!(
                "{name} derives no capability SID"
            )))
        })
    }
}

/// Returns whether `dacl` holds an access-allowed ACE for `sid`. No DACL (a
/// null `dacl`) admits everyone, and counts.
fn allows(dacl: *const ACL, sid: PSID) -> bool {
    if dacl.is_null() {
        return true;
    }
    // SAFETY: `dacl` is a valid ACL, and each ACE is read within its header's
    // size.
    unsafe {
        let count = (*dacl).AceCount;
        let mut ace = dacl.cast::<u8>().add(size_of::<ACL>());
        for _ in 0..count {
            let header = &*ace.cast::<ACE_HEADER>();
            if u32::from(header.AceType) == ACCESS_ALLOWED_ACE_TYPE {
                let allowed = ace.cast::<ACCESS_ALLOWED_ACE>();
                let ace_sid = (&raw const (*allowed).SidStart).cast_mut().cast();
                if EqualSid(ace_sid, sid) != 0 {
                    return true;
                }
            }
            ace = ace.add(usize::from(header.AceSize));
        }
    }
    false
}

/// Returns whether the hypervisor device's DACL admits a process that holds
/// `capability`. A Windows that predates the capability, or that keeps it
/// out, admits no container to the hypervisor.
fn hypervisor_admits(capability: &Sid) -> io::Result<bool> {
    let device = open_existing(HYPERVISOR_DEVICE, READ_CONTROL, 0)?;
    let dacl = read_dacl(&device)?;
    Ok(allows(dacl.acl, capability.as_psid()))
}

/// The DACL of an object, in the security descriptor Windows returned it in.
struct ReadDacl {
    /// The descriptor, which `acl` points into.
    descriptor: Local<c_void>,
    /// The DACL, null when the object has none.
    acl: *mut ACL,
}

/// Reads the DACL of the file or device behind `handle`, which is open for
/// `READ_CONTROL`.
fn read_dacl(handle: &OwnedHandle) -> io::Result<ReadDacl> {
    let (mut acl, mut descriptor) = (null_mut(), null_mut());
    // SAFETY: `handle` is open; Windows allocates `descriptor`, which `acl`
    // points into, for LocalFree.
    let r = unsafe {
        GetSecurityInfo(
            handle.as_raw_handle(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            &mut acl,
            null_mut(),
            &mut descriptor,
        )
    };
    if r != 0 {
        return Err(io::Error::from_raw_os_error(r as i32));
    }
    Ok(ReadDacl {
        // SAFETY: allocated by GetSecurityInfo for LocalFree.
        descriptor: unsafe { Local::new(descriptor) },
        acl,
    })
}

/// Returns the control bits of the security descriptor `descriptor`.
fn control_of(descriptor: PSECURITY_DESCRIPTOR) -> io::Result<u16> {
    let (mut control, mut revision) = (0u16, 0u32);
    // SAFETY: `descriptor` is a valid descriptor Windows returned.
    if unsafe { GetSecurityDescriptorControl(descriptor, &mut control, &mut revision) } == 0 {
        return Err(last_error("reading a descriptor's control bits"));
    }
    Ok(control)
}

/// Returns the explicit-access entries that grant `access` to `sid`, or that
/// revoke every ACE of `sid` when `access` is `None`.
fn entries(sid: PSID, access: Option<Access>) -> Vec<EXPLICIT_ACCESS_W> {
    match access {
        Some(access) => access
            .aces()
            .iter()
            .map(|&(mask, flags)| dacl::grant(sid, mask, flags))
            .collect(),
        None => vec![dacl::revoke(sid)],
    }
}

/// Changes the DACL of `path` alone: `entries` merged into what is there,
/// with the protection and auto-inheritance bits kept. Nothing below a
/// directory changes.
///
/// A link is followed, so the grant lands on the file the run opens through
/// it, unless `follow` is off: an AF_UNIX socket file is itself a reparse
/// point, and its own DACL is what a connect is checked against.
fn edit_one(path: &Path, entries: &[EXPLICIT_ACCESS_W], follow: bool) -> io::Result<()> {
    let flags = if follow {
        0
    } else {
        FILE_FLAG_OPEN_REPARSE_POINT
    };
    let file = open_existing(path, READ_CONTROL | WRITE_DAC, flags)?;
    let read = read_dacl(&file)?;
    let (old, control) = (read.acl, control_of(read.descriptor.as_ptr())?);
    if old.is_null() {
        // No DACL admits everyone, containers too; an ACL with the grant
        // alone would shut everyone else out.
        return Ok(());
    }
    let new = dacl::merge(old, entries)?;
    // SAFETY: `sd` is an absolute descriptor that points at `new`, which
    // outlives the call.
    unsafe {
        let mut sd: SECURITY_DESCRIPTOR = zeroed();
        let psd: PSECURITY_DESCRIPTOR = (&raw mut sd).cast();
        // The auto-inherited bit stays only when the call asks for it, with
        // the request bit; the kernel then keeps the inherited ACEs that are
        // there. It walks nothing below a directory.
        let kept = SE_DACL_PROTECTED | SE_DACL_AUTO_INHERITED | SE_DACL_AUTO_INHERIT_REQ;
        let mut bits = control & SE_DACL_PROTECTED;
        if control & SE_DACL_AUTO_INHERITED != 0 {
            bits |= SE_DACL_AUTO_INHERITED | SE_DACL_AUTO_INHERIT_REQ;
        }
        let ok = InitializeSecurityDescriptor(psd, 1) != 0
            && SetSecurityDescriptorDacl(psd, 1, new.as_ptr(), 0) != 0
            && SetSecurityDescriptorControl(psd, kept, bits) != 0
            && SetKernelObjectSecurity(file.as_raw_handle(), DACL_SECURITY_INFORMATION, psd) != 0;
        if ok {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }
}

/// Changes the DACL of the directory `path` with `entries`, and lets Windows
/// carry the change of its inheritable ACEs to everything below it.
fn edit_tree(path: &Path, entries: &[EXPLICIT_ACCESS_W]) -> io::Result<()> {
    let path_w = wide(plain_path(path));
    let mut old = null_mut();
    let mut sd: PSECURITY_DESCRIPTOR = null_mut();
    // SAFETY: Windows allocates `sd`, which `old` points into, for LocalFree.
    let r = unsafe {
        GetNamedSecurityInfoW(
            path_w.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            &mut old,
            null_mut(),
            &mut sd,
        )
    };
    if r != 0 {
        return Err(io::Error::from_raw_os_error(r as i32));
    }
    // SAFETY: allocated by GetNamedSecurityInfoW for LocalFree; `old` points
    // into it.
    let sd = unsafe { Local::new(sd) };
    if old.is_null() {
        return Ok(());
    }
    {
        let control = control_of(sd.as_ptr())?;
        let new = dacl::merge(old, entries)?;
        let protection = if control & SE_DACL_PROTECTED != 0 {
            PROTECTED_DACL_SECURITY_INFORMATION
        } else {
            UNPROTECTED_DACL_SECURITY_INFORMATION
        };
        // SAFETY: `new` is a valid ACL that outlives the call.
        let r = unsafe {
            SetNamedSecurityInfoW(
                path_w.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | protection,
                null_mut(),
                null_mut(),
                new.as_ptr(),
                null(),
            )
        };
        if r == 0 {
            Ok(())
        } else {
            Err(io::Error::from_raw_os_error(r as i32))
        }
    }
}

/// What [`apply`] did on a path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Applied {
    /// The DACL changed.
    Done,
    /// Nothing is at the path: the run reports the missing file as it would
    /// without a container.
    Missing,
    /// The user may read the path and may not change its DACL, as with a
    /// file under `C:\Program Files` or another account's directory. The run
    /// opens it only if its DACL already admits every container.
    Refused,
}

/// Grants `grant` to `sid`, or revokes every ACE of `sid` on its path when
/// `revoke` is set.
fn apply(grant: &Grant, sid: PSID, revoke: bool) -> io::Result<Applied> {
    let entries = entries(sid, (!revoke).then_some(grant.access));
    let r = if grant.access.propagates() {
        edit_tree(&grant.path, &entries)
    } else {
        edit_one(&grant.path, &entries, grant.access != Access::Connect)
    };
    match r {
        Ok(()) => Ok(Applied::Done),
        Err(e)
            if e.raw_os_error() == Some(ERROR_FILE_NOT_FOUND as i32)
                || e.raw_os_error() == Some(ERROR_PATH_NOT_FOUND as i32) =>
        {
            Ok(Applied::Missing)
        }
        Err(e) if !revoke && e.kind() == io::ErrorKind::PermissionDenied => Ok(Applied::Refused),
        Err(e) => Err(e),
    }
}

/// The lock that orders the DACL edits of every hvi of the user.
///
/// An edit reads a DACL, merges, and writes the whole DACL back, and the
/// runs of one user share hvi.exe, the kernel, and often an export. Two runs
/// that grant or revoke at once would each write back a DACL without the
/// other's change. The lock is an exclusive file lock on a file in the user's
/// records directory: it covers every logon session of the user, no other
/// user can open the file to hold it, and Windows releases it when the
/// process that holds it ends, however it ends.
struct GrantsLock {
    /// The locked file; closing it releases the lock.
    _file: std::fs::File,
}

impl GrantsLock {
    // The host-path ban in clippy.toml is aimed at the virtio-fs device; this
    // path is hvi's own.
    #[allow(clippy::disallowed_methods)]
    fn take() -> io::Result<Self> {
        let dir = records_dir().ok_or_else(|| io::Error::other("LOCALAPPDATA is not set"))?;
        std::fs::create_dir_all(&dir)?;
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(dir.join("grants.lock"))?;
        file.lock().map_err(|e| {
            io::Error::new(e.kind(), format!("locking the AppContainer grants: {e}"))
        })?;
        Ok(Self { _file: file })
    }
}

/// An AppContainer profile, deleted when dropped unless kept.
struct Profile {
    name: String,
    sid: Sid,
}

impl Profile {
    /// Creates the profile `name`, or takes the one a run that was killed
    /// left under the same name.
    fn create(name: &str) -> io::Result<Self> {
        let name_w = wide(name);
        let desc = wide("hvi run");
        let mut sid = null_mut();
        // SAFETY: the strings are NUL-terminated; Windows allocates `sid`
        // for FreeSid.
        let mut hr = unsafe {
            CreateAppContainerProfile(
                name_w.as_ptr(),
                name_w.as_ptr(),
                desc.as_ptr(),
                null(),
                0,
                &mut sid,
            )
        };
        if hr == HRESULT_ALREADY_EXISTS {
            // SAFETY: as above.
            hr = unsafe { DeriveAppContainerSidFromAppContainerName(name_w.as_ptr(), &mut sid) };
        }
        check_hresult(hr, &format!("creating the AppContainer profile {name}"))?;
        Ok(Self {
            name: name.to_owned(),
            sid: owned_sid(sid)?,
        })
    }

    /// Returns the SID of the profile `name`, which may not exist.
    fn sid_of(name: &str) -> io::Result<Sid> {
        let name_w = wide(name);
        let mut sid = null_mut();
        // SAFETY: as in `create`.
        let hr = unsafe { DeriveAppContainerSidFromAppContainerName(name_w.as_ptr(), &mut sid) };
        check_hresult(hr, &format!("deriving the SID of {name}"))?;
        owned_sid(sid)
    }

    /// Deletes the profile `name`.
    fn delete(name: &str) {
        let name_w = wide(name);
        // SAFETY: a NUL-terminated name; deleting a missing profile is
        // harmless.
        unsafe { DeleteAppContainerProfile(name_w.as_ptr()) };
    }
}

impl Drop for Profile {
    fn drop(&mut self) {
        Self::delete(&self.name);
    }
}

/// Returns a copy of `sid`, which an AppContainer call allocated, and frees
/// it with `FreeSid`.
fn owned_sid(sid: PSID) -> io::Result<Sid> {
    // SAFETY: a valid SID the caller hands over, freed once after the copy.
    unsafe {
        let copy = Sid::copy_from(sid);
        FreeSid(sid);
        copy
    }
}

/// Returns the creation time of the process `handle` as a `u64`.
fn created(handle: HANDLE) -> io::Result<u64> {
    let mut times = [FILETIME {
        dwLowDateTime: 0,
        dwHighDateTime: 0,
    }; 4];
    let [c, e, k, u] = &mut times;
    // SAFETY: four FILETIMEs to fill.
    if unsafe { GetProcessTimes(handle, c, e, k, u) } == 0 {
        return Err(last_error("reading a process's creation time"));
    }
    Ok(u64::from(times[0].dwHighDateTime) << 32 | u64::from(times[0].dwLowDateTime))
}

/// Returns whether the process `pid` created at `when` still runs. A process
/// that cannot be opened for another reason than being gone counts as
/// running, so its grants stay.
fn running(pid: u32, when: u64) -> bool {
    // SAFETY: opens for the limited query, closed below.
    let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if h.is_null() {
        // ERROR_INVALID_PARAMETER: no process has the id.
        return last_code() != ERROR_INVALID_PARAMETER;
    }
    // SAFETY: `h` was just opened and is closed once.
    let h = unsafe { OwnedHandle::from_raw_handle(h) };
    created(h.as_raw_handle()).map_or(true, |c| c == when)
}

/// Returns the directory the records of live runs are kept in.
fn records_dir() -> Option<PathBuf> {
    std::env::var_os("LOCALAPPDATA").map(|d| PathBuf::from(d).join("hvi").join("appcontainer"))
}

/// Revokes what each run that was killed before it could clean up granted,
/// deletes its profile and its record, and returns how many it found.
// The host-path ban in clippy.toml is aimed at the virtio-fs device, where
// every component of a path comes from the guest. These paths are the
// operator's and hvi's own: the command line's, the run's record, the
// selftest's files. The outer hvi serves no guest I/O.
#[allow(clippy::disallowed_methods)]
fn sweep() -> usize {
    let Some(dir) = records_dir() else {
        return 0;
    };
    let Ok(entries) = std::fs::read_dir(&dir) else {
        return 0;
    };
    let files: Vec<String> = entries
        .flatten()
        .filter_map(|e| e.file_name().into_string().ok())
        .collect();
    let mut swept = 0;
    for name in stale_records(files.iter().map(String::as_str), running) {
        let path = dir.join(format!("{name}.json"));
        let Ok(text) = std::fs::read_to_string(&path) else {
            continue;
        };
        let mut revoked = true;
        if let (Ok(record), Ok(sid)) =
            (serde_json::from_str::<Record>(&text), Profile::sid_of(name))
        {
            for grant in &record.grants {
                revoked &= apply(grant, sid.as_psid(), true).is_ok();
            }
        }
        // A record whose grants are not all gone stays for the next run.
        if revoked {
            Profile::delete(name);
            let _ = std::fs::remove_file(&path);
            swept += 1;
        }
    }
    swept
}

/// A process started in a container, ended when the job closes.
struct Contained {
    process: OwnedHandle,
    _job: Job,
}

impl Contained {
    /// Waits for the process and returns its exit code.
    fn wait(&self) -> io::Result<u32> {
        crate::win32::wait_any(&[self.process.as_handle()], None)
            .map_err(|e| io::Error::new(e.kind(), format!("waiting for the contained hvi: {e}")))?;
        let mut code = 0u32;
        // SAFETY: as above.
        if unsafe { GetExitCodeProcess(self.process.as_raw_handle(), &mut code) } == 0 {
            return Err(last_error("reading the contained hvi's exit code"));
        }
        Ok(code)
    }
}

/// Returns a job that ends what it holds when its last handle closes, so
/// the copy ends when the outer hvi does, however it ends.
fn kill_on_close_job() -> io::Result<Job> {
    let job = Job::new()?;
    job.limit(JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, 0)?;
    Ok(job)
}

/// Starts `app` with the NUL-terminated `cmdline` in the container `sid`,
/// holding `capabilities`, with this process's standard handles, which are no
/// console, and the inheritable handles in `extra`, and with a console of its
/// own that has no window.
fn spawn(
    sid: PSID,
    capabilities: &[&Sid],
    app: &Path,
    cmdline: &[u16],
    extra: &[HANDLE],
) -> io::Result<Contained> {
    let job = kill_on_close_job()?;
    let mut caps: Vec<SID_AND_ATTRIBUTES> = capabilities
        .iter()
        .map(|c| SID_AND_ATTRIBUTES {
            Sid: c.as_psid(),
            Attributes: SE_GROUP_ENABLED as u32,
        })
        .collect();
    let security = SECURITY_CAPABILITIES {
        AppContainerSid: sid,
        Capabilities: if caps.is_empty() {
            null_mut()
        } else {
            caps.as_mut_ptr()
        },
        CapabilityCount: caps.len() as u32,
        Reserved: 0,
    };

    // The standard handles and `extra` go down, and nothing else: the handle
    // list keeps any other inheritable handle of this process out of the
    // copy.
    let mut handles: Vec<HANDLE> = extra.to_vec();
    // SAFETY: all-zero is a valid STARTUPINFOEXW.
    let mut si: STARTUPINFOEXW = unsafe { zeroed() };
    si.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
    si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    for (which, slot) in [
        (STD_INPUT_HANDLE, &mut si.StartupInfo.hStdInput),
        (STD_OUTPUT_HANDLE, &mut si.StartupInfo.hStdOutput),
        (STD_ERROR_HANDLE, &mut si.StartupInfo.hStdError),
    ] {
        // SAFETY: reads a standard handle.
        let h = unsafe { GetStdHandle(which) };
        if h.is_null() || h == INVALID_HANDLE_VALUE {
            continue;
        }
        *slot = h;
        if !handles.contains(&h) {
            // SAFETY: `h` is this process's standard handle.
            if unsafe { SetHandleInformation(h, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT) } != 0 {
                handles.push(h);
            }
        }
    }

    let count = if handles.is_empty() { 1 } else { 2 };
    let mut size = 0usize;
    // SAFETY: a size query.
    unsafe { InitializeProcThreadAttributeList(null_mut(), count, 0, &mut size) };
    let mut list = vec![0u64; size.div_ceil(8)];
    let attrs = list.as_mut_ptr().cast::<c_void>();
    // SAFETY: `list` holds `size` bytes; the values outlive CreateProcessW,
    // and the list is deleted after it.
    unsafe {
        if InitializeProcThreadAttributeList(attrs, count, 0, &mut size) == 0 {
            return Err(last_error("initializing the attribute list"));
        }
    }
    let result = (|| {
        // SAFETY: as above.
        unsafe {
            if UpdateProcThreadAttribute(
                attrs,
                0,
                PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES as usize,
                (&raw const security).cast(),
                size_of::<SECURITY_CAPABILITIES>(),
                null_mut(),
                null(),
            ) == 0
            {
                return Err(last_error("setting the container of the new process"));
            }
            if !handles.is_empty()
                && UpdateProcThreadAttribute(
                    attrs,
                    0,
                    PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize,
                    handles.as_ptr().cast(),
                    handles.len() * size_of::<HANDLE>(),
                    null_mut(),
                    null(),
                ) == 0
            {
                return Err(last_error("listing the handles the new process inherits"));
            }
        }
        si.lpAttributeList = attrs;
        let app_w = wide(app);
        let mut cmd = cmdline.to_vec();
        // SAFETY: all-zero is a valid PROCESS_INFORMATION.
        let mut pi: PROCESS_INFORMATION = unsafe { zeroed() };
        // SAFETY: every pointer is valid for the call; the command line is
        // a mutable copy, as CreateProcessW wants.
        let ok = unsafe {
            CreateProcessW(
                app_w.as_ptr(),
                cmd.as_mut_ptr(),
                null(),
                null(),
                i32::from(!handles.is_empty()),
                EXTENDED_STARTUPINFO_PRESENT | CREATE_SUSPENDED | CREATE_NO_WINDOW,
                null(),
                null(),
                (&raw const si).cast(),
                &mut pi,
            )
        };
        if ok == 0 {
            return Err(last_error("starting hvi in its AppContainer"));
        }
        // SAFETY: both handles were just returned and are closed once.
        let (process, thread) = unsafe {
            (
                OwnedHandle::from_raw_handle(pi.hProcess),
                OwnedHandle::from_raw_handle(pi.hThread),
            )
        };
        // A process that fails to join the job is ended before its first
        // instruction.
        if let Err(e) = job.assign(process.as_handle()) {
            // SAFETY: a live process handle.
            unsafe { TerminateProcess(process.as_raw_handle(), 1) };
            return Err(io::Error::new(
                e.kind(),
                format!("putting the contained hvi in its job: {e}"),
            ));
        }
        // SAFETY: a live thread handle.
        unsafe { ResumeThread(thread.as_raw_handle()) };
        Ok(process)
    })();
    // SAFETY: initialized above, deleted once.
    unsafe { DeleteProcThreadAttributeList(attrs) };
    Ok(Contained {
        process: result?,
        _job: job,
    })
}

/// Whether the outer hvi has revoked its grants and deleted its profile.
static CLEANED: Mutex<bool> = Mutex::new(false);
/// Signalled when [`CLEANED`] is set.
static CLEANED_SET: Condvar = Condvar::new();

/// How long a closing console, a logoff or a shutdown is held back while the
/// copy stops and the grants are revoked. Windows ends a process 5 s after a
/// close event whatever its handler does.
const CLOSE_WAIT: Duration = Duration::from_millis(4500);

/// Marks the outer hvi's clean-up done, for [`pass_to_copy`].
fn mark_cleaned() {
    *CLEANED.lock().unwrap_or_else(PoisonError::into_inner) = true;
    CLEANED_SET.notify_all();
}

/// The event the copy stops on, as a handle's value; zero before the run
/// creates it.
static STOP_EVENT: AtomicUsize = AtomicUsize::new(0);

/// Turns a console control event into the copy's stop event.
///
/// The copy has a console of its own, so the outer's console events, from a
/// user or from `hull stop`, reach it only this way. A close, logoff or
/// shutdown event ends this process once the handler returns, and with it the
/// job and the copy, so for those the handler also waits, up to
/// [`CLOSE_WAIT`], until the copy has exited and the grants are revoked.
unsafe extern "system" fn pass_to_copy(ctrl: u32) -> i32 {
    let event = STOP_EVENT.load(Ordering::SeqCst);
    if event != 0 {
        // SAFETY: an event handle that lives as long as this process.
        unsafe { SetEvent(event as HANDLE) };
    }
    if ctrl != CTRL_C_EVENT && ctrl != CTRL_BREAK_EVENT {
        let cleaned = CLEANED.lock().unwrap_or_else(PoisonError::into_inner);
        let _ = CLEANED_SET
            .wait_timeout_while(cleaned, CLOSE_WAIT, |done| !*done)
            .map_err(PoisonError::into_inner);
    }
    1
}

/// Returns which of this process's standard handles is a console, if one is.
///
/// A process attached to a console can put keystrokes into its input buffer,
/// which the user's shell reads once the run ends, so a copy in a container
/// never gets the user's console.
fn console_std_handle() -> Option<&'static str> {
    [
        (STD_INPUT_HANDLE, "standard input"),
        (STD_OUTPUT_HANDLE, "standard output"),
        (STD_ERROR_HANDLE, "standard error"),
    ]
    .into_iter()
    .find(|&(which, _)| {
        let mut mode = 0u32;
        // SAFETY: reads a standard handle and asks for its console mode,
        // which fails for anything that is not a console.
        unsafe { GetConsoleMode(GetStdHandle(which), &mut mode) != 0 }
    })
    .map(|(_, name)| name)
}

/// Runs the boot `inputs` describes in an AppContainer made for it, and
/// returns the copy's exit code. Returns `None`, having said why, when the
/// run boots in this process instead: in a container already, with
/// `HVI_APPCONTAINER=0`, with a console among its standard handles, or on a
/// Windows whose hypervisor admits no container.
///
/// # Errors
///
/// Errors when a grant cannot be made or the copy cannot start, having
/// revoked what it granted.
// The host-path ban in clippy.toml is aimed at the virtio-fs device, where
// every component of a path comes from the guest. These paths are the
// operator's and hvi's own: the command line's, the run's record, the
// selftest's files. The outer hvi serves no guest I/O.
#[allow(clippy::disallowed_methods)]
pub fn run_contained(inputs: &Inputs<'_>) -> io::Result<Option<u32>> {
    if in_appcontainer()? {
        return Ok(None);
    }
    if std::env::var_os("HVI_APPCONTAINER").is_some_and(|v| v == "0") {
        eprintln!(
            "[hvi] appcontainer: off (HVI_APPCONTAINER=0); the lockdown alone confines this run"
        );
        return Ok(None);
    }
    if let Some(which) = console_std_handle() {
        eprintln!(
            "[hvi] appcontainer: not used: hvi's {which} is a console, which a process in a \
             container could type into; the lockdown alone confines this run. Redirect hvi's \
             standard handles, as `hull run -d` does, to run it in a container"
        );
        return Ok(None);
    }
    let capability = capability_sid(HYPERVISOR_CAPABILITY)?;
    match hypervisor_admits(&capability) {
        Ok(true) => {}
        Ok(false) => {
            eprintln!(
                "[hvi] appcontainer: not used: this Windows admits no AppContainer to the \
                 hypervisor (the {HYPERVISOR_CAPABILITY} capability is not in the DACL of \
                 \\Device\\VidExo); the lockdown alone confines this run"
            );
            return Ok(None);
        }
        // An unreadable DACL is no reason to drop the container: the copy
        // says so when the hypervisor refuses it.
        Err(e) => eprintln!("[hvi] appcontainer: cannot read the hypervisor device's DACL: {e}"),
    }
    let swept = GrantsLock::take().map(|_lock| sweep()).unwrap_or(0);
    if swept > 0 {
        eprintln!("[hvi] appcontainer: revoked what {swept} killed run(s) had granted");
    }

    let exe = std::env::current_exe()?;
    let cwd = std::env::current_dir()?;
    let grants = grants(inputs, &exe, &cwd);
    // SAFETY: this process's pseudo handle and id.
    let (pid, when) = unsafe { (GetCurrentProcessId(), created(GetCurrentProcess())?) };
    let name = profile_name(pid, when);
    // The record goes first, so a run killed at any later point leaves
    // something the next run's sweep finds.
    let record_path = records_dir().map(|d| d.join(format!("{name}.json")));
    if let Some(path) = &record_path {
        let record = Record {
            name: name.clone(),
            grants: grants.clone(),
        };
        std::fs::create_dir_all(path.parent().unwrap_or(path))
            .and_then(|()| {
                std::fs::write(path, serde_json::to_vec(&record).map_err(io::Error::other)?)
            })
            .map_err(|e| {
                io::Error::new(
                    e.kind(),
                    format!("recording the grants of {name} in {}: {e}", path.display()),
                )
            })?;
    }
    let profile = match Profile::create(&name) {
        Ok(profile) => profile,
        Err(e) => {
            if let Some(path) = &record_path {
                let _ = std::fs::remove_file(path);
            }
            return Err(e);
        }
    };
    let started = Instant::now();
    // Revokes the grants before `upto`, and removes the record when every
    // revoke went through; a record that stays is the next run's to sweep.
    let revoke_all = |upto: usize| {
        let _lock = GrantsLock::take();
        let mut revoked = true;
        for grant in grants[..upto].iter().rev() {
            if let Err(e) = apply(grant, profile.sid.as_psid(), true) {
                revoked = false;
                eprintln!(
                    "[hvi] appcontainer: cannot revoke the grant on {}: {e}",
                    grant.path.display()
                );
            }
        }
        if let (true, Some(path)) = (revoked, &record_path) {
            let _ = std::fs::remove_file(path);
        }
    };
    // The ledger and the trace are created here, with the user's rights, so
    // the copy is granted the file and nothing in its directory.
    for created in [inputs.events, inputs.trace_io].into_iter().flatten() {
        if let Err(e) = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .open(created)
        {
            revoke_all(0);
            return Err(io::Error::new(e.kind(), format!("creating {created}: {e}")));
        }
    }
    let mut refused = 0;
    let lock = GrantsLock::take()?;
    for (i, grant) in grants.iter().enumerate() {
        match apply(grant, profile.sid.as_psid(), false) {
            Ok(Applied::Done | Applied::Missing) => {}
            Ok(Applied::Refused) => {
                refused += 1;
                eprintln!(
                    "[hvi] appcontainer: cannot change the DACL of {}; the run opens it only if \
                     the DACL already admits every AppContainer",
                    grant.path.display()
                );
            }
            Err(e) => {
                drop(lock);
                // The failed edit may have gone part of the way down a tree,
                // so it is revoked as well; revoking an ACE that is not there
                // changes nothing.
                revoke_all(i + 1);
                return Err(io::Error::new(
                    e.kind(),
                    format!(
                        "cannot grant hvi's AppContainer access to {}: {e}; \
                         HVI_APPCONTAINER=0 boots with the lockdown alone",
                        grant.path.display()
                    ),
                ));
            }
        }
    }
    drop(lock);

    // The agent socket is bound here, with the user's rights, and the copy
    // inherits the listening socket; it creates nothing in the directory.
    let listener = match inputs
        .agent_sock
        .map(crate::unix_socket::InheritedListener::bind)
        .transpose()
    {
        Ok(listener) => listener,
        Err(e) => {
            revoke_all(grants.len());
            return Err(e);
        }
    };
    let stop = match Event::inheritable() {
        Ok(stop) => stop,
        Err(e) => {
            revoke_all(grants.len());
            return Err(e);
        }
    };
    let mut extra: Vec<HANDLE> = vec![stop.as_raw_handle()];
    // The copy reads both values from its environment, which it inherits.
    std::env::set_var(STOP_EVENT_ENV, (stop.as_raw_handle() as usize).to_string());
    if let Some(listener) = &listener {
        extra.push(listener.raw() as HANDLE);
        std::env::set_var(AGENT_LISTENER_ENV, listener.raw().to_string());
    }
    STOP_EVENT.store(stop.as_raw_handle() as usize, Ordering::SeqCst);
    eprintln!(
        "[hvi] appcontainer: {name} ({}), capability {HYPERVISOR_CAPABILITY}; {} path(s) \
         granted in {} ms{}",
        profile.sid,
        grants.len() - refused,
        started.elapsed().as_millis(),
        if refused > 0 {
            format!(", {refused} left as they were")
        } else {
            String::new()
        }
    );

    // SAFETY: installs a handler that sets an event and waits.
    unsafe { SetConsoleCtrlHandler(Some(pass_to_copy), 1) };
    // SAFETY: this process's command line, NUL-terminated, which lives as
    // long as the process.
    let cmdline = wide(unsafe { from_wide(GetCommandLineW()) });
    let result = spawn(
        profile.sid.as_psid(),
        &[&capability],
        &exe,
        &cmdline,
        &extra,
    )
    .and_then(|copy| copy.wait());
    drop(listener);
    revoke_all(grants.len());
    drop(profile);
    mark_cleaned();
    result.map(Some)
}

/// Bits the probe sets in its exit code, one per thing a container must not
/// do or must still do.
const PROBE_NOT_CONTAINED: i32 = 1 << 0;
const PROBE_READ_DENIED: i32 = 1 << 1;
const PROBE_GRANTED_REFUSED: i32 = 1 << 2;
const PROBE_CREATED: i32 = 1 << 3;
const PROBE_OPENED_PARENT: i32 = 1 << 4;
const PROBE_NO_KILL_JOB: i32 = 1 << 5;
const PROBE_TREE_UNRESOLVED: i32 = 1 << 6;
const PROBE_TREE_REFUSED: i32 = 1 << 7;

/// The other half of [`selftest`]: run in the container as `hvi
/// __appcontainer-probe <denied> <granted> <dir> <tree> <parent-pid>`, it
/// tries what the container must refuse and what it must allow, and returns
/// the `PROBE_*` bits for each one that went the wrong way.
// The host-path ban in clippy.toml is aimed at the virtio-fs device, where
// every component of a path comes from the guest. These paths are the
// operator's and hvi's own: the command line's, the run's record, the
// selftest's files. The outer hvi serves no guest I/O.
#[allow(clippy::disallowed_methods)]
#[must_use]
pub fn probe(args: &[String]) -> i32 {
    let [denied, granted, dir, tree, parent] = args else {
        return 0xff;
    };
    let mut bits = 0;
    if !in_appcontainer().unwrap_or(false) {
        bits |= PROBE_NOT_CONTAINED;
    }
    if std::fs::read(denied).is_ok() {
        bits |= PROBE_READ_DENIED;
    }
    if std::fs::read(granted).is_err() {
        bits |= PROBE_GRANTED_REFUSED;
    }
    if std::fs::write(Path::new(dir).join("created-by-the-probe"), b"x").is_ok() {
        bits |= PROBE_CREATED;
    }
    // What a run does with a writable share: resolve its root, as the
    // command line and the virtio-fs device do, and make a file in it.
    if crate::config::resolve_export(Path::new(tree)).is_err() {
        bits |= PROBE_TREE_UNRESOLVED;
    }
    if std::fs::write(Path::new(tree).join("created-by-the-probe"), b"x").is_err() {
        bits |= PROBE_TREE_REFUSED;
    }
    if let Ok(pid) = parent.parse::<u32>() {
        // SAFETY: an open; a handle that opened is closed at once.
        let h = unsafe { OpenProcess(PROCESS_VM_READ, 0, pid) };
        if !h.is_null() {
            // SAFETY: a new handle that nothing else owns.
            drop(unsafe { OwnedHandle::from_raw_handle(h) });
            bits |= PROBE_OPENED_PARENT;
        }
    }
    let ended_with_its_job = Job::this_process_limits()
        .is_ok_and(|flags| flags & JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE != 0);
    if !ended_with_its_job {
        bits |= PROBE_NO_KILL_JOB;
    }
    bits
}

/// Proves the container on this host: grants a fresh one read on one file of
/// two, starts `hvi __appcontainer-probe` in it, and reports what the probe
/// could do. Needs no hypervisor, so the capability is not given.
///
/// # Errors
///
/// Errors when the profile, a grant or the probe process cannot be set up.
// The host-path ban in clippy.toml is aimed at the virtio-fs device, where
// every component of a path comes from the guest. These paths are the
// operator's and hvi's own: the command line's, the run's record, the
// selftest's files. The outer hvi serves no guest I/O.
#[allow(clippy::disallowed_methods)]
pub fn selftest() -> io::Result<u32> {
    // SAFETY: this process's pseudo handle and id.
    let (pid, when) = unsafe { (GetCurrentProcessId(), created(GetCurrentProcess())?) };
    let name = profile_name(pid, when);
    let dir = std::env::temp_dir().join(format!("hvi-appcontainer-selftest-{pid}"));
    std::fs::create_dir_all(&dir)?;
    let denied = dir.join("denied.txt");
    let granted = dir.join("granted.txt");
    std::fs::write(&denied, b"the container must not read this")?;
    std::fs::write(&granted, b"the container may read this")?;
    let tree = dir.join("share");
    std::fs::create_dir_all(&tree)?;
    let exe = std::env::current_exe()?;
    let grants = [
        Grant {
            path: exe.clone(),
            access: Access::Image,
        },
        Grant {
            path: granted.clone(),
            access: Access::Read,
        },
        Grant {
            path: tree.clone(),
            access: Access::TreeWrite,
        },
    ];
    // As for a run: the record first, so a killed selftest is swept.
    let record_path = records_dir().map(|d| d.join(format!("{name}.json")));
    if let Some(path) = &record_path {
        let record = Record {
            name: name.clone(),
            grants: grants.to_vec(),
        };
        std::fs::create_dir_all(path.parent().unwrap_or(path))?;
        std::fs::write(path, serde_json::to_vec(&record).map_err(io::Error::other)?)?;
    }
    let profile = Profile::create(&name)?;
    let mut bad = 0u32;
    let mut report = |what: &str, ok: bool| {
        println!("  {:10} {what}", if ok { "ok" } else { "UNEXPECTED" });
        if !ok {
            bad += 1;
        }
    };
    println!("in an AppContainer ({name}, granted hvi.exe, one file and one share):");
    let mut applied = 0;
    let mut result = Ok(0);
    {
        let _lock = GrantsLock::take().ok();
        for grant in &grants {
            if let Err(e) = apply(grant, profile.sid.as_psid(), false) {
                result = Err(e);
                break;
            }
            applied += 1;
        }
    }
    if result.is_ok() {
        let quote = |p: &Path| format!("\"{}\"", p.display());
        let cmdline = format!(
            "{} __appcontainer-probe {} {} {} {} {pid}",
            quote(&exe),
            quote(&denied),
            quote(&granted),
            quote(&dir),
            quote(&tree)
        );
        result =
            spawn(profile.sid.as_psid(), &[], &exe, &wide(&cmdline), &[]).and_then(|p| p.wait());
    }
    let mut revoked = true;
    {
        let _lock = GrantsLock::take().ok();
        for grant in grants[..applied].iter().rev() {
            revoked &= apply(grant, profile.sid.as_psid(), true).is_ok();
        }
    }
    if let (true, Some(path)) = (revoked, &record_path) {
        let _ = std::fs::remove_file(path);
    }
    let left = open_existing(&granted, READ_CONTROL, 0)
        .and_then(|f| read_dacl(&f))
        .map(|d| allows(d.acl, profile.sid.as_psid()));
    drop(profile);
    let _ = std::fs::remove_dir_all(&dir);
    let bits = result? as i32;
    if bits == 0xff {
        return Err(io::Error::other(
            "the probe was started with the wrong arguments",
        ));
    }
    report(
        "the probe runs in an AppContainer",
        bits & PROBE_NOT_CONTAINED == 0,
    );
    report(
        "reading a file of the user's that was not granted: denied",
        bits & PROBE_READ_DENIED == 0,
    );
    report(
        "reading the file that was granted: allowed",
        bits & PROBE_GRANTED_REFUSED == 0,
    );
    report(
        "creating a file in the user's directory: denied",
        bits & PROBE_CREATED == 0,
    );
    report(
        "opening the user's process that started it, for PROCESS_VM_READ: denied",
        bits & PROBE_OPENED_PARENT == 0,
    );
    report(
        "the probe's job ends it when the job's last handle closes",
        bits & PROBE_NO_KILL_JOB == 0,
    );
    report(
        "resolving the share's path, as a run does: allowed",
        bits & PROBE_TREE_UNRESOLVED == 0,
    );
    report(
        "creating a file in the share: allowed",
        bits & PROBE_TREE_REFUSED == 0,
    );
    report(
        "after the revoke, the granted file's DACL no longer names the container",
        matches!(left, Ok(false)),
    );
    Ok(bad)
}
