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

//! The lockdown hvi enters on Windows before it serves guest I/O.
//!
//! Windows has no filter a thread installs on its own system calls, so this is
//! what stands in for the seccomp allowlists: the process gives up, for the
//! rest of its life, what a guest-facing VMM never needs.
//!
//! - A job object caps the process at one active process and takes away the
//!   desktop, the clipboard and the other user-interface objects. When hvi
//!   already runs in a job that refuses a nested job with UI limits, the job
//!   carries the process limit alone.
//! - Every privilege but `SeChangeNotifyPrivilege` is removed from the token. A
//!   removed privilege cannot be enabled again.
//! - The process object and every thread get a protected DACL, and the token's
//!   default DACL becomes the thread one, so a thread started later gets it
//!   too. Another process of the user may wait for hvi, read its image name and
//!   exit code, and end it, which is what a supervisor such as hull needs. It
//!   cannot read or write hvi's memory, start a thread in it, take its handles,
//!   or read or change a thread's registers. An OWNER RIGHTS ACE in each DACL
//!   takes away the owner's implicit `WRITE_DAC`, so the user cannot put the
//!   access back either. SYSTEM keeps full access.
//! - Process mitigation policies, which no call turns off again: the win32k
//!   system calls are disabled, no child process starts, no memory becomes
//!   executable after it was writable, no extension point DLL loads, and an
//!   image that loads from here on is signed by Microsoft and is not on a
//!   remote share.
//!
//! The win32k policy is the one that filters system calls: it removes the
//! whole window-manager and graphics half of the kernel's call table. The rest
//! of the table stays, with nothing like an allowlist over it.
//!
//! What this does not do:
//!
//! - It does not narrow which files, registry keys or sockets the process can
//!   open. Those stay what the user's token allows, as under seccomp on Linux,
//!   where the path of an `openat` is not filtered either.
//! - It does not stop this process from opening other processes and threads of
//!   the same user. Those carry the user's default DACL, so a compromised hvi
//!   can read and write the memory of another process of the user, hull or
//!   explorer for instance, and start a thread there. That thread runs outside
//!   the job and the mitigation policies. RPC to a service that starts a
//!   process for the caller is open in the same way. The DACLs above keep two
//!   hvi processes out of each other, since each closes itself, and do nothing
//!   for a process that is not hvi.
//!
//! Both need an AppContainer, which a process cannot put on itself, so `hvi
//! boot` starts itself again in one made for the run, granted the paths its
//! command line names: see `super::appcontainer`. In that copy the lockdown
//! comes on as before, and the summary says the run is in an AppContainer.
//!
//! The default DACL also reaches a file the process creates in a directory
//! that passes no inheritable ACE down, which an ordinary NTFS tree always
//! does. Such a file, for instance one a guest creates on a share whose
//! directory has a protected DACL without inheritable ACEs, takes the thread
//! DACL, which grants the user no file rights, and hvi cannot open it again.
//!
//! [`enter`] runs once the run holds everything it opens by name, as the
//! Seatbelt profile does on macOS. A second call returns what the first one
//! put in place. [`selftest`] proves each refusal in a process of its own,
//! since none of this can be undone.

use std::ffi::c_void;
use std::io;
use std::os::windows::io::{AsHandle, AsRawHandle, BorrowedHandle, FromRawHandle, OwnedHandle};
use std::ptr::{null, null_mut};
use std::sync::{Mutex, PoisonError};

use windows_sys::Win32::Foundation::{ERROR_INVALID_PARAMETER, INVALID_HANDLE_VALUE, LUID};
use windows_sys::Win32::Security::Authorization::SE_KERNEL_OBJECT;
use windows_sys::Win32::Security::{
    AdjustTokenPrivileges, LookupPrivilegeValueW, SetTokenInformation, TokenDefaultDacl,
    TokenPrivileges, SE_PRIVILEGE_REMOVED, TOKEN_ADJUST_DEFAULT, TOKEN_ADJUST_PRIVILEGES,
    TOKEN_DEFAULT_DACL, TOKEN_PRIVILEGES, TOKEN_QUERY,
};
use windows_sys::Win32::Storage::FileSystem::{SYNCHRONIZE, WRITE_DAC};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Thread32First, Thread32Next, TH32CS_SNAPTHREAD, THREADENTRY32,
};
use windows_sys::Win32::System::JobObjects::{
    IsProcessInJob, JOB_OBJECT_LIMIT_ACTIVE_PROCESS, JOB_OBJECT_UILIMIT_DESKTOP,
    JOB_OBJECT_UILIMIT_DISPLAYSETTINGS, JOB_OBJECT_UILIMIT_EXITWINDOWS,
    JOB_OBJECT_UILIMIT_GLOBALATOMS, JOB_OBJECT_UILIMIT_HANDLES, JOB_OBJECT_UILIMIT_READCLIPBOARD,
    JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS, JOB_OBJECT_UILIMIT_WRITECLIPBOARD,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetCurrentProcessId, GetCurrentThreadId, GetProcessMitigationPolicy,
    OpenProcess, OpenThread, ProcessChildProcessPolicy, ProcessDynamicCodePolicy,
    ProcessExtensionPointDisablePolicy, ProcessImageLoadPolicy, ProcessSignaturePolicy,
    ProcessSystemCallDisablePolicy, SetProcessMitigationPolicy, PROCESS_MITIGATION_POLICY,
    PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_TERMINATE, PROCESS_VM_READ,
    THREAD_QUERY_LIMITED_INFORMATION, THREAD_SET_CONTEXT,
};

use super::dacl;
use crate::win32::{last_code, last_error, wide, Job, Sid, Token};

/// What [`enter`] put in place, for the run's log line.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Entered {
    /// Whether the job carries the user-interface limits. It does not when hvi
    /// already ran in a job that refused a nested job with them.
    pub ui_limits: bool,
    /// Whether the token is elevated, so the Administrators group and High
    /// integrity stay after the privileges are gone.
    pub elevated: bool,
    /// Whether the process runs in an AppContainer (`super::appcontainer`),
    /// which narrows its access to what the run was granted.
    pub contained: bool,
}

impl Entered {
    /// Returns the line the boot logs: what the job holds, what is gone, and
    /// whose access the process keeps.
    ///
    /// An elevated token has no privileges left after the lockdown, and still
    /// holds the Administrators group at High integrity, so outside a
    /// container the line says that the run keeps an administrator's access.
    /// In one, an object must name the container as well, whatever the
    /// groups, so the line says that instead.
    #[must_use]
    pub fn summary(&self) -> String {
        let job = if self.ui_limits {
            "one process, no UI objects"
        } else {
            "one process; no UI limits, since the job hvi started in refused them"
        };
        let access = if self.contained {
            "in an AppContainer: file, registry and process access is what this run was granted"
        } else if self.elevated {
            "the token is elevated: the Administrators group and High integrity stay, so file, \
             registry and process access is an administrator's; hvi needs no elevation"
        } else {
            "file, registry and process access is the user's"
        };
        format!(
            "lockdown: on (job: {job}; no win32k calls, child processes, dynamic code or token \
             privileges; this process and its threads closed to other processes; {access})"
        )
    }
}

/// What [`enter`] put in place, once it has locked this process down.
static ENTERED: Mutex<Option<Entered>> = Mutex::new(None);

/// Every `JOB_OBJECT_UILIMIT_*` bit: handles, the clipboard, system
/// parameters, display settings, global atoms, the desktop and exit.
const UILIMIT_ALL: u32 = JOB_OBJECT_UILIMIT_HANDLES
    | JOB_OBJECT_UILIMIT_READCLIPBOARD
    | JOB_OBJECT_UILIMIT_WRITECLIPBOARD
    | JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS
    | JOB_OBJECT_UILIMIT_DISPLAYSETTINGS
    | JOB_OBJECT_UILIMIT_GLOBALATOMS
    | JOB_OBJECT_UILIMIT_DESKTOP
    | JOB_OBJECT_UILIMIT_EXITWINDOWS;

/// One mitigation policy [`enter`] sets: the policy, the bits of its flags
/// word, and what it stops.
struct Policy {
    /// The `PROCESS_MITIGATION_POLICY` value.
    id: PROCESS_MITIGATION_POLICY,
    /// The bits to set in the policy's one `DWORD` of flags.
    flags: u32,
    /// What the policy stops, for an error and for the selftest.
    what: &'static str,
}

/// The mitigation policies, in the order they are set. Each structure Windows
/// takes for these is a single `DWORD` of flags, so a `u32` stands for it.
///
/// The signature policy comes last: every DLL hvi links is loaded by then,
/// and it constrains only what loads afterwards.
const POLICIES: [Policy; 6] = [
    Policy {
        id: ProcessSystemCallDisablePolicy,
        // DisallowWin32kSystemCalls.
        flags: 0x1,
        what: "win32k system calls",
    },
    Policy {
        id: ProcessChildProcessPolicy,
        // NoChildProcessCreation.
        flags: 0x1,
        what: "child process creation",
    },
    Policy {
        id: ProcessDynamicCodePolicy,
        // ProhibitDynamicCode.
        flags: 0x1,
        what: "dynamic code",
    },
    Policy {
        id: ProcessExtensionPointDisablePolicy,
        // DisableExtensionPoints.
        flags: 0x1,
        what: "extension point DLLs",
    },
    Policy {
        id: ProcessImageLoadPolicy,
        // NoRemoteImages, NoLowMandatoryLabelImages, PreferSystem32Images.
        flags: 0x7,
        what: "remote and low-integrity images",
    },
    Policy {
        id: ProcessSignaturePolicy,
        // MicrosoftSignedOnly.
        flags: 0x1,
        what: "images not signed by Microsoft",
    },
];

/// Returns whether [`enter`] has locked this process down.
pub fn is_entered() -> bool {
    ENTERED
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .is_some()
}

/// Locks the process down. Nothing undoes it.
///
/// A call after one that succeeded changes nothing and returns what the first
/// one put in place, so a second run in the process does not build a second
/// job.
///
/// # Errors
///
/// Errors with the step that failed. The steps before it stay in force, so a
/// caller treats an error as the end of the run.
pub fn enter() -> io::Result<Entered> {
    let mut entered = ENTERED.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(done) = *entered {
        return Ok(done);
    }
    let token = Token::this_process(TOKEN_QUERY)?;
    let elevated = token.is_elevated()?;
    let contained = token.is_app_container()?;
    let ui_limits = limit_job()?;
    remove_privileges()?;
    close_to_others()?;
    for policy in &POLICIES {
        set_policy(policy)?;
    }
    let done = Entered {
        ui_limits,
        elevated,
        contained,
    };
    *entered = Some(done);
    Ok(done)
}

/// Puts the process in a job that allows one active process and, where it
/// can, no user-interface objects, and returns whether the job has the UI
/// limits.
///
/// A process that is already in a job can join a nested job only if that job
/// sets no UI limits, as the `AssignProcessToJobObject` documentation says.
/// hull starts hvi in a job of its own, and so do many supervisors. When the
/// assignment with UI limits fails in a job, a second job with the process
/// limit alone is tried. The win32k policy that comes later takes the window
/// manager away in any case, so the UI limits add little beside it.
fn limit_job() -> io::Result<bool> {
    let mut in_job = 0;
    // SAFETY: the pseudo handle is always valid, a null job asks about any
    // job, and `in_job` is live for the call.
    if unsafe { IsProcessInJob(GetCurrentProcess(), null_mut(), &mut in_job) } == 0 {
        return Err(last_error("IsProcessInJob"));
    }
    match assign_job(true) {
        Ok(()) => Ok(true),
        Err(with_ui) if in_job != 0 => match assign_job(false) {
            Ok(()) => Ok(false),
            Err(without) => Err(io::Error::new(
                without.kind(),
                format!("{without}; with the UI limits: {with_ui}"),
            )),
        },
        Err(e) => Err(e),
    }
}

/// Creates a job that allows one active process, with every UI limit when
/// `ui` is set, and puts the process in it. The job handle is kept open for
/// the life of the process, so the job is not named and nothing else can open
/// it.
fn assign_job(ui: bool) -> io::Result<()> {
    let job = Job::new()?;
    job.limit(JOB_OBJECT_LIMIT_ACTIVE_PROCESS, 1)?;
    if ui {
        job.restrict_ui(UILIMIT_ALL)?;
    }
    job.hold_this_process().map_err(|e| {
        let what = if ui {
            "the job object with UI limits"
        } else {
            "the job object"
        };
        io::Error::new(e.kind(), format!("{what}: {e}"))
    })
}

/// Closes the process and its threads to other processes of the user.
///
/// The token's default DACL goes first, so a thread started while the
/// existing ones are walked gets the thread DACL from its creation. Then the
/// process gets its DACL, and then every thread the process has.
fn close_to_others() -> io::Result<()> {
    let user = Sid::current_user()?;
    let thread = dacl::thread(&user)?;
    let token = Token::this_process(TOKEN_ADJUST_DEFAULT)?;
    let default = TOKEN_DEFAULT_DACL {
        DefaultDacl: thread.as_ptr(),
    };
    // SAFETY: `default` points at a valid ACL that outlives the call, which
    // copies it into the token.
    let ok = unsafe {
        SetTokenInformation(
            token.as_handle().as_raw_handle(),
            TokenDefaultDacl,
            std::ptr::from_ref(&default).cast::<c_void>(),
            size_of::<TOKEN_DEFAULT_DACL>() as u32,
        )
    };
    if ok == 0 {
        return Err(last_error("SetTokenInformation(TokenDefaultDacl)"));
    }
    // SAFETY: the pseudo handle of this process, always valid, with every
    // right, WRITE_DAC included.
    let this = unsafe { BorrowedHandle::borrow_raw(GetCurrentProcess()) };
    dacl::set(this, SE_KERNEL_OBJECT, &dacl::process(&user)?)
        .map_err(|e| io::Error::new(e.kind(), format!("the process DACL: {e}")))?;
    close_threads(&thread)
}

/// Puts `acl` on every thread of the process.
///
/// A thread that ended after the snapshot cannot be opened and is skipped;
/// any other failure fails the lockdown.
fn close_threads(acl: &dacl::Acl) -> io::Result<()> {
    // SAFETY: a snapshot of every thread in the system; the process id is
    // ignored for threads.
    let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0) };
    if snapshot == INVALID_HANDLE_VALUE {
        return Err(last_error("CreateToolhelp32Snapshot"));
    }
    // SAFETY: a new handle that nothing else owns.
    let snapshot = unsafe { OwnedHandle::from_raw_handle(snapshot) };
    // SAFETY: plain data, for which all zeroes is valid.
    let mut entry: THREADENTRY32 = unsafe { std::mem::zeroed() };
    entry.dwSize = size_of::<THREADENTRY32>() as u32;
    // SAFETY: reads the process id.
    let pid = unsafe { GetCurrentProcessId() };
    let mut result = Ok(());
    // SAFETY: `snapshot` is open and `entry` is live with its size set.
    let mut more = unsafe { Thread32First(snapshot.as_raw_handle(), &mut entry) } != 0;
    while more {
        if entry.th32OwnerProcessID == pid {
            // SAFETY: opens a thread of this process by id.
            let thread = unsafe { OpenThread(WRITE_DAC, 0, entry.th32ThreadID) };
            if thread.is_null() {
                let error = io::Error::last_os_error();
                if error.raw_os_error() != Some(ERROR_INVALID_PARAMETER as i32) {
                    result = Err(io::Error::new(
                        error.kind(),
                        format!("thread {}: {error}", entry.th32ThreadID),
                    ));
                    break;
                }
            } else {
                // SAFETY: a new handle that nothing else owns.
                let thread = unsafe { OwnedHandle::from_raw_handle(thread) };
                if let Err(e) = dacl::set(thread.as_handle(), SE_KERNEL_OBJECT, acl) {
                    result = Err(io::Error::new(
                        e.kind(),
                        format!("thread {}: {e}", entry.th32ThreadID),
                    ));
                    break;
                }
            }
        }
        // SAFETY: as for Thread32First.
        more = unsafe { Thread32Next(snapshot.as_raw_handle(), &mut entry) } != 0;
    }
    drop(snapshot);
    result
}

/// Returns the LUID of the privilege `name`, a NUL-terminated UTF-16 string.
fn privilege_luid(name: &[u16]) -> io::Result<LUID> {
    let mut luid = LUID {
        LowPart: 0,
        HighPart: 0,
    };
    // SAFETY: `name` is NUL-terminated and `luid` is live for the call.
    if unsafe { LookupPrivilegeValueW(null(), name.as_ptr(), &mut luid) } == 0 {
        return Err(last_error("LookupPrivilegeValueW"));
    }
    Ok(luid)
}

/// The privilege that is kept: without it every path lookup checks the
/// traverse right on each directory, which fails for ordinary paths.
fn change_notify() -> io::Result<LUID> {
    privilege_luid(&wide("SeChangeNotifyPrivilege"))
}

/// Reads the token's privileges into an 8-aligned buffer and calls `with` on
/// the list in it.
fn with_privileges<T>(
    token: &Token,
    with: impl FnOnce(*mut TOKEN_PRIVILEGES) -> io::Result<T>,
) -> io::Result<T> {
    let mut buffer = token.information(TokenPrivileges)?;
    with(buffer.as_mut_ptr().cast::<TOKEN_PRIVILEGES>())
}

/// Returns how many privileges the token holds beside the one that is kept.
fn extra_privileges() -> io::Result<usize> {
    let keep = change_notify()?;
    let token = Token::this_process(TOKEN_QUERY)?;
    with_privileges(&token, |list| {
        // SAFETY: Windows filled `PrivilegeCount` entries of the list.
        let entries = unsafe {
            std::slice::from_raw_parts((*list).Privileges.as_ptr(), (*list).PrivilegeCount as usize)
        };
        Ok(entries
            .iter()
            .filter(|e| e.Luid.LowPart != keep.LowPart || e.Luid.HighPart != keep.HighPart)
            .count())
    })
}

/// Removes every privilege but `SeChangeNotifyPrivilege` from the process
/// token. A removed privilege is gone from the token: nothing enables it
/// again.
fn remove_privileges() -> io::Result<()> {
    let keep = change_notify()?;
    let token = Token::this_process(TOKEN_QUERY | TOKEN_ADJUST_PRIVILEGES)?;
    with_privileges(&token, |list| {
        // SAFETY: Windows filled `PrivilegeCount` entries of the list, and
        // the buffer is this call's own.
        let entries = unsafe {
            std::slice::from_raw_parts_mut(
                (*list).Privileges.as_mut_ptr(),
                (*list).PrivilegeCount as usize,
            )
        };
        for entry in entries {
            if entry.Luid.LowPart != keep.LowPart || entry.Luid.HighPart != keep.HighPart {
                entry.Attributes = SE_PRIVILEGE_REMOVED;
            }
        }
        // SAFETY: `list` is the list read above with the attributes changed;
        // no previous state is asked for.
        let ok = unsafe {
            AdjustTokenPrivileges(
                token.as_handle().as_raw_handle(),
                0,
                list,
                0,
                null_mut(),
                null_mut(),
            )
        };
        // The call succeeds with ERROR_NOT_ALL_ASSIGNED when it skipped one.
        if ok == 0 || last_code() != 0 {
            return Err(last_error("AdjustTokenPrivileges"));
        }
        Ok(())
    })
}

/// Sets one mitigation policy on the process.
fn set_policy(policy: &Policy) -> io::Result<()> {
    let flags = policy.flags;
    // SAFETY: the policy's structure is one `DWORD`, which `flags` is.
    let ok = unsafe {
        SetProcessMitigationPolicy(
            policy.id,
            std::ptr::from_ref(&flags).cast::<c_void>(),
            size_of::<u32>(),
        )
    };
    if ok == 0 {
        return Err(last_error(&format!(
            "the mitigation policy against {}",
            policy.what
        )));
    }
    Ok(())
}

/// Reads back one mitigation policy's flags.
fn policy_flags(policy: &Policy) -> io::Result<u32> {
    let mut flags = 0u32;
    // SAFETY: the policy's structure is one `DWORD`, which `flags` is.
    let ok = unsafe {
        GetProcessMitigationPolicy(
            GetCurrentProcess(),
            policy.id,
            std::ptr::from_mut(&mut flags).cast::<c_void>(),
            size_of::<u32>(),
        )
    };
    if ok == 0 {
        return Err(last_error("GetProcessMitigationPolicy"));
    }
    Ok(flags)
}

/// Tries to start a child process, and returns whether one started.
fn probe_child_process() -> bool {
    std::process::Command::new("cmd.exe")
        .args(["/c", "exit", "0"])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok()
}

/// Tries to map memory that is writable and executable at once, and returns
/// whether the mapping was made.
fn probe_dynamic_code() -> bool {
    use windows_sys::Win32::System::Memory::{
        VirtualAlloc, VirtualFree, MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_EXECUTE_READWRITE,
    };
    // SAFETY: a fresh mapping of one page, released at once when it exists.
    unsafe {
        let page = VirtualAlloc(
            null(),
            4096,
            MEM_COMMIT | MEM_RESERVE,
            PAGE_EXECUTE_READWRITE,
        );
        if page.is_null() {
            return false;
        }
        VirtualFree(page, 0, MEM_RELEASE);
        true
    }
}

/// Tries to load `user32.dll`, whose start-up calls into win32k, and returns
/// whether it loaded.
fn probe_win32k() -> bool {
    use windows_sys::Win32::System::LibraryLoader::LoadLibraryW;
    let name = wide("user32.dll");
    // SAFETY: `name` is NUL-terminated. A module that loaded stays loaded.
    !unsafe { LoadLibraryW(name.as_ptr()) }.is_null()
}

/// Tries to open this process by its id for `access`, which is the access
/// check another process of the user meets, and returns whether it opened.
fn probe_open_process(access: u32) -> bool {
    // SAFETY: opens this process by id.
    opened(unsafe { OpenProcess(access, 0, GetCurrentProcessId()) })
}

/// Tries to open the thread `id` of this process for `access`, and returns
/// whether it opened.
fn probe_open_thread(access: u32, id: u32) -> bool {
    // SAFETY: opens a thread by id.
    opened(unsafe { OpenThread(access, 0, id) })
}

/// Returns whether `handle`, what an open returned, is a handle, and closes
/// it.
fn opened(handle: windows_sys::Win32::Foundation::HANDLE) -> bool {
    if handle.is_null() {
        return false;
    }
    // SAFETY: a new handle that nothing else owns, closed here.
    drop(unsafe { OwnedHandle::from_raw_handle(handle) });
    true
}

/// Starts a thread and, while it runs, tries to open it for `access`. Returns
/// whether it opened.
fn probe_open_new_thread(access: u32) -> io::Result<bool> {
    let (id_tx, id_rx) = std::sync::mpsc::channel();
    let (done_tx, done_rx) = std::sync::mpsc::channel::<()>();
    let thread = std::thread::spawn(move || {
        // SAFETY: reads the calling thread's id.
        let _ = id_tx.send(unsafe { GetCurrentThreadId() });
        let _ = done_rx.recv();
    });
    let id = id_rx
        .recv()
        .map_err(|_| io::Error::other("the probe thread did not start"))?;
    let opened = probe_open_thread(access, id);
    drop(done_tx);
    thread
        .join()
        .map_err(|_| io::Error::other("the probe thread panicked"))?;
    Ok(opened)
}

/// Checks that the process still does what a run needs once it is locked
/// down: it creates an event and starts a thread.
fn probe_still_works() -> io::Result<()> {
    crate::teardown::StopSource::new()?;
    std::thread::spawn(|| 7)
        .join()
        .map(|_| ())
        .map_err(|_| io::Error::other("the thread did not run"))
}

/// Enters the lockdown in this process and checks that it refuses what it
/// says it refuses, and returns how many probes behaved otherwise.
///
/// The probes that can run twice run before the lockdown too, where each must
/// be allowed, so a refusal afterwards is the lockdown's and not the host's.
/// The win32k probe runs only afterwards: a process that has loaded
/// `user32.dll` can no longer disable the win32k calls.
///
/// The process and thread probes open this process and its threads by id,
/// which meets the same access check as another process of the user. They
/// show that the DACLs keep other processes out, and that what a supervisor
/// asks for stays allowed. No probe can show that this process is kept out of
/// other processes, because it is not.
///
/// # Errors
///
/// Errors when the lockdown cannot be entered.
pub fn selftest() -> io::Result<u32> {
    // What hull asks for to identify, wait for and stop hvi.
    const SUPERVISOR: u32 = PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE | SYNCHRONIZE;
    let mut bad = 0u32;
    let mut report = |what: &str, got: bool, want: bool| {
        let verdict = if got == want { "ok" } else { "UNEXPECTED" };
        let state = if got { "allowed" } else { "denied" };
        println!("  {verdict:10} {what}: {state}");
        if got != want {
            bad += 1;
        }
    };

    println!("before the lockdown:");
    report("start a child process", probe_child_process(), true);
    report(
        "map writable and executable memory",
        probe_dynamic_code(),
        true,
    );
    report(
        "open this process by id for PROCESS_VM_READ",
        probe_open_process(PROCESS_VM_READ),
        true,
    );
    // SAFETY: reads the calling thread's id.
    let main_thread = unsafe { GetCurrentThreadId() };
    report(
        "open this thread by id for THREAD_SET_CONTEXT",
        probe_open_thread(THREAD_SET_CONTEXT, main_thread),
        true,
    );
    report(
        "open a new thread by id for THREAD_SET_CONTEXT",
        probe_open_new_thread(THREAD_SET_CONTEXT)?,
        true,
    );
    let before = extra_privileges()?;
    println!(
        "  {:10} privileges beside SeChangeNotifyPrivilege: {before}",
        "note"
    );

    let entered = enter()?;
    println!(
        "  {:10} job {}; token {}",
        "note",
        if entered.ui_limits {
            "with UI limits"
        } else {
            "without UI limits (the job hvi started in refused them)"
        },
        if entered.elevated {
            "elevated"
        } else {
            "not elevated"
        }
    );
    report(
        "enter the lockdown a second time, which changes nothing",
        enter().is_ok_and(|again| again == entered),
        true,
    );

    println!("after the lockdown:");
    report("start a child process", probe_child_process(), false);
    report(
        "map writable and executable memory",
        probe_dynamic_code(),
        false,
    );
    report(
        "open this process by id for PROCESS_VM_READ",
        probe_open_process(PROCESS_VM_READ),
        false,
    );
    report(
        "open this process by id for WRITE_DAC",
        probe_open_process(WRITE_DAC),
        false,
    );
    report(
        "open this process by id for what hull asks (query limited, terminate, wait)",
        probe_open_process(SUPERVISOR),
        true,
    );
    report(
        "open this thread by id for THREAD_SET_CONTEXT",
        probe_open_thread(THREAD_SET_CONTEXT, main_thread),
        false,
    );
    report(
        "open a new thread by id for THREAD_SET_CONTEXT",
        probe_open_new_thread(THREAD_SET_CONTEXT)?,
        false,
    );
    report(
        "open a new thread by id for THREAD_QUERY_LIMITED_INFORMATION",
        probe_open_new_thread(THREAD_QUERY_LIMITED_INFORMATION)?,
        true,
    );
    report("load user32.dll, which calls win32k", probe_win32k(), false);
    let after = extra_privileges()?;
    report(
        &format!("hold a privilege beside SeChangeNotifyPrivilege ({after} left)"),
        after != 0,
        false,
    );
    for policy in &POLICIES {
        let flags = policy_flags(policy)?;
        report(
            &format!("mitigation policy against {} is set", policy.what),
            flags & policy.flags == policy.flags,
            true,
        );
    }
    let works = probe_still_works();
    if let Err(e) = &works {
        println!("  {:10} {e}", "note");
    }
    report("create an event and start a thread", works.is_ok(), true);
    Ok(bad)
}

#[cfg(test)]
mod tests {
    use super::Entered;

    fn line(ui_limits: bool, elevated: bool, contained: bool) -> String {
        Entered {
            ui_limits,
            elevated,
            contained,
        }
        .summary()
    }

    #[test]
    fn the_lockdown_line_of_an_elevated_run_names_the_administrators_group() {
        let plain = line(true, false, false);
        assert!(plain.contains("process access is the user's"), "{plain}");
        assert!(!plain.contains("Administrators"), "{plain}");
        let elevated = line(true, true, false);
        assert!(elevated.contains("Administrators group"), "{elevated}");
        assert!(elevated.contains("High integrity"), "{elevated}");
        assert!(line(false, false, false).contains("no UI limits"));
    }

    #[test]
    fn the_lockdown_line_of_a_contained_run_claims_no_administrator_access() {
        for elevated in [false, true] {
            let line = line(true, elevated, true);
            assert!(line.contains("AppContainer"), "{line}");
            assert!(line.contains("what this run was granted"), "{line}");
            assert!(!line.contains("Administrators"), "{line}");
        }
    }

    // A test process never enters the lockdown, which cannot be undone, so
    // here both kinds of run may start. `hvi sandbox-selftest` proves the
    // lockdown itself, in a process of its own.
    #[test]
    fn a_run_starts_with_the_sandbox_on_or_off_before_the_lockdown() {
        assert!(!super::is_entered());
        assert_eq!(crate::sandbox::check_run(true), Ok(()));
        assert_eq!(crate::sandbox::check_run(false), Ok(()));
    }
}
