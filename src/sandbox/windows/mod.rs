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

//! The Windows confinement: the `lockdown` the VMM process enters, and the
//! `appcontainer` a run boots in, whose Windows half is `imp`.
//!
//! The lockdown takes away what a VMM never needs (the win32k system calls,
//! child processes, dynamic code, privileges), closes the process and its
//! threads to other processes of the same user, and does not narrow which
//! files or processes the process itself can open: see `lockdown` for what is
//! left. `boot` runs in an AppContainer made for the run, which does narrow
//! them to what the command line names: see `appcontainer`.
//!
//! Every DACL here is built one way, by `SetEntriesInAclW`, in `dacl`.

pub mod appcontainer;
mod imp;
pub mod lockdown;

/// The DACLs the lockdown and the agent socket put on their objects, and the
/// check of who owns a socket file, all built by `SetEntriesInAclW`.
pub(crate) mod dacl {
    use std::io;
    use std::os::windows::io::{AsRawHandle, BorrowedHandle};
    use std::ptr::{null, null_mut};

    use windows_sys::Win32::Foundation::GENERIC_ALL;
    use windows_sys::Win32::Security::Authorization::{
        GetSecurityInfo, SetEntriesInAclW, SetSecurityInfo, EXPLICIT_ACCESS_W, GRANT_ACCESS,
        NO_MULTIPLE_TRUSTEE, REVOKE_ACCESS, SE_OBJECT_TYPE, TRUSTEE_IS_SID, TRUSTEE_IS_UNKNOWN,
        TRUSTEE_W,
    };
    use windows_sys::Win32::Security::{
        WinBuiltinAdministratorsSid, WinCreatorOwnerRightsSid, WinLocalSystemSid, ACL,
        DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION,
        PSECURITY_DESCRIPTOR, PSID,
    };
    use windows_sys::Win32::Storage::FileSystem::{FILE_ALL_ACCESS, SYNCHRONIZE};
    use windows_sys::Win32::System::Threading::{
        PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_TERMINATE, THREAD_QUERY_LIMITED_INFORMATION,
    };

    use crate::win32::{Local, Sid};

    /// What another process of the user may do to a locked-down hvi: wait for
    /// it, read its image name and exit code, and end it. A supervisor such as
    /// hull needs exactly that to identify and stop hvi.
    pub(crate) const PROCESS_KEPT: u32 =
        SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE;

    /// What another process of the user may do to a thread of a locked-down
    /// hvi: wait for it and read its limited information.
    pub(crate) const THREAD_KEPT: u32 = SYNCHRONIZE | THREAD_QUERY_LIMITED_INFORMATION;

    /// An ACL that `SetEntriesInAclW` built, freed on drop.
    pub(crate) struct Acl(Local<ACL>);

    impl Acl {
        /// Returns the ACL as Windows takes it; it is valid while `self` lives.
        pub(crate) fn as_ptr(&self) -> *mut ACL {
            self.0.as_ptr()
        }
    }

    /// Returns the entry that grants `mask` to `sid`, with the inheritance
    /// flags `inheritance`. `sid` stays valid while the entry is used.
    pub(crate) fn grant(sid: PSID, mask: u32, inheritance: u32) -> EXPLICIT_ACCESS_W {
        EXPLICIT_ACCESS_W {
            grfAccessPermissions: mask,
            grfAccessMode: GRANT_ACCESS,
            grfInheritance: inheritance,
            Trustee: trustee(sid),
        }
    }

    /// Returns the entry that removes every ACE of `sid`.
    pub(crate) fn revoke(sid: PSID) -> EXPLICIT_ACCESS_W {
        EXPLICIT_ACCESS_W {
            grfAccessPermissions: 0,
            grfAccessMode: REVOKE_ACCESS,
            grfInheritance: 0,
            Trustee: trustee(sid),
        }
    }

    /// Returns the trustee that names `sid`.
    fn trustee(sid: PSID) -> TRUSTEE_W {
        TRUSTEE_W {
            pMultipleTrustee: null_mut(),
            MultipleTrusteeOperation: NO_MULTIPLE_TRUSTEE,
            TrusteeForm: TRUSTEE_IS_SID,
            TrusteeType: TRUSTEE_IS_UNKNOWN,
            ptstrName: sid.cast(),
        }
    }

    /// Returns `old` with `entries` merged in, or an ACL of `entries` alone
    /// when `old` is null.
    ///
    /// # Errors
    ///
    /// Errors with what `SetEntriesInAclW` returned.
    pub(crate) fn merge(old: *const ACL, entries: &[EXPLICIT_ACCESS_W]) -> io::Result<Acl> {
        let mut new = null_mut();
        // SAFETY: `entries` name SIDs that outlive the call and `old` is null
        // or a valid ACL; Windows allocates `new` for LocalFree.
        let r = unsafe { SetEntriesInAclW(entries.len() as u32, entries.as_ptr(), old, &mut new) };
        if r != 0 {
            return Err(io::Error::from_raw_os_error(r as i32));
        }
        // SAFETY: allocated by SetEntriesInAclW for LocalFree.
        Ok(Acl(unsafe { Local::new(new) }))
    }

    /// Returns an ACL that grants each `(sid, mask)` in order, inheriting
    /// nothing.
    fn of(aces: &[(&Sid, u32)]) -> io::Result<Acl> {
        let entries: Vec<_> = aces
            .iter()
            .map(|&(sid, mask)| grant(sid.as_psid(), mask, 0))
            .collect();
        merge(null(), &entries)
    }

    /// Returns the DACL the lockdown puts on the process: the user and OWNER
    /// RIGHTS get [`PROCESS_KEPT`], SYSTEM gets everything.
    ///
    /// The OWNER RIGHTS ACE replaces the rights an owner holds without an ACE
    /// (`READ_CONTROL` and `WRITE_DAC`), so the user cannot put the access
    /// back. SYSTEM keeps full access because the console delivers its control
    /// events through a thread that the system starts in the process, and
    /// SYSTEM holds the debug privilege, which passes any DACL, anyway.
    ///
    /// # Errors
    ///
    /// Errors if a SID or the ACL cannot be made.
    pub(crate) fn process(user: &Sid) -> io::Result<Acl> {
        kept(user, PROCESS_KEPT)
    }

    /// Returns the DACL the lockdown puts on each thread and makes the
    /// token's default DACL: the user and OWNER RIGHTS get [`THREAD_KEPT`],
    /// SYSTEM gets everything.
    ///
    /// # Errors
    ///
    /// Errors if a SID or the ACL cannot be made.
    pub(crate) fn thread(user: &Sid) -> io::Result<Acl> {
        kept(user, THREAD_KEPT)
    }

    /// Returns the DACL that leaves the user and the owner `mask` and SYSTEM
    /// everything.
    fn kept(user: &Sid, mask: u32) -> io::Result<Acl> {
        let owner = Sid::well_known(WinCreatorOwnerRightsSid)?;
        let system = Sid::well_known(WinLocalSystemSid)?;
        of(&[(user, mask), (&owner, mask), (&system, GENERIC_ALL)])
    }

    /// Returns the DACL of a socket file hvi binds: the user and SYSTEM get
    /// every file right, and nobody else gets any.
    ///
    /// # Errors
    ///
    /// Errors if a SID or the ACL cannot be made.
    pub(crate) fn socket_file(user: &Sid) -> io::Result<Acl> {
        let system = Sid::well_known(WinLocalSystemSid)?;
        of(&[(user, FILE_ALL_ACCESS), (&system, FILE_ALL_ACCESS)])
    }

    /// Replaces the DACL of the object behind `handle`, of type `kind`, with
    /// `acl`, protected so that nothing is inherited into it.
    ///
    /// # Errors
    ///
    /// Errors if the handle lacks `WRITE_DAC`, or the object refuses the ACL.
    pub(crate) fn set(
        handle: BorrowedHandle<'_>,
        kind: SE_OBJECT_TYPE,
        acl: &Acl,
    ) -> io::Result<()> {
        // SAFETY: `handle` is open and `acl` is a valid ACL that outlives the
        // call. No owner, group or SACL is set.
        let r = unsafe {
            SetSecurityInfo(
                handle.as_raw_handle(),
                kind,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                null_mut(),
                null_mut(),
                acl.as_ptr(),
                null(),
            )
        };
        if r != 0 {
            return Err(io::Error::from_raw_os_error(r as i32));
        }
        Ok(())
    }

    /// Returns the owner of the object behind `handle`, of type `kind`.
    ///
    /// # Errors
    ///
    /// Errors if the handle lacks `READ_CONTROL`.
    pub(crate) fn owner(handle: BorrowedHandle<'_>, kind: SE_OBJECT_TYPE) -> io::Result<Sid> {
        let mut owner: PSID = null_mut();
        let mut descriptor: PSECURITY_DESCRIPTOR = null_mut();
        // SAFETY: `handle` is open; the owner points into the descriptor,
        // which Windows allocates for LocalFree.
        let r = unsafe {
            GetSecurityInfo(
                handle.as_raw_handle(),
                kind,
                OWNER_SECURITY_INFORMATION,
                &mut owner,
                null_mut(),
                null_mut(),
                null_mut(),
                &mut descriptor,
            )
        };
        if r != 0 {
            return Err(io::Error::from_raw_os_error(r as i32));
        }
        // SAFETY: allocated by GetSecurityInfo for LocalFree.
        let _descriptor = unsafe { Local::new(descriptor) };
        // SAFETY: a valid SID inside the descriptor, live for the copy.
        unsafe { Sid::copy_from(owner) }
    }

    /// Returns whether hvi, running as `user`, connects to a socket file
    /// owned by `owner`.
    ///
    /// The owner is trusted when it is `user`, Administrators or SYSTEM. An
    /// elevated process of the user creates files owned by Administrators, so
    /// a socket that the user's own elevated gvproxy bound is owned by that
    /// group. An administrator or SYSTEM can already reach every process of
    /// the user, so a socket of theirs takes nothing from hvi that they lack.
    /// A file owned by any other principal was made by someone else, who
    /// would see and forge every frame of the guest.
    pub(crate) fn trusted_owner(owner: &Sid, user: &Sid) -> bool {
        owner == user
            || [WinLocalSystemSid, WinBuiltinAdministratorsSid]
                .into_iter()
                .filter_map(|kind| Sid::well_known(kind).ok())
                .any(|trusted| *owner == trusted)
    }

    #[cfg(test)]
    pub(crate) mod testing {
        use std::os::windows::io::{FromRawHandle, OwnedHandle};

        use windows_sys::Win32::Foundation::HANDLE;
        use windows_sys::Win32::Security::Authorization::{
            ConvertSecurityDescriptorToStringSecurityDescriptorW, SDDL_REVISION_1,
        };
        use windows_sys::Win32::Security::{
            AccessCheck, DuplicateToken, InitializeSecurityDescriptor, SecurityImpersonation,
            SetSecurityDescriptorDacl, SetSecurityDescriptorGroup, SetSecurityDescriptorOwner,
            GENERIC_MAPPING, PRIVILEGE_SET, SECURITY_DESCRIPTOR, TOKEN_DUPLICATE, TOKEN_QUERY,
        };
        use windows_sys::Win32::System::Threading::PROCESS_ALL_ACCESS;

        use super::*;
        use crate::win32::{from_wide, Token};

        /// A security descriptor owned by `owner` with `acl` as its DACL, in
        /// the absolute form, whose pointers borrow both.
        fn descriptor(owner: &Sid, acl: &Acl) -> Box<SECURITY_DESCRIPTOR> {
            // SAFETY: plain data, for which all zeroes is valid.
            let mut sd: Box<SECURITY_DESCRIPTOR> = Box::new(unsafe { std::mem::zeroed() });
            let psd: PSECURITY_DESCRIPTOR = (&raw mut *sd).cast();
            // SAFETY: `sd` is a live descriptor; the owner, group and DACL
            // outlive every use the caller makes of it.
            let ok = unsafe {
                InitializeSecurityDescriptor(psd, 1) != 0
                    && SetSecurityDescriptorOwner(psd, owner.as_psid(), 0) != 0
                    && SetSecurityDescriptorGroup(psd, owner.as_psid(), 0) != 0
                    && SetSecurityDescriptorDacl(psd, 1, acl.as_ptr(), 0) != 0
            };
            assert!(ok, "building a security descriptor");
            sd
        }

        /// Returns the DACL of `acl` in SDDL, such as `D:(A;;FA;;;SY)`.
        pub(crate) fn sddl(acl: &Acl) -> String {
            let owner = Sid::current_user().unwrap();
            let mut sd = descriptor(&owner, acl);
            descriptor_sddl((&raw mut *sd).cast())
        }

        /// Returns the DACL of the security descriptor `sd` in SDDL.
        pub(crate) fn descriptor_sddl(sd: PSECURITY_DESCRIPTOR) -> String {
            let mut out = null_mut();
            // SAFETY: the caller passes a valid descriptor; Windows allocates
            // `out` for LocalFree.
            let ok = unsafe {
                ConvertSecurityDescriptorToStringSecurityDescriptorW(
                    sd,
                    SDDL_REVISION_1,
                    DACL_SECURITY_INFORMATION,
                    &mut out,
                    null_mut(),
                )
            };
            assert_ne!(
                ok, 0,
                "ConvertSecurityDescriptorToStringSecurityDescriptorW"
            );
            // SAFETY: allocated by the call above for LocalFree.
            let out = unsafe { Local::new(out) };
            // SAFETY: a NUL-terminated string that `out` keeps live.
            unsafe { from_wide(out.as_ptr()) }.into_string().unwrap()
        }

        /// Returns whether this process's user, as the object's owner, is
        /// granted `desired` by `acl` on a process object.
        pub(crate) fn user_is_granted(acl: &Acl, desired: u32) -> bool {
            let user = Sid::current_user().unwrap();
            let mut sd = descriptor(&user, acl);
            let token = Token::this_process(TOKEN_DUPLICATE | TOKEN_QUERY).unwrap();
            let mut impersonation: HANDLE = null_mut();
            // SAFETY: an open token, duplicated into `impersonation`.
            let ok = unsafe {
                DuplicateToken(
                    std::os::windows::io::AsHandle::as_handle(&token).as_raw_handle(),
                    SecurityImpersonation,
                    &mut impersonation,
                )
            };
            assert_ne!(ok, 0, "DuplicateToken");
            // SAFETY: a new handle that nothing else owns.
            let impersonation = unsafe { OwnedHandle::from_raw_handle(impersonation) };
            let mapping = GENERIC_MAPPING {
                GenericRead: 0,
                GenericWrite: 0,
                GenericExecute: 0,
                GenericAll: PROCESS_ALL_ACCESS,
            };
            // SAFETY: plain data, for which all zeroes is valid.
            let mut privileges: PRIVILEGE_SET = unsafe { std::mem::zeroed() };
            let mut length = size_of::<PRIVILEGE_SET>() as u32;
            let (mut granted, mut status) = (0u32, 0);
            // SAFETY: every pointer is live for the call and the descriptor's
            // owner, group and DACL outlive it.
            let ok = unsafe {
                AccessCheck(
                    (&raw mut *sd).cast(),
                    impersonation.as_raw_handle(),
                    desired,
                    &mapping,
                    &mut privileges,
                    &mut length,
                    &mut granted,
                    &mut status,
                )
            };
            assert_ne!(ok, 0, "AccessCheck");
            status != 0
        }
    }
}

#[cfg(test)]
mod tests {
    use super::dacl::testing::{sddl, user_is_granted};
    use super::dacl::*;
    use crate::win32::Sid;
    use windows_sys::Win32::Storage::FileSystem::WRITE_DAC;
    use windows_sys::Win32::System::Threading::{
        PROCESS_CREATE_THREAD, PROCESS_DUP_HANDLE, PROCESS_QUERY_INFORMATION,
        PROCESS_SET_INFORMATION, PROCESS_SUSPEND_RESUME, PROCESS_VM_OPERATION, PROCESS_VM_READ,
        PROCESS_VM_WRITE, THREAD_GET_CONTEXT, THREAD_IMPERSONATE, THREAD_SET_CONTEXT,
        THREAD_SUSPEND_RESUME,
    };

    // The negative half of the process DACL: the user, who owns the object,
    // is refused each right that reaches into the process or changes its
    // DACL, and gets what a supervisor asks for.
    #[test]
    fn the_process_dacl_grants_the_user_no_takeover_right() {
        let acl = process(&Sid::current_user().unwrap()).unwrap();
        for takeover in [
            PROCESS_CREATE_THREAD,
            PROCESS_VM_OPERATION,
            PROCESS_VM_READ,
            PROCESS_VM_WRITE,
            PROCESS_DUP_HANDLE,
            PROCESS_SET_INFORMATION,
            PROCESS_QUERY_INFORMATION,
            PROCESS_SUSPEND_RESUME,
            WRITE_DAC,
        ] {
            assert!(!user_is_granted(&acl, takeover), "{takeover:#x} granted");
        }
        assert!(user_is_granted(&acl, PROCESS_KEPT), "what hull asks for");
    }

    #[test]
    fn the_thread_dacl_grants_the_user_no_takeover_right() {
        let acl = thread(&Sid::current_user().unwrap()).unwrap();
        for takeover in [
            THREAD_SUSPEND_RESUME,
            THREAD_GET_CONTEXT,
            THREAD_SET_CONTEXT,
            THREAD_IMPERSONATE,
            WRITE_DAC,
        ] {
            assert!(!user_is_granted(&acl, takeover), "{takeover:#x} granted");
        }
        assert!(user_is_granted(&acl, THREAD_KEPT));
    }

    #[test]
    fn the_socket_file_dacl_names_only_the_user_and_system() {
        // Not this process's user: SDDL writes some accounts, such as the
        // built-in Administrator, by an alias.
        let user = Sid::parse("S-1-5-21-1-2-3-1001").unwrap();
        assert_eq!(
            sddl(&socket_file(&user).unwrap()),
            format!("D:(A;;FA;;;{user})(A;;FA;;;SY)")
        );
    }

    #[test]
    fn a_socket_owned_by_another_user_is_not_trusted() {
        let user = Sid::parse("S-1-5-21-1-2-3-1001").unwrap();
        let trusted = |s: &str| trusted_owner(&Sid::parse(s).unwrap(), &user);
        assert!(trusted("S-1-5-21-1-2-3-1001"), "the user");
        assert!(trusted("S-1-5-32-544"), "an elevated run's file");
        assert!(trusted("S-1-5-18"), "SYSTEM");
        assert!(!trusted("S-1-5-21-1-2-3-1002"), "another local user");
        assert!(!trusted("S-1-3-4"), "OWNER RIGHTS");
        assert!(!trusted("S-1-5-11"), "Authenticated Users");
    }
}
