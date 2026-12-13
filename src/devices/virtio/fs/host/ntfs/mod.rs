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

//! The NTFS arm of the host layer: the calls the request layer makes, served
//! on Windows.
//!
//! [`open`] holds the opens, [`attr`] what an entry is and the guest's view
//! of its mode and owner, [`dir`] the listings, [`link`] what changes names
//! (symlinks, hard links, unlink and rename), and [`rules`] the decisions on
//! names, reparse points and errnos, which call nothing in the host. Each
//! place that leans on an undocumented or unmeasured detail says so.
//!
//! A directory is an owned handle and an entry is named by one component
//! relative to such a handle, which is the form `openat` gives the Unix arm.
//! The one `NtCreateFile` call in the crate is `nt_open`. It takes the parent
//! handle and a [`NtObjectName`]: a [`NtName`], which only the name
//! conversions below can build and which has been through
//! [`rules::guest_name_to_nt`], or the one canonical path of the export root.
//! The guest's name is escaped, not refused: `\` and `:` become U+F05C and
//! U+F03A (WSL's convention), so neither can reach `NtCreateFile` as itself.
//! So a component cannot hold a separator, a drive, a stream or a device name,
//! and a relative open cannot leave the directory it is relative to. The one
//! other call that resolves a name is `stat_by_name`, the
//! `NtQueryInformationByName` a stat makes in place of an open on NTFS. It
//! takes the same `NtName` below the same handle and always carries
//! `OBJ_DONT_REPARSE`, and its answer is used only for an entry that is not a
//! reparse point; every reparse point is opened and classified as below.
//!
//! That is the confinement argument. A name never resolves anywhere but below
//! the handle it is joined to. Every open carries `FILE_OPEN_REPARSE_POINT`
//! ([`rules::open_options`] adds it), so a junction, a mount point or a
//! symlink in the path is opened as itself and never followed, and
//! [`rules::classify`] decides what the entry is: a symlink is the guest's
//! symlink, any other redirecting reparse point is not there, and a reparse
//! point that keeps its data in place (a cloud placeholder, a compressed file)
//! is opened a second time without the flag, after which
//! [`rules::same_identity`] must still hold or the answer is `ELOOP`.
//!
//! Every no-follow component open also carries `OBJ_DONT_REPARSE`
//! ([`rules::object_attributes`]), because `FILE_OPEN_REPARSE_POINT` protects
//! only the last component. The follow reopen above and the root path open
//! do not carry it: they rely on the `STATUS_REPARSE` it would fail.
//!
//! Confinement keeps a name below its directory; it does not make it exact.
//! NTFS matches a name without regard to case and by its 8.3 short name, and
//! a default Windows forces that on every open, while the guest's names are
//! case-sensitive. So every component open of an entry that was already
//! there is followed by a query of the name NTFS stores for it
//! (`FileNormalizedNameInformation`), and a stored name that is not the one
//! asked for, unit for unit, is `ENOENT` for an open and `EEXIST` for a
//! create ([`rules::spelled_as_requested`]). A create of a new entry needs no
//! query: NTFS refuses a name that collides with any spelling of another
//! with `STATUS_OBJECT_NAME_COLLISION`, which is `EEXIST`, and a rename
//! checks its target itself ([`host_rename`]). The check does not lean on
//! `FileCaseSensitiveInformation`, which a directory has only where WSL or an
//! administrator set it. The by-name stat skips the check only for a name a
//! listing of the same directory reported, which is stored exactly so.
//!
//! A symlink the guest creates is a relative NT symlink when its target is a
//! relative path that resolves, by single-component opens that follow
//! nothing, to an entry below the link's directory, and a WSL (LX) symlink
//! otherwise or when the host refuses the NT one for want of a privilege. The
//! host never follows a link: the guest resolves the target it reads back. An
//! absolute NT symlink reads as `EPERM`. This departs from lxutil, which
//! canonicalizes the target through the host to type it; a multi-component
//! host resolution would break the confinement above.
//!
//! What NTFS cannot hold is refused with the errno the guest can act on: no
//! FIFOs, no xattrs, no host locks and no `SEEK_DATA`/`SEEK_HOLE`. The mode is
//! synthesized from the attributes, and the owner is the share's.

use std::ffi::{c_void, OsStr, OsString};
use std::fs::File;
use std::io;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::fs::FileExt;
use std::os::windows::io::{AsHandle, AsRawHandle, BorrowedHandle, OwnedHandle, RawHandle};
use std::ptr::null;
use std::sync::Mutex;
use std::time::Duration;

use windows_sys::Wdk::Foundation::OBJECT_ATTRIBUTES;
use windows_sys::Wdk::Storage::FileSystem::{FileFsSizeInformation, NtQueryVolumeInformationFile};
use windows_sys::Wdk::System::SystemServices::FILE_FS_SIZE_INFORMATION;
use windows_sys::Win32::Foundation::{ERROR_ACCESS_DENIED, NTSTATUS, UNICODE_STRING};
use windows_sys::Win32::Storage::FileSystem::{
    FileAllocationInfo, FileStandardInfo, FlushFileBuffers, GetFileInformationByHandleEx,
    SetFileInformationByHandle, FILE_ALLOCATION_INFO, FILE_STANDARD_INFO,
};
use windows_sys::Win32::System::SystemInformation::GetTickCount64;
use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;

use crate::devices::virtio::fs::fuse::{
    EFBIG, EINVAL, EIO, ENOSYS, EOPNOTSUPP, FALLOC_FL_KEEP_SIZE,
};

use super::{AsHostDir, HostLock, LockCall, StatFs};
use crate::win32;

mod attr;
mod dir;
mod link;
mod open;
pub(crate) mod rules;

pub(crate) use attr::*;
pub(crate) use dir::*;
pub(crate) use link::*;
pub(crate) use open::*;

/// An owned directory handle.
pub(crate) type HostDir = OwnedHandle;
/// A borrowed directory handle.
pub(crate) type HostDirRef<'a> = BorrowedHandle<'a>;
/// One component, as the NT calls take it.
pub(crate) type Name = NtName;

/// Whether the host holds the guest's flock and POSIX locks. It does not:
/// `LockFileEx` has other semantics, and no call here maps them.
pub(crate) const HOST_LOCKS: bool = false;
/// Whether the host keeps a guest mode and owner per entry on every export.
/// It does not: the mode is synthesized from the attributes and the owner is
/// the share's, unless the export sets
/// [`GuestIds::store_attr`](super::GuestIds::store_attr) (`metadata=on`),
/// which keeps them in WSL's EAs.
pub(crate) const STORES_GUEST_ATTR: bool = false;

/// Seconds a writable share's attribute and entry replies stay valid in the
/// guest.
///
/// The usual change made behind the guest's back is a Windows editor saving
/// a file, which a person sees as the guest lagging, so the window is
/// virtiofsd's `--cache=auto` one, a second.
pub(crate) const WRITABLE_CACHE_SECS: u64 = 1;

/// One component of a path: the escaped host component, as UTF-16.
///
/// The only constructors are [`name_from_bytes`] and [`os_to_name`], which
/// build it through [`rules::guest_name_to_nt`] or the round-trip check of
/// [`rules::nt_name_to_guest`], so every `NtName` is a single component: no
/// separator, no drive, no stream, no device, no trailing space or period.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct NtName(Vec<u16>);

/// What `nt_open` opens: one component below a handle, or the export root's
/// canonical path, which is the one name that is not relative to anything.
#[derive(Clone, Copy)]
pub(crate) enum NtObjectName<'a> {
    /// A name relative to the parent handle.
    Component(&'a NtName),
    /// The NT object path of the export root, from [`rules::nt_path_of`].
    RootPath(&'a [u16]),
    /// The entry the parent handle is itself: an empty object name with the
    /// handle as root, which reopens it with other access (lxutil util.rs
    /// `reopen_file`). No guest name is involved.
    SameEntry,
}

impl AsHostDir for File {
    fn as_host_dir(&self) -> HostDirRef<'_> {
        self.as_handle()
    }
}

impl AsHostDir for OwnedHandle {
    fn as_host_dir(&self) -> HostDirRef<'_> {
        self.as_handle()
    }
}

/// Makes a component from the guest's bytes: the escaped host component.
///
/// # Errors
///
/// Errors with `EINVAL` for a name [`rules::guest_name_to_nt`] refuses.
pub(crate) fn name_from_bytes(bytes: &[u8]) -> Result<Name, i32> {
    Ok(NtName(rules::guest_name_to_nt(bytes)?))
}

/// Makes a host path component from the guest's bytes, in its host (escaped)
/// form, as the server's path table holds host names.
pub(crate) fn name_to_os(bytes: &[u8]) -> Result<OsString, i32> {
    Ok(OsString::from_wide(&rules::guest_name_to_nt(bytes)?))
}

/// Makes a host path component from a part of a symlink target that
/// [`check_link_component`] has passed.
pub(crate) fn bytes_to_os(bytes: Vec<u8>) -> Result<OsString, i32> {
    name_to_os(&bytes)
}

/// Makes a component from a host path component. The host form is already
/// escaped, so it is kept as it is once it round-trips.
///
/// # Errors
///
/// Errors with `EINVAL` for a component that does not round-trip.
pub(crate) fn os_to_name(name: &OsStr) -> Result<Name, i32> {
    let units: Vec<u16> = name.encode_wide().collect();
    if rules::nt_name_to_guest(&units).is_none() {
        return Err(EINVAL);
    }
    Ok(NtName(units))
}

/// Returns a host path component's bytes, as the guest receives them: the
/// unescaped UTF-8, or `EINVAL` for a component that is not one.
pub(crate) fn os_to_bytes(name: &OsStr) -> Result<Vec<u8>, i32> {
    let units: Vec<u16> = name.encode_wide().collect();
    rules::nt_name_to_guest(&units).ok_or(EINVAL)
}

/// Returns the Linux errno of the calling thread's last Win32 error.
fn last_errno() -> i32 {
    rules::win32_errno(win32::last_code())
}

/// Reads one information class of an open handle into a `T`.
///
/// `T` is one of the `FILE_*_INFO` structures, which are plain data that the
/// kernel fills completely.
fn query<T: Default>(handle: RawHandle, class: i32) -> Result<T, i32> {
    let mut info = T::default();
    // SAFETY: `handle` is open for the call, and `info` is a `T` the kernel
    // fills, given with its own size.
    let ok = unsafe {
        GetFileInformationByHandleEx(
            handle,
            class,
            (&mut info as *mut T).cast::<c_void>(),
            std::mem::size_of::<T>() as u32,
        )
    };
    if ok == 0 {
        return Err(last_errno());
    }
    Ok(info)
}

/// Reads one volume information class of an open handle into a `T`, and
/// returns the NTSTATUS on failure.
///
/// `T` is one of the fixed-size `FILE_FS_*_INFORMATION` structures, which are
/// plain data.
fn query_volume<T: Default>(handle: RawHandle, class: i32) -> Result<T, NTSTATUS> {
    let mut info = T::default();
    let mut status_block = IO_STATUS_BLOCK::default();
    // SAFETY: `handle` is open for the call, and `info` is a `T` the kernel
    // fills, given with its own size.
    let status = unsafe {
        NtQueryVolumeInformationFile(
            handle,
            &mut status_block,
            (&mut info as *mut T).cast::<c_void>(),
            std::mem::size_of::<T>() as u32,
            class,
        )
    };
    if status < 0 {
        return Err(status);
    }
    Ok(info)
}

/// Runs `call` with the `OBJECT_ATTRIBUTES` for `units` below `root`, with
/// `attributes` as its attribute word, and returns what `call` returns.
///
/// Returns `None` without running `call` for a name too long for a
/// `UNICODE_STRING`.
fn with_object_attributes<R>(
    root: RawHandle,
    units: &[u16],
    attributes: u32,
    call: impl FnOnce(&OBJECT_ATTRIBUTES) -> R,
) -> Option<R> {
    let bytes = u16::try_from(units.len().checked_mul(2)?).ok()?;
    let object_name = UNICODE_STRING {
        Length: bytes,
        MaximumLength: bytes,
        // The kernel reads the name and never writes it.
        Buffer: units.as_ptr().cast_mut(),
    };
    let object = OBJECT_ATTRIBUTES {
        Length: std::mem::size_of::<OBJECT_ATTRIBUTES>() as u32,
        RootDirectory: root,
        ObjectName: &object_name,
        Attributes: attributes,
        SecurityDescriptor: null(),
        SecurityQualityOfService: null(),
    };
    Some(call(&object))
}

/// Returns the answer cached for the volume with `serial`, or runs `probe`
/// and caches its answer.
///
/// The lock is not held while `probe` runs. When two callers probe one volume
/// at once, the first answer is cached and each caller returns its own.
fn cached(cache: &Mutex<Vec<(u64, bool)>>, serial: u64, probe: impl FnOnce() -> bool) -> bool {
    {
        let volumes = cache.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(&(_, answer)) = volumes.iter().find(|(s, _)| *s == serial) {
            return answer;
        }
    }
    let answer = probe();
    let mut volumes = cache.lock().unwrap_or_else(|e| e.into_inner());
    if !volumes.iter().any(|(s, _)| *s == serial) {
        volumes.push((serial, answer));
    }
    answer
}

/// Returns the errno of an I/O error from the host: the Win32 code through
/// [`rules::win32_errno`], and `EIO` for an error that carries none.
pub(crate) fn io_errno(err: io::Error) -> i32 {
    match err.raw_os_error() {
        Some(code) => rules::win32_errno(code as u32),
        None => EIO,
    }
}

/// Sets one information class of an open handle from a `T`, and returns the
/// Win32 error code on failure so a caller can tell a refused class from a
/// failed call.
fn set_info<T>(handle: RawHandle, class: i32, info: &T) -> Result<(), u32> {
    // SAFETY: `handle` is open for the call, and `info` is a `T` the kernel
    // only reads, given with its own size.
    let ok = unsafe {
        SetFileInformationByHandle(
            handle,
            class,
            (info as *const T).cast::<c_void>(),
            std::mem::size_of::<T>() as u32,
        )
    };
    if ok == 0 {
        return Err(win32::last_code());
    }
    Ok(())
}

/// Refuses a FIFO: NTFS has none. `EOPNOTSUPP`.
pub(crate) fn mkfifo_at(_dir: HostDirRef<'_>, _name: &Name, _mode: u32) -> Result<(), i32> {
    Err(EOPNOTSUPP)
}

/// Refuses an xattr read: NTFS has alternate streams and extended attributes
/// and neither is exposed. `EOPNOTSUPP`.
pub(crate) fn fd_getxattr(_handle: HostDirRef<'_>, _name: &[u8]) -> Result<Vec<u8>, i32> {
    Err(EOPNOTSUPP)
}

/// Refuses an xattr write. `EOPNOTSUPP`.
pub(crate) fn fd_setxattr(
    _handle: HostDirRef<'_>,
    _name: &[u8],
    _value: &[u8],
    _flags: u32,
) -> Result<(), i32> {
    Err(EOPNOTSUPP)
}

/// Lists no xattrs: an empty list, which is what a file with none answers.
pub(crate) fn fd_listxattr(_handle: HostDirRef<'_>) -> Result<Vec<u8>, i32> {
    Ok(Vec::new())
}

/// Refuses an xattr removal. `EOPNOTSUPP`.
pub(crate) fn fd_removexattr(_handle: HostDirRef<'_>, _name: &[u8]) -> Result<(), i32> {
    Err(EOPNOTSUPP)
}

/// Preallocates `length` bytes at `offset`.
///
/// Mode 0 grows the end of file to `offset + length` when it is short and
/// never shrinks it. `FALLOC_FL_KEEP_SIZE` raises the allocation to that end
/// and leaves the end of file, and never lowers an allocation, since a lower
/// one would truncate the file. Every other mode, the hole and range modes
/// among them, is `EOPNOTSUPP`.
pub(crate) fn host_fallocate(file: &File, offset: u64, length: u64, mode: u32) -> Result<(), i32> {
    if mode != 0 && mode != FALLOC_FL_KEEP_SIZE {
        return Err(EOPNOTSUPP);
    }
    if length == 0 {
        return Err(EINVAL);
    }
    let end = offset.checked_add(length).ok_or(EFBIG)?;
    let handle = file.as_raw_handle();
    let standard: FILE_STANDARD_INFO = query(handle, FileStandardInfo)?;
    if mode == 0 {
        if end > u64::try_from(standard.EndOfFile).unwrap_or(0) {
            return set_end_of_file(handle, end);
        }
        return Ok(());
    }
    if end > u64::try_from(standard.AllocationSize).unwrap_or(0) {
        let info = FILE_ALLOCATION_INFO {
            AllocationSize: i64::try_from(end).map_err(|_| EFBIG)?,
        };
        return set_info(handle, FileAllocationInfo, &info).map_err(rules::win32_errno);
    }
    Ok(())
}

/// Flushes an open handle, and returns the Win32 error code on failure.
///
/// A handle opened without write access cannot be flushed and has nothing of
/// its own to flush, so `ERROR_ACCESS_DENIED` is success.
fn flush(handle: RawHandle) -> Result<(), u32> {
    // SAFETY: the handle is open for the call.
    if unsafe { FlushFileBuffers(handle) } != 0 {
        return Ok(());
    }
    let code = win32::last_code();
    if code == ERROR_ACCESS_DENIED {
        return Ok(());
    }
    Err(code)
}

/// Flushes an open file to the volume. Windows has no data-only flush, so the
/// FUSE `flags` are not consulted. A handle opened read-only cannot be
/// flushed and has nothing to flush, so `ERROR_ACCESS_DENIED` is success.
pub(crate) fn sync_file(file: &File, _flags: u32) -> Result<(), i32> {
    flush(file.as_raw_handle()).map_err(rules::win32_errno)
}

/// Flushes the handle of the export root.
///
/// This reaches less than `fsync_volume_np` does on macOS: it flushes what
/// the root handle can name, not the volume's writeback or the drive's cache,
/// and a directory handle without write access can refuse it. SYNCFS reports
/// the failure it gets.
pub(crate) fn sync_volume(handle: HostDirRef<'_>) -> io::Result<()> {
    flush(handle.as_raw_handle()).map_err(|code| io::Error::from_raw_os_error(code as i32))
}

/// Reports the volume the handle is on, in allocation units. The free space
/// the caller may use is taken as the volume's free space, since this query
/// has no per-user figure; see [`rules::statfs_of`].
pub(crate) fn statfs(handle: HostDirRef<'_>) -> Result<StatFs, i32> {
    let size: FILE_FS_SIZE_INFORMATION =
        query_volume(handle.as_raw_handle(), FileFsSizeInformation)
            .map_err(rules::ntstatus_errno)?;
    let total = u64::try_from(size.TotalAllocationUnits).unwrap_or(0);
    let available = u64::try_from(size.AvailableAllocationUnits).unwrap_or(0);
    let (blocks, bfree, bavail, bsize, frsize) = rules::statfs_of(
        total,
        available,
        available,
        size.SectorsPerAllocationUnit,
        size.BytesPerSector,
    );
    Ok(StatFs {
        blocks,
        bfree,
        bavail,
        files: 0,
        ffree: 0,
        bsize,
        namelen: 255,
        frsize,
    })
}

/// Repositions as `lseek(2)` does, for the FUSE `whence` numbers.
///
/// `SEEK_SET` is the offset and `SEEK_CUR` the offset too, since the server
/// keeps no position and the guest kernel resolves it before it asks.
/// `SEEK_END` adds the offset to the end of file. `SEEK_DATA` and
/// `SEEK_HOLE` are `ENOSYS`, which makes the guest fall back to treating the
/// whole file as data.
pub(crate) fn lseek_hole(file: &File, offset: u64, whence: u32) -> Result<u64, i32> {
    match whence {
        0 | 1 => Ok(offset),
        2 => {
            let standard: FILE_STANDARD_INFO = query(file.as_raw_handle(), FileStandardInfo)?;
            let end = u64::try_from(standard.EndOfFile).unwrap_or(0);
            end.checked_add(offset).ok_or(EFBIG)
        }
        3 | 4 => Err(ENOSYS),
        _ => Err(EINVAL),
    }
}

/// Refuses a lock: `HOST_LOCKS` is false and the INIT reply does not offer
/// locks, so a guest that asks anyway gets `ENOSYS`.
pub(crate) fn try_lock(_file: &File, _call: LockCall) -> Result<(), Option<i32>> {
    Err(Some(ENOSYS))
}

/// Refuses an unlock. `ENOSYS`.
pub(crate) fn unlock_flock(_file: &File) -> Result<(), i32> {
    Err(ENOSYS)
}

/// Refuses a lock query. `ENOSYS`.
pub(crate) fn get_lock(_file: &File, _lock: HostLock) -> Result<Option<HostLock>, i32> {
    Err(ENOSYS)
}

/// Returns the time since the host started, in milliseconds from
/// `GetTickCount64`. Whether it counts the time the host spent asleep is what
/// the listing's ages rely on, and no Windows host has confirmed it.
pub(crate) fn clock_with_sleep() -> Duration {
    // SAFETY: the call takes no arguments and cannot fail.
    Duration::from_millis(unsafe { GetTickCount64() })
}

/// Reads at an offset. The file pointer is not meaningful afterwards, which
/// the server does not use.
pub(crate) fn read_at(file: &File, buf: &mut [u8], offset: u64) -> io::Result<usize> {
    file.seek_read(buf, offset)
}

/// Writes at an offset. The file pointer is not meaningful afterwards, which
/// the server does not use.
pub(crate) fn write_at(file: &File, buf: &[u8], offset: u64) -> io::Result<usize> {
    file.seek_write(buf, offset)
}

#[cfg(test)]
#[allow(clippy::disallowed_methods)]
mod tests {
    use std::ffi::OsStr;
    use std::os::windows::fs::OpenOptionsExt;
    use std::path::Path;

    use windows_sys::Win32::Storage::FileSystem::{
        GetShortPathNameW, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_EA,
    };
    use windows_sys::Win32::System::SystemServices::IO_REPARSE_TAG_MOUNT_POINT;

    use super::super::{GuestAttr, Kept};
    use super::*;
    use crate::devices::virtio::fs::fuse::{
        EACCES, EBUSY, EEXIST, EISDIR, ENOENT, ENOTDIR, ENOTEMPTY, LINUX_O_EXCL, LINUX_O_RDONLY,
        LINUX_O_TRUNC, LINUX_O_WRONLY,
    };

    // Most tests below work in a directory below `%TEMP%`, which is on NTFS
    // on the Windows hosts they run on.

    /// Returns a fresh directory below `%TEMP%`, named for the test.
    fn scratch(test: &str) -> std::path::PathBuf {
        let path = std::env::temp_dir().join(format!("hvi-ntfs-{}-{test}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        path
    }

    #[test]
    fn a_name_with_a_backslash_or_colon_is_escaped_in_the_nt_name() {
        for bytes in [&b"a\\b"[..], b"a:s"] {
            let name = name_from_bytes(bytes).unwrap();
            assert!(!name.0.contains(&0x5C) && !name.0.contains(&0x3A));
            let os = OsString::from_wide(&name.0);
            assert_eq!(os_to_bytes(&os).unwrap(), bytes);
        }
        assert!(name_from_bytes(b"a.txt").is_ok());
    }

    #[test]
    fn a_link_target_finds_nothing_through_a_name_ntfs_cannot_hold() {
        use super::super::{split_link_target, TargetPart};
        // NTFS cannot hold `CON` or invalid UTF-8, so the walk reaches
        // nothing there, as a lookup of that name answers.
        assert_eq!(split_link_target(b"CON/x"), Err(ENOENT));
        assert_eq!(split_link_target(b"a/\xff"), Err(ENOENT));
        assert_eq!(
            split_link_target(b"../../x"),
            Ok((
                false,
                vec![
                    TargetPart::Parent,
                    TargetPart::Parent,
                    TargetPart::Normal(b"x".to_vec())
                ]
            ))
        );
    }

    #[test]
    fn a_rename_refused_after_the_first_eviction_gives_back_everything_once() {
        let calls = std::cell::Cell::new(0);
        let mut given = Vec::new();
        let rename = || {
            calls.set(calls.get() + 1);
            if calls.get() == 1 {
                Err(EACCES)
            } else {
                Ok(())
            }
        };
        assert_eq!(rename_moving_dirs(rename, |kept| given.push(kept)), Ok(()));
        assert_eq!(given, [Kept::Below, Kept::All]);
        // A refusal on the second try is the answer.
        let mut given = Vec::new();
        assert_eq!(
            rename_moving_dirs(|| Err(EBUSY), |kept| given.push(kept)),
            Err(EBUSY)
        );
        assert_eq!(given, [Kept::Below, Kept::All]);
        // Any other errno is not retried.
        let mut given = Vec::new();
        assert_eq!(
            rename_moving_dirs(|| Err(ENOENT), |kept| given.push(kept)),
            Err(ENOENT)
        );
        assert_eq!(given, [Kept::Below]);
    }

    #[test]
    fn a_root_that_is_a_relative_path_is_refused() {
        assert!(open_root(Path::new("share")).is_err());
    }

    #[test]
    fn an_absolute_path_with_a_directory_handle_is_refused_by_nt_open() {
        let base = scratch("root-with-parent");
        let dir = open_root(&base).unwrap();
        let path = rules::nt_path_of(base.to_str().unwrap()).unwrap();
        let open = rules::open_options(LINUX_O_RDONLY, false, true).unwrap();
        let opened = nt_open(Some(dir.as_host_dir()), NtObjectName::RootPath(&path), open);
        assert!(matches!(opened, Err(EINVAL)));
    }

    /// Makes `link` a junction to `target`, both existing absolute paths.
    fn junction(link: &Path, target: &Path) {
        let substitute: Vec<u16> = OsStr::new(&format!(r"\??\{}", target.display()))
            .encode_wide()
            .collect();
        let sub_bytes = (substitute.len() * 2) as u16;
        // The two names, each followed by a NUL, and the print name empty.
        let path_bytes = sub_bytes + 2 + 2;
        let mut buffer = Vec::new();
        buffer.extend_from_slice(&IO_REPARSE_TAG_MOUNT_POINT.to_le_bytes());
        buffer.extend_from_slice(&(8 + path_bytes).to_le_bytes());
        buffer.extend_from_slice(&0u16.to_le_bytes());
        buffer.extend_from_slice(&0u16.to_le_bytes());
        buffer.extend_from_slice(&sub_bytes.to_le_bytes());
        buffer.extend_from_slice(&(sub_bytes + 2).to_le_bytes());
        buffer.extend_from_slice(&0u16.to_le_bytes());
        for unit in &substitute {
            buffer.extend_from_slice(&unit.to_le_bytes());
        }
        buffer.extend_from_slice(&[0u8; 4]);
        // std shares read, write and delete, and opens an existing entry.
        let handle = std::fs::OpenOptions::new()
            .write(true)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(link)
            .unwrap();
        set_reparse_point(handle.as_raw_handle(), &buffer).unwrap();
    }

    #[test]
    fn a_junction_below_the_root_is_not_found() {
        let base = scratch("junction");
        let outside = scratch("junction-outside");
        std::fs::create_dir(base.join("link")).unwrap();
        junction(&base.join("link"), &outside);
        let root = open_root(&base).unwrap();
        let link = name_from_bytes(b"link").unwrap();
        assert_eq!(Stat::at(root.as_host_dir(), &link).err(), Some(ENOENT));
        assert_eq!(exists_at(root.as_host_dir(), &link), Err(ENOENT));
        let listed = read_dir_at(dup_cloexec(root.as_host_dir()).unwrap()).unwrap();
        assert!(listed.iter().all(|entry| entry.name != b"link"));
    }

    #[test]
    fn a_name_in_another_case_reaches_nothing_and_cannot_be_created() {
        let base = scratch("spelling");
        std::fs::write(base.join("xt_CONNMARK.h"), b"upper").unwrap();
        let root = open_root(&base).unwrap();
        let lower = name_from_bytes(b"xt_connmark.h").unwrap();
        let upper = name_from_bytes(b"xt_CONNMARK.h").unwrap();
        assert!(Stat::at(root.as_host_dir(), &upper).is_ok());
        assert_eq!(Stat::at(root.as_host_dir(), &lower).err(), Some(ENOENT));
        // O_CREAT without O_EXCL, then with it: neither reaches the file.
        let created = open_host_file_at(
            root.as_host_dir(),
            &lower,
            LINUX_O_WRONLY | LINUX_O_TRUNC,
            true,
            0o644,
        );
        assert_eq!(created.err(), Some(EEXIST));
        let excl = open_host_file_at(
            root.as_host_dir(),
            &lower,
            LINUX_O_WRONLY | LINUX_O_EXCL,
            true,
            0o644,
        );
        assert_eq!(excl.err(), Some(EEXIST));
        assert_eq!(std::fs::read(base.join("xt_CONNMARK.h")).unwrap(), b"upper");
        // A rename onto the other spelling would replace it.
        std::fs::write(base.join("other"), b"other").unwrap();
        let other = name_from_bytes(b"other").unwrap();
        let renamed = host_rename(root.as_host_dir(), &other, root.as_host_dir(), &lower, 0);
        assert_eq!(renamed, Err(EEXIST));
        // The file's own name in another case is a case-only rename.
        host_rename(root.as_host_dir(), &upper, root.as_host_dir(), &lower, 0).unwrap();
        assert!(Stat::at(root.as_host_dir(), &lower).is_ok());
        assert_eq!(Stat::at(root.as_host_dir(), &upper).err(), Some(ENOENT));
    }

    #[test]
    fn an_8_3_alias_reaches_nothing_and_cannot_be_created() {
        let base = scratch("short-name");
        let long = base.join("a-long-file-name.txt");
        std::fs::write(&long, b"long").unwrap();
        let path = win32::wide(&long);
        let mut short = vec![0u16; 1024];
        // SAFETY: `path` is NUL-terminated, and `short` is live and the length
        // passed with it.
        let len =
            unsafe { GetShortPathNameW(path.as_ptr(), short.as_mut_ptr(), short.len() as u32) };
        let len = len as usize;
        assert!(len > 0 && len < short.len(), "GetShortPathNameW: {len}");
        let short = String::from_utf16(&short[..len]).unwrap();
        let alias = short.rsplit('\\').next().unwrap();
        if alias == "a-long-file-name.txt" {
            eprintln!("the volume of %TEMP% makes no 8.3 names; nothing to check");
            return;
        }
        let root = open_root(&base).unwrap();
        let alias = name_from_bytes(alias.as_bytes()).unwrap();
        assert_eq!(Stat::at(root.as_host_dir(), &alias).err(), Some(ENOENT));
        let created = open_host_file_at(
            root.as_host_dir(),
            &alias,
            LINUX_O_WRONLY | LINUX_O_TRUNC,
            true,
            0o644,
        );
        assert_eq!(created.err(), Some(EEXIST));
        assert_eq!(std::fs::read(&long).unwrap(), b"long");
    }

    #[test]
    fn a_directory_replaces_only_an_empty_directory() {
        let base = scratch("rename-types");
        for d in ["src", "empty", "full"] {
            std::fs::create_dir(base.join(d)).unwrap();
        }
        std::fs::write(base.join("full").join("f"), b"x").unwrap();
        std::fs::write(base.join("file"), b"x").unwrap();
        let root = open_root(&base).unwrap();
        let name = |n: &[u8]| name_from_bytes(n).unwrap();
        let dir = root.as_host_dir();
        assert_eq!(
            host_rename(dir, &name(b"src"), dir, &name(b"file"), 0),
            Err(ENOTDIR)
        );
        assert_eq!(
            host_rename(dir, &name(b"file"), dir, &name(b"empty"), 0),
            Err(EISDIR)
        );
        assert_eq!(
            host_rename(dir, &name(b"src"), dir, &name(b"full"), 0),
            Err(ENOTEMPTY)
        );
        host_rename(dir, &name(b"src"), dir, &name(b"empty"), 0).unwrap();
        assert!(Stat::at(dir, &name(b"empty")).unwrap().is_dir());
        assert_eq!(Stat::at(dir, &name(b"src")).err(), Some(ENOENT));
    }

    #[test]
    fn ea_round_trip_through_a_reopen_on_a_temp_file() {
        let base = scratch("ea-round-trip");
        std::fs::write(base.join("f"), b"x").unwrap();
        let root = open_root(&base).unwrap();
        let name = name_from_bytes(b"f").unwrap();
        // The handle has attribute access only, no EA access of its own, and
        // the reopen supplies it.
        assert_eq!(ATTRIBUTES_ACCESS & FILE_READ_EA, 0);
        let (handle, stat) = entry_open(root.as_host_dir(), &name, ATTRIBUTES_ACCESS).unwrap();
        let attr = GuestAttr {
            mode: 0o100000 | 0o640,
            uid: 1000,
            gid: 100,
        };
        write_lx_attr(handle.as_raw_handle(), attr).unwrap();
        let back = read_lx_attr(handle.as_raw_handle(), stat.kind).unwrap();
        assert_eq!((back.mode, back.uid, back.gid), (attr.mode, 1000, 100));
    }

    #[test]
    #[ignore = "needs HVI_TEST_NO_EA_VOLUME, a directory on a volume without EAs"]
    fn a_volume_without_eas_refuses_metadata_on() {
        let root = std::env::var("HVI_TEST_NO_EA_VOLUME").expect("HVI_TEST_NO_EA_VOLUME");
        let err = require_ea_volume(Path::new(&root), "t").unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("metadata=on"), "{msg}");
    }
}
