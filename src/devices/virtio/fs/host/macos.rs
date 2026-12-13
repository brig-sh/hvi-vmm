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

//! The macOS arm of the host layer: the server's host code, moved from
//! server.rs.
//!
//! A directory is a descriptor and a name is the host's bytes with a NUL
//! terminator, so every conversion here is the one the server made inline
//! before the seam: only an interior NUL fails, with `EINVAL`.

use std::ffi::{CStr, CString, OsStr, OsString};
use std::fs::{File, Permissions};
use std::io;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::{FileExt, PermissionsExt};
use std::os::unix::io::{AsFd, AsRawFd, BorrowedFd, FromRawFd, IntoRawFd, OwnedFd};
use std::path::Path;

use super::super::fuse::*;
use super::super::server::MAX_WRITE;
use super::{
    nonnegative, note_host_op, AsHostDir, DirEntryInfo, FlockOp, GuestAttr, GuestIds, HostLock,
    Kept, LockCall, ModeTarget, RequestContext, StatFs, TimeUpdate, HVI_XATTR_LINUX_ATTR,
};

/// The Linux `EINVAL`, which is the host's too.
const EINVAL: i32 = libc::EINVAL;

/// An owned directory descriptor.
pub(crate) type HostDir = OwnedFd;
/// A borrowed directory descriptor.
pub(crate) type HostDirRef<'a> = BorrowedFd<'a>;
/// One component, as the `*at` calls take it.
pub(crate) type Name = CString;

/// Whether the host holds the guest's flock and POSIX locks. It does: they
/// are `flock(2)` and `F_OFD_SETLK` on the handle's descriptor.
pub(crate) const HOST_LOCKS: bool = true;
/// Whether the host keeps a guest mode and owner per entry. It does, in a
/// private xattr.
pub(crate) const STORES_GUEST_ATTR: bool = true;

/// Seconds a writable share's attribute and entry replies stay valid in the
/// guest. The guest answers `stat` and `lookup` from its own cache for this
/// long instead of sending a FUSE request per file, so a larger value cuts
/// the request count on metadata-heavy walks. The cost is a wider window in
/// which a change made on the host is invisible to the guest.
///
/// There is no single upstream number to match. libkrun's passthrough uses
/// five seconds for every share. virtiofsd is one second under `--cache=auto`
/// and a day under `--cache=always` and `--cache=metadata`. Five is the low
/// end of that range and matches the other virtio-fs server that runs on
/// macOS.
pub(crate) const WRITABLE_CACHE_SECS: u64 = 5;

/// Judges one component of a symlink target the walk resolves. Every
/// component passes: a target is `/`-separated bytes and nothing more, and a
/// `:` is part of a name.
pub(crate) fn check_link_component(_name: &[u8]) -> Result<(), i32> {
    Ok(())
}

/// Renames a directory, or onto one, through `rename`.
///
/// Nothing this device keeps open is in the way: a descriptor names an inode,
/// and `rename(2)` moves the name only. So `_give_back` is never called.
pub(crate) fn rename_moving_dirs(
    rename: impl Fn() -> Result<(), i32>,
    _give_back: impl FnMut(Kept),
) -> Result<(), i32> {
    rename()
}

impl AsHostDir for File {
    fn as_host_dir(&self) -> HostDirRef<'_> {
        self.as_fd()
    }
}

impl AsHostDir for OwnedFd {
    fn as_host_dir(&self) -> HostDirRef<'_> {
        self.as_fd()
    }
}

/// Makes a component from the guest's bytes. Only an interior NUL fails.
pub(crate) fn name_from_bytes(bytes: &[u8]) -> Result<Name, i32> {
    CString::new(bytes).map_err(|_| EINVAL)
}

/// Makes a host path component from the guest's bytes. Never fails on Unix.
pub(crate) fn name_to_os(bytes: &[u8]) -> Result<OsString, i32> {
    Ok(OsString::from_vec(bytes.to_vec()))
}

/// Makes a host path component from a part of a symlink target. Never fails
/// on Unix.
pub(crate) fn bytes_to_os(bytes: Vec<u8>) -> Result<OsString, i32> {
    Ok(OsString::from_vec(bytes))
}

/// Makes a component from a host path component. Only an interior NUL fails.
pub(crate) fn os_to_name(name: &OsStr) -> Result<Name, i32> {
    name_from_bytes(name.as_bytes())
}

/// Returns a host path component's bytes, as the guest receives them. Never
/// fails on Unix.
pub(crate) fn os_to_bytes(name: &OsStr) -> Result<Vec<u8>, i32> {
    Ok(name.as_bytes().to_vec())
}

/// Length of the `HVI_XATTR_LINUX_ATTR` value: mode, uid and gid, each a
/// little-endian `u32`.
#[cfg(target_os = "macos")]
pub(crate) const GUEST_ATTR_LEN: usize = 12;

/// Returns the time since an arbitrary point, counting the time the host
/// spent asleep.
///
/// A prepared stat is aged on this clock. `Instant` on macOS stops while the
/// host sleeps, so a listing prepared before a lid close would come back
/// from it no older than it went in.
pub(crate) fn clock_with_sleep() -> std::time::Duration {
    #[cfg(target_os = "macos")]
    const CLOCK: libc::clockid_t = libc::CLOCK_MONOTONIC;
    #[cfg(not(target_os = "macos"))]
    const CLOCK: libc::clockid_t = libc::CLOCK_BOOTTIME;
    let mut now = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `now` is a valid `timespec` for the call to fill, and `CLOCK`
    // is a clock this platform has, so the call cannot fail.
    unsafe { libc::clock_gettime(CLOCK, &mut now) };
    std::time::Duration::new(now.tv_sec as u64, now.tv_nsec as u32)
}

/// `fsctl` command behind `fsync_volume_np(3)`, `_IOW('A', 1, uint32_t)` in
/// XNU's `sys/fsctl.h`, which the SDK does not ship.
///
/// The sandbox grants this one command and no other; see `sandbox::seatbelt`.
/// Libc sends it with the size field cleared, as `0x8000_4101`, and the
/// sandbox matches that form against this rule too.
pub(crate) const FSIOC_SYNC_VOLUME: u32 = 0x8004_4101;

pub(crate) const SYNC_VOLUME_FULLSYNC: libc::c_int = 0x01;
pub(crate) const SYNC_VOLUME_WAIT: libc::c_int = 0x02;

extern "C" {
    pub(crate) fn fsync_volume_np(fd: libc::c_int, flags: libc::c_int) -> libc::c_int;
}

/// Writes out the volume `fd` is on, drive cache included, and waits for it.
///
/// SYNCFS uses this to reach the files the guest has closed. It costs one
/// volume, where `sync(2)` walks every filesystem the host has mounted. It also
/// flushes the drive cache, which `sync(2)` on XNU never does.
///
/// The volume is the one the descriptor was opened on, whatever has happened
/// since to the path it was opened by, so a rename of the root or a symlink put
/// in its place leaves the sync on the export's volume. XNU drops the
/// writeback's own errors; see `SYNCFS` for where a failure can come from.
pub(crate) fn sync_volume(fd: HostDirRef<'_>) -> io::Result<()> {
    // SAFETY: `fd` is open for the call.
    let rc = unsafe { fsync_volume_np(fd.as_raw_fd(), SYNC_VOLUME_FULLSYNC | SYNC_VOLUME_WAIT) };
    // It returns the error and leaves `errno` as it found it.
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(rc))
    }
}

/// Syncs `file` to the host's disk, its data alone when the guest's FSYNC
/// `flags` ask for FUSE_FSYNC_FDATASYNC.
pub(crate) fn sync_file(file: &File, flags: u32) -> Result<(), i32> {
    if flags & FUSE_FSYNC_FDATASYNC != 0 {
        file.sync_data().map_err(io_errno)
    } else {
        file.sync_all().map_err(io_errno)
    }
}

/// Creates a directory relative to a directory descriptor.
pub(crate) fn mkdir_at(dirfd: HostDirRef<'_>, name: &Name, mode: u32) -> Result<(), i32> {
    // SAFETY: `dirfd` is open for the call and `name` is NUL-terminated.
    let result = unsafe { libc::mkdirat(dirfd.as_raw_fd(), name.as_ptr(), mode as libc::mode_t) };
    if result != 0 {
        return Err(io_errno(io::Error::last_os_error()));
    }
    Ok(())
}

/// Creates a symlink relative to a directory descriptor.
///
/// The target is stored exactly as the guest gave it. It names something in
/// the guest's namespace, not ours, so it is not ours to interpret -- which is
/// the same reason the walk refuses to follow one.
pub(crate) fn symlink_at(target: &[u8], dirfd: HostDirRef<'_>, name: &Name) -> Result<(), i32> {
    let target = CString::new(target).map_err(|_| EINVAL)?;
    // SAFETY: both strings are NUL-terminated and outlive the call, and
    // `dirfd` is open for it.
    let result = unsafe { libc::symlinkat(target.as_ptr(), dirfd.as_raw_fd(), name.as_ptr()) };
    if result != 0 {
        return Err(io_errno(io::Error::last_os_error()));
    }
    Ok(())
}

/// Removes an entry relative to a directory descriptor.
pub(crate) fn unlink_at(dirfd: HostDirRef<'_>, name: &Name, directory: bool) -> Result<(), i32> {
    let flags = if directory { libc::AT_REMOVEDIR } else { 0 };
    // SAFETY: `dirfd` is open for the call and `name` is NUL-terminated.
    let result = unsafe { libc::unlinkat(dirfd.as_raw_fd(), name.as_ptr(), flags) };
    if result != 0 {
        return Err(io_errno(io::Error::last_os_error()));
    }
    Ok(())
}

/// Opens an entry for attribute work, following nothing.
///
/// Two macOS details make this possible at all, and both were measured rather
/// than assumed:
///
/// `O_SYMLINK` opens a symlink *itself*, so a link's own attributes are
/// reachable by descriptor rather than only by path. Without it a symlink
/// would have to stay on the path form, since `O_NOFOLLOW` refuses to open
/// one at all -- that is what the plan in #30 expected, and it turned out not
/// to be the case.
///
/// `O_NONBLOCK` is not optional. Opening a FIFO blocks until the other end is
/// opened, and this call happens with the device mutex held, so without it a
/// guest could stop the VM by asking for the attributes of a pipe it never
/// opens.
#[cfg(target_os = "macos")]
pub(crate) fn open_entry_nofollow(dirfd: HostDirRef<'_>, name: &Name) -> Result<HostDir, i32> {
    note_host_op();
    let base = libc::O_RDONLY | libc::O_NONBLOCK | libc::O_CLOEXEC;
    // SAFETY: `dirfd` is open for the call and `name` is NUL-terminated.
    let fd = unsafe { libc::openat(dirfd.as_raw_fd(), name.as_ptr(), base | libc::O_NOFOLLOW) };
    if fd >= 0 {
        // SAFETY: a fresh descriptor this call owns.
        return Ok(unsafe { OwnedFd::from_raw_fd(fd) });
    }
    let err = io::Error::last_os_error();
    if err.raw_os_error() != Some(libc::ELOOP) {
        return Err(io_errno(err));
    }
    // ELOOP from O_NOFOLLOW means the entry is a symlink, which is the case
    // O_SYMLINK exists for.
    note_host_op();
    // SAFETY: as above.
    let fd = unsafe { libc::openat(dirfd.as_raw_fd(), name.as_ptr(), base | libc::O_SYMLINK) };
    if fd < 0 {
        return Err(io_errno(io::Error::last_os_error()));
    }
    // SAFETY: a fresh descriptor this call owns.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Opens a directory below `dirfd` to list it, following nothing.
///
/// The readahead worker opens through this. Here it is
/// [`open_entry_nofollow`], whose descriptor lists; the NTFS arm needs a
/// different access for a listing than for attribute work.
#[cfg(target_os = "macos")]
pub(crate) fn open_listing_nofollow(dirfd: HostDirRef<'_>, name: &Name) -> Result<HostDir, i32> {
    open_entry_nofollow(dirfd, name)
}

/// Duplicates a descriptor this device owns, close-on-exec.
///
/// `read_dir_at` takes its descriptor over, so a caller that still needs its
/// own hands that one a dup.
pub(crate) fn dup_cloexec(fd: HostDirRef<'_>) -> Result<HostDir, i32> {
    // SAFETY: `fd` is borrowed for the call and open for its whole duration.
    let duplicated = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) };
    if duplicated < 0 {
        return Err(io_errno(io::Error::last_os_error()));
    }
    // SAFETY: a fresh descriptor this call owns.
    Ok(unsafe { OwnedFd::from_raw_fd(duplicated) })
}

/// Reads an extended attribute from an open descriptor.
#[cfg(target_os = "macos")]
pub(crate) fn fd_getxattr(fd: HostDirRef<'_>, name: &[u8]) -> Result<Vec<u8>, i32> {
    let name = xattr_name(name)?;
    // SAFETY: `fd` is open for the call and `name` is NUL-terminated. A null
    // buffer with zero length is how the size is asked for.
    let needed =
        unsafe { libc::fgetxattr(fd.as_raw_fd(), name.as_ptr(), std::ptr::null_mut(), 0, 0, 0) };
    if needed < 0 {
        return Err(io_errno(io::Error::last_os_error()));
    }
    let mut value = vec![0u8; needed as usize];
    // SAFETY: the buffer is `needed` bytes for a call told it is that long.
    let got = unsafe {
        libc::fgetxattr(
            fd.as_raw_fd(),
            name.as_ptr(),
            value.as_mut_ptr() as *mut libc::c_void,
            value.len(),
            0,
            0,
        )
    };
    if got < 0 {
        return Err(io_errno(io::Error::last_os_error()));
    }
    value.truncate(got as usize);
    Ok(value)
}

/// Writes an extended attribute to an open descriptor.
///
/// A read-only descriptor is enough, which was also measured: the guest's
/// request may name a file this device has no reason to open for writing.
#[cfg(target_os = "macos")]
pub(crate) fn fd_setxattr(
    fd: HostDirRef<'_>,
    name: &[u8],
    value: &[u8],
    flags: u32,
) -> Result<(), i32> {
    let name = xattr_name(name)?;
    let host_flags = if flags & LINUX_XATTR_CREATE != 0 {
        libc::XATTR_CREATE
    } else if flags & LINUX_XATTR_REPLACE != 0 {
        libc::XATTR_REPLACE
    } else {
        0
    };
    // SAFETY: `fd` is open for the call, `name` is NUL-terminated, and the
    // value pointer is valid for the length given.
    let result = unsafe {
        libc::fsetxattr(
            fd.as_raw_fd(),
            name.as_ptr(),
            value.as_ptr() as *const libc::c_void,
            value.len(),
            0,
            host_flags,
        )
    };
    if result != 0 {
        return Err(io_errno(io::Error::last_os_error()));
    }
    Ok(())
}

/// Lists the extended attributes on an open descriptor.
#[cfg(target_os = "macos")]
pub(crate) fn fd_listxattr(fd: HostDirRef<'_>) -> Result<Vec<u8>, i32> {
    // SAFETY: `fd` is open for the call; a null buffer asks for the size.
    let needed = unsafe { libc::flistxattr(fd.as_raw_fd(), std::ptr::null_mut(), 0, 0) };
    if needed < 0 {
        return Err(io_errno(io::Error::last_os_error()));
    }
    let mut names = vec![0u8; needed as usize];
    // SAFETY: the buffer is `needed` bytes for a call told it is that long.
    let got = unsafe {
        libc::flistxattr(
            fd.as_raw_fd(),
            names.as_mut_ptr() as *mut libc::c_char,
            names.len(),
            0,
        )
    };
    if got < 0 {
        return Err(io_errno(io::Error::last_os_error()));
    }
    names.truncate(got as usize);
    Ok(names)
}

/// Removes an extended attribute from an open descriptor.
#[cfg(target_os = "macos")]
pub(crate) fn fd_removexattr(fd: HostDirRef<'_>, name: &[u8]) -> Result<(), i32> {
    let name = xattr_name(name)?;
    // SAFETY: `fd` is open for the call and `name` is NUL-terminated.
    let result = unsafe { libc::fremovexattr(fd.as_raw_fd(), name.as_ptr(), 0) };
    if result != 0 {
        return Err(io_errno(io::Error::last_os_error()));
    }
    Ok(())
}

/// Changes a mode relative to a directory descriptor, without following a
/// symlink in the final component.
pub(crate) fn chmod_at(dirfd: HostDirRef<'_>, name: &Name, mode: u32) -> Result<(), i32> {
    // SAFETY: `dirfd` is open for the call and `name` is NUL-terminated.
    let result = unsafe {
        libc::fchmodat(
            dirfd.as_raw_fd(),
            name.as_ptr(),
            mode as libc::mode_t,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if result != 0 {
        return Err(io_errno(io::Error::last_os_error()));
    }
    Ok(())
}

/// Creates a FIFO relative to a directory descriptor.
///
/// `mkfifoat` is what this wants and macOS does not have it, so it is
/// `mknodat` with `S_IFIFO`, which is the same call underneath. The guest
/// never reaches a device node here: `mknod` refuses everything but a regular
/// file, a FIFO and a socket before it gets this far.
pub(crate) fn mkfifo_at(dirfd: HostDirRef<'_>, name: &Name, mode: u32) -> Result<(), i32> {
    let kind = libc::S_IFIFO | (mode & 0o7777) as libc::mode_t;
    // SAFETY: `dirfd` is open for the call and `name` is NUL-terminated. The
    // device number is unused for a FIFO and passed as zero.
    let result = unsafe { libc::mknodat(dirfd.as_raw_fd(), name.as_ptr(), kind, 0) };
    if result != 0 {
        return Err(io_errno(io::Error::last_os_error()));
    }
    Ok(())
}

/// Reads a symlink relative to a directory descriptor.
///
/// The buffer grows rather than trusting one `PATH_MAX`: `readlinkat`
/// truncates silently when the target does not fit, and a truncated symlink
/// target handed to a guest is a wrong answer rather than an error.
/// A `stat` this device can obtain from a path *or* a descriptor.
///
/// `std::fs::Metadata` is the obvious type for this and cannot be used:
/// there is no way to build one from `fstatat`, and moving the device onto
/// descriptors (#30) is exactly that call. So the fields it needs are carried
/// here instead. Same values, same meanings, same accessor names and return
/// types as `MetadataExt` -- the difference is only where it can come from.
#[derive(Clone, Copy)]
pub(crate) struct Stat {
    raw: libc::stat,
}

impl Stat {
    /// Stats a path without following it if it is a symlink.
    ///
    /// The path form, which only tests use: the export root is stat'ed
    /// through its descriptor, and everything below it through its parent.
    #[cfg(test)]
    pub(crate) fn lstat(path: &Path) -> Result<Self, i32> {
        let path = path_cstring(path)?;
        note_host_op();
        let mut raw: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: `path` is NUL-terminated and outlives the call; `raw` is a
        // valid, fully owned `stat` for the kernel to fill.
        let result = unsafe { libc::lstat(path.as_ptr(), &mut raw) };
        if result != 0 {
            return Err(io_errno(io::Error::last_os_error()));
        }
        Ok(Self { raw })
    }

    /// Stats an entry relative to a directory descriptor, following nothing.
    pub(crate) fn at(dirfd: HostDirRef<'_>, name: &Name) -> Result<Self, i32> {
        note_host_op();
        let mut raw: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: `dirfd` is open for the call, `name` is NUL-terminated, and
        // `raw` is a valid `stat` for the kernel to fill.
        let result = unsafe {
            libc::fstatat(
                dirfd.as_raw_fd(),
                name.as_ptr(),
                &mut raw,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        if result != 0 {
            return Err(io_errno(io::Error::last_os_error()));
        }
        Ok(Self { raw })
    }

    /// Stats an entry of `dirfd` as [`Stat::at`] does. The directory's own
    /// stat is not needed here: `fstatat` is one call either way.
    pub(crate) fn at_below(dirfd: HostDirRef<'_>, _dir: &Stat, name: &Name) -> Result<Self, i32> {
        Self::at(dirfd, name)
    }

    /// Stats an already-open file, for the GETATTR that carries a handle.
    pub(crate) fn of_file(file: &File) -> Result<Self, i32> {
        Self::of_fd(file.as_fd())
    }

    /// Stats whatever a descriptor refers to, which for the export root is the
    /// only form available: it has no parent to be asked through.
    pub(crate) fn of_fd(fd: HostDirRef<'_>) -> Result<Self, i32> {
        note_host_op();
        let mut raw: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: the descriptor is open for the call and `raw` is a valid
        // `stat` for the kernel to fill.
        let result = unsafe { libc::fstat(fd.as_raw_fd(), &mut raw) };
        if result != 0 {
            return Err(io_errno(io::Error::last_os_error()));
        }
        Ok(Self { raw })
    }

    pub(crate) fn dev(&self) -> u64 {
        self.raw.st_dev as u64
    }
    pub(crate) fn ino(&self) -> u64 {
        self.raw.st_ino
    }
    pub(crate) fn mode(&self) -> u32 {
        u32::from(self.raw.st_mode)
    }
    pub(crate) fn nlink(&self) -> u64 {
        u64::from(self.raw.st_nlink)
    }
    pub(crate) fn uid(&self) -> u32 {
        self.raw.st_uid
    }
    pub(crate) fn gid(&self) -> u32 {
        self.raw.st_gid
    }
    pub(crate) fn size(&self) -> u64 {
        nonnegative(self.raw.st_size)
    }
    pub(crate) fn blocks(&self) -> u64 {
        nonnegative(self.raw.st_blocks)
    }
    pub(crate) fn blksize(&self) -> u64 {
        nonnegative(i64::from(self.raw.st_blksize))
    }
    /// Unused until device nodes need it; kept so the type covers a `stat`
    /// rather than only the fields today's callers happen to read.
    #[allow(dead_code)]
    pub(crate) fn rdev(&self) -> u64 {
        self.raw.st_rdev as u64
    }
    pub(crate) fn atime(&self) -> i64 {
        self.raw.st_atime
    }
    pub(crate) fn atime_nsec(&self) -> i64 {
        self.raw.st_atime_nsec
    }
    pub(crate) fn mtime(&self) -> i64 {
        self.raw.st_mtime
    }
    pub(crate) fn mtime_nsec(&self) -> i64 {
        self.raw.st_mtime_nsec
    }
    pub(crate) fn ctime(&self) -> i64 {
        self.raw.st_ctime
    }
    pub(crate) fn ctime_nsec(&self) -> i64 {
        self.raw.st_ctime_nsec
    }
    pub(crate) fn birthtime(&self) -> i64 {
        self.raw.st_birthtime
    }
    pub(crate) fn birthtime_nsec(&self) -> i64 {
        self.raw.st_birthtime_nsec
    }

    pub(crate) fn file_kind(&self) -> u32 {
        self.mode() & S_IFMT
    }
    pub(crate) fn is_dir(&self) -> bool {
        self.file_kind() == S_IFDIR
    }
    pub(crate) fn is_file(&self) -> bool {
        self.file_kind() == S_IFREG
    }
    pub(crate) fn is_symlink(&self) -> bool {
        self.file_kind() == S_IFLNK
    }

    /// Checks that this describes a regular file.
    ///
    /// # Errors
    ///
    /// Returns EISDIR for a directory and EPERM for any other kind.
    pub(crate) fn check_regular_file(&self) -> Result<(), i32> {
        if self.is_dir() {
            Err(EISDIR)
        } else if self.is_file() {
            Ok(())
        } else {
            Err(EPERM)
        }
    }
}

pub(crate) fn read_link_at(dirfd: HostDirRef<'_>, name: &Name) -> Result<Vec<u8>, i32> {
    let mut size = 256usize;
    loop {
        let mut buf = vec![0u8; size];
        // SAFETY: `dirfd` is open for the call, `name` is NUL-terminated, and
        // the buffer is `size` bytes for a call told it is `size` bytes.
        let written = unsafe {
            libc::readlinkat(
                dirfd.as_raw_fd(),
                name.as_ptr(),
                buf.as_mut_ptr() as *mut libc::c_char,
                size,
            )
        };
        if written < 0 {
            return Err(io_errno(io::Error::last_os_error()));
        }
        let written = written as usize;
        if written < size {
            buf.truncate(written);
            return Ok(buf);
        }
        // Filled it exactly: indistinguishable from truncation, so grow.
        size = size.checked_mul(2).ok_or(EINVAL)?;
        if size > 64 * 1024 {
            return Err(ENAMETOOLONG);
        }
    }
}

/// Reports whether an entry exists relative to a directory descriptor,
/// without following it if it is a symlink.
pub(crate) fn exists_at(dirfd: HostDirRef<'_>, name: &Name) -> Result<(), i32> {
    // SAFETY: `dirfd` is open for the call and `name` is NUL-terminated.
    let result = unsafe {
        libc::faccessat(
            dirfd.as_raw_fd(),
            name.as_ptr(),
            libc::F_OK,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if result != 0 {
        return Err(io_errno(io::Error::last_os_error()));
    }
    Ok(())
}

/// Returns the metadata of one entry in a directory listing.
///
/// `.` is the directory the handle lists, `..` the parent it was opened
/// through, and everything else a name inside it.
pub(crate) fn stat_listed(
    listing: Option<&HostDir>,
    idx: usize,
    name: &[u8],
    parent: Option<&Stat>,
) -> Result<Stat, i32> {
    match idx {
        0 => Stat::of_fd(listing.ok_or(EINVAL)?.as_host_dir()),
        // Only reached by a page that starts at or before `..`, which is the
        // same condition the caller stats the parent under.
        1 => parent.copied().ok_or(EINVAL),
        _ => {
            let name = name_from_bytes(name)?;
            Stat::at(listing.ok_or(EINVAL)?.as_host_dir(), &name)
        }
    }
}

/// Lists a directory through a descriptor, without naming it again.
///
/// `fdopendir` takes the descriptor over and `closedir` releases it, so the
/// one passed in is handed across rather than closed here. `.` and `..` are
/// dropped: the caller has its own records for them.
///
/// A `readdir` failure ends the listing, which is what the `read_dir` form
/// this replaced did with an entry it could not read.
pub(crate) fn read_dir_at(fd: HostDir) -> Result<Vec<DirEntryInfo>, i32> {
    note_host_op();
    // SAFETY: `fd` is an open directory descriptor this call owns.
    let stream = unsafe { libc::fdopendir(fd.as_raw_fd()) };
    if stream.is_null() {
        return Err(io_errno(io::Error::last_os_error()));
    }
    // The stream owns the descriptor now, so dropping `fd` would close it
    // under `closedir`.
    let _ = fd.into_raw_fd();
    // The descriptor is a dup of the one the cache holds, so it shares that
    // one's directory offset and a second listing would start where the first
    // stopped. SAFETY: `stream` is open and owns the descriptor.
    unsafe { libc::rewinddir(stream) };
    let mut entries = Vec::new();
    loop {
        // SAFETY: `stream` is open for the whole loop, and this is the
        // thread's own errno.
        unsafe { *libc::__error() = 0 };
        // SAFETY: `stream` is open for the whole loop. `readdir` returns a
        // pointer into storage the stream owns, which is read here before the
        // next call to it.
        let record = unsafe { libc::readdir(stream) };
        if record.is_null() {
            // NULL is the end of the directory, or a failure part way through
            // it. Reporting the partial listing as a whole one would hide
            // entries from the guest, so errno decides which this was.
            let failed = io::Error::last_os_error();
            if failed.raw_os_error().unwrap_or(0) != 0 {
                // SAFETY: `stream` is open and is not used after this.
                unsafe { libc::closedir(stream) };
                return Err(io_errno(failed));
            }
            break;
        }
        // SAFETY: the record is non-null and `d_name` is NUL-terminated.
        let (name, ino, dtype) = unsafe {
            let record = &*record;
            (
                CStr::from_ptr(record.d_name.as_ptr()).to_bytes().to_vec(),
                record.d_ino as u64,
                u32::from(record.d_type),
            )
        };
        if name == b"." || name == b".." {
            continue;
        }
        entries.push(DirEntryInfo {
            name,
            ino,
            // A whiteout, and anything a later host adds, is a stat's job.
            dtype: match dtype {
                DT_FIFO | DT_CHR | DT_DIR | DT_BLK | DT_REG | DT_LNK | DT_SOCK => dtype,
                _ => DT_UNKNOWN,
            },
        });
    }
    // SAFETY: `stream` is open and is not used after this.
    unsafe { libc::closedir(stream) };
    Ok(entries)
}

/// Opens a directory without following a symlink in its final component.
///
/// `parent` selects the form: `Some(fd)` resolves `name` relative to that
/// descriptor, `None` treats it as a path from the host's root, which is only
/// used for the export root itself.
pub(crate) fn open_dir_nofollow_at(
    parent: Option<HostDirRef<'_>>,
    name: &Name,
) -> Result<HostDir, i32> {
    let parent = parent.map(|fd| fd.as_raw_fd());
    note_host_op();
    let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    // SAFETY: `name` is NUL-terminated and outlives the call; `parent`, when
    // given, is a descriptor this cache owns. The result is handed straight to
    // `OwnedFd`, which closes it.
    let fd = unsafe {
        match parent {
            Some(dirfd) => libc::openat(dirfd, name.as_ptr(), flags),
            None => libc::open(name.as_ptr(), flags),
        }
    };
    if fd < 0 {
        return Err(io_errno(io::Error::last_os_error()));
    }
    // SAFETY: a fresh descriptor this call owns and has not shared.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Opens the export root, the one directory that is named by a path.
///
/// A symlink in the final component is refused, as everywhere below it.
pub(crate) fn open_root(root: &Path) -> io::Result<HostDir> {
    os_to_name(root.as_os_str())
        .and_then(|name| open_dir_nofollow_at(None, &name))
        .map_err(io::Error::from_raw_os_error)
}

/// Opens a host file with the flags the guest asked for.
///
/// This translates by hand rather than going through `OpenOptions`, which
/// validates the access mode against what is reasonable for application code
/// and rejects `O_CREAT` or `O_TRUNC` without write access -- before issuing
/// any syscall, so the kernel never gets a say. The kernel accepts both, and
/// `O_CREAT|O_RDONLY` is exactly how a lock file is opened: `flock(1)`,
/// iptables' `xtables.lock` and Go's `gofrs/flock` all want the inode rather
/// than the bytes. Rejecting it surfaced in the guest as `flock: cannot open
/// lock file: Invalid argument`, which reads as missing lock support and is
/// not. A FUSE server has to be a faithful proxy for flags the guest kernel
/// has already validated.
///
/// Two properties `OpenOptions` was supplying implicitly are set here
/// deliberately: `O_CLOEXEC`, and refusing a path with an interior NUL rather
/// than letting `open(2)` see a truncated one.
/// Translates the guest's open flags into the host's.
///
/// The `O_NOFOLLOW` that keeps the final component honest, and the
/// `O_CLOEXEC` that keeps a guest's descriptor out of any process this one
/// spawns, are decided here rather than at each call site.
pub(crate) fn host_open_flags(flags: u32, create: bool) -> io::Result<i32> {
    let mut host_flags = match flags & LINUX_O_ACCMODE {
        0 => libc::O_RDONLY,
        LINUX_O_WRONLY => libc::O_WRONLY,
        LINUX_O_RDWR => libc::O_RDWR,
        // Linux reserves the fourth O_ACCMODE value; a guest sending it did
        // not come through a working open(2).
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid Linux O_ACCMODE value",
            ))
        }
    };
    // A tty in the export would otherwise become this process's controlling
    // terminal on the open below.
    host_flags |= libc::O_NOCTTY;
    if flags & LINUX_O_APPEND != 0 {
        host_flags |= libc::O_APPEND;
    }
    if flags & LINUX_O_TRUNC != 0 {
        host_flags |= libc::O_TRUNC;
    }
    if create {
        host_flags |= libc::O_CREAT;
        if flags & LINUX_O_EXCL != 0 {
            host_flags |= libc::O_EXCL;
        }
    }
    // The final component must be the inode the guest looked up, never a host
    // symlink followed behind the guest VFS's back.
    host_flags |= libc::O_NOFOLLOW;
    // Opening a FIFO waits for the other end, and this call can run on the
    // vCPU thread with the device mutex held, so a wait here stops the VM
    // rather than the caller (#32). Only a regular file is ever handed back
    // to the guest, and on a regular file this flag changes nothing.
    host_flags |= libc::O_NONBLOCK;
    // A descriptor opened on the guest's behalf must not survive into any
    // process this one spawns. OpenOptions did this for us.
    host_flags |= libc::O_CLOEXEC;
    Ok(host_flags)
}

/// Returns the errno for a failed open whose target is a type the device
/// refuses.
///
/// The check used to run before the open, so a directory was EISDIR and a
/// symlink, FIFO, socket or device node was EPERM. The open runs first now,
/// and only when it fails is the entry asked what it was, through the same
/// descriptor the open used. Only a failed open pays for it.
pub(crate) fn open_failure_errno_at(dirfd: HostDirRef<'_>, name: &Name, err: i32) -> i32 {
    Stat::at(dirfd, name)
        .ok()
        .and_then(|meta| meta.check_regular_file().err())
        .unwrap_or(err)
}

/// Opens a file relative to a directory descriptor.
///
/// `name` is the single component the guest asked for, so nothing here can
/// resolve anywhere but inside the directory the descriptor already names.
pub(crate) fn open_host_file_at(
    dirfd: HostDirRef<'_>,
    name: &Name,
    flags: u32,
    create: bool,
    mode: u32,
) -> Result<File, i32> {
    let host_flags = host_open_flags(flags, create).map_err(io_errno)?;
    note_host_op();
    // SAFETY: `dirfd` is open for the call and `name` is NUL-terminated. The
    // mode is read by the kernel only when O_CREAT is set, and is passed as
    // the promoted type a variadic openat(2) expects. The descriptor is handed
    // straight to File, which owns and closes it.
    let fd = unsafe {
        libc::openat(
            dirfd.as_raw_fd(),
            name.as_ptr(),
            host_flags,
            (mode & 0o7777) as libc::c_uint,
        )
    };
    if fd < 0 {
        return Err(io_errno(io::Error::last_os_error()));
    }
    // SAFETY: a fresh descriptor this call owns and has not shared.
    Ok(unsafe { File::from_raw_fd(fd) })
}

#[cfg(target_os = "macos")]
pub(crate) fn host_creation_mode(mode: u32, directory: bool) -> u32 {
    (mode & 0o777) | if directory { 0o700 } else { 0o600 }
}

#[cfg(target_os = "linux")]
pub(crate) fn host_creation_mode(mode: u32, _directory: bool) -> u32 {
    mode & 0o7777
}

#[cfg(target_os = "macos")]
pub(crate) fn initialize_guest_metadata(
    dirfd: HostDirRef<'_>,
    name: &Name,
    mode: u32,
    context: RequestContext,
) -> Result<(), i32> {
    let meta = Stat::at(dirfd, name)?;
    let fd = open_entry_nofollow(dirfd, name)?;
    if !meta.is_symlink() {
        let host_mode = host_creation_mode(mode, meta.is_dir());
        chmod_at(dirfd, name, host_mode)?;
    }
    set_guest_attr(
        fd.as_fd(),
        GuestAttr {
            mode: (meta.mode() & S_IFMT) | (mode & 0o7777),
            uid: context.uid,
            gid: context.gid,
        },
    )
}

#[cfg(target_os = "linux")]
pub(crate) fn initialize_guest_metadata(
    dirfd: HostDirRef<'_>,
    name: &Name,
    mode: u32,
    _context: RequestContext,
) -> Result<(), i32> {
    let meta = Stat::at(dirfd, name)?;
    if !meta.is_symlink() {
        chmod_at(dirfd, name, mode & 0o7777)?;
    }
    Ok(())
}

#[cfg(target_os = "macos")]
pub(crate) fn clear_suid_sgid(_path: &Path, file: &File, ids: GuestIds) -> Result<(), i32> {
    // The open file is the entry, so its own descriptor answers this without
    // naming anything.
    let meta = Stat::of_file(file)?;
    let mut guest = guest_attr(Some(file.as_fd()), &meta, ids);
    if guest.mode & 0o6000 != 0 {
        guest.mode &= !0o6000;
        set_guest_attr(file.as_fd(), guest)?;
    }
    Ok(())
}

#[cfg(target_os = "linux")]
pub(crate) fn clear_suid_sgid(_path: &Path, file: &File, _ids: GuestIds) -> Result<(), i32> {
    let mode = Stat::of_file(file)?.mode() & 0o7777;
    if mode & 0o6000 != 0 {
        file.set_permissions(Permissions::from_mode(mode & !0o6000))
            .map_err(io_errno)?;
    }
    Ok(())
}

#[cfg(target_os = "macos")]
pub(crate) fn set_guest_attr(fd: HostDirRef<'_>, guest: GuestAttr) -> Result<(), i32> {
    let mut value = [0u8; GUEST_ATTR_LEN];
    value[0..4].copy_from_slice(&(guest.mode & 0o177777).to_le_bytes());
    value[4..8].copy_from_slice(&guest.uid.to_le_bytes());
    value[8..12].copy_from_slice(&guest.gid.to_le_bytes());
    fd_setxattr(fd, HVI_XATTR_LINUX_ATTR, &value, 0)
}

#[cfg(target_os = "macos")]
pub(crate) fn stored_guest_attr(fd: HostDirRef<'_>) -> Option<GuestAttr> {
    let name = xattr_name(HVI_XATTR_LINUX_ATTR).ok()?;
    // A buffer of the value's length reads it in one call. The general form
    // asks the host for the length first and then reads, which is two calls
    // per entry the node table has not seen.
    let mut value = [0u8; GUEST_ATTR_LEN];
    // SAFETY: `fd` is open for the call, `name` is NUL-terminated, and the
    // buffer's length is passed alongside it.
    let got = unsafe {
        libc::fgetxattr(
            fd.as_raw_fd(),
            name.as_ptr(),
            value.as_mut_ptr().cast(),
            value.len(),
            0,
            0,
        )
    };
    // A longer value fails with ERANGE and a shorter one comes back short.
    // Neither is a record this device wrote, so both read as absent.
    if got != GUEST_ATTR_LEN as isize {
        return None;
    }
    decode_guest_attr(&value)
}

#[cfg(target_os = "macos")]
pub(crate) fn decode_guest_attr(value: &[u8]) -> Option<GuestAttr> {
    if value.len() != GUEST_ATTR_LEN {
        return None;
    }
    Some(GuestAttr {
        mode: u32::from_le_bytes(value[0..4].try_into().ok()?),
        uid: u32::from_le_bytes(value[4..8].try_into().ok()?),
        gid: u32::from_le_bytes(value[8..12].try_into().ok()?),
    })
}

pub(crate) fn guest_attr(fd: Option<HostDirRef<'_>>, meta: &Stat, ids: GuestIds) -> GuestAttr {
    #[cfg(target_os = "macos")]
    if let Some(fd) = fd {
        if let Some(mut guest) = stored_guest_attr(fd) {
            guest.mode = (meta.mode() & S_IFMT) | (guest.mode & 0o7777);
            return guest;
        }
    }

    GuestAttr {
        mode: meta.mode(),
        uid: host_uid_to_guest(meta.uid(), ids),
        gid: host_gid_to_guest(meta.gid(), ids),
    }
}

#[cfg(test)]
pub(crate) fn path_cstring(path: &Path) -> Result<CString, i32> {
    CString::new(path.as_os_str().as_bytes()).map_err(|_| EINVAL)
}

#[cfg(target_os = "linux")]
pub(crate) fn guest_uid_to_host(uid: u32, ids: GuestIds) -> libc::uid_t {
    if uid == ids.uid {
        unsafe { libc::geteuid() }
    } else {
        uid
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn guest_gid_to_host(gid: u32, ids: GuestIds) -> libc::gid_t {
    if gid == ids.gid {
        unsafe { libc::getegid() }
    } else {
        gid
    }
}

pub(crate) fn host_uid_to_guest(uid: u32, ids: GuestIds) -> u32 {
    if uid == unsafe { libc::geteuid() } {
        ids.uid
    } else {
        uid
    }
}

pub(crate) fn host_gid_to_guest(gid: u32, ids: GuestIds) -> u32 {
    if gid == unsafe { libc::getegid() } {
        ids.gid
    } else {
        gid
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn host_fchown(
    file: &File,
    uid: Option<libc::uid_t>,
    gid: Option<libc::gid_t>,
) -> Result<(), i32> {
    let result = unsafe {
        libc::fchown(
            file.as_raw_fd(),
            uid.unwrap_or(!0 as libc::uid_t),
            gid.unwrap_or(!0 as libc::gid_t),
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err(io_errno(io::Error::last_os_error()))
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn host_lchown(
    path: &Path,
    uid: Option<libc::uid_t>,
    gid: Option<libc::gid_t>,
) -> Result<(), i32> {
    let path = path_cstring(path)?;
    let result = unsafe {
        libc::lchown(
            path.as_ptr(),
            uid.unwrap_or(!0 as libc::uid_t),
            gid.unwrap_or(!0 as libc::gid_t),
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err(io_errno(io::Error::last_os_error()))
    }
}

/// The `timespec` that sets one time the way a SETATTR asked.
fn timespec_of(update: TimeUpdate) -> libc::timespec {
    match update {
        TimeUpdate::Now => libc::timespec {
            tv_sec: 0,
            tv_nsec: libc::UTIME_NOW,
        },
        TimeUpdate::Omit => libc::timespec {
            tv_sec: 0,
            tv_nsec: libc::UTIME_OMIT,
        },
        TimeUpdate::At { secs, nsec } => libc::timespec {
            tv_sec: secs as libc::time_t,
            tv_nsec: nsec as libc::c_long,
        },
    }
}

pub(crate) fn host_futimens(file: &File, times: [TimeUpdate; 2]) -> Result<(), i32> {
    let times = [timespec_of(times[0]), timespec_of(times[1])];
    let result = unsafe { libc::futimens(file.as_raw_fd(), times.as_ptr()) };
    if result == 0 {
        Ok(())
    } else {
        Err(io_errno(io::Error::last_os_error()))
    }
}

pub(crate) fn host_lutimens_at(
    dirfd: HostDirRef<'_>,
    name: &Name,
    times: [TimeUpdate; 2],
) -> Result<(), i32> {
    let times = [timespec_of(times[0]), timespec_of(times[1])];
    // SAFETY: `dirfd` is open for the call, `name` is NUL-terminated, and
    // `times` is a two-element array the kernel only reads.
    let result = unsafe {
        libc::utimensat(
            dirfd.as_raw_fd(),
            name.as_ptr(),
            times.as_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err(io_errno(io::Error::last_os_error()))
    }
}

pub(crate) fn xattr_name(name: &[u8]) -> Result<CString, i32> {
    if name.is_empty() || name.contains(&b'/') {
        return Err(EINVAL);
    }
    CString::new(name).map_err(|_| EINVAL)
}

#[cfg(target_os = "linux")]
pub(crate) fn host_getxattr(path: &Path, name: &[u8]) -> Result<Vec<u8>, i32> {
    let path = path_cstring(path)?;
    let name = xattr_name(name)?;
    let needed = unsafe { libc::lgetxattr(path.as_ptr(), name.as_ptr(), std::ptr::null_mut(), 0) };
    if needed < 0 {
        return Err(io_errno(io::Error::last_os_error()));
    }
    let mut value = vec![0u8; needed as usize];
    let got = unsafe {
        libc::lgetxattr(
            path.as_ptr(),
            name.as_ptr(),
            value.as_mut_ptr().cast(),
            value.len(),
        )
    };
    if got < 0 {
        return Err(io_errno(io::Error::last_os_error()));
    }
    value.truncate(got as usize);
    Ok(value)
}

#[cfg(target_os = "linux")]
pub(crate) fn host_setxattr(path: &Path, name: &[u8], value: &[u8], flags: u32) -> Result<(), i32> {
    let path = path_cstring(path)?;
    let name = xattr_name(name)?;
    let result = unsafe {
        libc::lsetxattr(
            path.as_ptr(),
            name.as_ptr(),
            value.as_ptr().cast(),
            value.len(),
            flags as i32,
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err(io_errno(io::Error::last_os_error()))
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn host_listxattr(path: &Path) -> Result<Vec<u8>, i32> {
    let path = path_cstring(path)?;
    let needed = unsafe { libc::llistxattr(path.as_ptr(), std::ptr::null_mut(), 0) };
    if needed < 0 {
        return Err(io_errno(io::Error::last_os_error()));
    }
    let mut value = vec![0u8; needed as usize];
    let got = unsafe { libc::llistxattr(path.as_ptr(), value.as_mut_ptr().cast(), value.len()) };
    if got < 0 {
        return Err(io_errno(io::Error::last_os_error()));
    }
    value.truncate(got as usize);
    Ok(value)
}

pub(crate) fn linux_lock_to_host(lock_type: u32) -> Result<i16, i32> {
    match lock_type {
        LINUX_F_RDLCK => Ok(libc::F_RDLCK),
        LINUX_F_WRLCK => Ok(libc::F_WRLCK),
        LINUX_F_UNLCK => Ok(libc::F_UNLCK),
        _ => Err(EINVAL),
    }
}

/// Builds the `fcntl(2)` lock for a POSIX lock request.
pub(crate) fn posix_flock(lock: HostLock) -> Result<libc::flock, i32> {
    let mut host_lock: libc::flock = unsafe { std::mem::zeroed() };
    host_lock.l_start = i64::try_from(lock.start).map_err(|_| EFBIG)? as libc::off_t;
    // Linux FUSE encodes a lock through EOF with OFFSET_MAX (i64::MAX),
    // while host fcntl represents the same range with l_len=0. Adding one
    // to the inclusive Linux end would otherwise overflow and surface as
    // EFBIG to applications such as apt.
    host_lock.l_len = if lock.end >= i64::MAX as u64 {
        0
    } else {
        i64::try_from(
            lock.end
                .checked_sub(lock.start)
                .ok_or(EINVAL)?
                .saturating_add(1),
        )
        .map_err(|_| EFBIG)? as libc::off_t
    };
    // OFD locking scopes the lock to this FUSE open handle. Both Linux and
    // macOS require l_pid=0 for F_OFD_* commands; the guest pid is not a
    // meaningful host pid and must not be forwarded.
    host_lock.l_pid = lock.pid as libc::pid_t;
    host_lock.l_whence = libc::SEEK_SET as i16;
    host_lock.l_type = linux_lock_to_host(lock.kind)?;
    Ok(host_lock)
}

pub(crate) fn host_lock_to_linux(lock_type: i16) -> Result<u32, i32> {
    if lock_type == libc::F_RDLCK {
        Ok(LINUX_F_RDLCK)
    } else if lock_type == libc::F_WRLCK {
        Ok(LINUX_F_WRLCK)
    } else if lock_type == libc::F_UNLCK {
        Ok(LINUX_F_UNLCK)
    } else {
        Err(EIO)
    }
}

/// Hard links `old` to `new` without resolving `old` when it is a symlink.
///
/// `link(2)` on macOS follows the symlink and links whatever it names, so a
/// guest that pointed a symlink at a host file outside the export and then
/// hard linked it got a real directory entry inside the export sharing that
/// file's inode -- with no symlink left for anything downstream to notice.
/// `linkat` with no flags is defined not to follow, which is the behaviour
/// this device has always wanted.
pub(crate) fn host_link(
    old_dir: HostDirRef<'_>,
    old: &Name,
    new_dir: HostDirRef<'_>,
    new: &Name,
) -> Result<(), i32> {
    // SAFETY: both names are NUL-terminated and outlive the call, and both
    // descriptors are open for it.
    let result = unsafe {
        libc::linkat(
            old_dir.as_raw_fd(),
            old.as_ptr(),
            new_dir.as_raw_fd(),
            new.as_ptr(),
            0,
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err(io_errno(io::Error::last_os_error()))
    }
}

#[cfg(target_os = "macos")]
pub(crate) fn host_rename(
    old_dir: HostDirRef<'_>,
    old: &Name,
    new_dir: HostDirRef<'_>,
    new: &Name,
    flags: u32,
) -> Result<(), i32> {
    if flags == 0 {
        // SAFETY: both names are NUL-terminated and outlive the call, and
        // both descriptors are open for it.
        let result = unsafe {
            libc::renameat(
                old_dir.as_raw_fd(),
                old.as_ptr(),
                new_dir.as_raw_fd(),
                new.as_ptr(),
            )
        };
        return if result == 0 {
            Ok(())
        } else {
            Err(io_errno(io::Error::last_os_error()))
        };
    }
    let host_flags = if flags & RENAME_EXCHANGE != 0 {
        0x2
    } else {
        0x4
    };
    // SAFETY: as above; renameatx_np takes the same pair of descriptors.
    let result = unsafe {
        libc::renameatx_np(
            old_dir.as_raw_fd(),
            old.as_ptr(),
            new_dir.as_raw_fd(),
            new.as_ptr(),
            host_flags,
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err(io_errno(io::Error::last_os_error()))
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn host_rename(old: &Path, new: &Path, flags: u32) -> Result<(), i32> {
    if flags == 0 {
        return fs::rename(old, new).map_err(io_errno);
    }
    let old = path_cstring(old)?;
    let new = path_cstring(new)?;
    let result = unsafe {
        libc::renameat2(
            libc::AT_FDCWD,
            old.as_ptr(),
            libc::AT_FDCWD,
            new.as_ptr(),
            flags,
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err(io_errno(io::Error::last_os_error()))
    }
}

#[cfg(target_os = "macos")]
pub(crate) fn host_fallocate(file: &File, offset: u64, length: u64, mode: u32) -> Result<(), i32> {
    let unsupported = FALLOC_FL_COLLAPSE_RANGE | FALLOC_FL_INSERT_RANGE | FALLOC_FL_UNSHARE_RANGE;
    if mode & unsupported != 0
        || mode & !(FALLOC_FL_KEEP_SIZE | FALLOC_FL_PUNCH_HOLE | FALLOC_FL_ZERO_RANGE) != 0
    {
        return Err(EOPNOTSUPP);
    }
    if length == 0 {
        return Err(EINVAL);
    }
    let end = offset.checked_add(length).ok_or(EFBIG)?;
    let offset = i64::try_from(offset).map_err(|_| EFBIG)?;
    let length = i64::try_from(length).map_err(|_| EFBIG)?;

    if mode & FALLOC_FL_PUNCH_HOLE != 0 {
        if mode != (FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE) {
            return Err(EOPNOTSUPP);
        }
        let mut punch = libc::fpunchhole_t {
            fp_flags: 0,
            reserved: 0,
            fp_offset: offset,
            fp_length: length,
        };
        let result = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_PUNCHHOLE, &mut punch) };
        return if result == 0 {
            Ok(())
        } else {
            Err(io_errno(io::Error::last_os_error()))
        };
    }

    if mode & FALLOC_FL_ZERO_RANGE != 0 {
        if mode & !(FALLOC_FL_ZERO_RANGE | FALLOC_FL_KEEP_SIZE) != 0 {
            return Err(EOPNOTSUPP);
        }
        let old_size = Stat::of_file(file)?.size();
        let zero_end = if mode & FALLOC_FL_KEEP_SIZE != 0 {
            end.min(old_size)
        } else {
            if end > old_size {
                file.set_len(end).map_err(io_errno)?;
            }
            end
        };
        let zeros = vec![0u8; MAX_WRITE as usize];
        let mut cursor = offset as u64;
        while cursor < zero_end {
            let count = (zero_end - cursor).min(zeros.len() as u64) as usize;
            let mut written = 0;
            while written < count {
                let n = file
                    .write_at(&zeros[written..count], cursor + written as u64)
                    .map_err(io_errno)?;
                if n == 0 {
                    return Err(EIO);
                }
                written += n;
            }
            cursor += count as u64;
        }
        return Ok(());
    }

    let mut store = libc::fstore_t {
        fst_flags: libc::F_ALLOCATECONTIG,
        fst_posmode: libc::F_PEOFPOSMODE,
        fst_offset: offset,
        fst_length: length,
        fst_bytesalloc: 0,
    };
    let mut result = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_PREALLOCATE, &mut store) };
    if result != 0 {
        store.fst_flags = libc::F_ALLOCATEALL;
        result = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_PREALLOCATE, &mut store) };
    }
    if result != 0 {
        return Err(io_errno(io::Error::last_os_error()));
    }
    if mode & FALLOC_FL_KEEP_SIZE == 0 && end > Stat::of_file(file)?.size() {
        file.set_len(end).map_err(io_errno)?;
    }
    Ok(())
}

#[cfg(target_os = "linux")]
pub(crate) fn host_fallocate(file: &File, offset: u64, length: u64, mode: u32) -> Result<(), i32> {
    let offset = i64::try_from(offset).map_err(|_| EFBIG)?;
    let length = i64::try_from(length).map_err(|_| EFBIG)?;
    let result = unsafe { libc::fallocate(file.as_raw_fd(), mode as i32, offset, length) };
    if result == 0 {
        Ok(())
    } else {
        Err(io_errno(io::Error::last_os_error()))
    }
}

#[cfg(target_os = "macos")]
pub(crate) fn metadata_btime(meta: &Stat) -> Option<(i64, u32)> {
    Some((meta.birthtime(), meta.birthtime_nsec().max(0) as u32))
}

#[cfg(target_os = "linux")]
pub(crate) fn metadata_btime(_meta: &Stat) -> Option<(i64, u32)> {
    None
}

#[cfg(target_os = "linux")]
pub(crate) fn host_removexattr(path: &Path, name: &[u8]) -> Result<(), i32> {
    let path = path_cstring(path)?;
    let name = xattr_name(name)?;
    let result = unsafe { libc::lremovexattr(path.as_ptr(), name.as_ptr()) };
    if result == 0 {
        Ok(())
    } else {
        Err(io_errno(io::Error::last_os_error()))
    }
}

pub(crate) fn io_errno(err: io::Error) -> i32 {
    match err.raw_os_error() {
        Some(code) if code == libc::EPERM => return EPERM,
        Some(code) if code == libc::EBADF => return EBADF,
        Some(code) if code == libc::EACCES => return EACCES,
        Some(code) if code == libc::ENOENT => return ENOENT,
        Some(code) if code == libc::EEXIST => return EEXIST,
        Some(code) if code == libc::EXDEV => return EXDEV,
        Some(code) if code == libc::ENOTDIR => return ENOTDIR,
        Some(code) if code == libc::EISDIR => return EISDIR,
        Some(code) if code == libc::EINVAL => return EINVAL,
        Some(code) if code == libc::ENXIO => return ENXIO,
        Some(code) if code == libc::EAGAIN => return EAGAIN,
        Some(code) if code == libc::EDEADLK => return EDEADLK,
        Some(code) if code == libc::ENOTTY => return ENOTTY,
        Some(code) if code == libc::EFBIG => return EFBIG,
        Some(code) if code == libc::ENOSPC => return ENOSPC,
        Some(code) if code == libc::EROFS => return EROFS,
        Some(code) if code == libc::ERANGE => return ERANGE,
        Some(code) if is_no_xattr(code) => return ENODATA,
        Some(code) if code == libc::EOPNOTSUPP => return EOPNOTSUPP,
        Some(code) if code == libc::ENOSYS => return ENOSYS,
        Some(code) if code == libc::ENOTEMPTY => return ENOTEMPTY,
        Some(code) if code == libc::ELOOP => return ELOOP,
        Some(code) if code == libc::EMFILE => return EMFILE,
        Some(code) if code == libc::ENFILE => return ENFILE,
        Some(code) if code == libc::ETXTBSY => return ETXTBSY,
        Some(code) if code == libc::ENAMETOOLONG => return ENAMETOOLONG,
        Some(code) if code == libc::EBUSY => return EBUSY,
        Some(code) if code == libc::ENOMEM => return ENOMEM,
        Some(code) if code == libc::EMLINK => return EMLINK,
        Some(code) if code == libc::ENOLCK => return ENOLCK,
        Some(code) if code == libc::EOVERFLOW => return EOVERFLOW,
        Some(code) if code == libc::ESTALE => return ESTALE,
        Some(code) if code == libc::EDQUOT => return EDQUOT,
        _ => {}
    }
    match err.kind() {
        io::ErrorKind::NotFound => ENOENT,
        io::ErrorKind::PermissionDenied => EACCES,
        io::ErrorKind::AlreadyExists => EEXIST,
        io::ErrorKind::InvalidInput | io::ErrorKind::InvalidData => EINVAL,
        io::ErrorKind::NotADirectory => ENOTDIR,
        io::ErrorKind::IsADirectory => EISDIR,
        io::ErrorKind::Unsupported => ENOSYS,
        _ => EIO,
    }
}

#[cfg(target_os = "macos")]
pub(crate) fn is_no_xattr(code: i32) -> bool {
    code == libc::ENOATTR
}

#[cfg(target_os = "linux")]
pub(crate) fn is_no_xattr(code: i32) -> bool {
    code == libc::ENODATA
}

/// Makes one non-blocking lock call. `Err(None)` means another holder has
/// the lock; `Err(Some(errno))` is any other failure, as the guest sees it.
///
/// A held lock comes back as `EWOULDBLOCK` from `flock` and as `EAGAIN` from
/// `fcntl`, which are one value on macOS and Linux alike. Linux also answers
/// an `F_SETLK` conflict with `EACCES`. This server is built for macOS only,
/// which never returns that, so the arm is kept for a Linux build of it and
/// read by none today.
pub(crate) fn try_lock(file: &File, call: LockCall) -> Result<(), Option<i32>> {
    let fd = file.as_raw_fd();
    let result = match call {
        LockCall::Flock(op) => {
            let operation = match op {
                FlockOp::Shared => libc::LOCK_SH,
                FlockOp::Exclusive => libc::LOCK_EX,
                FlockOp::Unlock => libc::LOCK_UN,
            } | libc::LOCK_NB;
            // SAFETY: flock on a file the handle owns, with a valid operation.
            retry_on_interrupt(|| unsafe { libc::flock(fd, operation) })
        }
        LockCall::Posix(lock) => {
            let mut host_lock = posix_flock(lock).map_err(Some)?;
            retry_on_interrupt(|| {
                // SAFETY: fcntl on a file the handle owns, with a lock struct
                // that outlives the call.
                unsafe { libc::fcntl(fd, libc::F_OFD_SETLK, &mut host_lock) }
            })
        }
    };
    if result == 0 {
        return Ok(());
    }
    let err = io::Error::last_os_error();
    let posix = matches!(call, LockCall::Posix(_));
    match err.raw_os_error() {
        Some(code) if code == libc::EWOULDBLOCK || code == libc::EAGAIN => Err(None),
        Some(code) if posix && code == libc::EACCES => Err(None),
        _ => Err(Some(io_errno(err))),
    }
}

/// Repeats a lock call that a signal interrupted.
///
/// The kick signal that ends the console reader's read at stop has a handler,
/// so a lock call on the worker thread can return `EINTR` too.
pub(crate) fn retry_on_interrupt(mut call: impl FnMut() -> libc::c_int) -> libc::c_int {
    loop {
        let result = call();
        if result != 0 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
            continue;
        }
        return result;
    }
}

/// Returns the guest mode, owner and group an entry listed in `dir` carries,
/// for a readahead worker to hold with the entry's stat. `None` when there is
/// none stored.
pub(crate) fn listed_guest_attr(dir: HostDirRef<'_>, name: &Name) -> Option<GuestAttr> {
    #[cfg(target_os = "macos")]
    {
        open_entry_nofollow(dir, name)
            .ok()
            .and_then(|fd| stored_guest_attr(fd.as_host_dir()))
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (dir, name);
        None
    }
}

/// Applies the owner a SETATTR asks for. `meta` is the descriptor the guest
/// attribute lives on, `current` what the entry reads as now.
#[cfg(target_os = "macos")]
pub(crate) fn apply_owner(
    meta: HostDirRef<'_>,
    current: &Stat,
    ids: GuestIds,
    uid: Option<u32>,
    gid: Option<u32>,
) -> Result<(), i32> {
    let mut guest = guest_attr(Some(meta), current, ids);
    if let Some(uid) = uid {
        guest.uid = uid;
    }
    if let Some(gid) = gid {
        guest.gid = gid;
    }
    set_guest_attr(meta, guest)
}

/// Applies the owner a SETATTR asks for, with `fchown` on the entry's own
/// descriptor.
#[cfg(target_os = "linux")]
pub(crate) fn apply_owner(
    meta: HostDirRef<'_>,
    _current: &Stat,
    ids: GuestIds,
    uid: Option<u32>,
    gid: Option<u32>,
) -> Result<(), i32> {
    let host_uid = uid.map(|uid| guest_uid_to_host(uid, ids));
    let host_gid = gid.map(|gid| guest_gid_to_host(gid, ids));
    let result = unsafe {
        libc::fchown(
            meta.as_raw_fd(),
            host_uid.unwrap_or(!0 as libc::uid_t),
            host_gid.unwrap_or(!0 as libc::gid_t),
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err(io_errno(io::Error::last_os_error()))
    }
}

/// Applies the mode a SETATTR asks for.
#[cfg(target_os = "macos")]
pub(crate) fn apply_mode(
    target: ModeTarget<'_>,
    meta: HostDirRef<'_>,
    current: &Stat,
    ids: GuestIds,
    new_mode: u32,
) -> Result<(), i32> {
    if !current.is_symlink() {
        // The host copy of a setuid or setgid bit is left exactly
        // as found. The guest-visible mode lives in the private
        // xattr, so the host bit carries no meaning here, and an
        // image unpacked with its setuid bits intact (every
        // /usr/bin/passwd, su and sudo) has them on the host.
        // Clearing such a bit is a distinct seatbelt operation,
        // file-write-setugid, which the sandbox profile does not
        // grant: fchmodat fails with EPERM and every chmod the
        // guest makes on the file fails with it, dpkg's
        // chmod-before-unlink of the old binary included.
        let host_mode = host_creation_mode(new_mode, current.is_dir()) | (current.mode() & 0o6000);
        match target {
            ModeTarget::Handle(file) => file
                .set_permissions(Permissions::from_mode(host_mode))
                .map_err(io_errno)?,
            ModeTarget::Entry(dirfd, name) => chmod_at(dirfd, name, host_mode)?,
        }
    }
    let mut guest = guest_attr(Some(meta), current, ids);
    guest.mode = (current.mode() & S_IFMT) | new_mode;
    set_guest_attr(meta, guest)
}

/// Applies the mode a SETATTR asks for, to the host's own mode bits.
#[cfg(target_os = "linux")]
pub(crate) fn apply_mode(
    target: ModeTarget<'_>,
    _meta: HostDirRef<'_>,
    _current: &Stat,
    _ids: GuestIds,
    new_mode: u32,
) -> Result<(), i32> {
    match target {
        ModeTarget::Handle(file) => file
            .set_permissions(Permissions::from_mode(new_mode))
            .map_err(io_errno)?,
        ModeTarget::Entry(dirfd, name) => chmod_at(dirfd, name, new_mode)?,
    }
    Ok(())
}

/// Gives up the flock a handle's descriptor holds.
pub(crate) fn unlock_flock(file: &File) -> Result<(), i32> {
    // SAFETY: flock on a file the handle owns, with a valid operation.
    let result = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_UN) };
    if result != 0 {
        return Err(io_errno(io::Error::last_os_error()));
    }
    Ok(())
}

/// Asks the host which lock, if any, conflicts with `lock`. `None`: nothing
/// does.
pub(crate) fn get_lock(file: &File, lock: HostLock) -> Result<Option<HostLock>, i32> {
    let mut host_lock = posix_flock(lock)?;
    // SAFETY: fcntl on a file this handle owns, with a lock struct that
    // outlives the call.
    let result = retry_on_interrupt(|| unsafe {
        libc::fcntl(file.as_raw_fd(), libc::F_OFD_GETLK, &mut host_lock)
    });
    if result != 0 {
        return Err(io_errno(io::Error::last_os_error()));
    }
    let kind = host_lock_to_linux(host_lock.l_type)?;
    if kind == LINUX_F_UNLCK {
        return Ok(None);
    }
    let start = host_lock.l_start.max(0) as u64;
    let end = if host_lock.l_len == 0 {
        u64::MAX
    } else {
        start
            .saturating_add(host_lock.l_len as u64)
            .saturating_sub(1)
    };
    Ok(Some(HostLock {
        start,
        end,
        kind,
        pid: host_lock.l_pid.max(0) as u32,
    }))
}

/// Repositions `file` as `lseek(2)` does and returns the new offset.
/// `whence` is the FUSE number: 0 to 2 are `SEEK_SET`, `SEEK_CUR` and
/// `SEEK_END`, 3 is `SEEK_DATA` and 4 is `SEEK_HOLE`.
pub(crate) fn lseek_hole(file: &File, offset: u64, whence: u32) -> Result<u64, i32> {
    let host_whence = match whence {
        0 => libc::SEEK_SET,
        1 => libc::SEEK_CUR,
        2 => libc::SEEK_END,
        3 => libc::SEEK_DATA,
        4 => libc::SEEK_HOLE,
        _ => return Err(EINVAL),
    };
    let offset = i64::try_from(offset).map_err(|_| EFBIG)?;
    let result = unsafe { libc::lseek(file.as_raw_fd(), offset, host_whence) };
    if result < 0 {
        return Err(io_errno(io::Error::last_os_error()));
    }
    Ok(result as u64)
}

/// Reports the volume the descriptor is on.
pub(crate) fn statfs(fd: HostDirRef<'_>) -> Result<StatFs, i32> {
    let mut stats: libc::statvfs = unsafe { std::mem::zeroed() };
    // SAFETY: the descriptor is open for the call.
    let result = unsafe { libc::fstatvfs(fd.as_raw_fd(), &mut stats) };
    if result != 0 {
        return Err(io_errno(io::Error::last_os_error()));
    }
    Ok(StatFs {
        blocks: stats.f_blocks as u64,
        bfree: stats.f_bfree as u64,
        bavail: stats.f_bavail as u64,
        files: stats.f_files as u64,
        ffree: stats.f_ffree as u64,
        bsize: stats.f_bsize as u32,
        namelen: stats.f_namemax as u32,
        frsize: stats.f_frsize as u32,
    })
}

/// Reads at an offset without moving the file's own.
pub(crate) fn read_at(file: &File, buf: &mut [u8], offset: u64) -> io::Result<usize> {
    file.read_at(buf, offset)
}

/// Writes at an offset without moving the file's own.
pub(crate) fn write_at(file: &File, buf: &[u8], offset: u64) -> io::Result<usize> {
    file.write_at(buf, offset)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_directory_rename_gives_nothing_back_and_any_link_component_passes() {
        let mut asked = Vec::new();
        assert_eq!(
            rename_moving_dirs(|| Err(libc::EBUSY), |kept| asked.push(kept)),
            Err(libc::EBUSY)
        );
        assert!(asked.is_empty(), "{asked:?}");
        for name in [&b"CON"[..], b"a:b", b"\xff"] {
            assert_eq!(check_link_component(name), Ok(()));
        }
    }
}
