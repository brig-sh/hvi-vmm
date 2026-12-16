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

//! The calls the server makes on the host's file system, with their errors as
//! the errno values the guest reads.

use std::ffi::{CStr, CString, OsStr, OsString};
use std::fs::File;
use std::io;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::FileExt;
use std::os::unix::io::{AsFd, AsRawFd, BorrowedFd, FromRawFd, IntoRawFd, OwnedFd, RawFd};
use std::path::Path;

use super::fuse::*;
use super::wire::put_u32;
use super::MAX_WRITE;

/// `fsctl` command behind `fsync_volume_np(3)`, `_IOW('A', 1, uint32_t)` in
/// XNU's `sys/fsctl.h`, which the SDK does not ship.
///
/// The sandbox grants this one command and no other; see `sandbox::seatbelt`.
/// Libc sends it with the size field cleared, as `0x8000_4101`, and the
/// sandbox matches that form against this rule too.
pub(crate) const FSIOC_SYNC_VOLUME: u32 = 0x8004_4101;

const SYNC_VOLUME_FULLSYNC: libc::c_int = 0x01;

const SYNC_VOLUME_WAIT: libc::c_int = 0x02;

extern "C" {
    fn fsync_volume_np(fd: libc::c_int, flags: libc::c_int) -> libc::c_int;
}

// Counts the host operations that the device spends to find something:
// metadata, directory entries or a descriptor. A test pins this count for a
// known workload, which catches a change that makes the device do more host
// work per request. Time cannot do that job, because a shared runner adds more
// noise than a real regression does.
//
// Every site that reaches the host filesystem to find something must count: the
// `Stat` forms, including `Stat::of_fd` and the listing's `stat_listed`, the
// entry and directory opens, and `read_dir_at`. If a site does not count, extra
// work routed through it stays invisible to the test.
//
// Each site counts after the work that can fail without a syscall, so a
// rejected name or a bad flag does not add to the total.
//
// The count is thread-local, so a test under the parallel harness sees only the
// requests it drives. It compiles to nothing outside `cfg(test)`: this is the
// device's per-request path, and the count is a test hook.
#[cfg(test)]
thread_local! {
    pub(super) static HOST_META_OPS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// The host call that settles a lock request, always non-blocking.
#[derive(Clone, Copy)]
pub(super) enum LockCall {
    /// `flock(2)` with this operation, `LOCK_NB` included.
    Flock(libc::c_int),
    /// `fcntl(2)` `F_OFD_SETLK` with this range and type.
    Posix(libc::flock),
}

/// One directory entry captured at OPENDIR time.
#[derive(Clone)]
pub(super) struct DirEntry {
    pub(super) name: OsString,
    /// `d_ino` from the same dirent; free on both macOS and Linux, unlike a
    /// stat, so plain (non-plus) READDIR never needs one for the inode number
    /// it reports.
    pub(super) ino: u64,
    /// The readdir type byte from `d_type` at opendir time, and `0`
    /// (DT_UNKNOWN) when the host had none and a stat is genuinely required.
    pub(super) dtype: u32,
}

/// A `stat` this device can obtain from a path *or* a descriptor.
///
/// `std::fs::Metadata` is the obvious type for this and cannot be used:
/// there is no way to build one from `fstatat`, and moving the device onto
/// descriptors (#30) is exactly that call. So the fields it needs are carried
/// here instead. Same values, same meanings, same accessor names and return
/// types as `MetadataExt` -- the difference is only where it can come from.
#[derive(Clone, Copy)]
pub(super) struct Stat {
    raw: libc::stat,
}

impl Stat {
    /// Stats a path without following it if it is a symlink.
    ///
    /// The path form, which only tests use: the export root is stat'ed
    /// through its descriptor, and everything below it through its parent.
    #[cfg(test)]
    pub(super) fn lstat(path: &Path) -> Result<Self, i32> {
        let path = path_cstring(path)?;
        record_host_op();
        let mut raw: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: `path` is NUL-terminated and outlives the call; `raw` is a
        // valid, fully owned `stat` for the kernel to fill.
        let result = unsafe { libc::lstat(path.as_ptr(), &mut raw) };
        if result != 0 {
            return Err(guest_errno(io::Error::last_os_error()));
        }
        Ok(Self { raw })
    }

    /// Stats an entry relative to a directory descriptor, following nothing.
    pub(super) fn at(dirfd: BorrowedFd<'_>, name: &CStr) -> Result<Self, i32> {
        record_host_op();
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
            return Err(guest_errno(io::Error::last_os_error()));
        }
        Ok(Self { raw })
    }

    /// Stats an already-open file, for the GETATTR that carries a handle.
    pub(super) fn of_file(file: &File) -> Result<Self, i32> {
        Self::of_fd(file.as_fd())
    }

    /// Stats whatever a descriptor refers to, which for the export root is the
    /// only form available: it has no parent to be asked through.
    pub(super) fn of_fd(fd: BorrowedFd<'_>) -> Result<Self, i32> {
        record_host_op();
        let mut raw: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: the descriptor is open for the call and `raw` is a valid
        // `stat` for the kernel to fill.
        let result = unsafe { libc::fstat(fd.as_raw_fd(), &mut raw) };
        if result != 0 {
            return Err(guest_errno(io::Error::last_os_error()));
        }
        Ok(Self { raw })
    }

    pub(super) fn dev(&self) -> u64 {
        self.raw.st_dev as u64
    }
    pub(super) fn ino(&self) -> u64 {
        self.raw.st_ino
    }
    pub(super) fn mode(&self) -> u32 {
        u32::from(self.raw.st_mode)
    }
    pub(super) fn nlink(&self) -> u64 {
        u64::from(self.raw.st_nlink)
    }
    pub(super) fn uid(&self) -> u32 {
        self.raw.st_uid
    }
    pub(super) fn gid(&self) -> u32 {
        self.raw.st_gid
    }
    pub(super) fn size(&self) -> u64 {
        nonnegative(self.raw.st_size)
    }
    pub(super) fn blocks(&self) -> u64 {
        nonnegative(self.raw.st_blocks)
    }
    pub(super) fn blksize(&self) -> u64 {
        nonnegative(i64::from(self.raw.st_blksize))
    }
    /// Unused until device nodes need it; kept so the type covers a `stat`
    /// rather than only the fields today's callers happen to read.
    #[allow(dead_code)]
    fn rdev(&self) -> u64 {
        self.raw.st_rdev as u64
    }
    pub(super) fn atime(&self) -> i64 {
        self.raw.st_atime
    }
    pub(super) fn atime_nsec(&self) -> i64 {
        self.raw.st_atime_nsec
    }
    pub(super) fn mtime(&self) -> i64 {
        self.raw.st_mtime
    }
    pub(super) fn mtime_nsec(&self) -> i64 {
        self.raw.st_mtime_nsec
    }
    pub(super) fn ctime(&self) -> i64 {
        self.raw.st_ctime
    }
    pub(super) fn ctime_nsec(&self) -> i64 {
        self.raw.st_ctime_nsec
    }
    fn birthtime(&self) -> i64 {
        self.raw.st_birthtime
    }
    fn birthtime_nsec(&self) -> i64 {
        self.raw.st_birthtime_nsec
    }

    pub(super) fn file_kind(&self) -> u32 {
        self.mode() & S_IFMT
    }
    pub(super) fn is_dir(&self) -> bool {
        self.file_kind() == S_IFDIR
    }
    pub(super) fn is_file(&self) -> bool {
        self.file_kind() == S_IFREG
    }
    pub(super) fn is_symlink(&self) -> bool {
        self.file_kind() == S_IFLNK
    }

    /// Checks that this describes a regular file.
    ///
    /// # Errors
    ///
    /// Returns EISDIR for a directory and EPERM for any other kind.
    pub(super) fn check_regular_file(&self) -> Result<(), i32> {
        if self.is_dir() {
            Err(EISDIR)
        } else if self.is_file() {
            Ok(())
        } else {
            Err(EPERM)
        }
    }

    /// Returns the time the file was made, in seconds and nanoseconds, or
    /// `None` on a host that does not keep it.
    pub(super) fn btime(&self) -> Option<(i64, u32)> {
        Some((self.birthtime(), self.birthtime_nsec().max(0) as u32))
    }
}

/// Copies up to `len` bytes from `source` at `source_offset` to `target` at
/// `target_offset`.
///
/// Returns the reply of a COPY_FILE_RANGE with the count of bytes copied, or
/// the errno of the read or write that failed.
pub(super) fn copy_range(
    source: &File,
    target: &File,
    source_offset: u64,
    target_offset: u64,
    len: u64,
) -> Result<Vec<u8>, i32> {
    let mut copied = 0u64;
    let mut buffer = vec![0u8; MAX_WRITE as usize];
    while copied < len {
        let want = (len - copied).min(buffer.len() as u64) as usize;
        let read = source
            .read_at(&mut buffer[..want], source_offset.saturating_add(copied))
            .map_err(guest_errno)?;
        if read == 0 {
            break;
        }
        let mut written = 0usize;
        while written < read {
            let n = target
                .write_at(
                    &buffer[written..read],
                    target_offset
                        .saturating_add(copied)
                        .saturating_add(written as u64),
                )
                .map_err(guest_errno)?;
            if n == 0 {
                return Err(EIO);
            }
            written += n;
        }
        copied += read as u64;
        if read < want {
            break;
        }
    }
    let mut out = Vec::with_capacity(8);
    put_u32(&mut out, copied as u32);
    put_u32(&mut out, 0);
    Ok(out)
}

/// Now, as a `(seconds, nanoseconds)` pair since the epoch.
///
/// A clock that is somehow before the epoch reports zero rather than
/// panicking: a socket with a strange timestamp is not worth failing a
/// `bind` over.
pub(super) fn now_parts() -> (u64, u32) {
    match std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
        Ok(d) => (d.as_secs(), d.subsec_nanos()),
        Err(_) => (0, 0),
    }
}

/// Returns the time since an arbitrary point, counting the time the host
/// spent asleep.
///
/// A prepared stat is aged on this clock. `Instant` on macOS stops while the
/// host sleeps, so a listing prepared before a lid close would come back
/// from it no older than it went in.
pub(super) fn continuous_time() -> std::time::Duration {
    const CLOCK: libc::clockid_t = libc::CLOCK_MONOTONIC;
    let mut now = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `now` is a valid `timespec` for the call to fill, and `CLOCK`
    // is a clock this platform has, so the call cannot fail.
    unsafe { libc::clock_gettime(CLOCK, &mut now) };
    std::time::Duration::new(now.tv_sec as u64, now.tv_nsec as u32)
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
pub(crate) fn sync_volume(fd: BorrowedFd<'_>) -> io::Result<()> {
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
pub(super) fn sync_file(file: &File, flags: u32) -> Result<(), i32> {
    if flags & FUSE_FSYNC_FDATASYNC != 0 {
        file.sync_data().map_err(guest_errno)
    } else {
        file.sync_all().map_err(guest_errno)
    }
}

/// Splits `relative`, a path below the export root, into its parent and its
/// final component.
///
/// # Errors
///
/// Returns EINVAL for the export root, which has no final component, and for a
/// name with a NUL byte.
pub(super) fn split_entry(relative: &Path) -> Result<(&Path, CString), i32> {
    let name = relative.file_name().ok_or(EINVAL)?;
    let name = CString::new(name.as_bytes()).map_err(|_| EINVAL)?;
    Ok((relative.parent().unwrap_or(Path::new("")), name))
}

/// Creates a directory relative to a directory descriptor.
pub(super) fn mkdirat(dirfd: BorrowedFd<'_>, name: &CStr, mode: u32) -> Result<(), i32> {
    // SAFETY: `dirfd` is open for the call and `name` is NUL-terminated.
    let result = unsafe { libc::mkdirat(dirfd.as_raw_fd(), name.as_ptr(), mode as libc::mode_t) };
    if result != 0 {
        return Err(guest_errno(io::Error::last_os_error()));
    }
    Ok(())
}

/// Creates a symlink relative to a directory descriptor.
///
/// The target is stored exactly as the guest gave it. It names something in
/// the guest's namespace, not ours, so it is not ours to interpret -- which is
/// the same reason the walk refuses to follow one.
pub(super) fn symlinkat(target: &[u8], dirfd: BorrowedFd<'_>, name: &CStr) -> Result<(), i32> {
    let target = CString::new(target).map_err(|_| EINVAL)?;
    // SAFETY: both strings are NUL-terminated and outlive the call, and
    // `dirfd` is open for it.
    let result = unsafe { libc::symlinkat(target.as_ptr(), dirfd.as_raw_fd(), name.as_ptr()) };
    if result != 0 {
        return Err(guest_errno(io::Error::last_os_error()));
    }
    Ok(())
}

/// Removes an entry relative to a directory descriptor.
pub(super) fn unlinkat(dirfd: BorrowedFd<'_>, name: &CStr, directory: bool) -> Result<(), i32> {
    let flags = if directory { libc::AT_REMOVEDIR } else { 0 };
    // SAFETY: `dirfd` is open for the call and `name` is NUL-terminated.
    let result = unsafe { libc::unlinkat(dirfd.as_raw_fd(), name.as_ptr(), flags) };
    if result != 0 {
        return Err(guest_errno(io::Error::last_os_error()));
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
/// opened, and this call runs with the share's server locked, often on a vCPU.
/// Without it, a guest could stall its share and that vCPU by asking for the
/// attributes of a pipe it never opens.
pub(super) fn open_entry_nofollow(dirfd: BorrowedFd<'_>, name: &CStr) -> Result<OwnedFd, i32> {
    record_host_op();
    let base = libc::O_RDONLY | libc::O_NONBLOCK | libc::O_CLOEXEC;
    // SAFETY: `dirfd` is open for the call and `name` is NUL-terminated.
    let fd = unsafe { libc::openat(dirfd.as_raw_fd(), name.as_ptr(), base | libc::O_NOFOLLOW) };
    if fd >= 0 {
        // SAFETY: a fresh descriptor this call owns.
        return Ok(unsafe { OwnedFd::from_raw_fd(fd) });
    }
    let err = io::Error::last_os_error();
    if err.raw_os_error() != Some(libc::ELOOP) {
        return Err(guest_errno(err));
    }
    // ELOOP from O_NOFOLLOW means the entry is a symlink, which is the case
    // O_SYMLINK exists for.
    record_host_op();
    // SAFETY: as above.
    let fd = unsafe { libc::openat(dirfd.as_raw_fd(), name.as_ptr(), base | libc::O_SYMLINK) };
    if fd < 0 {
        return Err(guest_errno(io::Error::last_os_error()));
    }
    // SAFETY: a fresh descriptor this call owns.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Duplicates a descriptor this device owns, close-on-exec.
///
/// `read_dir_at` takes its descriptor over, so a caller that still needs its
/// own hands that one a dup.
pub(super) fn dup_cloexec(fd: BorrowedFd<'_>) -> Result<OwnedFd, i32> {
    // SAFETY: `fd` is borrowed for the call and open for its whole duration.
    let duplicated = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) };
    if duplicated < 0 {
        return Err(guest_errno(io::Error::last_os_error()));
    }
    // SAFETY: a fresh descriptor this call owns.
    Ok(unsafe { OwnedFd::from_raw_fd(duplicated) })
}

/// Reads an extended attribute from an open descriptor.
pub(super) fn fgetxattr(fd: BorrowedFd<'_>, name: &[u8]) -> Result<Vec<u8>, i32> {
    let name = xattr_name(name)?;
    // SAFETY: `fd` is open for the call and `name` is NUL-terminated. A null
    // buffer with zero length is how the size is asked for.
    let needed =
        unsafe { libc::fgetxattr(fd.as_raw_fd(), name.as_ptr(), std::ptr::null_mut(), 0, 0, 0) };
    if needed < 0 {
        return Err(guest_errno(io::Error::last_os_error()));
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
        return Err(guest_errno(io::Error::last_os_error()));
    }
    value.truncate(got as usize);
    Ok(value)
}

/// Writes an extended attribute to an open descriptor.
///
/// A read-only descriptor is enough, which was also measured: the guest's
/// request may name a file this device has no reason to open for writing.
pub(super) fn fsetxattr(
    fd: BorrowedFd<'_>,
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
        return Err(guest_errno(io::Error::last_os_error()));
    }
    Ok(())
}

/// Lists the extended attributes on an open descriptor.
pub(super) fn flistxattr(fd: BorrowedFd<'_>) -> Result<Vec<u8>, i32> {
    // SAFETY: `fd` is open for the call; a null buffer asks for the size.
    let needed = unsafe { libc::flistxattr(fd.as_raw_fd(), std::ptr::null_mut(), 0, 0) };
    if needed < 0 {
        return Err(guest_errno(io::Error::last_os_error()));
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
        return Err(guest_errno(io::Error::last_os_error()));
    }
    names.truncate(got as usize);
    Ok(names)
}

/// Removes an extended attribute from an open descriptor.
pub(super) fn fremovexattr(fd: BorrowedFd<'_>, name: &[u8]) -> Result<(), i32> {
    let name = xattr_name(name)?;
    // SAFETY: `fd` is open for the call and `name` is NUL-terminated.
    let result = unsafe { libc::fremovexattr(fd.as_raw_fd(), name.as_ptr(), 0) };
    if result != 0 {
        return Err(guest_errno(io::Error::last_os_error()));
    }
    Ok(())
}

/// Changes a mode relative to a directory descriptor, without following a
/// symlink in the final component.
pub(super) fn fchmodat(dirfd: BorrowedFd<'_>, name: &CStr, mode: u32) -> Result<(), i32> {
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
        return Err(guest_errno(io::Error::last_os_error()));
    }
    Ok(())
}

/// Creates a FIFO relative to a directory descriptor.
///
/// `mkfifoat` is what this wants and macOS does not have it, so it is
/// `mknodat` with `S_IFIFO`, which is the same call underneath. The guest
/// never reaches a device node here: `mknod` refuses everything but a regular
/// file, a FIFO and a socket before it gets this far.
pub(super) fn mkfifoat(dirfd: BorrowedFd<'_>, name: &CStr, mode: u32) -> Result<(), i32> {
    let kind = libc::S_IFIFO | (mode & 0o7777) as libc::mode_t;
    // SAFETY: `dirfd` is open for the call and `name` is NUL-terminated. The
    // device number is unused for a FIFO and passed as zero.
    let result = unsafe { libc::mknodat(dirfd.as_raw_fd(), name.as_ptr(), kind, 0) };
    if result != 0 {
        return Err(guest_errno(io::Error::last_os_error()));
    }
    Ok(())
}

#[cfg(test)]
#[inline]
fn record_host_op() {
    HOST_META_OPS.with(|count| count.set(count.get() + 1));
}

#[cfg(not(test))]
#[inline(always)]
fn record_host_op() {}

/// Reads a symlink relative to a directory descriptor.
///
/// The buffer grows rather than trusting one `PATH_MAX`: `readlinkat` truncates
/// silently when the target does not fit, and a truncated symlink target handed
/// to a guest is a wrong answer rather than an error.
pub(super) fn readlinkat(dirfd: BorrowedFd<'_>, name: &CStr) -> Result<Vec<u8>, i32> {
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
            return Err(guest_errno(io::Error::last_os_error()));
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
pub(super) fn exists_at(dirfd: BorrowedFd<'_>, name: &CStr) -> Result<(), i32> {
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
        return Err(guest_errno(io::Error::last_os_error()));
    }
    Ok(())
}

/// Returns the metadata of one entry in a directory listing.
///
/// `.` is the directory the handle lists, `..` the parent it was opened
/// through, and everything else a name inside it.
pub(super) fn stat_listed(
    listing: Option<&OwnedFd>,
    idx: usize,
    name: &OsStr,
    parent: Option<&Stat>,
) -> Result<Stat, i32> {
    match idx {
        0 => Stat::of_fd(listing.ok_or(EINVAL)?.as_fd()),
        // Only reached by a page that starts at or before `..`, which is the
        // same condition the caller stats the parent under.
        1 => parent.copied().ok_or(EINVAL),
        _ => {
            let name = CString::new(name.as_bytes()).map_err(|_| EINVAL)?;
            Stat::at(listing.ok_or(EINVAL)?.as_fd(), &name)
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
pub(super) fn read_dir_at(fd: OwnedFd) -> Result<Vec<DirEntry>, i32> {
    record_host_op();
    // SAFETY: `fd` is an open directory descriptor this call owns.
    let stream = unsafe { libc::fdopendir(fd.as_raw_fd()) };
    if stream.is_null() {
        return Err(guest_errno(io::Error::last_os_error()));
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
                return Err(guest_errno(failed));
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
        entries.push(DirEntry {
            name: OsString::from_vec(name),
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
#[allow(dead_code)]
pub(super) fn open_dir_nofollow_at(parent: Option<RawFd>, name: &[u8]) -> Result<OwnedFd, i32> {
    let name = CString::new(name).map_err(|_| EINVAL)?;
    record_host_op();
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
        return Err(guest_errno(io::Error::last_os_error()));
    }
    // SAFETY: a fresh descriptor this call owns and has not shared.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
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
pub(super) fn open_flags(flags: u32, create: bool) -> io::Result<i32> {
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
    // Opening a FIFO waits for the other end, and this call can run on a vCPU
    // with the share's server locked, so a wait here stalls that vCPU and the
    // share. Only a regular file is ever handed back to the guest, and on a
    // regular file this flag changes nothing.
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
pub(super) fn open_failure_errno_at(dirfd: BorrowedFd<'_>, name: &CStr, err: i32) -> i32 {
    Stat::at(dirfd, name)
        .ok()
        .and_then(|meta| meta.check_regular_file().err())
        .unwrap_or(err)
}

/// Opens a file relative to a directory descriptor.
///
/// `name` is the single component the guest asked for, so nothing here can
/// resolve anywhere but inside the directory the descriptor already names.
pub(super) fn open_file_at(
    dirfd: BorrowedFd<'_>,
    name: &CStr,
    flags: u32,
    create: bool,
    mode: u32,
) -> Result<File, i32> {
    let host_flags = open_flags(flags, create).map_err(guest_errno)?;
    record_host_op();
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
        return Err(guest_errno(io::Error::last_os_error()));
    }
    // SAFETY: a fresh descriptor this call owns and has not shared.
    Ok(unsafe { File::from_raw_fd(fd) })
}

pub(super) fn creation_mode(mode: u32, directory: bool) -> u32 {
    (mode & 0o777) | if directory { 0o700 } else { 0o600 }
}

#[cfg(test)]
fn path_cstring(path: &Path) -> Result<CString, i32> {
    CString::new(path.as_os_str().as_bytes()).map_err(|_| EINVAL)
}

pub(super) fn futimens(file: &File, times: &[libc::timespec; 2]) -> Result<(), i32> {
    let result = unsafe { libc::futimens(file.as_raw_fd(), times.as_ptr()) };
    if result == 0 {
        Ok(())
    } else {
        Err(guest_errno(io::Error::last_os_error()))
    }
}

pub(super) fn lutimens_at(
    dirfd: BorrowedFd<'_>,
    name: &CStr,
    times: &[libc::timespec; 2],
) -> Result<(), i32> {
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
        Err(guest_errno(io::Error::last_os_error()))
    }
}

pub(super) fn xattr_name(name: &[u8]) -> Result<CString, i32> {
    if name.is_empty() || name.contains(&b'/') {
        return Err(EINVAL);
    }
    CString::new(name).map_err(|_| EINVAL)
}

pub(super) fn linux_lock_to_host(lock_type: u32) -> Result<i16, i32> {
    match lock_type {
        LINUX_F_RDLCK => Ok(libc::F_RDLCK),
        LINUX_F_WRLCK => Ok(libc::F_WRLCK),
        LINUX_F_UNLCK => Ok(libc::F_UNLCK),
        _ => Err(EINVAL),
    }
}

pub(super) fn host_lock_to_linux(lock_type: i16) -> Result<u32, i32> {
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
pub(super) fn link(
    old_dir: BorrowedFd<'_>,
    old: &CStr,
    new_dir: BorrowedFd<'_>,
    new: &CStr,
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
        Err(guest_errno(io::Error::last_os_error()))
    }
}

pub(super) fn rename(
    old_dir: BorrowedFd<'_>,
    old: &CStr,
    new_dir: BorrowedFd<'_>,
    new: &CStr,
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
            Err(guest_errno(io::Error::last_os_error()))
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
        Err(guest_errno(io::Error::last_os_error()))
    }
}

/// Returns the offset, the length and the end of the range of a FALLOCATE with
/// `mode`, or the errno of a request the host cannot serve.
pub(super) fn fallocate_range(offset: u64, length: u64, mode: u32) -> Result<(i64, i64, u64), i32> {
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
    Ok((offset, length, end))
}

/// Returns where the zeroing of a range that ends at `end` stops, and the
/// `(dev, ino)` of `file`, after growing `file` to `end` when `mode` does not
/// keep its size.
pub(super) fn prepare_zero_range(
    file: &File,
    end: u64,
    mode: u32,
) -> Result<(u64, (u64, u64)), i32> {
    if mode & !(FALLOC_FL_ZERO_RANGE | FALLOC_FL_KEEP_SIZE) != 0 {
        return Err(EOPNOTSUPP);
    }
    let meta = Stat::of_file(file)?;
    let key = (meta.dev(), meta.ino());
    if mode & FALLOC_FL_KEEP_SIZE != 0 {
        return Ok((end.min(meta.size()), key));
    }
    if end > meta.size() {
        file.set_len(end).map_err(guest_errno)?;
    }
    Ok((end, key))
}

/// Writes zeros to `file` from `start` to `end`.
pub(super) fn zero_range(file: &File, start: u64, end: u64) -> Result<(), i32> {
    let zeros = vec![0u8; MAX_WRITE as usize];
    let mut cursor = start;
    while cursor < end {
        let count = (end - cursor).min(zeros.len() as u64) as usize;
        let mut written = 0;
        while written < count {
            let n = file
                .write_at(&zeros[written..count], cursor + written as u64)
                .map_err(guest_errno)?;
            if n == 0 {
                return Err(EIO);
            }
            written += n;
        }
        cursor += count as u64;
    }
    Ok(())
}

/// Serves a FALLOCATE that zeroes no range on `file`.
///
/// A hole is punched only with the size kept. Any other mode allocates the
/// range, and grows the file to its end unless the mode keeps the size.
pub(super) fn fallocate(file: &File, offset: u64, length: u64, mode: u32) -> Result<(), i32> {
    let (offset, length, end) = fallocate_range(offset, length, mode)?;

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
            Err(guest_errno(io::Error::last_os_error()))
        };
    }

    // `Server::begin_fallocate` and `zero_range` serve a range to zero, so no
    // caller passes this mode here.
    if mode & FALLOC_FL_ZERO_RANGE != 0 {
        return Err(EOPNOTSUPP);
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
        return Err(guest_errno(io::Error::last_os_error()));
    }
    if mode & FALLOC_FL_KEEP_SIZE == 0 && end > Stat::of_file(file)?.size() {
        file.set_len(end).map_err(guest_errno)?;
    }
    Ok(())
}

pub(super) fn nonnegative(value: i64) -> u64 {
    value.max(0) as u64
}

pub(super) fn guest_errno(err: io::Error) -> i32 {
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
        Some(code) if is_missing_xattr(code) => return ENODATA,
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

fn is_missing_xattr(code: i32) -> bool {
    code == libc::ENOATTR
}

/// Gives up every POSIX lock made through `file`.
pub(super) fn unlock_posix(file: &File) {
    // SAFETY: all zeros is a valid `flock`, and names the whole file.
    let mut whole: libc::flock = unsafe { std::mem::zeroed() };
    whole.l_type = libc::F_UNLCK as libc::c_short;
    // A failure leaves the lock to the close of the descriptor.
    let _ = try_lock(file, LockCall::Posix(whole));
}

/// Makes one non-blocking lock call. `Err(None)` means another holder has
/// the lock; `Err(Some(errno))` is any other failure, as the guest sees it.
///
/// A held lock comes back as `EWOULDBLOCK` from `flock` and as `EAGAIN` from
/// `fcntl`, which are one value on macOS.
pub(super) fn try_lock(file: &File, call: LockCall) -> Result<(), Option<i32>> {
    let fd = file.as_raw_fd();
    let result = match call {
        // SAFETY: flock on a file the handle owns, with a valid operation.
        LockCall::Flock(operation) => retry_on_interrupt(|| unsafe { libc::flock(fd, operation) }),
        LockCall::Posix(mut host_lock) => retry_on_interrupt(|| {
            // SAFETY: fcntl on a file the handle owns, with a lock struct that
            // outlives the call.
            unsafe { libc::fcntl(fd, libc::F_OFD_SETLK, &mut host_lock) }
        }),
    };
    if result == 0 {
        return Ok(());
    }
    let err = io::Error::last_os_error();
    match err.raw_os_error() {
        Some(code) if code == libc::EWOULDBLOCK || code == libc::EAGAIN => Err(None),
        _ => Err(Some(guest_errno(err))),
    }
}

/// Repeats a lock call that a signal interrupted.
///
/// The kick signal that ends the console reader's read at stop has a handler,
/// so a lock call on the worker thread can return `EINTR` too.
pub(super) fn retry_on_interrupt(mut call: impl FnMut() -> libc::c_int) -> libc::c_int {
    loop {
        let result = call();
        if result != 0 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
            continue;
        }
        return result;
    }
}

#[cfg(test)]
#[allow(clippy::disallowed_methods)]
mod tests {
    use std::fs::{self, Permissions};
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt};

    use super::super::dir_cache::DirCache;
    use super::super::testing::*;
    use super::*;

    /// Descriptor exhaustion must reach the guest as EMFILE, not EIO.
    ///
    /// This is the bug that cost a session of guessing. hvi pins one host fd
    /// per open guest handle; with the macOS default soft limit of 256, a
    /// build inside the guest exhausts them and every affected open failed
    /// with "Input/output error" on a random unrelated file. Confirmed by
    /// booting the same image at `ulimit -n 256` (guest fails all over, hvi
    /// peaks at 258 fds) and at 8192 (identical workload clean, peak 2134).
    ///
    /// The catch-all in guest_errno is what turned a precise, actionable errno
    /// into the least informative one available.
    #[test]
    fn errnos_that_used_to_collapse_to_eio_are_named() {
        for (code, want, what) in [
            (libc::EMFILE, EMFILE, "per-process fd limit"),
            (libc::ENFILE, ENFILE, "system-wide fd limit"),
            (libc::ETXTBSY, ETXTBSY, "text file busy"),
            (libc::ENAMETOOLONG, ENAMETOOLONG, "name too long"),
            (libc::EBUSY, EBUSY, "busy"),
            (libc::ENOMEM, ENOMEM, "out of memory"),
            (libc::EMLINK, EMLINK, "too many links"),
            (libc::ENOLCK, ENOLCK, "no locks available"),
            (libc::EOVERFLOW, EOVERFLOW, "overflow"),
            (libc::ESTALE, ESTALE, "stale handle"),
            (libc::EDQUOT, EDQUOT, "quota exceeded"),
        ] {
            let got = guest_errno(io::Error::from_raw_os_error(code));
            assert_eq!(
                got, want,
                "{what} (host errno {code}) reported to the guest as {got}, want {want}"
            );
            assert_ne!(
                got, EIO,
                "{what} is still collapsing to EIO, which tells the guest nothing"
            );
        }
    }

    /// The errnos that were already mapped stay mapped.
    #[test]
    fn the_existing_errno_mapping_is_unchanged() {
        for (code, want) in [
            (libc::ENOENT, ENOENT),
            (libc::EACCES, EACCES),
            (libc::EEXIST, EEXIST),
            (libc::ENOTDIR, ENOTDIR),
            (libc::EISDIR, EISDIR),
            (libc::ENOSPC, ENOSPC),
            (libc::ELOOP, ELOOP),
        ] {
            assert_eq!(guest_errno(io::Error::from_raw_os_error(code)), want);
        }
    }

    /// An errno with no mapping still becomes EIO -- that fallback is correct,
    /// it was only ever the coverage that was wrong.
    #[test]
    fn an_unknown_errno_still_becomes_eio() {
        assert_eq!(guest_errno(io::Error::from_raw_os_error(libc::EPROTO)), EIO);
    }

    /// `Stat` replaced `std::fs::Metadata` across thirteen signatures, which
    /// is a transcription job: a field read from the wrong place, or cast
    /// wrongly, compiles and passes every behavioural test while reporting
    /// nonsense to the guest. So each accessor is checked against the answer
    /// std gives for the same file, which is the thing it replaced.
    #[test]
    fn stat_agrees_with_the_metadata_it_replaced() {
        let dir = outside_path("stat-equiv");
        fs::create_dir_all(&dir).unwrap();
        let file = dir.join("f");
        fs::write(&file, b"0123456789").unwrap();
        fs::set_permissions(&file, Permissions::from_mode(0o642)).unwrap();

        let std_meta = fs::symlink_metadata(&file).unwrap();
        let ours = Stat::lstat(&file).unwrap();

        assert_eq!(ours.dev(), std_meta.dev(), "dev");
        assert_eq!(ours.ino(), std_meta.ino(), "ino");
        assert_eq!(ours.mode(), std_meta.mode(), "mode");
        assert_eq!(ours.nlink(), std_meta.nlink(), "nlink");
        assert_eq!(ours.uid(), std_meta.uid(), "uid");
        assert_eq!(ours.gid(), std_meta.gid(), "gid");
        assert_eq!(ours.size(), std_meta.size(), "size");
        assert_eq!(ours.blocks(), std_meta.blocks(), "blocks");
        assert_eq!(ours.blksize(), std_meta.blksize(), "blksize");
        assert_eq!(ours.atime(), std_meta.atime(), "atime");
        assert_eq!(ours.atime_nsec(), std_meta.atime_nsec(), "atime_nsec");
        assert_eq!(ours.mtime(), std_meta.mtime(), "mtime");
        assert_eq!(ours.mtime_nsec(), std_meta.mtime_nsec(), "mtime_nsec");
        assert_eq!(ours.ctime(), std_meta.ctime(), "ctime");
        assert_eq!(ours.ctime_nsec(), std_meta.ctime_nsec(), "ctime_nsec");
        assert_eq!(ours.is_file(), std_meta.is_file(), "is_file");
        assert_eq!(ours.is_dir(), std_meta.is_dir(), "is_dir");
        assert_eq!(
            ours.is_symlink(),
            std_meta.file_type().is_symlink(),
            "is_symlink"
        );
        assert_eq!(ours.size(), 10, "the file really is ten bytes");
        assert_eq!(ours.mode() & 0o7777, 0o642, "the mode really is 0642");

        // A directory and a symlink, so the kind bits are exercised rather
        // than just the regular-file case.
        let dir_stat = Stat::lstat(&dir).unwrap();
        assert!(dir_stat.is_dir() && !dir_stat.is_file() && !dir_stat.is_symlink());

        std::os::unix::fs::symlink("f", dir.join("l")).unwrap();
        let link_stat = Stat::lstat(&dir.join("l")).unwrap();
        assert!(link_stat.is_symlink(), "lstat must not follow the link");
        assert!(!link_stat.is_file());

        // And the descriptor forms must agree with the path form.
        let opened = File::open(&file).unwrap();
        let by_fd = Stat::of_file(&opened).unwrap();
        assert_eq!((by_fd.dev(), by_fd.ino()), (ours.dev(), ours.ino()));

        let cache_root = fs::canonicalize(&dir).unwrap();
        let mut cache = DirCache::new(&cache_root, 4, true).unwrap();
        let dirfd = cache.dir_fd(Path::new(""), || true).unwrap();
        let by_at = Stat::at(dirfd, &CString::new("f").unwrap()).unwrap();
        assert_eq!((by_at.dev(), by_at.ino()), (ours.dev(), ours.ino()));
        assert_eq!(by_at.mode(), ours.mode());

        let _ = fs::remove_dir_all(dir);
    }

    /// O_NOFOLLOW was explicit before this change and stays explicit after it.
    #[test]
    fn the_final_component_is_never_a_followed_symlink() {
        let (dir, dev) = fixture_with_access(true);
        fs::write(dir.join("target"), b"host-side").unwrap();
        std::os::unix::fs::symlink("target", dir.join("link")).unwrap();
        let name = CString::new("link").unwrap();
        let err = open_file_at(dev.dirs.root_fd(), &name, 0, false, 0).unwrap_err();
        assert_eq!(err, ELOOP);
        let _ = fs::remove_dir_all(dir);
    }
}
