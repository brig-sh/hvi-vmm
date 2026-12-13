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

//! The host file layer of the in-process virtio-fs server.
//!
//! The request layer in `server` owns the FUSE semantics: which request maps
//! to which host operation, the inode and handle tables, the read-only gate,
//! the walk that clamps `..` at the export root. This module owns every call
//! into the host's file system, one arm per host OS, and each call returns a
//! Linux errno, the number the guest receives, whatever the host reported.
//!
//! The macOS arm (`macos`) is the macOS server's host code.
//! The NTFS arm (`ntfs`) serves the same calls on Windows, on `NtCreateFile`
//! relative to a directory handle.
//!
//! # The seam
//!
//! The OS-neutral types are defined here once: [`GuestAttr`], [`GuestIds`],
//! [`DirEntryInfo`], [`FlockOp`], [`LockCall`], [`HostLock`], [`TimeUpdate`]
//! and [`StatFs`], with `ModeTarget` and the `AsHostDir` trait over the
//! arm's handle types. Each arm defines `HostDir` (an owned directory
//! descriptor or handle), `HostDirRef<'_>` (borrowed) and `Name` (one
//! component, in the form the host's calls take), and provides the functions
//! below with identical signatures, returning `Result<_, i32>` with a Linux
//! errno unless noted:
//!
//! - `Stat`, with `at(HostDirRef, &Name)`, `at_below(HostDirRef, &Stat, &Name)`
//!   (the same stat, given the directory's own, for a name a listing of that
//!   directory reported, so stored exactly so on the host), `of_file(&File)`,
//!   `of_fd(HostDirRef)` and the accessors `dev`, `ino`, `mode`, `nlink`,
//!   `uid`, `gid`, `size`, `blocks`, `blksize`, `rdev`, `atime`, `atime_nsec`,
//!   `mtime`, `mtime_nsec`, `ctime`, `ctime_nsec`, `is_dir`, `is_file`,
//!   `is_symlink` and `check_regular_file`
//! - `metadata_btime(&Stat) -> Option<(i64, u32)>`
//! - `name_from_bytes(&[u8]) -> Result<Name, i32>`, `name_to_os(&[u8]) ->
//!   Result<OsString, i32>`, `bytes_to_os(Vec<u8>) -> Result<OsString, i32>`,
//!   `os_to_name(&OsStr) -> Result<Name, i32>` and `os_to_bytes(&OsStr) ->
//!   Result<Vec<u8>, i32>`: on macOS only an interior NUL fails; on Windows
//!   every guest name passes `rules::check_guest_name` here, before the request
//!   layer joins it to anything
//! - `open_root(&Path) -> io::Result<HostDir>`
//! - `open_dir_nofollow_at(Option<HostDirRef>, &Name) -> Result<HostDir, i32>`
//! - `open_entry_nofollow(HostDirRef, &Name) -> Result<HostDir, i32>`
//! - `open_listing_nofollow(HostDirRef, &Name) -> Result<HostDir, i32>`
//! - `dup_cloexec(HostDirRef) -> Result<HostDir, i32>`
//! - `read_dir_at(HostDir) -> Result<Vec<DirEntryInfo>, i32>`
//! - `stat_listed(Option<&HostDir>, index: usize, &[u8], parent: Option<&Stat>)
//!   -> Result<Stat, i32>`, `exists_at(HostDirRef, &Name) -> Result<(), i32>`,
//!   `read_link_at(HostDirRef, &Name) -> Result<Vec<u8>, i32>`
//! - `mkdir_at(HostDirRef, &Name, mode: u32)`, `symlink_at(target: &[u8],
//!   HostDirRef, &Name)`, `unlink_at(HostDirRef, &Name, directory: bool)`,
//!   `chmod_at(HostDirRef, &Name, mode: u32)`, `mkfifo_at(HostDirRef, &Name,
//!   mode: u32)`
//! - `host_link(HostDirRef, &Name, HostDirRef, &Name)` and
//!   `host_rename(HostDirRef, &Name, HostDirRef, &Name, flags: u32)`
//! - `open_host_file_at(HostDirRef, &Name, flags: u32, create: bool, mode: u32)
//!   -> Result<File, i32>`
//! - `open_failure_errno_at(HostDirRef, &Name, err: i32) -> i32`
//! - `host_creation_mode(mode: u32, directory: bool) -> u32`
//! - `initialize_guest_metadata`, `clear_suid_sgid`,
//!   `set_guest_attr(HostDirRef, GuestAttr)`, `stored_guest_attr(HostDirRef) ->
//!   Option<GuestAttr>`, `guest_attr(Option<HostDirRef>, &Stat, GuestIds) ->
//!   GuestAttr`, `listed_guest_attr(HostDirRef, &Name) -> Option<GuestAttr>`
//! - `apply_owner(HostDirRef, &Stat, GuestIds, uid: Option<u32>, gid:
//!   Option<u32>)` and `apply_mode(ModeTarget, HostDirRef, &Stat, GuestIds,
//!   mode: u32)`
//! - `host_uid_to_guest(u32, GuestIds) -> u32`, `host_gid_to_guest(u32,
//!   GuestIds) -> u32`
//! - `fd_getxattr`, `fd_setxattr`, `fd_listxattr`, `fd_removexattr` and
//!   `is_no_xattr(i32) -> bool`
//! - `host_futimens(&File, [TimeUpdate; 2])`, `host_lutimens_at(HostDirRef,
//!   &Name, [TimeUpdate; 2])`
//! - `host_fallocate(&File, offset: u64, length: u64, mode: u32)`
//! - `sync_file(&File, flags: u32)`, with the FUSE fsync flags, and
//!   `sync_volume(HostDirRef) -> io::Result<()>`
//! - `statfs(HostDirRef) -> Result<StatFs, i32>`
//! - `lseek_hole(&File, offset: u64, whence: u32) -> Result<u64, i32>`
//! - `try_lock(&File, LockCall) -> Result<(), Option<i32>>` (`None`: it would
//!   block), `unlock_flock(&File)`, `get_lock(&File, HostLock) ->
//!   Result<Option<HostLock>, i32>`
//! - `clock_with_sleep() -> Duration`
//! - `check_link_component(&[u8]) -> Result<(), i32>`, which judges each
//!   component [`split_link_target`] keeps
//! - `rename_moving_dirs(rename: impl Fn() -> Result<(), i32>, give_back: impl
//!   FnMut(Kept)) -> Result<(), i32>`, the rename of a directory or onto one,
//!   which asks the request layer through `give_back` for the handles it keeps
//!   when the host needs them out of the way ([`Kept`])
//! - `read_at(&File, &mut [u8], u64) -> io::Result<usize>`, `write_at(&File,
//!   &[u8], u64) -> io::Result<usize>`
//! - `io_errno(io::Error) -> i32`
//!
//! and the constants `HOST_LOCKS` (whether the host can hold the guest's
//! locks), `STORES_GUEST_ATTR` (whether it keeps a guest mode and owner per
//! entry) and `WRITABLE_CACHE_SECS` (how long a writable share's attribute
//! and entry replies stay valid in the guest).
//!
//! The NTFS arm keeps a guest mode and owner only in an export whose
//! [`GuestIds::store_attr`] is set. It honors the flag in `guest_attr`,
//! `stored_guest_attr`, `initialize_guest_metadata`, `apply_owner`,
//! `apply_mode` and `clear_suid_sgid`.
//!
//! Each function counts its kernel calls through [`note_host_op`], once per
//! call, so the tests' host-op budgets hold on either arm.

use std::fs::File;

#[cfg(target_os = "macos")]
pub(crate) mod macos;
#[cfg(target_os = "macos")]
pub(crate) use macos::*;

#[cfg(windows)]
pub(crate) mod ntfs;
#[cfg(windows)]
pub(crate) use ntfs::*;

// macOS cannot apply arbitrary Linux owners from an unprivileged VMM, and
// applying a guest mode such as 0000 to the host inode would prevent the VMM
// itself from serving later requests. Persist the guest-visible metadata in
// private, no-follow xattrs while retaining host-owner access.
pub(crate) const HVI_XATTR_PREFIX: &[u8] = b"com.nofire.hvi.";
#[cfg(target_os = "macos")]
pub(crate) const HVI_XATTR_LINUX_ATTR: &[u8] = b"com.nofire.hvi.linux-attr";
/// Prefix of the attributes macOS reads to decide how it treats a file, such
/// as `com.apple.quarantine`, `com.apple.provenance` and
/// `com.apple.FinderInfo`.
pub(crate) const HOST_XATTR_PREFIX: &[u8] = b"com.apple.";

/// The uid and gid a request arrived with.
#[derive(Clone, Copy)]
pub(crate) struct RequestContext {
    pub(crate) uid: u32,
    pub(crate) gid: u32,
}

/// One component of a symlink target, as the walk resolves it.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum TargetPart {
    /// A name, to be joined to where the walk is.
    Normal(Vec<u8>),
    /// `..`, which the walk clamps at the export root.
    Parent,
}

/// Splits a symlink target into whether it is absolute and its components.
///
/// The guest wrote the target, so it names something in the guest's
/// namespace: a leading `/` restarts the walk at the export root, `.` and
/// empty pieces are dropped and `..` is kept for the walk to clamp. That is
/// what `Path::components` made of the bytes on macOS: a `:` is part of a
/// name there. Each name kept passes the arm's `check_link_component`.
///
/// # Errors
///
/// The errno `check_link_component` gives a component.
pub(crate) fn split_link_target(target: &[u8]) -> Result<(bool, Vec<TargetPart>), i32> {
    let absolute = target.first() == Some(&b'/');
    let mut parts = Vec::new();
    for piece in target.split(|byte| *byte == b'/') {
        match piece {
            b"" | b"." => {}
            b".." => parts.push(TargetPart::Parent),
            name => {
                check_link_component(name)?;
                parts.push(TargetPart::Normal(name.to_vec()));
            }
        }
    }
    Ok((absolute, parts))
}

/// What a rename of a directory asks the request layer to give back, through
/// the arm's `rename_moving_dirs`, on a host that refuses to rename a
/// directory while a handle is open below it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
// Only an arm whose host refuses such a rename asks for either; macOS's never
// does.
#[cfg_attr(target_os = "macos", allow(dead_code))]
pub(crate) enum Kept {
    /// What it keeps at and below either end: its cached directory handles
    /// there, the descriptors parked for nodes there and the readahead
    /// workers reading there.
    Below,
    /// Everything it keeps open on its own account but the export root, for
    /// a handle the first eviction did not reach: one parked under a node
    /// whose path the table no longer records below the directory, a cached
    /// directory handle under a path that names it otherwise, or a readahead
    /// worker that outlived its wait.
    All,
}

/// Clamps a signed host quantity at zero.
pub(crate) fn nonnegative(value: i64) -> u64 {
    value.max(0) as u64
}

/// The guest-visible mode, owner and group of one entry.
#[derive(Clone, Copy)]
pub(crate) struct GuestAttr {
    pub(crate) mode: u32,
    pub(crate) uid: u32,
    pub(crate) gid: u32,
}

/// The guest-side identity the host user is presented as, in one export.
///
/// Everything the host user owns appears inside the guest as this uid/gid, and
/// the guest writing as it maps back. Zero -- the default -- makes the person
/// running hvi root in the guest, which is what a guest whose workload runs as
/// root needs.
///
/// It is configurable because that default silently locks out every guest that
/// does *not* run as root. Such a guest sees a home directory owned by a root
/// it is not, and the guest kernel refuses the write before the request ever
/// reaches this file server -- so the failure is a bare EACCES with nothing
/// pointing at the mapping that caused it. Point these at the uid the workload
/// runs as and the files belong to it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct GuestIds {
    /// The guest uid the host user's files belong to.
    pub uid: u32,
    /// The guest gid the host user's files belong to.
    pub gid: u32,
    /// Whether the host keeps the guest's mode and owner per entry in this
    /// export, the share's `metadata=on`.
    ///
    /// The macOS arm always keeps them, see `STORES_GUEST_ATTR`, and reads only
    /// `uid` and `gid`. The NTFS arm keeps them only when this is set.
    pub store_attr: bool,
}

/// One directory entry captured at OPENDIR time.
#[derive(Clone)]
pub(crate) struct DirEntryInfo {
    /// The entry's name as the guest sees it: the host's bytes on Unix, UTF-8
    /// on Windows.
    pub(crate) name: Vec<u8>,
    /// `d_ino` from the same dirent; free on both macOS and Linux, unlike a
    /// stat, so plain (non-plus) READDIR never needs one for the inode number
    /// it reports.
    pub(crate) ino: u64,
    /// The readdir type byte from `d_type` at opendir time, and `0`
    /// (DT_UNKNOWN) when the host had none and a stat is genuinely required.
    pub(crate) dtype: u32,
}

/// What a flock request asks of the host. The arm makes the call
/// non-blocking itself.
#[derive(Clone, Copy)]
pub(crate) enum FlockOp {
    /// A shared lock, `LOCK_SH`.
    Shared,
    /// An exclusive lock, `LOCK_EX`.
    Exclusive,
    /// Gives up the lock, `LOCK_UN`.
    Unlock,
}

/// A POSIX byte-range lock, in the guest's terms.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct HostLock {
    /// The first byte of the range.
    pub(crate) start: u64,
    /// The last byte of the range, inclusive. Linux FUSE sends a range
    /// through EOF as `OFFSET_MAX` (`i64::MAX`), and any end at or past it
    /// means through EOF; an answer through EOF comes back as `u64::MAX`.
    pub(crate) end: u64,
    /// `LINUX_F_RDLCK`, `LINUX_F_WRLCK` or `LINUX_F_UNLCK`.
    pub(crate) kind: u32,
    /// The holder's pid. Zero in a request: an OFD lock belongs to the open
    /// handle, and a guest pid means nothing to the host.
    pub(crate) pid: u32,
}

/// The host call that settles a lock request, always non-blocking.
#[derive(Clone, Copy)]
pub(crate) enum LockCall {
    /// `flock(2)` with this operation.
    #[allow(dead_code)] // The NTFS arm answers every lock call with ENOSYS.
    Flock(FlockOp),
    /// `fcntl(2)` `F_OFD_SETLK` with this range and type.
    #[allow(dead_code)] // The NTFS arm answers every lock call with ENOSYS.
    Posix(HostLock),
}

/// One of the two times a SETATTR sets.
#[derive(Clone, Copy)]
pub(crate) enum TimeUpdate {
    /// Left as it is.
    Omit,
    /// Set to the host's current time.
    Now,
    /// Set to this time since the Unix epoch.
    At {
        /// Whole seconds.
        secs: i64,
        /// Nanoseconds past `secs`.
        nsec: u32,
    },
}

/// What STATFS reports about the volume an export is on.
#[derive(Clone, Copy, Default)]
pub(crate) struct StatFs {
    pub(crate) blocks: u64,
    pub(crate) bfree: u64,
    pub(crate) bavail: u64,
    pub(crate) files: u64,
    pub(crate) ffree: u64,
    pub(crate) bsize: u32,
    pub(crate) namelen: u32,
    pub(crate) frsize: u32,
}

/// What a SETATTR changes the mode of: the open handle it carries, or the
/// entry `name` names in a directory.
pub(crate) enum ModeTarget<'a> {
    /// The file behind the guest's handle.
    Handle(&'a File),
    /// The entry `.1` names in the directory `.0`.
    Entry(HostDirRef<'a>, &'a Name),
}

/// Borrows the host handle a type holds, in the form the arm's calls take.
pub(crate) trait AsHostDir {
    /// Borrows the descriptor or handle.
    fn as_host_dir(&self) -> HostDirRef<'_>;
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
    pub(crate) static HOST_META_OPS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// Counts one host metadata operation for the tests' budgets.
#[cfg(test)]
#[inline]
pub(crate) fn note_host_op() {
    HOST_META_OPS.with(|count| count.set(count.get() + 1));
}

/// Counts one host metadata operation for the tests' budgets; nothing
/// outside them.
#[cfg(not(test))]
#[inline(always)]
pub(crate) fn note_host_op() {}

#[cfg(test)]
mod tests {
    use super::*;

    fn normal(name: &str) -> TargetPart {
        TargetPart::Normal(name.as_bytes().to_vec())
    }

    #[test]
    fn split_link_target_restarts_at_the_root_for_an_absolute_target() {
        assert_eq!(
            split_link_target(b"/etc/passwd"),
            Ok((true, vec![normal("etc"), normal("passwd")]))
        );
        assert_eq!(
            split_link_target(b"a//./b/.."),
            Ok((false, vec![normal("a"), normal("b"), TargetPart::Parent]))
        );
        // Two slashes are the root too, so `//srv/share/p` is not a UNC path.
        assert_eq!(
            split_link_target(b"//srv/share/p"),
            Ok((true, vec![normal("srv"), normal("share"), normal("p")]))
        );
    }

    #[test]
    fn split_link_target_keeps_a_colon_or_drive_shaped_component() {
        assert_eq!(split_link_target(b"C:x"), Ok((false, vec![normal("C:x")])));
        assert_eq!(
            split_link_target(b"C:/Users/x"),
            Ok((false, vec![normal("C:"), normal("Users"), normal("x")]))
        );
        assert_eq!(
            split_link_target(b"a:stream/b"),
            Ok((false, vec![normal("a:stream"), normal("b")]))
        );
    }
}
