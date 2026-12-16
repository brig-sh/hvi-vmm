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

//! The attribute requests of the FUSE server, and the attributes the guest sees
//! for a host file.

use std::ffi::{CStr, CString};
use std::fs::{File, Permissions};
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::io::{AsFd, AsRawFd, BorrowedFd, OwnedFd};
use std::path::Path;

use super::dispatch::{self, RequestContext};
use super::fuse::*;
use super::host::{self, Stat};
use super::node::SocketNode;
use super::wire::{get_u32, get_u64, put_i32, put_i64, put_u16, put_u32, put_u64};
use super::Server;
use crate::config::CachePolicy;

/// Prefix of the attributes this device keeps for itself on host files.
const HVI_XATTR_PREFIX: &[u8] = b"com.nofire.hvi.";

/// Name of the attribute that holds the mode, uid and gid the guest sees for an
/// entry.
///
/// macOS cannot apply arbitrary Linux owners from an unprivileged VMM, and
/// applying a guest mode such as 0000 to the host inode would keep the VMM from
/// serving later requests. The guest's values are kept here instead, and the
/// host owner keeps its access.
const HVI_XATTR_LINUX_ATTR: &[u8] = b"com.nofire.hvi.linux-attr";

/// Prefix of the attributes macOS reads to decide how it treats a file, such as
/// `com.apple.quarantine`, `com.apple.provenance` and `com.apple.FinderInfo`.
const HOST_XATTR_PREFIX: &[u8] = b"com.apple.";

/// Length of the `HVI_XATTR_LINUX_ATTR` value: mode, uid and gid, each a
/// little-endian `u32`.
const GUEST_ATTR_LEN: usize = 12;

/// Seconds a writable share's attribute and entry replies stay valid in the
/// guest.
///
/// The guest answers `stat` and `lookup` from its own cache for this long
/// instead of sending a FUSE request per file, so a larger value cuts the
/// request count on metadata-heavy walks. The cost is a wider window in which a
/// change made on the host is invisible to the guest. Five seconds covers the
/// repeated requests of one walk and keeps that window short.
pub(super) const WRITABLE_CACHE_SECS: u64 = 5;

/// Seconds a read-only share's attribute and entry replies stay valid in the
/// guest.
///
/// The guest cannot change a read-only share, so only the host can make an
/// entry stale, and a minute bounds how long the guest misses that. A name that
/// does not exist is cached for [`NEGATIVE_CACHE_SECS`] instead.
pub(super) const READ_ONLY_CACHE_SECS: u64 = 60;

/// Seconds the guest may remember that a name was missing.
///
/// Shorter than [`READ_ONLY_CACHE_SECS`], and the same on both share modes,
/// because a cached absence fails differently from a cached presence. A stale
/// positive entry corrects itself the moment the guest uses it: the open
/// reaches this server and gets ENOENT. A stale negative dentry is answered by
/// the guest kernel, so the open fails there and this server never hears about
/// it until the entry expires.
///
/// A read-only share does not make a long negative validity safe. The host can
/// still create the name, and the guest cannot create it itself to drop the
/// dentry.
pub(super) const NEGATIVE_CACHE_SECS: u64 = WRITABLE_CACHE_SECS;

const STATX_BASIC_STATS: u32 = 0x07ff;

const STATX_BTIME: u32 = 0x0800;

/// Wire size of `struct fuse_attr`: six 64-bit fields and ten 32-bit ones.
///
/// Only a reply with no inode to describe needs this, to pad out a block it has
/// nothing to fill. `fuse_attr_len_matches_put_attr` holds it to what
/// [`put_attr`] writes.
pub(super) const FUSE_ATTR_LEN: usize = 6 * 8 + 10 * 4;

/// The mode, uid and gid the guest sees for an entry.
#[derive(Clone, Copy)]
pub(super) struct GuestAttr {
    mode: u32,
    uid: u32,
    gid: u32,
}

/// The guest-side identity the host user is presented as, in one export.
///
/// Everything the host user owns appears inside the guest as this uid and gid,
/// and the guest's writes as them map back to the host user. The default of
/// zero makes the user running hvi root in the guest, which suits a guest whose
/// workload runs as root.
///
/// A guest whose workload does not run as root then sees a home directory owned
/// by a root it is not. The guest kernel refuses its writes before any request
/// reaches this server, so the failure is a bare EACCES that does not point at
/// the mapping. With these set to the ids the workload runs as, the files
/// belong to it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct GuestIds {
    /// The guest uid the host user's files belong to.
    pub uid: u32,
    /// The guest gid the host user's files belong to.
    pub gid: u32,
}

impl Server {
    pub(super) fn getattr(&mut self, node: u64, input: &[u8]) -> Result<Vec<u8>, i32> {
        if let Some((_, socket)) = self.socket_at(node) {
            return Ok(socket_attr_out(node, socket));
        }
        let flags = get_u32(input, 0).unwrap_or(0);
        let fh = get_u64(input, 8).unwrap_or(0);
        let meta = self.stat_node(node, (flags & FUSE_GETATTR_FH != 0).then_some(fh))?;
        Ok(self.attr_out(node, &meta))
    }

    /// Stats `node` for an attribute reply, through the handle `fh` when the
    /// request names one.
    ///
    /// The kernel sends most attribute requests without a handle, for `fstat`
    /// as for `stat`. A node the guest holds open is then stat'd by the path
    /// that [`find_held_path`](Self::find_held_path) finds, and through one of
    /// its handles when no path leads to a file they hold: the guest's
    /// descriptor still reads and writes the file it opened.
    fn stat_node(&mut self, node: u64, fh: Option<u64>) -> Result<Stat, i32> {
        if let Some(fh) = fh {
            let handle = self.handles.get(&fh).ok_or(EBADF)?;
            return Stat::of_file(&handle.file);
        }
        if !self.is_orphan(node) {
            if !self.is_held(node) {
                let path = self.node_path(node)?.to_owned();
                return self.stat_path(&path);
            }
            if let Some((_, meta)) = self.find_held_path(node)? {
                return Ok(meta);
            }
        }
        let (_, handle) = self.fallback_handle(node).ok_or(ENOENT)?;
        Stat::of_file(&handle.file)
    }

    pub(super) fn setattr(&mut self, node: u64, input: &[u8]) -> Result<Vec<u8>, i32> {
        self.require_writable()?;
        let valid = get_u32(input, 0).ok_or(EINVAL)?;
        // A socket's attributes live in this device, so a chmod or chown of one
        // updates the record, since there is no host file. A program may refuse
        // to use a socket whose directory or mode is not what it left it as.
        if let Some((path, mut socket)) = self.socket_at(node) {
            if valid & FATTR_MODE != 0 {
                let mode = get_u32(input, 68).ok_or(EINVAL)?;
                socket.mode = S_IFSOCK | (mode & 0o7777);
            }
            if valid & FATTR_UID != 0 {
                socket.uid = get_u32(input, 76).ok_or(EINVAL)?;
            }
            if valid & FATTR_GID != 0 {
                socket.gid = get_u32(input, 80).ok_or(EINVAL)?;
            }
            // `touch` on a socket is legal and a guest may well do it, so an
            // explicit time is taken and a "now" request is answered with the
            // clock rather than ignored.
            if valid & (FATTR_MTIME_NOW | FATTR_ATIME_NOW) != 0 {
                socket.time = host::now_parts();
            } else if valid & FATTR_MTIME != 0 {
                socket.time = (
                    get_u64(input, 40).ok_or(EINVAL)?,
                    get_u32(input, 60).ok_or(EINVAL)?,
                );
            } else if valid & FATTR_ATIME != 0 {
                socket.time = (
                    get_u64(input, 32).ok_or(EINVAL)?,
                    get_u32(input, 56).ok_or(EINVAL)?,
                );
            }
            self.sockets.insert(path, socket);
            return Ok(socket_attr_out(node, socket));
        }
        let fh = get_u64(input, 8).ok_or(EINVAL)?;
        let size = get_u64(input, 16).ok_or(EINVAL)?;
        let atime = get_u64(input, 32).ok_or(EINVAL)?;
        let mtime = get_u64(input, 40).ok_or(EINVAL)?;
        let atime_nsec = get_u32(input, 56).ok_or(EINVAL)?;
        let mtime_nsec = get_u32(input, 60).ok_or(EINVAL)?;
        let mode = get_u32(input, 68).ok_or(EINVAL)?;
        let uid = get_u32(input, 76).ok_or(EINVAL)?;
        let gid = get_u32(input, 80).ok_or(EINVAL)?;
        let known = FATTR_MODE
            | FATTR_UID
            | FATTR_GID
            | FATTR_SIZE
            | FATTR_ATIME
            | FATTR_MTIME
            | FATTR_FH
            | FATTR_ATIME_NOW
            | FATTR_MTIME_NOW
            | FATTR_LOCKOWNER
            | FATTR_CTIME
            | FATTR_KILL_SUIDGID;
        if valid & !known != 0 {
            return Err(EINVAL);
        }

        // A node the guest holds open, with no path that leads to a file it
        // holds, has nothing to resolve. A request that did not carry a handle
        // is then served through one of the node's handles.
        let has_handle = valid & FATTR_FH != 0;
        let path = if has_handle {
            None
        } else {
            self.request_path(node)?
        };
        let (valid, fh) = if !has_handle && path.is_none() {
            let (found, _) = self.fallback_handle(node).ok_or(ENOENT)?;
            (valid | FATTR_FH, found)
        } else {
            (valid, fh)
        };
        // Resolved here, and owned rather than borrowed, because `handle` below
        // holds a borrow of `self.handles` for the rest of the function and the
        // borrowed descriptor form needs `&mut self`. The cost is one duplicate
        // descriptor when the request has no file handle.
        let entry = match path.as_deref() {
            Some(target) => {
                let relative = self.relative_path(target)?;
                let name = CString::new(relative.file_name().ok_or(EINVAL)?.as_bytes())
                    .map_err(|_| EINVAL)?;
                let parent = relative.parent().unwrap_or(Path::new("")).to_owned();
                Some((self.dir_fd_owned(&parent)?, name))
            }
            None => None,
        };
        let handle = if valid & FATTR_FH != 0 {
            Some(self.handles.get(&fh).ok_or(EBADF)?)
        } else {
            None
        };
        // The private attribute lives on the entry itself, so it needs a
        // descriptor for it rather than for its parent. A request carrying a
        // handle already has one open; otherwise the entry is opened through
        // the parent resolved above.
        let metadata_fd: Option<OwnedFd> = match (handle, entry.as_ref()) {
            (Some(_), _) => None,
            (None, Some((dirfd, name))) => Some(host::open_entry_nofollow(dirfd.as_fd(), name)?),
            (None, None) => None,
        };
        let meta_fd: Option<BorrowedFd<'_>> = match handle {
            Some(h) => Some(h.file.as_fd()),
            None => metadata_fd.as_ref().map(|fd| fd.as_fd()),
        };

        if valid & FATTR_SIZE != 0 {
            if let Some(handle) = handle {
                if !handle.writable {
                    // A size change without a handle is `truncate` of a name,
                    // for which this handle was found above.
                    return Err(if has_handle { EBADF } else { EACCES });
                }
                handle.file.set_len(size).map_err(host::guest_errno)?;
            } else {
                let (dirfd, name) = entry.as_ref().ok_or(EINVAL)?;
                let file = host::open_file_at(dirfd.as_fd(), name, LINUX_O_WRONLY, false, 0)?;
                file.set_len(size).map_err(host::guest_errno)?;
            }
        }

        if valid & (FATTR_UID | FATTR_GID) != 0 {
            let current_meta = if let Some(handle) = handle {
                Stat::of_file(&handle.file)?
            } else {
                let (dirfd, name) = entry.as_ref().ok_or(EINVAL)?;
                Stat::at(dirfd.as_fd(), name)?
            };
            let mut guest = guest_attr(meta_fd.ok_or(EINVAL)?, &current_meta, self.ids);
            if valid & FATTR_UID != 0 {
                guest.uid = uid;
            }
            if valid & FATTR_GID != 0 {
                guest.gid = gid;
            }
            set_guest_attr(meta_fd.ok_or(EINVAL)?, guest)?;
        }

        if valid & (FATTR_MODE | FATTR_KILL_SUIDGID) != 0 {
            let current_meta = if let Some(handle) = handle {
                Stat::of_file(&handle.file)?
            } else {
                let (dirfd, name) = entry.as_ref().ok_or(EINVAL)?;
                Stat::at(dirfd.as_fd(), name)?
            };
            let mut new_mode = if valid & FATTR_MODE != 0 {
                mode & 0o7777
            } else {
                guest_attr(meta_fd.ok_or(EINVAL)?, &current_meta, self.ids).mode & 0o7777
            };
            if valid & FATTR_KILL_SUIDGID != 0 {
                new_mode &= !0o6000;
            }
            if !current_meta.is_symlink() {
                // The host copy of a setuid or setgid bit is left exactly as
                // found. The guest-visible mode lives in the private xattr, so
                // the host bit carries no meaning here, and an image unpacked
                // with its setuid bits intact (every /usr/bin/passwd, su and
                // sudo) has them on the host. Clearing such a bit is a distinct
                // seatbelt operation, file-write-setugid, which the sandbox
                // profile does not grant: fchmodat fails with EPERM and every
                // chmod the guest makes on the file fails with it, dpkg's
                // chmod-before-unlink of the old binary included.
                let host_mode = host::creation_mode(new_mode, current_meta.is_dir())
                    | (current_meta.mode() & 0o6000);
                if let Some(handle) = handle {
                    handle
                        .file
                        .set_permissions(Permissions::from_mode(host_mode))
                        .map_err(host::guest_errno)?;
                } else {
                    let (dirfd, name) = entry.as_ref().ok_or(EINVAL)?;
                    host::fchmodat(dirfd.as_fd(), name, host_mode)?;
                }
            }
            let mut guest = guest_attr(meta_fd.ok_or(EINVAL)?, &current_meta, self.ids);
            guest.mode = (current_meta.mode() & S_IFMT) | new_mode;
            set_guest_attr(meta_fd.ok_or(EINVAL)?, guest)?;
        }

        if valid & (FATTR_ATIME | FATTR_MTIME | FATTR_ATIME_NOW | FATTR_MTIME_NOW) != 0 {
            let times = fuse_times(valid, atime, atime_nsec, mtime, mtime_nsec)?;
            if let Some(handle) = handle {
                host::futimens(&handle.file, &times)?;
            } else {
                let (dirfd, name) = entry.as_ref().ok_or(EINVAL)?;
                host::lutimens_at(dirfd.as_fd(), name, &times)?;
            }
        }

        let meta = if let Some(handle) = handle {
            Stat::of_file(&handle.file)?
        } else {
            let (dirfd, name) = entry.as_ref().ok_or(EINVAL)?;
            Stat::at(dirfd.as_fd(), name)?
        };
        // A setattr may have written HVI_XATTR_LINUX_ATTR above (uid/gid/mode
        // branches); unconditionally invalidating is simpler than tracking
        // exactly which branch fired, and costs nothing but a HashMap write.
        self.invalidate_guest_attr(node);
        Ok(self.attr_out(node, &meta))
    }

    pub(super) fn statx(&mut self, node: u64, input: &[u8]) -> Result<Vec<u8>, i32> {
        if let Some((_, socket)) = self.socket_at(node) {
            return Ok(socket_statx_out(node, socket));
        }
        let flags = get_u32(input, 0).ok_or(EINVAL)?;
        let fh = get_u64(input, 8).ok_or(EINVAL)?;
        // The guest sends STATX in place of GETATTR when a program asks for
        // more than the basic stats, such as the creation time. The two stat
        // the node the same way.
        let meta = self.stat_node(node, (flags & FUSE_GETATTR_FH != 0).then_some(fh))?;
        let cache_seconds = self.cache_seconds();
        let guest = self.guest_attr(node, &meta);
        Ok(statx_out(node, &meta, cache_seconds, guest))
    }

    pub(super) fn statfs(&self) -> Result<Vec<u8>, i32> {
        // SAFETY: `statvfs` is plain data, for which all zeroes is valid.
        let mut stats: libc::statvfs = unsafe { std::mem::zeroed() };
        // The root descriptor rather than the root path: the answer is about
        // the filesystem the export is on, and the descriptor names it without
        // a resolution that could land elsewhere.
        // SAFETY: the descriptor is owned by the cache and open for the call.
        let result = unsafe { libc::fstatvfs(self.dirs.root_fd().as_raw_fd(), &mut stats) };
        if result != 0 {
            return Err(host::guest_errno(io::Error::last_os_error()));
        }
        let mut out = Vec::with_capacity(80);
        for value in [
            stats.f_blocks as u64,
            stats.f_bfree as u64,
            stats.f_bavail as u64,
            stats.f_files as u64,
            stats.f_ffree as u64,
        ] {
            put_u64(&mut out, value);
        }
        put_u32(&mut out, stats.f_bsize as u32);
        put_u32(&mut out, stats.f_namemax as u32);
        put_u32(&mut out, stats.f_frsize as u32);
        put_u32(&mut out, 0);
        out.resize(80, 0);
        Ok(out)
    }

    pub(super) fn access(&mut self, node: u64, input: &[u8]) -> Result<Vec<u8>, i32> {
        let mask = get_u32(input, 0).ok_or(EINVAL)?;
        // Only existence is checked: the guest's own permission model is
        // carried in the private xattr, not in the host's bits.
        //
        // The export root has no final component to name, and it exists because
        // the constructor opened it. Everything else is asked through its
        // parent's descriptor.
        if !self.node_relative_path(node)?.as_os_str().is_empty() {
            let (dirfd, name) = self.node_entry(node)?;
            host::exists_at(dirfd, &name)?;
        }
        if mask & 2 != 0 && !self.writable {
            Err(EROFS)
        } else {
            Ok(Vec::new())
        }
    }

    pub(super) fn setxattr(&mut self, node: u64, input: &[u8]) -> Result<Vec<u8>, i32> {
        self.require_writable()?;
        let size = get_u32(input, 0).ok_or(EINVAL)? as usize;
        let flags = get_u32(input, 4).ok_or(EINVAL)?;
        if flags & !(LINUX_XATTR_CREATE | LINUX_XATTR_REPLACE) != 0
            || flags == (LINUX_XATTR_CREATE | LINUX_XATTR_REPLACE)
        {
            return Err(EINVAL);
        }
        let (name, value_at) = dispatch::nul_name_with_end(input, 16)?;
        if is_private_xattr(name) {
            return Err(EPERM);
        }
        if is_host_xattr(name) {
            return Err(EOPNOTSUPP);
        }
        let value = input
            .get(value_at..value_at.checked_add(size).ok_or(EINVAL)?)
            .ok_or(EINVAL)?;
        let fd = self.open_node(node)?;
        host::fsetxattr(fd.as_fd(), name, value, flags)?;
        Ok(Vec::new())
    }

    pub(super) fn getxattr(&mut self, node: u64, input: &[u8]) -> Result<Vec<u8>, i32> {
        let size = get_u32(input, 0).ok_or(EINVAL)? as usize;
        let name = dispatch::nul_name(input, 8)?;
        if is_private_xattr(name) {
            return Err(ENODATA);
        }
        if is_host_xattr(name) {
            return Err(EOPNOTSUPP);
        }
        let fd = self.open_node(node)?;
        let value = host::fgetxattr(fd.as_fd(), name)?;
        xattr_response(size, value)
    }

    pub(super) fn listxattr(&mut self, node: u64, input: &[u8]) -> Result<Vec<u8>, i32> {
        let size = get_u32(input, 0).ok_or(EINVAL)?;
        let fd = self.open_node(node)?;
        let value = filter_hidden_xattrs(host::flistxattr(fd.as_fd())?);
        xattr_response(size as usize, value)
    }

    pub(super) fn removexattr(&mut self, node: u64, input: &[u8]) -> Result<Vec<u8>, i32> {
        self.require_writable()?;
        let name = dispatch::nul_name(input, 0)?;
        if is_private_xattr(name) {
            return Err(EPERM);
        }
        if is_host_xattr(name) {
            return Err(EOPNOTSUPP);
        }
        let fd = self.open_node(node)?;
        host::fremovexattr(fd.as_fd(), name)?;
        Ok(Vec::new())
    }

    /// Returns the seconds an entry or attribute reply stays valid in the
    /// guest.
    pub(super) fn cache_seconds(&self) -> u64 {
        if self.cache_policy == CachePolicy::None {
            0
        } else if !self.writable {
            READ_ONLY_CACHE_SECS
        } else {
            WRITABLE_CACHE_SECS
        }
    }

    /// Returns the seconds a reply saying a name is missing stays valid in the
    /// guest.
    ///
    /// Capped at [`NEGATIVE_CACHE_SECS`] on both share modes.
    /// [`CachePolicy::None`] makes it zero, as it does every other timeout.
    pub(super) fn negative_cache_seconds(&self) -> u64 {
        self.cache_seconds().min(NEGATIVE_CACHE_SECS)
    }

    /// Returns the attribute reply for `node`, whose host attributes are
    /// `meta`.
    fn attr_out(&mut self, node: u64, meta: &Stat) -> Vec<u8> {
        let cache_seconds = self.cache_seconds();
        let guest = self.guest_attr(node, meta);
        attr_out(node, meta, cache_seconds, guest)
    }

    pub(super) fn entry_out(&mut self, node: u64, meta: &Stat) -> Vec<u8> {
        let cache_seconds = self.cache_seconds();
        let guest = self.guest_attr(node, meta);
        entry_out(node, meta, cache_seconds, guest)
    }

    /// Returns the mode, uid and gid the guest sees for `node`, in a reply
    /// built from `meta`.
    ///
    /// They come from the [`HVI_XATTR_LINUX_ATTR`] of the file `meta`
    /// describes, or from `meta` when the file has none. The attribute is
    /// cached on the node, since every attribute reply asks for it. The
    /// file-type bits of the mode always come from `meta`.
    fn guest_attr(&mut self, node: u64, meta: &Stat) -> GuestAttr {
        let key = (meta.dev(), meta.ino());
        let stored = match self.nodes.get(&node).and_then(|n| n.guest_attr) {
            Some((cached, stored)) if cached == key => stored,
            _ => {
                // The node caches the record of one file. A file that cannot
                // be reached is read again for the next reply.
                let stored = self.read_guest_attr(node, key);
                if let (Some(n), Some(stored)) = (self.nodes.get_mut(&node), stored) {
                    n.guest_attr = Some((key, stored));
                }
                stored.flatten()
            }
        };
        merge_guest_attr(stored, meta, self.ids)
    }

    /// Reads the [`HVI_XATTR_LINUX_ATTR`] of the file `key` that `node` stands
    /// for.
    ///
    /// The result is `Some(None)` when the file has no such xattr, and `None`
    /// when no handle and no path of the node leads to the file.
    ///
    /// A handle of the node on the file is read first, which costs no lookup.
    /// A node stands for one file unless a handle holds a file the host put at
    /// its name after the lookup, so without such a handle the node is opened
    /// as any request opens it. With one, each path is checked against `key`.
    fn read_guest_attr(&mut self, node: u64, key: (u64, u64)) -> Option<Option<GuestAttr>> {
        let remembered = self.nodes.get(&node)?;
        if remembered.open_handles != 0 {
            let mut handles = self.handles.values();
            if let Some(handle) = handles.find(|handle| handle.node == node && handle.key() == key)
            {
                return Some(stored_guest_attr(handle.file.as_fd()));
            }
        }
        if remembered.foreign_handles == 0 {
            let fd = self.open_node(node).ok();
            return Some(fd.and_then(|fd| stored_guest_attr(fd.as_fd())));
        }
        for path in remembered.paths.clone() {
            let found = self.stat_path(&path);
            if !found.is_ok_and(|found| (found.dev(), found.ino()) == key) {
                continue;
            }
            let relative = self.relative_path(&path).ok()?;
            let (dirfd, name) = self.path_entry(&relative).ok()?;
            let fd = host::open_entry_nofollow(dirfd, &name).ok()?;
            return Some(stored_guest_attr(fd.as_fd()));
        }
        None
    }

    /// Drops the cached guest attribute of `node`, so the next attribute reply
    /// reads it again.
    ///
    /// A caller that writes the node's [`HVI_XATTR_LINUX_ATTR`] has to call
    /// this after.
    pub(super) fn invalidate_guest_attr(&mut self, node: u64) {
        if let Some(n) = self.nodes.get_mut(&node) {
            n.guest_attr = None;
        }
    }
}

/// Writes the attribute block of a socket this device holds rather than the
/// host.
///
/// Everything a socket inode has is in [`SocketNode`], since there is no host
/// file to stat. Its size and block count are zero.
fn put_socket_attr(out: &mut Vec<u8>, node: u64, socket: SocketNode) {
    let (secs, nsecs) = socket.time;
    put_u64(out, node);
    put_u64(out, 0); // size
    put_u64(out, 0); // blocks
    put_u64(out, secs); // atime
    put_u64(out, secs); // mtime
    put_u64(out, secs); // ctime
    put_u32(out, nsecs);
    put_u32(out, nsecs);
    put_u32(out, nsecs);
    put_u32(out, socket.mode);
    put_u32(out, 1); // nlink
    put_u32(out, socket.uid);
    put_u32(out, socket.gid);
    put_u32(out, 0); // rdev
    put_u32(out, 4096); // blksize
    put_u32(out, 0);
}

/// Returns the reply for a name that does not exist, valid for `cache_seconds`.
///
/// A nodeid of zero is how FUSE spells "no such entry" in a reply the guest is
/// allowed to cache. The attribute block is present because the wire format has
/// a fixed size, and zero because there is no inode to describe.
pub(super) fn negative_entry_out(cache_seconds: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(128);
    put_entry_head(&mut out, 0, 0, cache_seconds, 0);
    out.resize(out.len() + FUSE_ATTR_LEN, 0);
    out
}

pub(super) fn socket_entry_out(node: u64, socket: SocketNode) -> Vec<u8> {
    let mut out = Vec::with_capacity(128);
    // The guest caches neither the entry nor its attributes. Only the guest
    // removes a socket, with UNLINK, so expiring the entry finds nothing new. A
    // zero timeout still keeps the guest asking this server, not trusting a
    // cached negative, when a lookup and an unlink race.
    put_entry_head(&mut out, node, 1, 0, 0);
    put_socket_attr(&mut out, node, socket);
    out
}

fn socket_attr_out(node: u64, socket: SocketNode) -> Vec<u8> {
    let mut out = Vec::with_capacity(104);
    put_u64(&mut out, 0);
    put_u32(&mut out, 0);
    put_u32(&mut out, 0);
    put_socket_attr(&mut out, node, socket);
    out
}

pub(super) fn attr_out(node: u64, meta: &Stat, cache_seconds: u64, guest: GuestAttr) -> Vec<u8> {
    let mut out = Vec::with_capacity(104);
    put_u64(&mut out, cache_seconds);
    put_u32(&mut out, 0);
    put_u32(&mut out, 0);
    put_attr(&mut out, node, meta, guest);
    out
}

/// Writes the fields every `fuse_entry_out` carries ahead of its attributes.
///
/// The replies that use it differ only in what follows and in the validity they
/// claim, so the layout is written once here.
fn put_entry_head(
    out: &mut Vec<u8>,
    node: u64,
    generation: u64,
    entry_valid: u64,
    attr_valid: u64,
) {
    put_u64(out, node);
    put_u64(out, generation);
    put_u64(out, entry_valid);
    put_u64(out, attr_valid);
    put_u32(out, 0); // entry_valid_nsec
    put_u32(out, 0); // attr_valid_nsec
}

fn entry_out(node: u64, meta: &Stat, cache_seconds: u64, guest: GuestAttr) -> Vec<u8> {
    let mut out = Vec::with_capacity(128);
    put_entry_head(&mut out, node, 1, cache_seconds, cache_seconds);
    put_attr(&mut out, node, meta, guest);
    out
}

/// Sets the guest's `mode` and the requester's uid and gid on the new entry
/// `name`.
pub(super) fn initialize_guest_metadata(
    dirfd: BorrowedFd<'_>,
    name: &CStr,
    mode: u32,
    context: RequestContext,
) -> Result<(), i32> {
    let meta = Stat::at(dirfd, name)?;
    let fd = host::open_entry_nofollow(dirfd, name)?;
    if !meta.is_symlink() {
        let host_mode = host::creation_mode(mode, meta.is_dir());
        host::fchmodat(dirfd, name, host_mode)?;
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

/// Clears the set-user-ID and set-group-ID bits the guest sees on `file`.
pub(super) fn clear_suid_sgid(file: &File, ids: GuestIds) -> Result<(), i32> {
    // The open file is the entry, so its own descriptor answers this without
    // naming anything.
    let meta = Stat::of_file(file)?;
    let mut guest = guest_attr(file.as_fd(), &meta, ids);
    if guest.mode & 0o6000 != 0 {
        guest.mode &= !0o6000;
        set_guest_attr(file.as_fd(), guest)?;
    }
    Ok(())
}

/// Returns whether `name` starts with `prefix`, ignoring ASCII case.
///
/// On a volume that folds case in attribute names, another spelling of a gated
/// name would reach the same attribute.
fn has_prefix_ignore_case(name: &[u8], prefix: &[u8]) -> bool {
    name.get(..prefix.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
}

/// Returns whether `name` is under [`HVI_XATTR_PREFIX`], the prefix of this
/// device's own attributes.
fn is_private_xattr(name: &[u8]) -> bool {
    has_prefix_ignore_case(name, HVI_XATTR_PREFIX)
}

/// Returns whether `name` is under [`HOST_XATTR_PREFIX`].
///
/// The guest does not see these names. Gatekeeper and LaunchServices act on
/// them when the operator opens a file, so a guest that adds or removes one
/// changes how the host treats that file. SETXATTR, GETXATTR and REMOVEXATTR
/// answer EOPNOTSUPP, as a Linux filesystem does for a namespace it lacks, and
/// LISTXATTR leaves them out.
fn is_host_xattr(name: &[u8]) -> bool {
    has_prefix_ignore_case(name, HOST_XATTR_PREFIX)
}

/// Drops the private and host-only names from a LISTXATTR reply.
fn filter_hidden_xattrs(value: Vec<u8>) -> Vec<u8> {
    let mut filtered = Vec::with_capacity(value.len());
    for name in value.split(|byte| *byte == 0) {
        if name.is_empty() || is_private_xattr(name) || is_host_xattr(name) {
            continue;
        }
        filtered.extend_from_slice(name);
        filtered.push(0);
    }
    filtered
}

/// Writes `guest` to the [`HVI_XATTR_LINUX_ATTR`] of the entry `fd` names.
fn set_guest_attr(fd: BorrowedFd<'_>, guest: GuestAttr) -> Result<(), i32> {
    let mut value = [0u8; GUEST_ATTR_LEN];
    value[0..4].copy_from_slice(&(guest.mode & 0o177777).to_le_bytes());
    value[4..8].copy_from_slice(&guest.uid.to_le_bytes());
    value[8..12].copy_from_slice(&guest.gid.to_le_bytes());
    host::fsetxattr(fd, HVI_XATTR_LINUX_ATTR, &value, 0)
}

/// Returns the [`HVI_XATTR_LINUX_ATTR`] of the entry `fd` names, or `None` when
/// it has none this device wrote.
pub(super) fn stored_guest_attr(fd: BorrowedFd<'_>) -> Option<GuestAttr> {
    let name = host::xattr_name(HVI_XATTR_LINUX_ATTR).ok()?;
    // A buffer of the value's length reads it in one call. The general form
    // asks the host for the length first and then reads, which is two calls per
    // entry the node table has not seen.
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

fn decode_guest_attr(value: &[u8]) -> Option<GuestAttr> {
    if value.len() != GUEST_ATTR_LEN {
        return None;
    }
    Some(GuestAttr {
        mode: u32::from_le_bytes(value[0..4].try_into().ok()?),
        uid: u32::from_le_bytes(value[4..8].try_into().ok()?),
        gid: u32::from_le_bytes(value[8..12].try_into().ok()?),
    })
}

/// Returns the mode, uid and gid the guest sees for the entry that `meta`
/// describes, from the private attribute of `fd` when it has one.
fn guest_attr(fd: BorrowedFd<'_>, meta: &Stat, ids: GuestIds) -> GuestAttr {
    merge_guest_attr(stored_guest_attr(fd), meta, ids)
}

/// Returns `stored` with the file type of `meta`, or what the guest sees of
/// `meta` when nothing is stored.
fn merge_guest_attr(stored: Option<GuestAttr>, meta: &Stat, ids: GuestIds) -> GuestAttr {
    match stored {
        Some(guest) => GuestAttr {
            mode: (meta.mode() & S_IFMT) | (guest.mode & 0o7777),
            ..guest
        },
        None => GuestAttr {
            mode: meta.mode(),
            uid: host_uid_to_guest(meta.uid(), ids),
            gid: host_gid_to_guest(meta.gid(), ids),
        },
    }
}

fn host_uid_to_guest(uid: u32, ids: GuestIds) -> u32 {
    // SAFETY: `geteuid` takes no pointer and cannot fail.
    if uid == unsafe { libc::geteuid() } {
        ids.uid
    } else {
        uid
    }
}

fn host_gid_to_guest(gid: u32, ids: GuestIds) -> u32 {
    // SAFETY: `getegid` takes no pointer and cannot fail.
    if gid == unsafe { libc::getegid() } {
        ids.gid
    } else {
        gid
    }
}

fn fuse_times(
    valid: u32,
    atime: u64,
    atime_nsec: u32,
    mtime: u64,
    mtime_nsec: u32,
) -> Result<[libc::timespec; 2], i32> {
    fn one(valid: bool, now: bool, seconds: u64, nanos: u32) -> Result<libc::timespec, i32> {
        if now {
            return Ok(libc::timespec {
                tv_sec: 0,
                tv_nsec: libc::UTIME_NOW,
            });
        }
        if !valid {
            return Ok(libc::timespec {
                tv_sec: 0,
                tv_nsec: libc::UTIME_OMIT,
            });
        }
        if nanos >= 1_000_000_000 || seconds > i64::MAX as u64 {
            return Err(EINVAL);
        }
        Ok(libc::timespec {
            tv_sec: seconds as libc::time_t,
            tv_nsec: nanos as libc::c_long,
        })
    }

    Ok([
        one(
            valid & FATTR_ATIME != 0,
            valid & FATTR_ATIME_NOW != 0,
            atime,
            atime_nsec,
        )?,
        one(
            valid & FATTR_MTIME != 0,
            valid & FATTR_MTIME_NOW != 0,
            mtime,
            mtime_nsec,
        )?,
    ])
}

/// Returns the reply to a GETXATTR or LISTXATTR for `value`, or only its size
/// when `requested` is zero.
fn xattr_response(requested: usize, value: Vec<u8>) -> Result<Vec<u8>, i32> {
    if requested == 0 {
        let len = u32::try_from(value.len()).map_err(|_| EFBIG)?;
        let mut out = Vec::with_capacity(8);
        put_u32(&mut out, len);
        put_u32(&mut out, 0);
        return Ok(out);
    }
    if requested < value.len() {
        return Err(ERANGE);
    }
    Ok(value)
}

fn statx_out(node: u64, meta: &Stat, cache_seconds: u64, guest: GuestAttr) -> Vec<u8> {
    let btime = meta.btime();
    let mut out = Vec::with_capacity(288);
    put_u64(&mut out, cache_seconds);
    put_u32(&mut out, 0);
    put_u32(&mut out, 0);
    put_u64(&mut out, 0);
    put_u64(&mut out, 0);

    put_u32(
        &mut out,
        STATX_BASIC_STATS | if btime.is_some() { STATX_BTIME } else { 0 },
    );
    put_u32(&mut out, meta.blksize() as u32);
    put_u64(&mut out, 0);
    put_u32(&mut out, meta.nlink() as u32);
    put_u32(&mut out, guest.uid);
    put_u32(&mut out, guest.gid);
    put_u16(&mut out, guest.mode as u16);
    put_u16(&mut out, 0);
    put_u64(&mut out, node);
    put_u64(&mut out, meta.size());
    put_u64(&mut out, meta.blocks());
    put_u64(&mut out, 0);
    put_statx_time(&mut out, meta.atime(), meta.atime_nsec());
    let (birth_seconds, birth_nanos) = btime.unwrap_or((0, 0));
    put_statx_time(&mut out, birth_seconds, birth_nanos as i64);
    put_statx_time(&mut out, meta.ctime(), meta.ctime_nsec());
    put_statx_time(&mut out, meta.mtime(), meta.mtime_nsec());
    for _ in 0..4 {
        put_u32(&mut out, 0);
    }
    for _ in 0..14 {
        put_u64(&mut out, 0);
    }
    debug_assert_eq!(out.len(), 288);
    out
}

/// Returns the STATX reply for a socket this device holds.
///
/// Like its GETATTR reply it is never cached.
fn socket_statx_out(node: u64, socket: SocketNode) -> Vec<u8> {
    let mut out = Vec::with_capacity(288);
    put_u64(&mut out, 0);
    put_u32(&mut out, 0);
    put_u32(&mut out, 0);
    put_u64(&mut out, 0);
    put_u64(&mut out, 0);

    put_u32(&mut out, STATX_BASIC_STATS | STATX_BTIME);
    put_u32(&mut out, 4096);
    put_u64(&mut out, 0);
    put_u32(&mut out, 1);
    put_u32(&mut out, socket.uid);
    put_u32(&mut out, socket.gid);
    put_u16(&mut out, socket.mode as u16);
    put_u16(&mut out, 0);
    put_u64(&mut out, node);
    put_u64(&mut out, 0);
    put_u64(&mut out, 0);
    put_u64(&mut out, 0);
    // Access, birth, change and modification time, in that order.
    for (seconds, nanos) in [socket.time, socket.btime, socket.time, socket.time] {
        put_statx_time(&mut out, seconds as i64, i64::from(nanos));
    }
    for _ in 0..4 {
        put_u32(&mut out, 0);
    }
    for _ in 0..14 {
        put_u64(&mut out, 0);
    }
    debug_assert_eq!(out.len(), 288);
    out
}

fn put_statx_time(out: &mut Vec<u8>, seconds: i64, nanos: i64) {
    put_i64(out, seconds);
    put_u32(out, nanos.max(0) as u32);
    put_i32(out, 0);
}

pub(super) fn put_attr(out: &mut Vec<u8>, node: u64, meta: &Stat, guest: GuestAttr) {
    put_u64(out, node);
    put_u64(out, meta.size());
    put_u64(out, meta.blocks());
    put_u64(out, host::nonnegative(meta.atime()));
    put_u64(out, host::nonnegative(meta.mtime()));
    put_u64(out, host::nonnegative(meta.ctime()));
    put_u32(out, meta.atime_nsec().max(0) as u32);
    put_u32(out, meta.mtime_nsec().max(0) as u32);
    put_u32(out, meta.ctime_nsec().max(0) as u32);
    put_u32(out, guest.mode);
    put_u32(out, meta.nlink() as u32);
    put_u32(out, guest.uid);
    put_u32(out, guest.gid);
    put_u32(out, 0); // macOS st_rdev encoding is not Linux-compatible
    put_u32(out, meta.blksize() as u32);
    put_u32(out, 0);
}

#[cfg(test)]
#[allow(clippy::disallowed_methods)]
mod tests {
    use std::fs;
    use std::os::unix::fs::MetadataExt as _;
    use std::path::PathBuf;

    use super::super::testing::*;
    use super::*;

    #[test]
    fn writable_auto_cache_returns_nonzero_timeouts_and_none_returns_zero() {
        let (dir, mut dev) = fixture_with_cache(true, CachePolicy::Auto);
        let etc = lookup_node(&mut dev, FUSE_ROOT_ID, b"etc");
        let lookup = dev.handle_fuse(&request(LOOKUP, etc, b"issue\0"), 4096);
        assert_ne!(
            get_u64(&lookup, OUT_HEADER_LEN + 16),
            Some(0),
            "entry_valid"
        );
        assert_ne!(get_u64(&lookup, OUT_HEADER_LEN + 24), Some(0), "attr_valid");
        let issue = get_u64(&lookup, OUT_HEADER_LEN).unwrap();
        let getattr = dev.handle_fuse(&request(GETATTR, issue, &[]), 4096);
        assert_ne!(
            get_u64(&getattr, OUT_HEADER_LEN),
            Some(0),
            "attr_out attr_valid"
        );
        let _ = fs::remove_dir_all(dir);

        let (dir, mut dev) = fixture_with_cache(true, CachePolicy::None);
        let etc = lookup_node(&mut dev, FUSE_ROOT_ID, b"etc");
        let lookup = dev.handle_fuse(&request(LOOKUP, etc, b"issue\0"), 4096);
        assert_eq!(get_u64(&lookup, OUT_HEADER_LEN + 16), Some(0));
        assert_eq!(get_u64(&lookup, OUT_HEADER_LEN + 24), Some(0));
        let issue = get_u64(&lookup, OUT_HEADER_LEN).unwrap();
        let getattr = dev.handle_fuse(&request(GETATTR, issue, &[]), 4096);
        assert_eq!(get_u64(&getattr, OUT_HEADER_LEN), Some(0));
        let _ = fs::remove_dir_all(dir);
    }

    // The negative reply pads an attribute block it has nothing to fill, so the
    // padding has to stay the size of the block `put_attr` writes.
    #[test]
    fn fuse_attr_len_matches_put_attr() {
        let mut written = Vec::new();
        put_attr(
            &mut written,
            1,
            &Stat::lstat(Path::new("/")).unwrap(),
            GuestAttr {
                mode: 0o644,
                uid: 0,
                gid: 0,
            },
        );
        assert_eq!(written.len(), FUSE_ATTR_LEN);
        assert_eq!(
            negative_entry_out(0).len(),
            entry_out(
                1,
                &Stat::lstat(Path::new("/")).unwrap(),
                0,
                GuestAttr {
                    mode: 0o644,
                    uid: 0,
                    gid: 0,
                },
            )
            .len(),
            "a negative entry is the same size on the wire as a positive one"
        );
    }

    // The private attribute decides what the guest sees as ownership, so a
    // wrong answer reads as a permissions problem rather than a crash.
    #[test]
    fn guest_ownership_survives_a_descriptor_round_trip() {
        let (dir, mut dev) = fixture_with_access(true);

        // CREATE runs initialize_guest_metadata, which writes the attribute.
        let mut create = vec![0u8; 16];
        create[0..4].copy_from_slice(&(LINUX_O_RDWR | LINUX_O_EXCL).to_le_bytes());
        create[4..8].copy_from_slice(&(S_IFREG | 0o640).to_le_bytes());
        create.extend_from_slice(b"owned\0");
        let out = dev.handle_fuse(&request(CREATE, FUSE_ROOT_ID, &create), 4096);
        assert_eq!(get_u32(&out, 4), Some(0));
        let node = get_u64(&out, OUT_HEADER_LEN).unwrap();

        // The mode the guest asked for comes back, not the host's.
        let out = dev.handle_fuse(&request(GETATTR, node, &[0u8; 16]), 4096);
        assert_eq!(get_u32(&out, 4), Some(0));
        let mode = get_u32(&out, OUT_HEADER_LEN + 16 + 60).unwrap();
        assert_eq!(mode & 0o7777, 0o640, "the guest's mode did not survive");
        assert_eq!(mode & S_IFMT, S_IFREG);

        // Change ownership through SETATTR and read it back.
        let mut setattr = vec![0u8; 88];
        setattr[0..4].copy_from_slice(&(FATTR_UID | FATTR_GID).to_le_bytes());
        setattr[76..80].copy_from_slice(&1234u32.to_le_bytes());
        setattr[80..84].copy_from_slice(&5678u32.to_le_bytes());
        let out = dev.handle_fuse(&request(SETATTR, node, &setattr), 4096);
        assert_eq!(get_u32(&out, 4), Some(0));

        let out = dev.handle_fuse(&request(GETATTR, node, &[0u8; 16]), 4096);
        assert_eq!(
            get_u32(&out, OUT_HEADER_LEN + 16 + 68),
            Some(1234),
            "the uid the guest set did not come back"
        );
        assert_eq!(
            get_u32(&out, OUT_HEADER_LEN + 16 + 72),
            Some(5678),
            "the gid the guest set did not come back"
        );
        let _ = fs::remove_dir_all(dir);
    }

    // `O_NOFOLLOW` refuses to open a symlink, and macOS has `O_SYMLINK` to open
    // the link itself. The attribute must land on the link, not on the file it
    // names.
    #[test]
    fn symlink_carries_its_own_xattrs_through_a_descriptor() {
        let (dir, mut dev) = fixture_with_access(true);
        fs::write(dir.join("target"), b"x").unwrap();
        std::os::unix::fs::symlink("target", dir.join("link")).unwrap();
        let link = lookup_node(&mut dev, FUSE_ROOT_ID, b"link");

        let mut set = vec![0u8; 16];
        set[0..4].copy_from_slice(&5u32.to_le_bytes()); // value size
        set.extend_from_slice(b"user.mark\0");
        set.extend_from_slice(b"onlnk");
        assert_eq!(
            get_u32(&dev.handle_fuse(&request(SETXATTR, link, &set), 4096), 4),
            Some(0),
            "setting an xattr on a symlink"
        );

        let mut get = vec![0u8; 8];
        get[0..4].copy_from_slice(&64u32.to_le_bytes());
        get.extend_from_slice(b"user.mark\0");
        let out = dev.handle_fuse(&request(GETXATTR, link, &get), 4096);
        assert_eq!(get_u32(&out, 4), Some(0));
        assert_eq!(&out[OUT_HEADER_LEN..], b"onlnk", "read back from the link");

        // And it is the link's, not the target's. Opening the target directly
        // is the check: the attribute must not be on the file it names.
        let target = File::open(dir.join("target")).unwrap();
        assert!(
            host::fgetxattr(target.as_fd(), b"user.mark").is_err(),
            "the attribute landed on the file the link names"
        );
        let _ = fs::remove_dir_all(dir);
    }

    // The guest can neither write the private attribute nor list it.
    #[test]
    fn private_xattr_is_hidden_from_the_guest() {
        let (dir, mut dev) = fixture_with_access(true);
        let etc = lookup_node(&mut dev, FUSE_ROOT_ID, b"etc");
        let issue = lookup_node(&mut dev, etc, b"issue");

        // A guest may not write it.
        let mut set = vec![0u8; 16];
        set[0..4].copy_from_slice(&4u32.to_le_bytes());
        set.extend_from_slice(HVI_XATTR_LINUX_ATTR);
        set.push(0);
        set.extend_from_slice(b"aaaa");
        assert_eq!(
            i32::from_le_bytes(
                dev.handle_fuse(&request(SETXATTR, issue, &set), 4096)[4..8]
                    .try_into()
                    .unwrap()
            ),
            -EPERM,
            "the guest must not write the device's own attribute"
        );

        // And it does not appear in a listing, even though it is on the file.
        let mut list = vec![0u8; 8];
        list[0..4].copy_from_slice(&1024u32.to_le_bytes());
        let out = dev.handle_fuse(&request(LISTXATTR, issue, &list), 4096);
        assert_eq!(get_u32(&out, 4), Some(0));
        let names = &out[OUT_HEADER_LEN..];
        assert!(
            !names
                .windows(HVI_XATTR_LINUX_ATTR.len())
                .any(|w| w == HVI_XATTR_LINUX_ATTR),
            "the device's own attribute leaked into a guest listing"
        );
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn xattr_prefix_gates_ignore_case() {
        assert!(is_private_xattr(b"com.nofire.hvi.linux-attr"));
        assert!(is_private_xattr(b"COM.NOFIRE.HVI.linux-attr"));
        assert!(!is_private_xattr(b"com.nofire.hv"));
        assert!(!is_private_xattr(b"user.com.nofire.hvi.x"));
        assert!(is_host_xattr(b"com.apple.quarantine"));
        assert!(is_host_xattr(b"COM.Apple.Provenance"));
        assert!(!is_host_xattr(b"com.appl"));
        assert!(!is_host_xattr(b"user.com.apple.x"));
    }

    // Gatekeeper decides from the quarantine attribute whether to assess a file
    // the operator opens. A guest that strips it from a downloaded file, or
    // plants it on another, changes how the host treats that file.
    #[test]
    fn guest_cannot_strip_or_plant_host_quarantine() {
        const QUARANTINE: &[u8] = b"com.apple.quarantine";
        const VALUE: &[u8] = b"0081;5f1a2b3c;Safari;A1B2C3D4";
        fn status(out: &[u8]) -> i32 {
            i32::from_le_bytes(out[4..8].try_into().unwrap())
        }
        let (dir, mut dev) = fixture_with_access(true);
        let etc = lookup_node(&mut dev, FUSE_ROOT_ID, b"etc");
        let issue = lookup_node(&mut dev, etc, b"issue");
        let host = File::open(dir.join("etc/issue")).unwrap();

        // The host's spelling, and one that differs from it in case.
        for name in [QUARANTINE, b"COM.Apple.Quarantine"] {
            let mut set = vec![0u8; 16];
            set[0..4].copy_from_slice(&(VALUE.len() as u32).to_le_bytes());
            set.extend_from_slice(name);
            set.push(0);
            set.extend_from_slice(VALUE);
            let out = dev.handle_fuse(&request(SETXATTR, issue, &set), 4096);
            assert_eq!(
                status(&out),
                -EOPNOTSUPP,
                "the guest planted {}",
                String::from_utf8_lossy(name)
            );
            assert!(
                host::fgetxattr(host.as_fd(), name).is_err(),
                "the attribute reached the host file"
            );
        }

        host::fsetxattr(host.as_fd(), QUARANTINE, VALUE, 0).unwrap();
        for name in [QUARANTINE, b"COM.APPLE.QUARANTINE"] {
            let mut remove = name.to_vec();
            remove.push(0);
            let out = dev.handle_fuse(&request(REMOVEXATTR, issue, &remove), 4096);
            assert_eq!(
                status(&out),
                -EOPNOTSUPP,
                "the guest stripped {}",
                String::from_utf8_lossy(name)
            );
            assert_eq!(host::fgetxattr(host.as_fd(), QUARANTINE).unwrap(), VALUE);
        }

        // The guest cannot read the attribute or find it in the list.
        let mut get = vec![0u8; 8];
        get[0..4].copy_from_slice(&64u32.to_le_bytes());
        get.extend_from_slice(QUARANTINE);
        get.push(0);
        let out = dev.handle_fuse(&request(GETXATTR, issue, &get), 4096);
        assert_eq!(status(&out), -EOPNOTSUPP);
        let mut list = vec![0u8; 8];
        list[0..4].copy_from_slice(&4096u32.to_le_bytes());
        let out = dev.handle_fuse(&request(LISTXATTR, issue, &list), 4096);
        assert_eq!(get_u32(&out, 4), Some(0));
        assert!(
            !out[OUT_HEADER_LEN..]
                .split(|byte| *byte == 0)
                .any(|name| has_prefix_ignore_case(name, b"com.apple.")),
            "the guest listed a com.apple. attribute"
        );

        // An attribute outside the prefix still reaches the host.
        let mut set = vec![0u8; 16];
        set[0..4].copy_from_slice(&(VALUE.len() as u32).to_le_bytes());
        set.extend_from_slice(b"user.origin\0");
        set.extend_from_slice(VALUE);
        let out = dev.handle_fuse(&request(SETXATTR, issue, &set), 4096);
        assert_eq!(get_u32(&out, 4), Some(0));
        assert_eq!(
            host::fgetxattr(host.as_fd(), b"user.origin").unwrap(),
            VALUE
        );
        let mut list = vec![0u8; 8];
        list[0..4].copy_from_slice(&4096u32.to_le_bytes());
        let out = dev.handle_fuse(&request(LISTXATTR, issue, &list), 4096);
        assert!(out[OUT_HEADER_LEN..]
            .split(|byte| *byte == 0)
            .any(|name| name == b"user.origin"));
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn setattr_and_mknod_work_below_a_directory_symlink() {
        let (dir, mut dev) = fixture_with_access(true);
        std::os::unix::fs::symlink("etc", dir.join("include")).unwrap();
        let include = lookup_node(&mut dev, FUSE_ROOT_ID, b"include");

        // MKNOD a regular file through the symlink.
        let mut mknod = vec![0u8; 16];
        mknod[0..4].copy_from_slice(&(S_IFREG | 0o644).to_le_bytes());
        mknod.extend_from_slice(b"made\0");
        assert_eq!(
            get_u32(&dev.handle_fuse(&request(MKNOD, include, &mknod), 4096), 4),
            Some(0),
            "MKNOD below a directory symlink"
        );
        assert!(dir.join("etc/made").is_file());

        // And a FIFO, the other kind this device will create.
        let mut fifo = vec![0u8; 16];
        fifo[0..4].copy_from_slice(&(S_IFIFO | 0o600).to_le_bytes());
        fifo.extend_from_slice(b"pipe\0");
        assert_eq!(
            get_u32(&dev.handle_fuse(&request(MKNOD, include, &fifo), 4096), 4),
            Some(0),
            "MKNOD of a FIFO below a directory symlink"
        );

        // SETATTR the mode of something under the symlink.
        let made = lookup_node(&mut dev, include, b"made");
        let mut setattr = vec![0u8; 88];
        setattr[0..4].copy_from_slice(&FATTR_MODE.to_le_bytes());
        setattr[68..72].copy_from_slice(&0o755u32.to_le_bytes());
        assert_eq!(
            get_u32(&dev.handle_fuse(&request(SETATTR, made, &setattr), 4096), 4),
            Some(0),
            "SETATTR below a directory symlink"
        );
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn setattr_chmod_does_not_follow_a_symlink() {
        let (dir, mut dev) = fixture_with_access(true);
        fs::write(dir.join("target"), b"x").unwrap();
        fs::set_permissions(dir.join("target"), Permissions::from_mode(0o600)).unwrap();
        std::os::unix::fs::symlink("target", dir.join("link")).unwrap();

        let link = lookup_node(&mut dev, FUSE_ROOT_ID, b"link");
        let mut setattr = vec![0u8; 88];
        setattr[0..4].copy_from_slice(&FATTR_MODE.to_le_bytes());
        setattr[68..72].copy_from_slice(&0o777u32.to_le_bytes());
        dev.handle_fuse(&request(SETATTR, link, &setattr), 4096);

        let target_mode = fs::symlink_metadata(dir.join("target")).unwrap().mode() & 0o777;
        assert_eq!(
            target_mode, 0o600,
            "chmod through a symlink changed the file it names"
        );
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn each_export_reports_the_host_users_files_as_its_own_guest_ids() {
        let (_mapped_dir, mut mapped) = fixture_with_access(true);
        mapped.set_guest_ids(GuestIds {
            uid: 1000,
            gid: 100,
        });
        let (_default_dir, mut default) = fixture_with_access(true);
        for (dev, ids) in [(&mut mapped, (1000, 100)), (&mut default, (0, 0))] {
            let etc = lookup_node(dev, FUSE_ROOT_ID, b"etc");
            let issue = lookup_node(dev, etc, b"issue");
            let out = dev.handle_fuse(&request(GETATTR, issue, &[0u8; 16]), 4096);
            assert_eq!(get_u32(&out, 4), Some(0));
            assert_eq!(get_u32(&out, OUT_HEADER_LEN + 16 + 68), Some(ids.0), "uid");
            assert_eq!(get_u32(&out, OUT_HEADER_LEN + 16 + 72), Some(ids.1), "gid");
        }
    }

    // A new hard link attaches a new path to a known inode. So does a host that
    // reuses an inode number for a new file while the guest still holds a
    // lookup of the unlinked one, and then the cached value is wrong.
    #[test]
    fn new_path_for_a_known_inode_drops_the_cached_guest_attribute() {
        let (dir, mut dev) = fixture_with_access(true);
        let etc_node = lookup_node(&mut dev, FUSE_ROOT_ID, b"etc");
        let issue_node = lookup_node(&mut dev, etc_node, b"issue");

        // Populate the cache. The fixture's files are host-created, so this
        // caches "no xattr present".
        let out = dev.handle_fuse(&request(GETATTR, issue_node, &[0u8; 16]), 4096);
        assert_eq!(get_u32(&out, 4), Some(0));
        assert_eq!(get_u32(&out, OUT_HEADER_LEN + 16 + 68), Some(0));

        // Write the attribute directly, not through the device, as a file
        // created into a reused inode would leave it.
        let behind_its_back = File::open(dir.join("etc/issue")).unwrap();
        set_guest_attr(
            behind_its_back.as_fd(),
            GuestAttr {
                mode: S_IFREG | 0o600,
                uid: 4242,
                gid: 4243,
            },
        )
        .unwrap();

        // The reply is still the cached one, since nothing has shown the device
        // that the inode changed.
        let out = dev.handle_fuse(&request(GETATTR, issue_node, &[0u8; 16]), 4096);
        assert_eq!(get_u32(&out, OUT_HEADER_LEN + 16 + 68), Some(0));

        // A second name for the same inode drops the cached value.
        let mut link = Vec::new();
        put_u64(&mut link, issue_node);
        link.extend_from_slice(b"alias\0");
        let out = dev.handle_fuse(&request(LINK, etc_node, &link), 4096);
        assert_eq!(get_u64(&out, OUT_HEADER_LEN), Some(issue_node));

        let out = dev.handle_fuse(&request(GETATTR, issue_node, &[0u8; 16]), 4096);
        assert_eq!(
            get_u32(&out, OUT_HEADER_LEN + 16 + 68),
            Some(4242),
            "stale uid served from the cache after the inode gained a new path"
        );
        assert_eq!(get_u32(&out, OUT_HEADER_LEN + 16 + 72), Some(4243));
        assert_eq!(
            get_u32(&out, OUT_HEADER_LEN + 16 + 60).unwrap() & 0o7777,
            0o600
        );
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn open_handle_survives_unlink_and_supports_setattr() {
        let (dir, mut dev) = fixture_with_access(true);
        let lookup = dev.handle_fuse(&request(LOOKUP, FUSE_ROOT_ID, b"etc\0"), 4096);
        let etc_node = get_u64(&lookup, OUT_HEADER_LEN).unwrap();
        let lookup = dev.handle_fuse(&request(LOOKUP, etc_node, b"issue\0"), 4096);
        let issue_node = get_u64(&lookup, OUT_HEADER_LEN).unwrap();

        let mut open = vec![0u8; 8];
        open[0..4].copy_from_slice(&LINUX_O_RDWR.to_le_bytes());
        let out = dev.handle_fuse(&request(OPEN, issue_node, &open), 4096);
        let fh = get_u64(&out, OUT_HEADER_LEN).unwrap();

        let out = dev.handle_fuse(&request(UNLINK, etc_node, b"issue\0"), 4096);
        assert_eq!(get_u32(&out, 4), Some(0));
        assert!(!dir.join("etc/issue").exists());

        let mut write = vec![0u8; 40];
        write[0..8].copy_from_slice(&fh.to_le_bytes());
        write[16..20].copy_from_slice(&4u32.to_le_bytes());
        write.extend_from_slice(b"kept");
        let out = dev.handle_fuse(&request(WRITE, issue_node, &write), 4096);
        assert_eq!(get_u32(&out, OUT_HEADER_LEN), Some(4));

        let mut setattr = vec![0u8; 88];
        setattr[0..4].copy_from_slice(&(FATTR_SIZE | FATTR_FH).to_le_bytes());
        setattr[8..16].copy_from_slice(&fh.to_le_bytes());
        setattr[16..24].copy_from_slice(&2u64.to_le_bytes());
        let out = dev.handle_fuse(&request(SETATTR, issue_node, &setattr), 4096);
        assert_eq!(get_u32(&out, 4), Some(0));
        // attr_out starts after the response header; size follows nodeid.
        assert_eq!(get_u64(&out, OUT_HEADER_LEN + 16 + 8), Some(2));

        let mut release = vec![0u8; 24];
        release[0..8].copy_from_slice(&fh.to_le_bytes());
        dev.handle_fuse(&request(RELEASE, issue_node, &release), 4096);
        let _ = fs::remove_dir_all(dir);
    }

    // The guest unlinks a file it holds open and, past the attribute validity,
    // asks for its attributes by node id without a handle: the server answers
    // through the open handle, and the node goes away with the FORGET once the
    // guest is done with it.
    #[test]
    fn getattr_after_unlink_answers_through_the_handle() {
        let (dir, mut dev) = fixture_with_access(true);
        let lookup = dev.handle_fuse(&request(LOOKUP, FUSE_ROOT_ID, b"etc\0"), 4096);
        let etc_node = get_u64(&lookup, OUT_HEADER_LEN).unwrap();
        let lookup = dev.handle_fuse(&request(LOOKUP, etc_node, b"issue\0"), 4096);
        let issue_node = get_u64(&lookup, OUT_HEADER_LEN).unwrap();

        let mut open = vec![0u8; 8];
        open[0..4].copy_from_slice(&LINUX_O_RDWR.to_le_bytes());
        let out = dev.handle_fuse(&request(OPEN, issue_node, &open), 4096);
        let fh = get_u64(&out, OUT_HEADER_LEN).unwrap();

        let out = dev.handle_fuse(&request(UNLINK, etc_node, b"issue\0"), 4096);
        assert_eq!(get_u32(&out, 4), Some(0));
        assert!(!dir.join("etc/issue").exists());
        assert!(
            dev.nodes.contains_key(&issue_node),
            "the node outlives the unlink while open"
        );

        // GETATTR by node, no handle: getattr_in is flags, dummy, fh.
        let getattr = vec![0u8; 16];
        let out = dev.handle_fuse(&request(GETATTR, issue_node, &getattr), 4096);
        assert_eq!(get_u32(&out, 4), Some(0), "fstat after unlink answers");
        assert_eq!(
            get_u64(&out, OUT_HEADER_LEN + 16 + 8),
            Some(6),
            "size of hello\\n"
        );

        // SETATTR by node without FATTR_FH: served through the handle too.
        let mut setattr = vec![0u8; 88];
        setattr[0..4].copy_from_slice(&FATTR_SIZE.to_le_bytes());
        setattr[16..24].copy_from_slice(&2u64.to_le_bytes());
        let out = dev.handle_fuse(&request(SETATTR, issue_node, &setattr), 4096);
        assert_eq!(get_u32(&out, 4), Some(0));
        assert_eq!(get_u64(&out, OUT_HEADER_LEN + 16 + 8), Some(2));

        let mut release = vec![0u8; 24];
        release[0..8].copy_from_slice(&fh.to_le_bytes());
        dev.handle_fuse(&request(RELEASE, issue_node, &release), 4096);
        // FORGET with every lookup the guest holds on the node.
        let lookups = dev
            .nodes
            .get(&issue_node)
            .map(|node| node.lookups)
            .unwrap_or(0);
        let mut forget = Vec::new();
        put_u64(&mut forget, lookups);
        dev.handle_fuse(&request(FORGET, issue_node, &forget), 4096);
        assert!(
            !dev.nodes.contains_key(&issue_node),
            "forgotten after release"
        );
        let out = dev.handle_fuse(&request(GETATTR, issue_node, &getattr), 4096);
        assert_eq!(i32::from_le_bytes(out[4..8].try_into().unwrap()), -ENOENT);
        let _ = fs::remove_dir_all(dir);
    }

    // STATX is what the guest sends whenever the requested mask reaches past
    // the basic stats, so an orphan that answers GETATTR and not STATX fails
    // for `stat(1)` and for Rust's `File::metadata` while `fstat` works.
    #[test]
    fn statx_on_an_orphan_answers_through_the_handle() {
        let (dir, mut dev, issue, _fh) = orphan_fixture();
        let out = dev.handle_fuse(&request(STATX, issue, &[0u8; 24]), 4096);
        assert_eq!(get_u32(&out, 4), Some(0), "STATX after unlink");
        assert_eq!(
            get_u64(&out, OUT_HEADER_LEN + 72),
            Some(6),
            "size of hello\\n"
        );
        let _ = fs::remove_dir_all(dir);
    }

    // The xattr handlers resolve through `open_node`, whose orphan fallback
    // serves every one of them.
    #[test]
    fn xattrs_on_an_orphan_answer_through_the_handle() {
        let (dir, mut dev, issue, _fh) = orphan_fixture();

        let mut set = vec![0u8; 16];
        set[0..4].copy_from_slice(&5u32.to_le_bytes());
        set.extend_from_slice(b"user.hvi\0");
        set.extend_from_slice(b"value");
        assert_eq!(
            get_u32(&dev.handle_fuse(&request(SETXATTR, issue, &set), 4096), 4),
            Some(0),
            "SETXATTR after unlink"
        );

        let mut get = vec![0u8; 8];
        get[0..4].copy_from_slice(&64u32.to_le_bytes());
        get.extend_from_slice(b"user.hvi\0");
        let out = dev.handle_fuse(&request(GETXATTR, issue, &get), 4096);
        assert_eq!(get_u32(&out, 4), Some(0), "GETXATTR after unlink");
        assert_eq!(&out[OUT_HEADER_LEN..OUT_HEADER_LEN + 5], b"value");

        let mut list = vec![0u8; 8];
        list[0..4].copy_from_slice(&1024u32.to_le_bytes());
        let out = dev.handle_fuse(&request(LISTXATTR, issue, &list), 4096);
        assert_eq!(get_u32(&out, 4), Some(0), "LISTXATTR after unlink");
        let names = &out[OUT_HEADER_LEN..];
        assert!(
            names
                .windows(b"user.hvi\0".len())
                .any(|w| w == b"user.hvi\0"),
            "the name set above is in the listing"
        );
        let _ = fs::remove_dir_all(dir);
    }

    // The same resolver carries the cached guest attribute, so a SETATTR on an
    // orphan must not write a negative into the node and then serve the host's
    // ownership from it for the rest of the node's life.
    #[test]
    fn setattr_on_an_orphan_keeps_the_guests_ownership() {
        let (dir, mut dev, issue, _fh) = orphan_fixture();

        let mut chown = vec![0u8; 88];
        chown[0..4].copy_from_slice(&(FATTR_UID | FATTR_GID | FATTR_MODE).to_le_bytes());
        chown[68..72].copy_from_slice(&0o600u32.to_le_bytes());
        chown[76..80].copy_from_slice(&1000u32.to_le_bytes());
        chown[80..84].copy_from_slice(&1000u32.to_le_bytes());
        let out = dev.handle_fuse(&request(SETATTR, issue, &chown), 4096);
        assert_eq!(get_u32(&out, 4), Some(0), "chown/chmod of an orphan");

        // Truncating through the same node invalidates the cached attribute and
        // rebuilds it. A rebuild that resolved by path would fail and cache no
        // guest attribute, and every later reply would report the host's uid.
        let mut truncate = vec![0u8; 88];
        truncate[0..4].copy_from_slice(&FATTR_SIZE.to_le_bytes());
        truncate[16..24].copy_from_slice(&2u64.to_le_bytes());
        let out = dev.handle_fuse(&request(SETATTR, issue, &truncate), 4096);
        assert_eq!(get_u32(&out, 4), Some(0));
        assert_eq!(
            get_u32(&out, OUT_HEADER_LEN + 16 + 68),
            Some(1000),
            "the truncate reply still reports the guest's uid"
        );

        let out = dev.handle_fuse(&request(GETATTR, issue, &[0u8; 16]), 4096);
        assert_eq!(get_u32(&out, 4), Some(0));
        assert_eq!(
            get_u32(&out, OUT_HEADER_LEN + 16 + 68),
            Some(1000),
            "and so does every reply after it"
        );
        assert_eq!(
            get_u32(&out, OUT_HEADER_LEN + 16 + 72),
            Some(1000),
            "with the guest's gid"
        );
        let _ = fs::remove_dir_all(dir);
    }

    // The export root has no final component to name, so it cannot be asked
    // through a parent descriptor and is answered from the root itself.
    #[test]
    fn access_answers_for_the_root_and_for_entries() {
        let (dir, mut dev) = fixture_with_access(true);
        let out = dev.handle_fuse(&request(ACCESS, FUSE_ROOT_ID, &[0; 8]), 4096);
        assert_eq!(
            get_u32(&out, 4),
            Some(0),
            "the export root must be reachable"
        );

        let etc = lookup_node(&mut dev, FUSE_ROOT_ID, b"etc");
        let out = dev.handle_fuse(&request(ACCESS, etc, &[0; 8]), 4096);
        assert_eq!(get_u32(&out, 4), Some(0));

        // Write access against a read-only export is still refused.
        let (ro_dir, mut ro) = fixture();
        let mut mask = vec![0u8; 8];
        mask[0..4].copy_from_slice(&2u32.to_le_bytes());
        let out = ro.handle_fuse(&request(ACCESS, FUSE_ROOT_ID, &mask), 4096);
        assert_eq!(get_u32(&out, 4).map(|e| e as i32), Some(-EROFS));

        let _ = fs::remove_dir_all(ro_dir);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn access_reports_a_vanished_entry() {
        let (dir, mut dev) = fixture_with_access(true);
        fs::write(dir.join("doomed"), b"x").unwrap();
        let node = lookup_node(&mut dev, FUSE_ROOT_ID, b"doomed");
        fs::remove_file(dir.join("doomed")).unwrap();
        let out = dev.handle_fuse(&request(ACCESS, node, &[0; 8]), 4096);
        assert_eq!(get_u32(&out, 4).map(|e| e as i32), Some(-ENOENT));
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn setattr_updates_mode_times_and_reports_squashed_owner() {
        let (dir, mut dev) = fixture_with_access(true);
        let etc = lookup_node(&mut dev, FUSE_ROOT_ID, b"etc");
        let issue = lookup_node(&mut dev, etc, b"issue");
        let mut input = vec![0u8; 88];
        input[0..4].copy_from_slice(&(FATTR_MODE | FATTR_ATIME | FATTR_MTIME).to_le_bytes());
        input[32..40].copy_from_slice(&1_700_000_001u64.to_le_bytes());
        input[40..48].copy_from_slice(&1_700_000_002u64.to_le_bytes());
        input[56..60].copy_from_slice(&123u32.to_le_bytes());
        input[60..64].copy_from_slice(&456u32.to_le_bytes());
        input[68..72].copy_from_slice(&0o640u32.to_le_bytes());
        let out = dev.handle_fuse(&request(SETATTR, issue, &input), 4096);
        assert_eq!(get_u32(&out, 4), Some(0));
        let meta = fs::metadata(dir.join("etc/issue")).unwrap();
        assert_eq!(meta.mode() & 0o7777, 0o640);
        assert_eq!(meta.atime(), 1_700_000_001);
        assert_eq!(meta.mtime(), 1_700_000_002);
        assert_eq!(get_u32(&out, OUT_HEADER_LEN + 16 + 68), Some(0));
        assert_eq!(get_u32(&out, OUT_HEADER_LEN + 16 + 72), Some(0));
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn setattr_leaves_host_setugid_bits_alone() {
        let (dir, mut dev) = fixture_with_access(true);
        fs::write(dir.join("etc/passwd-bin"), b"x").unwrap();
        fs::set_permissions(dir.join("etc/passwd-bin"), Permissions::from_mode(0o4755)).unwrap();
        let etc = lookup_node(&mut dev, FUSE_ROOT_ID, b"etc");
        let node = lookup_node(&mut dev, etc, b"passwd-bin");
        let mut input = vec![0u8; 88];
        input[0..4].copy_from_slice(&FATTR_MODE.to_le_bytes());
        input[68..72].copy_from_slice(&0o600u32.to_le_bytes());
        let out = dev.handle_fuse(&request(SETATTR, node, &input), 4096);
        assert_eq!(get_u32(&out, 4), Some(0));
        // The guest sees the mode it asked for; the host keeps its setuid bit.
        assert_eq!(
            get_u32(&out, OUT_HEADER_LEN + 16 + 60).unwrap() & 0o7777,
            0o600
        );
        let host = fs::metadata(dir.join("etc/passwd-bin")).unwrap().mode();
        assert_eq!(host & 0o6000, 0o4000);
        assert_eq!(host & 0o777, 0o600);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn extended_attributes_round_trip() {
        let (dir, mut dev) = fixture_with_access(true);
        let etc = lookup_node(&mut dev, FUSE_ROOT_ID, b"etc");
        let issue = lookup_node(&mut dev, etc, b"issue");
        let mut set = vec![0u8; 16];
        set[0..4].copy_from_slice(&5u32.to_le_bytes());
        set.extend_from_slice(b"user.hvi\0value");
        let out = dev.handle_fuse(&request(SETXATTR, issue, &set), 4096);
        assert_eq!(get_u32(&out, 4), Some(0));

        let mut get = vec![0u8; 8];
        get[0..4].copy_from_slice(&16u32.to_le_bytes());
        get.extend_from_slice(b"user.hvi\0");
        let out = dev.handle_fuse(&request(GETXATTR, issue, &get), 4096);
        assert_eq!(&out[OUT_HEADER_LEN..], b"value");

        let mut list = vec![0u8; 8];
        list[0..4].copy_from_slice(&4096u32.to_le_bytes());
        let out = dev.handle_fuse(&request(LISTXATTR, issue, &list), 8192);
        assert!(out[OUT_HEADER_LEN..]
            .split(|byte| *byte == 0)
            .any(|name| name == b"user.hvi"));

        let out = dev.handle_fuse(&request(REMOVEXATTR, issue, b"user.hvi\0"), 4096);
        assert_eq!(get_u32(&out, 4), Some(0));
        let out = dev.handle_fuse(&request(GETXATTR, issue, &get), 4096);
        assert_eq!(i32::from_le_bytes(out[4..8].try_into().unwrap()), -ENODATA);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn statx_and_statfs_return_real_data() {
        let (dir, mut dev) = fixture_with_access(true);
        let etc = lookup_node(&mut dev, FUSE_ROOT_ID, b"etc");
        let issue = lookup_node(&mut dev, etc, b"issue");
        let out = dev.handle_fuse(&request(STATX, issue, &[0; 24]), 4096);
        assert_eq!(out.len(), OUT_HEADER_LEN + 288);
        assert_eq!(get_u64(&out, OUT_HEADER_LEN + 32 + 32), Some(issue));
        let out = dev.handle_fuse(&request(STATFS, FUSE_ROOT_ID, &[]), 4096);
        assert_eq!(out.len(), OUT_HEADER_LEN + 80);
        assert!(get_u64(&out, OUT_HEADER_LEN).unwrap() > 0);
        assert!(get_u32(&out, OUT_HEADER_LEN + 40).unwrap() > 0);
        let _ = fs::remove_dir_all(dir);
    }

    // STATX and GETATTR answer for the same node, so the root has to reach
    // both. It has no final component, which is the form `node_entry` cannot
    // give.
    #[test]
    fn statx_and_getattr_agree_about_the_root() {
        let (dir, mut dev) = fixture_with_access(false);

        let out = dev.handle_fuse(&request(GETATTR, FUSE_ROOT_ID, &[0u8; 16]), 4096);
        assert_eq!(get_u32(&out, 4), Some(0), "GETATTR of the root");
        let attr_ino = get_u64(&out, OUT_HEADER_LEN + 16).unwrap();

        // `fuse_statx` carries the inode 64 bytes in, where `fuse_attr` has it
        // at 16.
        let out = dev.handle_fuse(&request(STATX, FUSE_ROOT_ID, &[0u8; 16]), 4096);
        assert_eq!(get_u32(&out, 4), Some(0), "STATX of the root");
        let statx_ino = get_u64(&out, OUT_HEADER_LEN + 64).unwrap();

        assert_eq!(attr_ino, statx_ino, "the two disagree about the root");
        let _ = fs::remove_dir_all(dir);
    }

    // A stat that fails for a reason other than "the file is gone" is the
    // guest's answer. Serving it from a descriptor would report success for a
    // path the guest cannot reach.
    #[test]
    fn stat_error_that_is_not_enoent_is_not_masked_by_a_handle() {
        let (dir, mut dev) = fixture_with_access(true);
        let etc = lookup_node(&mut dev, FUSE_ROOT_ID, b"etc");
        let issue = lookup_node(&mut dev, etc, b"issue");
        let _fh = open_rw(&mut dev, issue);

        // The parent becomes a regular file behind the device's back, so the
        // node keeps its path and the walk to it now fails with ENOTDIR. The
        // node is not an orphan: the unlink path never ran.
        fs::remove_file(dir.join("etc/issue")).unwrap();
        fs::remove_dir(dir.join("etc")).unwrap();
        fs::write(dir.join("etc"), b"not a directory\n").unwrap();
        // The device is holding a descriptor for the directory that was there,
        // and a cached descriptor answers without walking. Dropping it is what
        // an eviction would do, and the walk below is then the one the guest's
        // request really makes.
        dev.dirs.forget_subtree(Path::new("etc"));
        assert!(!dev.is_orphan(issue));

        assert_eq!(
            i32::from_le_bytes(
                dev.handle_fuse(&request(GETATTR, issue, &[0u8; 16]), 4096)[4..8]
                    .try_into()
                    .unwrap()
            ),
            -ENOTDIR,
            "an unreachable path answers its own error, not the handle's success"
        );
        let _ = fs::remove_dir_all(dir);
    }

    // A size change arrives with FATTR_SIZE and no FATTR_FH when the guest
    // truncates through a path, as `truncate("/proc/self/fd/N")` does, and the
    // size branch refuses a handle that was not opened for writing. Which
    // handle answers must not depend on hash-map order.
    #[test]
    fn truncate_on_an_orphan_finds_the_writable_handle() {
        let (dir, mut dev) = fixture_with_access(true);
        let etc = lookup_node(&mut dev, FUSE_ROOT_ID, b"etc");
        let issue = lookup_node(&mut dev, etc, b"issue");
        // Five read-only handles around one writable one: without a preference
        // the writable one is found roughly one time in six.
        for _ in 0..4 {
            open_ro(&mut dev, issue);
        }
        let _writable = open_rw(&mut dev, issue);
        open_ro(&mut dev, issue);
        dev.handle_fuse(&request(UNLINK, etc, b"issue\0"), 4096);

        let mut truncate = vec![0u8; 88];
        truncate[0..4].copy_from_slice(&FATTR_SIZE.to_le_bytes());
        truncate[16..24].copy_from_slice(&1u64.to_le_bytes());
        let out = dev.handle_fuse(&request(SETATTR, issue, &truncate), 4096);
        assert_eq!(
            get_u32(&out, 4),
            Some(0),
            "the path form of a truncate must reach the writable handle"
        );
        assert_eq!(get_u64(&out, OUT_HEADER_LEN + 16 + 8), Some(1));
        let _ = fs::remove_dir_all(dir);
    }

    // Opening a FIFO blocks until the other end is opened. The attribute path
    // opens it with the share's server locked, often on a vCPU, so it passes
    // O_NONBLOCK, and a guest that asks about a pipe nobody opens cannot stall
    // its share and that vCPU.
    #[test]
    fn fifo_attributes_do_not_block_the_device() {
        let (dir, mut dev) = fixture_with_access(true);
        let mut mknod = vec![0u8; 16];
        mknod[0..4].copy_from_slice(&(S_IFIFO | 0o600).to_le_bytes());
        mknod.extend_from_slice(b"pipe\0");
        assert_eq!(
            get_u32(
                &dev.handle_fuse(&request(MKNOD, FUSE_ROOT_ID, &mknod), 4096),
                4
            ),
            Some(0)
        );
        let pipe = lookup_node(&mut dev, FUSE_ROOT_ID, b"pipe");

        // No reader and no writer exists for this FIFO. If the open blocked,
        // this test would never return.
        let mut list = vec![0u8; 8];
        list[0..4].copy_from_slice(&256u32.to_le_bytes());
        let out = dev.handle_fuse(&request(LISTXATTR, pipe, &list), 4096);
        assert_eq!(
            get_u32(&out, 4),
            Some(0),
            "listing a FIFO's attributes returned rather than blocking"
        );
        let _ = fs::remove_dir_all(dir);
    }

    /// Returns `request(opcode, node, payload)` sent as `uid` and `gid`.
    fn request_as(opcode: u32, node: u64, payload: &[u8], uid: u32, gid: u32) -> Vec<u8> {
        let mut out = request(opcode, node, payload);
        out[24..28].copy_from_slice(&uid.to_le_bytes());
        out[28..32].copy_from_slice(&gid.to_le_bytes());
        out
    }

    #[test]
    fn restrictive_modes_and_linux_owners_persist_without_locking_out_host() {
        let (dir, mut dev) = fixture_with_access(true);
        let mut mkdir = vec![0u8; 8];
        mkdir[0..4].copy_from_slice(&0u32.to_le_bytes());
        mkdir.extend_from_slice(b"locked\0");
        let out = dev.handle_fuse(&request_as(MKDIR, FUSE_ROOT_ID, &mkdir, 42, 43), 4096);
        assert_eq!(get_u32(&out, 4), Some(0));
        assert_eq!(get_u32(&out, OUT_HEADER_LEN + 40 + 60).unwrap() & 0o7777, 0);
        assert_eq!(get_u32(&out, OUT_HEADER_LEN + 40 + 68), Some(42));
        assert_eq!(get_u32(&out, OUT_HEADER_LEN + 40 + 72), Some(43));

        let host_meta = fs::metadata(dir.join("locked")).unwrap();
        assert_eq!(host_meta.mode() & 0o700, 0o700);
        fs::write(dir.join("locked/host-still-has-access"), b"ok").unwrap();

        let mut reopened =
            Server::new(fs::canonicalize(&dir).unwrap(), true, CachePolicy::Auto).unwrap();
        let lookup = reopened.handle_fuse(&request(LOOKUP, FUSE_ROOT_ID, b"locked\0"), 4096);
        assert_eq!(
            get_u32(&lookup, OUT_HEADER_LEN + 40 + 60).unwrap() & 0o7777,
            0
        );
        assert_eq!(get_u32(&lookup, OUT_HEADER_LEN + 40 + 68), Some(42));
        assert_eq!(get_u32(&lookup, OUT_HEADER_LEN + 40 + 72), Some(43));

        let locked = get_u64(&lookup, OUT_HEADER_LEN).unwrap();
        let mut list = vec![0u8; 8];
        list[0..4].copy_from_slice(&4096u32.to_le_bytes());
        let listed = reopened.handle_fuse(&request(LISTXATTR, locked, &list), 8192);
        assert!(!listed[OUT_HEADER_LEN..]
            .windows(HVI_XATTR_PREFIX.len())
            .any(|window| window == HVI_XATTR_PREFIX));
        let private = reopened.handle_fuse(
            &request(GETXATTR, locked, b"\x04\0\0\0\0\0\0\0com.nofire.hvi.mode\0"),
            4096,
        );
        assert_eq!(
            i32::from_le_bytes(private[4..8].try_into().unwrap()),
            -ENODATA
        );
        let _ = fs::remove_dir_all(dir);
    }

    /// Returns an export, its server, and the node and handle of `etc/issue`
    /// after a lookup and an open for reading and writing.
    fn open_issue() -> (PathBuf, Server, u64, u64) {
        let (dir, mut dev) = fixture_with_access(true);
        let etc = lookup_node(&mut dev, FUSE_ROOT_ID, b"etc");
        let issue = lookup_node(&mut dev, etc, b"issue");
        let fh = open_rw(&mut dev, issue);
        (dir, dev, issue, fh)
    }

    /// Puts another file at `etc/issue` on the host by a rename over the name,
    /// as a host editor's save does.
    fn replace_issue(dir: &Path) {
        let staged = dir.join("etc/issue.new");
        fs::write(&staged, b"written by the host\n").unwrap();
        fs::set_permissions(&staged, Permissions::from_mode(0o644)).unwrap();
        fs::rename(&staged, dir.join("etc/issue")).unwrap();
    }

    /// Returns a SETATTR payload that sets mode 0600, owner 1000:1000 and both
    /// times to 1,000,000,000 s.
    fn setattr_mode_owner_times() -> Vec<u8> {
        let valid = FATTR_MODE | FATTR_UID | FATTR_GID | FATTR_ATIME | FATTR_MTIME;
        let mut input = vec![0u8; 88];
        input[0..4].copy_from_slice(&valid.to_le_bytes());
        input[32..40].copy_from_slice(&1_000_000_000u64.to_le_bytes());
        input[40..48].copy_from_slice(&1_000_000_000u64.to_le_bytes());
        input[68..72].copy_from_slice(&0o600u32.to_le_bytes());
        input[76..80].copy_from_slice(&1000u32.to_le_bytes());
        input[80..84].copy_from_slice(&1000u32.to_le_bytes());
        input
    }

    /// Returns the statuses of setting, reading, listing and removing
    /// `user.hvi` on `node`.
    fn xattr_round(dev: &mut Server, node: u64) -> [i32; 4] {
        let status = |out: Vec<u8>| i32::from_le_bytes(out[4..8].try_into().unwrap());
        let mut set = vec![0u8; 16];
        set[0..4].copy_from_slice(&5u32.to_le_bytes());
        set.extend_from_slice(b"user.hvi\0value");
        let mut get = vec![0u8; 8];
        get[0..4].copy_from_slice(&64u32.to_le_bytes());
        get.extend_from_slice(b"user.hvi\0");
        let mut list = vec![0u8; 8];
        list[0..4].copy_from_slice(&1024u32.to_le_bytes());
        [
            status(dev.handle_fuse(&request(SETXATTR, node, &set), 4096)),
            status(dev.handle_fuse(&request(GETXATTR, node, &get), 4096)),
            status(dev.handle_fuse(&request(LISTXATTR, node, &list), 4096)),
            status(dev.handle_fuse(&request(REMOVEXATTR, node, b"user.hvi\0"), 4096)),
        ]
    }

    // `fstat`, `statx`, `fchmod`, `fchown`, `futimens` and the xattr calls on a
    // descriptor arrive without a handle, so each has to find the file the
    // guest holds open without its name.
    #[test]
    fn open_file_deleted_on_host_keeps_answering_attribute_requests() {
        let (dir, mut dev, issue, _fh) = open_issue();
        fs::remove_file(dir.join("etc/issue")).unwrap();

        let out = dev.handle_fuse(&request(STATX, issue, &[0u8; 24]), 4096);
        assert_eq!(get_u32(&out, 4), Some(0), "STATX");
        assert_eq!(get_u64(&out, OUT_HEADER_LEN + 72), Some(6), "size");

        let out = dev.handle_fuse(&request(SETATTR, issue, &setattr_mode_owner_times()), 4096);
        assert_eq!(get_u32(&out, 4), Some(0), "SETATTR");
        assert_eq!(xattr_round(&mut dev, issue), [0; 4], "the xattr requests");

        let out = dev.handle_fuse(&request(GETATTR, issue, &[0u8; 16]), 4096);
        assert_eq!(get_u32(&out, 4), Some(0), "GETATTR");
        assert_eq!(
            get_u64(&out, OUT_HEADER_LEN + 16 + 32),
            Some(1_000_000_000),
            "mtime"
        );
        assert_eq!(
            get_u32(&out, OUT_HEADER_LEN + 16 + 60).map(|mode| mode & 0o7777),
            Some(0o600)
        );
        assert_eq!(get_u32(&out, OUT_HEADER_LEN + 16 + 68), Some(1000), "uid");
        assert_eq!(get_u32(&out, OUT_HEADER_LEN + 16 + 72), Some(1000), "gid");
        let _ = fs::remove_dir_all(dir);
    }

    // A request that reached the node by its name would answer for the host's
    // file, and would change it.
    #[test]
    fn open_file_replaced_on_host_is_not_confused_with_the_new_file() {
        let (dir, mut dev, issue, _fh) = open_issue();
        replace_issue(&dir);

        let out = dev.handle_fuse(&request(GETATTR, issue, &[0u8; 16]), 4096);
        assert_eq!(get_u32(&out, 4), Some(0), "GETATTR");
        assert_eq!(get_u64(&out, OUT_HEADER_LEN + 16 + 8), Some(6), "size");
        let out = dev.handle_fuse(&request(STATX, issue, &[0u8; 24]), 4096);
        assert_eq!(get_u32(&out, 4), Some(0), "STATX");
        assert_eq!(get_u64(&out, OUT_HEADER_LEN + 72), Some(6), "size");

        let out = dev.handle_fuse(&request(SETATTR, issue, &setattr_mode_owner_times()), 4096);
        assert_eq!(get_u32(&out, 4), Some(0), "SETATTR");
        assert_eq!(get_u32(&out, OUT_HEADER_LEN + 16 + 68), Some(1000), "uid");
        let mut set = vec![0u8; 16];
        set[0..4].copy_from_slice(&5u32.to_le_bytes());
        set.extend_from_slice(b"user.hvi\0value");
        let out = dev.handle_fuse(&request(SETXATTR, issue, &set), 4096);
        assert_eq!(get_u32(&out, 4), Some(0), "SETXATTR");

        // A size change by path, as `truncate("/proc/self/fd/N")` sends it.
        let mut truncate = vec![0u8; 88];
        truncate[0..4].copy_from_slice(&FATTR_SIZE.to_le_bytes());
        truncate[16..24].copy_from_slice(&2u64.to_le_bytes());
        let out = dev.handle_fuse(&request(SETATTR, issue, &truncate), 4096);
        assert_eq!(get_u32(&out, 4), Some(0), "truncate");
        assert_eq!(get_u64(&out, OUT_HEADER_LEN + 16 + 8), Some(2), "size");
        assert_eq!(
            get_u32(&out, OUT_HEADER_LEN + 16 + 68),
            Some(1000),
            "the owner is still the guest's file's"
        );

        let host_path = dir.join("etc/issue");
        assert_eq!(fs::read(&host_path).unwrap(), b"written by the host\n");
        let host_meta = fs::metadata(&host_path).unwrap();
        assert_eq!(
            host_meta.mode() & 0o7777,
            0o644,
            "the host's file keeps its mode"
        );
        assert_ne!(host_meta.mtime(), 1_000_000_000, "and its time");
        let host_file = fs::File::open(&host_path).unwrap();
        assert!(
            stored_guest_attr(host_file.as_fd()).is_none(),
            "and gets no owner record"
        );
        assert!(
            host::fgetxattr(host_file.as_fd(), b"user.hvi").is_err(),
            "and no attribute of the guest's"
        );
        let _ = fs::remove_dir_all(dir);
    }

    // A lookup of the new name finds the node the guest already holds.
    #[test]
    fn open_file_renamed_on_host_keeps_its_node() {
        let (dir, mut dev, issue, _fh) = open_issue();
        fs::rename(dir.join("etc/issue"), dir.join("etc/moved")).unwrap();

        let out = dev.handle_fuse(&request(SETATTR, issue, &setattr_mode_owner_times()), 4096);
        assert_eq!(get_u32(&out, 4), Some(0), "SETATTR");
        assert_eq!(
            fs::metadata(dir.join("etc/moved")).unwrap().mtime(),
            1_000_000_000,
            "the guest's file, under its new name"
        );

        let etc = lookup_node(&mut dev, FUSE_ROOT_ID, b"etc");
        assert_eq!(lookup_node(&mut dev, etc, b"moved"), issue);
        let _ = fs::remove_dir_all(dir);
    }

    // A file with two names stays the file the requests reach when the host
    // replaces the first name, and once the host removes the second too.
    #[test]
    fn open_file_with_two_links_outlives_each_name() {
        let (dir, mut dev, issue, _fh) = open_issue();
        let etc = lookup_node(&mut dev, FUSE_ROOT_ID, b"etc");
        let mut link = issue.to_le_bytes().to_vec();
        link.extend_from_slice(b"alias\0");
        let out = dev.handle_fuse(&request(LINK, etc, &link), 4096);
        assert_eq!(get_u32(&out, 4), Some(0), "LINK");
        assert_eq!(get_u64(&out, OUT_HEADER_LEN), Some(issue));
        let chmod = setattr_mode_owner_times();

        replace_issue(&dir);
        let out = dev.handle_fuse(&request(STATX, issue, &[0u8; 24]), 4096);
        assert_eq!(get_u64(&out, OUT_HEADER_LEN + 72), Some(6), "size");
        let out = dev.handle_fuse(&request(SETATTR, issue, &chmod), 4096);
        assert_eq!(get_u32(&out, 4), Some(0), "SETATTR by the alias");
        assert_eq!(xattr_round(&mut dev, issue), [0; 4], "by the alias");
        // An OPEN goes by the alias too, so it adds a handle on the same file.
        open_rw(&mut dev, issue);
        let alias_meta = fs::metadata(dir.join("etc/alias")).unwrap();
        assert_eq!(alias_meta.mtime(), 1_000_000_000);
        let host_meta = fs::metadata(dir.join("etc/issue")).unwrap();
        assert_eq!(host_meta.mode() & 0o7777, 0o644, "the host's file");

        fs::remove_file(dir.join("etc/alias")).unwrap();
        let out = dev.handle_fuse(&request(STATX, issue, &[0u8; 24]), 4096);
        assert_eq!(get_u32(&out, 4), Some(0), "STATX with no name");
        assert_eq!(get_u64(&out, OUT_HEADER_LEN + 72), Some(6));
        let out = dev.handle_fuse(&request(SETATTR, issue, &chmod), 4096);
        assert_eq!(get_u32(&out, 4), Some(0), "SETATTR with no name");
        assert_eq!(xattr_round(&mut dev, issue), [0; 4], "with no name");
        let host_meta = fs::metadata(dir.join("etc/issue")).unwrap();
        assert_eq!(host_meta.mode() & 0o7777, 0o644, "the host's file");
        let _ = fs::remove_dir_all(dir);
    }

    // An error that is not "no such entry" says the guest cannot reach the
    // path, and a handle must not answer in its place.
    #[test]
    fn unreachable_name_of_an_open_file_answers_its_own_error() {
        let (dir, mut dev, issue, _fh) = open_issue();
        fs::create_dir(dir.join("other")).unwrap();
        let other = lookup_node(&mut dev, FUSE_ROOT_ID, b"other");
        let mut link = issue.to_le_bytes().to_vec();
        link.extend_from_slice(b"alias\0");
        let out = dev.handle_fuse(&request(LINK, other, &link), 4096);
        assert_eq!(get_u32(&out, 4), Some(0), "LINK");

        // One name goes, and the directory of the other becomes a regular file.
        // Dropping the cached descriptor is what an eviction does.
        fs::remove_file(dir.join("etc/issue")).unwrap();
        fs::rename(dir.join("other"), dir.join("moved")).unwrap();
        fs::write(dir.join("other"), b"not a directory\n").unwrap();
        dev.dirs.forget_subtree(Path::new("other"));

        for opcode in [GETATTR, STATX] {
            let out = dev.handle_fuse(&request(opcode, issue, &[0u8; 24]), 4096);
            assert_eq!(
                i32::from_le_bytes(out[4..8].try_into().unwrap()),
                -ENOTDIR,
                "{}",
                opcode_name(opcode)
            );
        }
        let out = dev.handle_fuse(&request(SETATTR, issue, &setattr_mode_owner_times()), 4096);
        assert_eq!(i32::from_le_bytes(out[4..8].try_into().unwrap()), -ENOTDIR);
        let _ = fs::remove_dir_all(dir);
    }

    // The host links by name, so the server has nothing of the guest's to link
    // from, and it must not link the host's file.
    #[test]
    fn link_of_open_file_replaced_on_host_finds_no_entry() {
        let (dir, mut dev, issue, _fh) = open_issue();
        replace_issue(&dir);
        let etc = lookup_node(&mut dev, FUSE_ROOT_ID, b"etc");
        let mut link = issue.to_le_bytes().to_vec();
        link.extend_from_slice(b"keep\0");
        let out = dev.handle_fuse(&request(LINK, etc, &link), 4096);
        assert_eq!(i32::from_le_bytes(out[4..8].try_into().unwrap()), -ENOENT);
        assert!(!dir.join("etc/keep").exists());
        let _ = fs::remove_dir_all(dir);
    }

    // Without a handle the name is all that leads to a file, so the node
    // answers for whatever the name holds.
    #[test]
    fn unopened_file_is_reached_by_its_name_after_a_host_change() {
        let (dir, mut dev) = fixture_with_access(true);
        let etc = lookup_node(&mut dev, FUSE_ROOT_ID, b"etc");
        let issue = lookup_node(&mut dev, etc, b"issue");

        replace_issue(&dir);
        let out = dev.handle_fuse(&request(GETATTR, issue, &[0u8; 16]), 4096);
        assert_eq!(get_u32(&out, 4), Some(0));
        assert_eq!(get_u64(&out, OUT_HEADER_LEN + 16 + 8), Some(20), "size");

        fs::remove_file(dir.join("etc/issue")).unwrap();
        let out = dev.handle_fuse(&request(STATX, issue, &[0u8; 24]), 4096);
        assert_eq!(i32::from_le_bytes(out[4..8].try_into().unwrap()), -ENOENT);
        let _ = fs::remove_dir_all(dir);
    }

    // An OPEN goes by the name, so one through a name the guest still caches
    // opens the host's file under the node of the file the guest holds. The
    // node then stands for both, and requests without a handle follow the name,
    // as they do for a node the guest does not hold. When that handle goes,
    // they reach the guest's own file again.
    #[test]
    fn reopening_replaced_file_by_its_cached_name_follows_the_name() {
        let (dir, mut dev, issue, _fh) = open_issue();
        replace_issue(&dir);
        let out = dev.handle_fuse(&request(GETATTR, issue, &[0u8; 16]), 4096);
        assert_eq!(get_u64(&out, OUT_HEADER_LEN + 16 + 8), Some(6), "size");

        let reopened = open_rw(&mut dev, issue);
        let out = dev.handle_fuse(&request(GETATTR, issue, &[0u8; 16]), 4096);
        assert_eq!(get_u64(&out, OUT_HEADER_LEN + 16 + 8), Some(20), "size");
        let out = dev.handle_fuse(&request(SETATTR, issue, &setattr_mode_owner_times()), 4096);
        assert_eq!(get_u32(&out, 4), Some(0), "SETATTR");
        let host_meta = fs::metadata(dir.join("etc/issue")).unwrap();
        assert_eq!(host_meta.mtime(), 1_000_000_000, "the file at the name");

        release_handle(&mut dev, issue, reopened);
        let out = dev.handle_fuse(&request(GETATTR, issue, &[0u8; 16]), 4096);
        assert_eq!(get_u64(&out, OUT_HEADER_LEN + 16 + 8), Some(6), "size");
        let _ = fs::remove_dir_all(dir);
    }

    // The guest can open a file through a name it looked up before the host
    // replaced the file. Its handle then holds the host's file, which is also
    // what the name leads to. When the host puts the first file back, the name
    // leads away from the file the guest holds.
    #[test]
    fn file_opened_after_host_replaced_it_is_the_one_the_node_serves() {
        let (dir, mut dev) = fixture_with_access(true);
        let etc = lookup_node(&mut dev, FUSE_ROOT_ID, b"etc");
        let issue = lookup_node(&mut dev, etc, b"issue");
        fs::rename(dir.join("etc/issue"), dir.join("etc/issue.bak")).unwrap();
        fs::write(dir.join("etc/issue"), b"written by the host\n").unwrap();
        let _fh = open_rw(&mut dev, issue);
        let out = dev.handle_fuse(&request(GETATTR, issue, &[0u8; 16]), 4096);
        assert_eq!(get_u64(&out, OUT_HEADER_LEN + 16 + 8), Some(20), "size");

        fs::rename(dir.join("etc/issue"), dir.join("etc/issue.new")).unwrap();
        fs::rename(dir.join("etc/issue.bak"), dir.join("etc/issue")).unwrap();
        let out = dev.handle_fuse(&request(GETATTR, issue, &[0u8; 16]), 4096);
        assert_eq!(get_u32(&out, 4), Some(0), "GETATTR");
        assert_eq!(get_u64(&out, OUT_HEADER_LEN + 16 + 8), Some(20), "size");
        let out = dev.handle_fuse(&request(SETATTR, issue, &setattr_mode_owner_times()), 4096);
        assert_eq!(get_u32(&out, 4), Some(0), "SETATTR");
        assert_ne!(
            fs::metadata(dir.join("etc/issue")).unwrap().mtime(),
            1_000_000_000,
            "the file that is back keeps its time"
        );
        assert_eq!(
            fs::metadata(dir.join("etc/issue.new")).unwrap().mtime(),
            1_000_000_000
        );
        let _ = fs::remove_dir_all(dir);
    }

    // With a handle on each of two files and a third file at the name, the name
    // leads to nothing the guest holds. The request then reaches the file the
    // node was looked up as, although only the later handle is writable.
    #[test]
    fn handle_on_the_nodes_own_file_is_preferred_over_a_later_one() {
        let (dir, mut dev) = fixture_with_access(true);
        let etc = lookup_node(&mut dev, FUSE_ROOT_ID, b"etc");
        let issue = lookup_node(&mut dev, etc, b"issue");
        let _first = open_ro(&mut dev, issue);
        replace_issue(&dir);
        let _reopened = open_rw(&mut dev, issue);
        fs::write(dir.join("etc/third"), b"a third file\n").unwrap();
        fs::rename(dir.join("etc/third"), dir.join("etc/issue")).unwrap();

        let out = dev.handle_fuse(&request(GETATTR, issue, &[0u8; 16]), 4096);
        assert_eq!(get_u32(&out, 4), Some(0), "GETATTR");
        assert_eq!(get_u64(&out, OUT_HEADER_LEN + 16 + 8), Some(6), "size");
        let _ = fs::remove_dir_all(dir);
    }

    // A host save that keeps a backup leaves the guest's file under another
    // name. Once the guest knows that name too, the requests without a handle
    // go by it, also while a later handle holds the host's file.
    #[test]
    fn path_to_the_nodes_own_file_is_preferred_over_one_to_a_later_file() {
        let (dir, mut dev, issue, _fh) = open_issue();
        fs::rename(dir.join("etc/issue"), dir.join("etc/issue~")).unwrap();
        fs::write(dir.join("etc/issue"), b"written by the host\n").unwrap();
        let _reopened = open_rw(&mut dev, issue);
        let etc = lookup_node(&mut dev, FUSE_ROOT_ID, b"etc");
        assert_eq!(lookup_node(&mut dev, etc, b"issue~"), issue);

        let out = dev.handle_fuse(&request(GETATTR, issue, &[0u8; 16]), 4096);
        assert_eq!(get_u64(&out, OUT_HEADER_LEN + 16 + 8), Some(6), "size");
        let out = dev.handle_fuse(&request(SETATTR, issue, &setattr_mode_owner_times()), 4096);
        assert_eq!(get_u32(&out, 4), Some(0), "SETATTR");
        assert_ne!(
            fs::metadata(dir.join("etc/issue")).unwrap().mtime(),
            1_000_000_000,
            "the host's file keeps its time"
        );
        let mut link = issue.to_le_bytes().to_vec();
        link.extend_from_slice(b"keep\0");
        let out = dev.handle_fuse(&request(LINK, etc, &link), 4096);
        assert_eq!(get_u32(&out, 4), Some(0), "LINK");
        assert_eq!(fs::read(dir.join("etc/keep")).unwrap(), b"hello\n");
        let _ = fs::remove_dir_all(dir);
    }

    // The owner record is cached on the node, which can stand for two files
    // once the guest reopens a replaced file by its cached name. A reply must
    // not pair one file's size with the other file's owner.
    #[test]
    fn owner_record_follows_the_file_a_reply_is_for() {
        let chown = setattr_mode_owner_times();
        let size = |out: &[u8]| get_u64(out, OUT_HEADER_LEN + 16 + 8);
        let uid = |out: &[u8]| get_u32(out, OUT_HEADER_LEN + 16 + 68);

        // The guest's file has a record, and the host's file has none.
        let (dir, mut dev, issue, fh) = open_issue();
        let out = dev.handle_fuse(&request(SETATTR, issue, &chown), 4096);
        assert_eq!(uid(&out), Some(1000));
        replace_issue(&dir);
        let out = dev.handle_fuse(&request(GETATTR, issue, &[0u8; 16]), 4096);
        assert_eq!((size(&out), uid(&out)), (Some(6), Some(1000)));
        let reopened = open_rw(&mut dev, issue);
        let out = dev.handle_fuse(&request(GETATTR, issue, &[0u8; 16]), 4096);
        assert_eq!(size(&out), Some(20), "the host's file, by its name");
        assert_ne!(uid(&out), Some(1000), "which has no record");
        // No name leads to the guest's file, which a request with its handle
        // still reaches.
        let mut by_handle = vec![0u8; 16];
        by_handle[0..4].copy_from_slice(&FUSE_GETATTR_FH.to_le_bytes());
        by_handle[8..16].copy_from_slice(&fh.to_le_bytes());
        let out = dev.handle_fuse(&request(GETATTR, issue, &by_handle), 4096);
        assert_eq!((size(&out), uid(&out)), (Some(6), Some(1000)));
        release_handle(&mut dev, issue, reopened);
        let out = dev.handle_fuse(&request(GETATTR, issue, &[0u8; 16]), 4096);
        assert_eq!((size(&out), uid(&out)), (Some(6), Some(1000)));
        release_handle(&mut dev, issue, fh);
        let out = dev.handle_fuse(&request(GETATTR, issue, &[0u8; 16]), 4096);
        assert_eq!(size(&out), Some(20), "by the name alone");
        assert_ne!(uid(&out), Some(1000));
        let _ = fs::remove_dir_all(dir);

        // The host's file gets a record through a later handle, and the guest's
        // file has none.
        let (dir, mut dev, issue, _fh) = open_issue();
        replace_issue(&dir);
        let reopened = open_rw(&mut dev, issue);
        let out = dev.handle_fuse(&request(SETATTR, issue, &chown), 4096);
        assert_eq!((size(&out), uid(&out)), (Some(20), Some(1000)));
        release_handle(&mut dev, issue, reopened);
        let out = dev.handle_fuse(&request(GETATTR, issue, &[0u8; 16]), 4096);
        assert_eq!(size(&out), Some(6), "the guest's file, by its handle");
        assert_ne!(uid(&out), Some(1000), "which has no record");
        let _ = fs::remove_dir_all(dir);
    }

    // The guest's file keeps a backup name on the host, and only a later handle
    // on the host's file is open. A lookup of the backup name answers for the
    // guest's file, with that file's owner, and a request for the node still
    // answers for the file the handle holds.
    #[test]
    fn lookup_of_another_name_answers_with_the_owner_of_its_own_file() {
        let (dir, mut dev) = fixture_with_access(true);
        let etc = lookup_node(&mut dev, FUSE_ROOT_ID, b"etc");
        let issue = lookup_node(&mut dev, etc, b"issue");
        let chown = setattr_mode_owner_times();
        let out = dev.handle_fuse(&request(SETATTR, issue, &chown), 4096);
        assert_eq!(get_u32(&out, 4), Some(0), "SETATTR");
        fs::rename(dir.join("etc/issue"), dir.join("etc/issue~")).unwrap();
        fs::write(dir.join("etc/issue"), b"written by the host\n").unwrap();
        let _later = open_rw(&mut dev, issue);

        let entry = dev.handle_fuse(&request(LOOKUP, etc, b"issue~\0"), 4096);
        assert_eq!(get_u64(&entry, OUT_HEADER_LEN), Some(issue), "the node");
        let attr = OUT_HEADER_LEN + 40;
        assert_eq!(get_u64(&entry, attr + 8), Some(6), "size");
        assert_eq!(get_u32(&entry, attr + 68), Some(1000), "uid");
        let out = dev.handle_fuse(&request(GETATTR, issue, &[0u8; 16]), 4096);
        assert_eq!(get_u64(&out, OUT_HEADER_LEN + 16 + 8), Some(20), "size");
        assert_ne!(get_u32(&out, OUT_HEADER_LEN + 16 + 68), Some(1000), "uid");
        let _ = fs::remove_dir_all(dir);
    }

    // A name that leads to the file is used although an earlier name of the
    // node cannot be reached.
    #[test]
    fn reachable_name_of_an_open_file_is_used_past_an_unreachable_one() {
        let (dir, mut dev, issue, _fh) = open_issue();
        fs::create_dir(dir.join("other")).unwrap();
        let other = lookup_node(&mut dev, FUSE_ROOT_ID, b"other");
        let mut link = issue.to_le_bytes().to_vec();
        link.extend_from_slice(b"alias\0");
        let out = dev.handle_fuse(&request(LINK, other, &link), 4096);
        assert_eq!(get_u32(&out, 4), Some(0), "LINK");

        // The directory of the first name becomes a regular file. Dropping the
        // cached descriptor is what an eviction does.
        fs::rename(dir.join("etc"), dir.join("moved")).unwrap();
        fs::write(dir.join("etc"), b"not a directory\n").unwrap();
        dev.dirs.forget_subtree(Path::new("etc"));

        let chown = setattr_mode_owner_times();
        let out = dev.handle_fuse(&request(SETATTR, issue, &chown), 4096);
        assert_eq!(get_u32(&out, 4), Some(0), "SETATTR");
        let alias_meta = fs::metadata(dir.join("other/alias")).unwrap();
        assert_eq!(alias_meta.mtime(), 1_000_000_000);
        let _ = fs::remove_dir_all(dir);
    }

    // A size change without a handle is `truncate` of a name, and is refused as
    // one. With a handle it is `ftruncate` of a descriptor that was not opened
    // for writing.
    #[test]
    fn size_change_by_name_with_only_a_read_only_handle_is_refused() {
        let (dir, mut dev) = fixture_with_access(true);
        let etc = lookup_node(&mut dev, FUSE_ROOT_ID, b"etc");
        let issue = lookup_node(&mut dev, etc, b"issue");
        let fh = open_ro(&mut dev, issue);
        fs::remove_file(dir.join("etc/issue")).unwrap();

        let mut truncate = vec![0u8; 88];
        truncate[0..4].copy_from_slice(&FATTR_SIZE.to_le_bytes());
        let out = dev.handle_fuse(&request(SETATTR, issue, &truncate), 4096);
        assert_eq!(i32::from_le_bytes(out[4..8].try_into().unwrap()), -EACCES);
        truncate[0..4].copy_from_slice(&(FATTR_SIZE | FATTR_FH).to_le_bytes());
        truncate[8..16].copy_from_slice(&fh.to_le_bytes());
        let out = dev.handle_fuse(&request(SETATTR, issue, &truncate), 4096);
        assert_eq!(i32::from_le_bytes(out[4..8].try_into().unwrap()), -EBADF);
        let _ = fs::remove_dir_all(dir);
    }

    // The guest kernel checks the type in a STATX reply against the inode it
    // holds, and a program that asks for the creation time reaches a socket
    // through STATX alone.
    #[test]
    fn statx_of_socket_agrees_with_getattr() {
        let (dir, mut dev) = fixture_with_access(true);
        let mut payload = Vec::new();
        put_u32(&mut payload, S_IFSOCK | 0o700);
        put_u32(&mut payload, 0);
        put_u32(&mut payload, 0);
        put_u32(&mut payload, 0);
        payload.extend_from_slice(b"control.sock\0");
        let out = dev.handle_fuse(&request(MKNOD, FUSE_ROOT_ID, &payload), 4096);
        assert_eq!(get_u32(&out, 4), Some(0), "MKNOD");
        let node = lookup_node(&mut dev, FUSE_ROOT_ID, b"control.sock");
        let mut chown = vec![0u8; 88];
        chown[0..4].copy_from_slice(&(FATTR_UID | FATTR_GID).to_le_bytes());
        chown[76..80].copy_from_slice(&1000u32.to_le_bytes());
        chown[80..84].copy_from_slice(&1001u32.to_le_bytes());
        let out = dev.handle_fuse(&request(SETATTR, node, &chown), 4096);
        assert_eq!(get_u32(&out, 4), Some(0), "SETATTR");

        let attr = dev.handle_fuse(&request(GETATTR, node, &[0u8; 16]), 4096);
        assert_eq!(get_u32(&attr, 4), Some(0), "GETATTR");
        let statx = dev.handle_fuse(&request(STATX, node, &[0u8; 24]), 4096);
        assert_eq!(get_u32(&statx, 4), Some(0), "STATX");
        assert_eq!(statx.len(), OUT_HEADER_LEN + 288);

        let mask = get_u32(&statx, OUT_HEADER_LEN + 32).unwrap();
        assert_eq!(mask, STATX_BASIC_STATS | STATX_BTIME);
        let mode = u32::from(u16::from_le_bytes(
            statx[OUT_HEADER_LEN + 60..OUT_HEADER_LEN + 62]
                .try_into()
                .unwrap(),
        ));
        assert_eq!(mode, S_IFSOCK | 0o700);
        assert_eq!(Some(mode), get_u32(&attr, OUT_HEADER_LEN + 16 + 60));
        assert_eq!(get_u64(&statx, OUT_HEADER_LEN + 64), Some(node), "ino");
        assert_eq!(
            get_u64(&statx, OUT_HEADER_LEN + 64),
            get_u64(&attr, OUT_HEADER_LEN + 16),
        );
        assert_eq!(get_u32(&statx, OUT_HEADER_LEN + 52), Some(1000), "uid");
        assert_eq!(get_u32(&statx, OUT_HEADER_LEN + 56), Some(1001), "gid");
        // Birth time, then the modification time that GETATTR reports too.
        let seconds = get_u64(&attr, OUT_HEADER_LEN + 16 + 32);
        assert_ne!(seconds, Some(0));
        assert_eq!(get_u64(&statx, OUT_HEADER_LEN + 32 + 80), seconds, "btime");
        assert_eq!(get_u64(&statx, OUT_HEADER_LEN + 32 + 112), seconds, "mtime");

        // A `touch` moves the other times and leaves the birth time.
        let mut touch = vec![0u8; 88];
        touch[0..4].copy_from_slice(&FATTR_MTIME.to_le_bytes());
        touch[40..48].copy_from_slice(&1_000_000_000u64.to_le_bytes());
        let out = dev.handle_fuse(&request(SETATTR, node, &touch), 4096);
        assert_eq!(get_u32(&out, 4), Some(0), "SETATTR");
        let statx = dev.handle_fuse(&request(STATX, node, &[0u8; 24]), 4096);
        let touched = Some(1_000_000_000);
        assert_eq!(get_u64(&statx, OUT_HEADER_LEN + 32 + 64), touched, "atime");
        assert_eq!(get_u64(&statx, OUT_HEADER_LEN + 32 + 80), seconds, "btime");
        assert_eq!(get_u64(&statx, OUT_HEADER_LEN + 32 + 96), touched, "ctime");
        assert_eq!(get_u64(&statx, OUT_HEADER_LEN + 32 + 112), touched, "mtime");
        let _ = fs::remove_dir_all(dir);
    }
}
