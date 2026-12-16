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

//! The attribute requests of the FUSE server, and the attributes the guest
//! sees for a host file.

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

// macOS cannot apply arbitrary Linux owners from an unprivileged VMM, and
// applying a guest mode such as 0000 to the host inode would prevent the VMM
// itself from serving later requests. Persist the guest-visible metadata in
// private, no-follow xattrs while retaining host-owner access.
const HVI_XATTR_PREFIX: &[u8] = b"com.nofire.hvi.";

const HVI_XATTR_LINUX_ATTR: &[u8] = b"com.nofire.hvi.linux-attr";

/// Prefix of the attributes macOS reads to decide how it treats a file, such
/// as `com.apple.quarantine`, `com.apple.provenance` and
/// `com.apple.FinderInfo`.
const HOST_XATTR_PREFIX: &[u8] = b"com.apple.";

/// Length of the `HVI_XATTR_LINUX_ATTR` value: mode, uid and gid, each a
/// little-endian `u32`.
const GUEST_ATTR_LEN: usize = 12;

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
pub(super) const WRITABLE_CACHE_SECS: u64 = 5;

/// The same for a read-only share. The guest cannot change what it sees, so
/// the only thing that can make an entry stale is the host, and a minute is
/// the window that buys. This covers entries and attributes, both of which
/// name a file that exists; a name that does not is
/// [`NEGATIVE_CACHE_SECS`].
pub(super) const READ_ONLY_CACHE_SECS: u64 = 60;

/// Seconds the guest may remember that a name was missing.
///
/// Shorter than [`READ_ONLY_CACHE_SECS`], and the same on both share modes,
/// because a cached absence fails differently from a cached presence. A stale
/// positive entry corrects itself the moment the guest uses it: the open
/// reaches this server and gets ENOENT. A stale negative dentry is answered
/// by the guest kernel, so the open fails there and this server never hears
/// about it until the entry expires.
///
/// The read-only argument does not transfer either. A read-only share is one
/// the guest cannot write, which is what makes a long positive validity safe
/// -- but the host can still create the name, and on a read-only share the
/// guest cannot create it itself and drop the dentry that way. The window is
/// longest exactly where the guest has no way out of it.
pub(super) const NEGATIVE_CACHE_SECS: u64 = WRITABLE_CACHE_SECS;

const STATX_BASIC_STATS: u32 = 0x07ff;

const STATX_BTIME: u32 = 0x0800;

/// Wire size of `struct fuse_attr`: six 64-bit fields and ten 32-bit ones.
///
/// Only a reply with no inode to describe needs this, to pad out a block it
/// has nothing to fill. `fuse_attr_len_matches_put_attr` holds it to what
/// [`put_attr`] writes.
pub(super) const FUSE_ATTR_LEN: usize = 6 * 8 + 10 * 4;

#[derive(Clone, Copy)]
pub(super) struct GuestAttr {
    mode: u32,
    uid: u32,
    gid: u32,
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
}

impl Server {
    pub(super) fn getattr(&mut self, node: u64, input: &[u8]) -> Result<Vec<u8>, i32> {
        if let Some((_, socket)) = self.socket_at(node) {
            return Ok(socket_attr_out(node, socket));
        }
        let flags = get_u32(input, 0).unwrap_or(0);
        let fh = get_u64(input, 8).unwrap_or(0);
        let (path, meta) = if flags & FUSE_GETATTR_FH != 0 {
            let handle = self.handles.get(&fh).ok_or(EBADF)?;
            let meta = Stat::of_file(&handle.file)?;
            (handle.path.clone(), meta)
        } else if self.is_orphan(node) {
            let (_, handle) = self.node_handle(node).ok_or(ENOENT)?;
            let meta = Stat::of_file(&handle.file)?;
            (handle.path.clone(), meta)
        } else {
            let path = self.node_path(node)?.to_owned();
            match self.stat_path(&path) {
                Ok(meta) => (path, meta),
                // The file was unlinked on the host while the guest holds it
                // open. FUSE names the inode, this server resolves it by
                // path, and the path is gone -- so once the attribute
                // validity expires, `fstat` on the open descriptor fails
                // while `read` on the same descriptor keeps working. The
                // kernel does not always set FUSE_GETATTR_FH, so the handle
                // has to be found here.
                //
                // ENOENT only. Every other stat error is about the path
                // rather than about the file's absence -- EACCES on a
                // directory whose mode changed, ENOTDIR, ELOOP, EIO -- and
                // answering those from a descriptor would report success for
                // a path the guest genuinely cannot reach. A guest-side
                // unlink never arrives here at all: it empties `paths`, and
                // the `is_orphan` branch above takes it first.
                Err(ENOENT) => {
                    let (_, handle) = self.node_handle(node).ok_or(ENOENT)?;
                    let meta = Stat::of_file(&handle.file)?;
                    (path, meta)
                }
                Err(err) => return Err(err),
            }
        };
        Ok(self.attr_out(node, &path, &meta))
    }

    pub(super) fn setattr(&mut self, node: u64, input: &[u8]) -> Result<Vec<u8>, i32> {
        self.require_writable()?;
        let valid = get_u32(input, 0).ok_or(EINVAL)?;
        // A socket's attributes live in this device, so a chmod or chown of
        // one updates the record instead of reaching for a file that is not
        // there. This is not academic: a program may refuse to use a socket
        // whose directory or mode is not what it left it as.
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
        // An unlinked-but-open node has no path to resolve, so a request that
        // did not carry a handle is served through one of the node's handles.
        let (valid, fh) = if valid & FATTR_FH == 0 && self.is_orphan(node) {
            let (found, _) = self.node_handle(node).ok_or(ENOENT)?;
            (valid | FATTR_FH, found)
        } else {
            (valid, fh)
        };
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

        let path = if valid & FATTR_FH == 0 {
            Some(self.node_path(node)?.to_owned())
        } else {
            None
        };
        // Resolved here, and owned rather than borrowed, because `handle`
        // below holds a borrow of `self.handles` for the rest of the function
        // and the borrowed descriptor form needs `&mut self`. One duplicate on
        // the path that has no file handle, rather than a second lifetime
        // threaded through everything that follows.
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
                    return Err(EBADF);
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
            let mut guest = guest_attr(Some(meta_fd.ok_or(EINVAL)?), &current_meta, self.ids);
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
                guest_attr(Some(meta_fd.ok_or(EINVAL)?), &current_meta, self.ids).mode & 0o7777
            };
            if valid & FATTR_KILL_SUIDGID != 0 {
                new_mode &= !0o6000;
            }
            if !current_meta.is_symlink() {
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
            let mut guest = guest_attr(Some(meta_fd.ok_or(EINVAL)?), &current_meta, self.ids);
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

        // Clone the path out from under `handle` (rather than keep borrowing
        // it) so the borrow of `self.handles` ends here, before the `&mut
        // self` calls below that invalidate the cache and build the reply.
        let (final_path, meta) = if let Some(handle) = handle {
            (handle.path.clone(), Stat::of_file(&handle.file)?)
        } else {
            let final_path = path.as_deref().ok_or(EINVAL)?.to_owned();
            let (dirfd, name) = entry.as_ref().ok_or(EINVAL)?;
            let meta = Stat::at(dirfd.as_fd(), name)?;
            (final_path, meta)
        };
        // A setattr may have written HVI_XATTR_LINUX_ATTR above (uid/gid/mode
        // branches); unconditionally invalidating is simpler than tracking
        // exactly which branch fired, and costs nothing but a HashMap write.
        self.invalidate_guest_attr(node);
        Ok(self.attr_out(node, &final_path, &meta))
    }

    pub(super) fn statx(&mut self, node: u64, input: &[u8]) -> Result<Vec<u8>, i32> {
        let flags = get_u32(input, 0).ok_or(EINVAL)?;
        let fh = get_u64(input, 8).ok_or(EINVAL)?;
        let (path, meta) = if flags & FUSE_GETATTR_FH != 0 {
            let handle = self.handles.get(&fh).ok_or(EBADF)?;
            let meta = Stat::of_file(&handle.file)?;
            (Some(handle.path.clone()), meta)
        } else if self.is_orphan(node) {
            // Same as GETATTR: init advertises minor 39, so the guest sends
            // STATX rather than GETATTR whenever the requested mask reaches
            // past the basic stats -- GNU `stat`, Rust's `File::metadata`,
            // anything asking for STATX_BTIME. Without this an unlinked-but-
            // open file answers `fstat` and fails `statx` on the same
            // descriptor.
            let (_, handle) = self.node_handle(node).ok_or(ENOENT)?;
            let meta = Stat::of_file(&handle.file)?;
            (Some(handle.path.clone()), meta)
        } else {
            let path = self.node_path(node)?.to_owned();
            let meta = self.stat_path(&path)?;
            (Some(path), meta)
        };
        let cache_seconds = self.cache_seconds();
        let guest = self.guest_attr(node, path.as_deref(), &meta);
        Ok(statx_out(node, &meta, cache_seconds, guest))
    }

    pub(super) fn statfs(&self) -> Result<Vec<u8>, i32> {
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
        // Existence only, as before: the guest's own permission model is
        // carried in the private xattr, not in the host's bits.
        //
        // The export root has no final component to name, and it exists by
        // construction -- the constructor opened it. Everything else is asked
        // through its parent's descriptor.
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
    /// Capped at [`NEGATIVE_CACHE_SECS`] on both share modes. `None` disables
    /// it, as it disables every other timeout.
    pub(super) fn negative_cache_seconds(&self) -> u64 {
        self.cache_seconds().min(NEGATIVE_CACHE_SECS)
    }

    /// Returns the attribute reply for `node`.
    ///
    /// Every caller already resolved `path` for the stat that produced
    /// `meta`, so taking it here instead of re-resolving through `node_path`
    /// saves a stat and reports the path `meta` was read from.
    fn attr_out(&mut self, node: u64, path: &Path, meta: &Stat) -> Vec<u8> {
        let cache_seconds = self.cache_seconds();
        let guest = self.guest_attr(node, Some(path), meta);
        attr_out(node, meta, cache_seconds, guest)
    }

    pub(super) fn entry_out(&mut self, node: u64, path: &Path, meta: &Stat) -> Vec<u8> {
        let cache_seconds = self.cache_seconds();
        let guest = self.guest_attr(node, Some(path), meta);
        entry_out(node, meta, cache_seconds, guest)
    }

    /// Cached `com.nofire.hvi.linux-attr` lookup. A getxattr call costs one
    /// syscall on a miss and two on a hit (size probe then read), and this is
    /// asked for on every attribute reply -- caching it on the `Node` turns
    /// that into at most one syscall for the node's whole cached lifetime.
    /// The mode's file-type bits still always come from the live `meta`, only
    /// the permission bits and uid/gid are cached.
    fn guest_attr(&mut self, node: u64, path: Option<&Path>, meta: &Stat) -> GuestAttr {
        if path.is_some() {
            let stored = match self.nodes.get(&node).map(|n| n.guest_attr) {
                Some(Some(cached)) => cached,
                _ => {
                    // A miss opens the entry. The cache is what keeps this off
                    // the hot path: one open per node the first time it is
                    // seen, in place of the getxattr this replaces.
                    let stored = self
                        .open_node(node)
                        .ok()
                        .and_then(|fd| stored_guest_attr(fd.as_fd()));
                    if let Some(n) = self.nodes.get_mut(&node) {
                        n.guest_attr = Some(stored);
                    }
                    stored
                }
            };
            if let Some(mut guest) = stored {
                guest.mode = (meta.mode() & S_IFMT) | (guest.mode & 0o7777);
                return guest;
            }
        }
        GuestAttr {
            mode: meta.mode(),
            uid: host_uid_to_guest(meta.uid(), self.ids),
            gid: host_gid_to_guest(meta.gid(), self.ids),
        }
    }

    /// Drops a node's cached guest attribute after this module writes
    /// `HVI_XATTR_LINUX_ATTR` or otherwise changes what it reports for that
    /// node, so the next attribute reply re-reads it instead of serving the
    /// value from before the change. A no-op on Linux, where the field is
    /// never populated.
    pub(super) fn invalidate_guest_attr(&mut self, node: u64) {
        if let Some(n) = self.nodes.get_mut(&node) {
            n.guest_attr = None;
        }
    }
}

/// The attribute block for a socket this device holds rather than the host.
///
/// Everything a socket inode has is in `SocketNode`; there is no `Metadata` to
/// read because there is no file. Sizes and timestamps are zero, which is what
/// a freshly bound socket looks like anyway, and nothing consults them.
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

/// Returns the reply for a name that does not exist, valid for
/// `cache_seconds`.
///
/// A nodeid of zero is how FUSE spells "no such entry" in a reply the guest is
/// allowed to cache. The attribute block is present because the wire format
/// has a fixed size, and zero because there is no inode to describe.
pub(super) fn negative_entry_out(cache_seconds: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(128);
    put_entry_head(&mut out, 0, 0, cache_seconds, 0);
    out.resize(out.len() + FUSE_ATTR_LEN, 0);
    out
}

pub(super) fn socket_entry_out(node: u64, socket: SocketNode) -> Vec<u8> {
    let mut out = Vec::with_capacity(128);
    // No entry/attribute caching. The guest kernel is the only thing that can
    // tell us a socket has gone, and it does that with UNLINK, so there is
    // nothing to rediscover by expiring the entry -- but a zero timeout keeps
    // the guest asking us rather than trusting a cached negative if a lookup
    // and an unlink race.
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
/// The three replies that use it differ only in what follows and in the
/// validity they claim, so the layout is written once here.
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

pub(super) fn clear_suid_sgid(_path: &Path, file: &File, ids: GuestIds) -> Result<(), i32> {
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

/// Returns whether `name` starts with `prefix`, ignoring ASCII case.
///
/// On a volume that folds case in attribute names, another spelling of a
/// gated name would reach the same attribute.
fn has_prefix_ignore_case(name: &[u8], prefix: &[u8]) -> bool {
    name.get(..prefix.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
}

/// Returns whether `name` is under [`HVI_XATTR_PREFIX`], the record that
/// holds the guest's mode, uid and gid.
fn is_private_xattr(name: &[u8]) -> bool {
    has_prefix_ignore_case(name, HVI_XATTR_PREFIX)
}

/// Returns whether `name` is under [`HOST_XATTR_PREFIX`].
///
/// The guest does not see these names. Gatekeeper and LaunchServices act on
/// them when the operator opens a file, so a guest that adds or removes one
/// changes how the host treats that file. SETXATTR, GETXATTR and REMOVEXATTR
/// answer EOPNOTSUPP, as a Linux filesystem does for a namespace it lacks,
/// and LISTXATTR leaves them out.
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

fn set_guest_attr(fd: BorrowedFd<'_>, guest: GuestAttr) -> Result<(), i32> {
    let mut value = [0u8; GUEST_ATTR_LEN];
    value[0..4].copy_from_slice(&(guest.mode & 0o177777).to_le_bytes());
    value[4..8].copy_from_slice(&guest.uid.to_le_bytes());
    value[8..12].copy_from_slice(&guest.gid.to_le_bytes());
    host::fsetxattr(fd, HVI_XATTR_LINUX_ATTR, &value, 0)
}

pub(super) fn stored_guest_attr(fd: BorrowedFd<'_>) -> Option<GuestAttr> {
    let name = host::xattr_name(HVI_XATTR_LINUX_ATTR).ok()?;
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

pub(super) fn guest_attr(fd: Option<BorrowedFd<'_>>, meta: &Stat, ids: GuestIds) -> GuestAttr {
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

fn host_uid_to_guest(uid: u32, ids: GuestIds) -> u32 {
    if uid == unsafe { libc::geteuid() } {
        ids.uid
    } else {
        uid
    }
}

fn host_gid_to_guest(gid: u32, ids: GuestIds) -> u32 {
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

    // The negative reply pads an attribute block it has nothing to fill, so
    // the padding has to stay the size of the block `put_attr` writes.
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

    /// The guest's own uid, gid and mode survive a round trip now that the
    /// private attribute travels by descriptor.
    ///
    /// This is the attribute that decides what a guest sees as ownership, so a
    /// wrong answer here reads as a permissions problem rather than a crash --
    /// the kind of thing a boot test notices late and a unit test should
    /// notice first.
    #[test]
    fn the_guests_ownership_survives_a_descriptor_round_trip() {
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

    /// A symlink's own extended attributes, by descriptor.
    ///
    /// The plan in #30 expected this one to stay path-based: `O_NOFOLLOW`
    /// refuses to open a symlink, so there seemed to be no descriptor to work
    /// from. macOS has `O_SYMLINK`, which opens the link itself, and that
    /// closes the gap the plan left open. The attribute must land on the link
    /// rather than on the file it names, which is the whole point.
    #[test]
    fn a_symlink_carries_its_own_xattrs_through_a_descriptor() {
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

    /// The private attribute stays hidden, and stays unwritable, now that the
    /// handlers reach the host through a descriptor.
    #[test]
    fn the_private_xattr_is_still_hidden_from_the_guest() {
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

    // Gatekeeper decides from the quarantine attribute whether to assess a
    // file the operator opens. A guest that strips it from a downloaded file,
    // or plants it on another, changes how the host treats that file.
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

    /// SETATTR and MKNOD below a directory symlink, which is where the last
    /// stage of this work broke every other mutation without the suite
    /// noticing. Covered here before the same thing can happen again.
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

    /// SETATTR must not follow a symlink when it changes a mode: the link's
    /// own bits are the target, never those of whatever it names.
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

    // The identity used to be one per process, so two exports could not give
    // the host user's files two different owners.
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

    /// Attaching a previously unseen path to an inode we already know must
    /// drop that node's cached guest attribute.
    ///
    /// That happens for a new hard link, and -- the case that actually
    /// corrupts -- when the host reuses an inode number for a freshly created
    /// file while the guest still holds a lookup reference to the unlinked
    /// one. Before the cache every attribute reply re-read the xattr, so a
    /// stale value was not representable; the cache makes it possible, and
    /// this pins the invalidation that prevents it.
    #[test]
    fn a_new_path_for_a_known_inode_drops_the_cached_guest_attribute() {
        let (dir, mut dev) = fixture_with_access(true);
        let etc_node = lookup_node(&mut dev, FUSE_ROOT_ID, b"etc");
        let issue_node = lookup_node(&mut dev, etc_node, b"issue");

        // Populate the cache. The fixture's files are host-created, so this
        // caches "no xattr present".
        let out = dev.handle_fuse(&request(GETATTR, issue_node, &[0u8; 16]), 4096);
        assert_eq!(get_u32(&out, 4), Some(0));
        assert_eq!(get_u32(&out, OUT_HEADER_LEN + 16 + 68), Some(0));

        // Write the xattr behind the device's back, standing in for what a
        // creation into a reused inode would leave on disk.
        // Opened directly rather than through the device, which is the point:
        // this stands in for something changing the attribute behind its back.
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

        // Still the cached answer: serving the memoised miss is the whole
        // point, and nothing has told us the inode changed identity yet.
        let out = dev.handle_fuse(&request(GETATTR, issue_node, &[0u8; 16]), 4096);
        assert_eq!(get_u32(&out, OUT_HEADER_LEN + 16 + 68), Some(0));

        // A second name for the same inode is that signal.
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

    // The guest unlinks a file it holds open and, past the attribute
    // validity, asks for its attributes by node id without a handle: the
    // server answers through the open handle, and the node goes away with
    // the FORGET once the guest is done with it.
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
        // FORGET with the two lookups the guest holds on the node.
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

    // The xattr handlers resolve through `open_node`, so the orphan fallback in
    // the resolver is what makes all four of them work; one stands for the
    // group.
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

    // The same resolver carries the cached guest attribute, so a SETATTR on
    // an orphan must not write a negative into the node and then serve the
    // host's ownership from it for the rest of the node's life.
    #[test]
    fn setattr_on_an_orphan_keeps_the_guests_ownership() {
        let (dir, mut dev, issue, _fh) = orphan_fixture();

        let mut chown = vec![0u8; 88];
        chown[0..4].copy_from_slice(&(FATTR_UID | FATTR_GID | FATTR_MODE).to_le_bytes());
        chown[68..72].copy_from_slice(&0o600u32.to_le_bytes());
        chown[72..76].copy_from_slice(&1000u32.to_le_bytes());
        chown[76..80].copy_from_slice(&1000u32.to_le_bytes());
        let out = dev.handle_fuse(&request(SETATTR, issue, &chown), 4096);
        assert_eq!(get_u32(&out, 4), Some(0), "chown/chmod of an orphan");

        // Truncating through the same node invalidates the cached attribute
        // and rebuilds it. That rebuild used to resolve by path, fail, and
        // store "no guest attribute" -- after which every reply reported the
        // host's uid rather than the guest's.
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
        let _ = fs::remove_dir_all(dir);
    }

    /// ACCESS had no test either, and the export root is the case most likely
    /// to break: it has no final component to name, so it cannot be asked
    /// through a parent descriptor and is answered from the root itself.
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

    /// A node whose entry has been removed underneath the device answers
    /// ENOENT rather than succeeding on a stale path.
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

        // `fuse_statx` carries the inode 64 bytes in, where `fuse_attr` has
        // it at 16.
        let out = dev.handle_fuse(&request(STATX, FUSE_ROOT_ID, &[0u8; 16]), 4096);
        assert_eq!(get_u32(&out, 4), Some(0), "STATX of the root");
        let statx_ino = get_u64(&out, OUT_HEADER_LEN + 64).unwrap();

        assert_eq!(attr_ino, statx_ino, "the two disagree about the root");
        let _ = fs::remove_dir_all(dir);
    }

    // A stat that fails for a reason other than "the file is gone" is the
    // guest's answer. Serving it from a descriptor would report success for
    // a path the guest genuinely cannot reach.
    #[test]
    fn a_stat_error_that_is_not_enoent_is_not_masked_by_a_handle() {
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
        // The device is holding a descriptor for the directory that was
        // there, and a cached descriptor answers without walking. Dropping it
        // is what an eviction would do, and the walk below is then the one
        // the guest's request really makes.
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
    // truncates through a path -- `truncate("/proc/self/fd/N")` -- and the
    // size branch refuses a handle that was not opened for writing. Which
    // handle answers must not depend on hash-map order.
    #[test]
    fn a_truncate_on_an_orphan_finds_the_writable_handle() {
        let (dir, mut dev) = fixture_with_access(true);
        let etc = lookup_node(&mut dev, FUSE_ROOT_ID, b"etc");
        let issue = lookup_node(&mut dev, etc, b"issue");
        // Five read-only handles around one writable one: without a
        // preference the writable one is found roughly one time in six.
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
    fn a_fifos_attributes_do_not_block_the_device() {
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
}
