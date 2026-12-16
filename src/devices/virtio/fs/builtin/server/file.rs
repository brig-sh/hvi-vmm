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

//! The requests of the FUSE server on an open file.

use std::fs::File;
use std::io;
use std::os::unix::fs::FileExt;
use std::os::unix::io::{AsFd, AsRawFd};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use super::dispatch::{self, Reply, RequestContext};
use super::fuse::*;
use super::host::{self, Stat};
use super::slow::Truncation;
use super::wire::{
    error_response, get_u32, get_u64, put_u32, put_u64, success_response, write_direct_out_header,
};
use super::{attr, Server, MAX_WRITE};
use crate::config::CachePolicy;
use crate::memory::{read_vectored_at_volatile, write_vectored_at_volatile, GuestRam};

/// The offset of the name in the arguments of a CREATE, after its two flag
/// words, its mode and its umask.
pub(super) const CREATE_NAME_OFFSET: usize = 16;

/// An open file description on the host that several handles share.
///
/// An open of an unlinked file duplicates a handle's descriptor, and the
/// handles then share the description and its POSIX locks. Each of them holds
/// an [`Arc`] of this, so the last one left knows that it is the last.
pub(super) struct SharedDescription {
    /// Whether a POSIX lock was made through any of the handles.
    locked: AtomicBool,
}

impl SharedDescription {
    /// Returns a description for a handle that is about to be duplicated.
    ///
    /// `locked` says whether a POSIX lock was made through that handle.
    fn new(locked: bool) -> Self {
        Self {
            locked: AtomicBool::new(locked),
        }
    }

    /// Returns whether a POSIX lock was made through any of the handles.
    fn is_locked(&self) -> bool {
        self.locked.load(Ordering::Relaxed)
    }

    /// Records a POSIX lock made through one of the handles.
    pub(super) fn record_lock(&self) {
        self.locked.store(true, Ordering::Relaxed);
    }

    /// Returns whether `description` belongs to one handle only.
    fn is_last(description: &Arc<Self>) -> bool {
        Arc::strong_count(description) == 1
    }
}

/// An open file of the guest, made by an OPEN or a CREATE.
pub(super) struct Handle {
    /// The open file, which a slow request in progress can keep open after the
    /// handle is released.
    pub(super) file: Arc<File>,
    pub(super) writable: bool,
    /// The flags the guest opened with, kept so that a descriptor parked when
    /// this handle is released is only reused for an open asking for the same.
    open_flags: u32,
    /// What the file read as when this handle was opened: `(dev, ino)`, mode,
    /// uid and gid. Parking the descriptor needs them, and taking them from
    /// the open that already had to look means the release path asks the host
    /// nothing. They can go stale while the handle is open -- a guest chmod
    /// through this device does that -- and a stale set only costs the next
    /// open its reuse, because the parked descriptor then fails its check.
    attrs: HandleAttrs,
    pub(super) path: PathBuf,
    pub(super) temporary_path: Option<PathBuf>,
    /// The FUSE node this handle was opened for. A node the guest unlinks
    /// while holding it open loses its paths but keeps its handles, and every
    /// later request that names the node is answered through one of them.
    pub(super) node: u64,
    /// Whether a POSIX lock request was made through this handle.
    ///
    /// The Linux client sends no F_UNLCK for a POSIX lock when the file is
    /// closed: `fuse_setlk` skips `FL_CLOSE_POSIX`, and it asks for
    /// `FUSE_RELEASE_FLOCK_UNLOCK` only for flock. The lock therefore belongs
    /// to the host descriptor and goes when it is closed, so a descriptor that
    /// has served a lock request is closed at RELEASE instead of parked.
    pub(super) locked: bool,
    /// The open file description that the handle shares with other handles, or
    /// `None` for a handle with a description of its own.
    pub(super) shared_description: Option<Arc<SharedDescription>>,
}

impl Handle {
    /// Returns a handle on `file` for `node`, with no tmpfile to remove and no
    /// lock made through it.
    fn new(
        file: File,
        writable: bool,
        open_flags: u32,
        attrs: HandleAttrs,
        path: PathBuf,
        node: u64,
    ) -> Self {
        Self {
            file: Arc::new(file),
            writable,
            open_flags,
            attrs,
            path,
            temporary_path: None,
            node,
            locked: false,
            shared_description: None,
        }
    }

    /// Returns the host file behind a tmpfile the guest never linked, or
    /// `None` when this handle holds none.
    fn temporary(self) -> Option<PathBuf> {
        self.temporary_path
    }
}

/// What an open was decided on, carried from the open to the park.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct HandleAttrs {
    key: (u64, u64),
    mode: u32,
    uid: u32,
    gid: u32,
    /// Inode change time, seconds and nanoseconds.
    ///
    /// Mode, owner and group are what a host open consults, but they are not
    /// the only things that decide whether it succeeds: `chflags uchg` on
    /// macOS and an ACL change on either platform leave all three alone and
    /// still refuse the open. The host stamps this field on any of them, so
    /// comparing it catches the ones no field list would.
    ctime: (i64, i64),
}

impl HandleAttrs {
    pub(super) fn of(meta: &Stat) -> Self {
        Self {
            key: (meta.dev(), meta.ino()),
            mode: meta.mode(),
            uid: meta.uid(),
            gid: meta.gid(),
            ctime: (meta.ctime(), meta.ctime_nsec()),
        }
    }
}

impl Server {
    /// Serves CREATE, which opens a file in the directory `parent` after making
    /// it when it does not exist.
    ///
    /// A request that would truncate the file a slow request writes is deferred
    /// to the worker; see "Truncation during slow work" in the docs of
    /// [`Server`].
    pub(super) fn create(
        &mut self,
        parent: u64,
        input: &[u8],
        context: RequestContext,
    ) -> Result<Vec<u8>, i32> {
        self.require_writable()?;
        let flags = get_u32(input, 0).ok_or(EINVAL)?;
        let mode = get_u32(input, 4).ok_or(EINVAL)?;
        let open_flags = get_u32(input, 12).ok_or(EINVAL)?;
        let name = dispatch::nul_name(input, CREATE_NAME_OFFSET)?;
        let path = self.child_path(parent, name)?;
        let truncation = self.truncation(flags);
        if truncation == Truncation::Deferred {
            return Err(self.defer_current());
        }
        // The handle holds a descriptor as an OPEN's does. Checked before the
        // file is made, so a refusal leaves nothing behind.
        self.try_reserve_descriptor()?;
        let host_mode = host::creation_mode(mode, false);
        // A file this open makes is not the one a slow request writes.
        let file = {
            let (dirfd, name) = self.path_entry(&self.relative_path(&path)?)?;
            host::open_file_at(dirfd, &name, truncation.host_flags(flags), true, host_mode)?
        };
        if truncation == Truncation::ByDescriptor && !self.try_truncate(&file)? {
            return Err(self.defer_current());
        }
        {
            let (dirfd, name) = self.path_entry(&self.relative_path(&path)?)?;
            attr::initialize_guest_metadata(dirfd, &name, mode, context)?;
        }
        if open_flags & FUSE_OPEN_KILL_SUIDGID != 0 {
            attr::clear_suid_sgid(&path, &file, self.ids)?;
        }
        let meta = Stat::of_file(&file)?;
        let node = self.node_for(path.clone(), &meta);
        self.record_lookup(node);
        let mut out = self.entry_out(node, &path, &meta);
        let attrs = HandleAttrs::of(&meta);
        let writable = flags & LINUX_O_ACCMODE != 0;
        let fh = self.insert_handle(Handle::new(file, writable, flags, attrs, path, node));
        put_open_out(&mut out, fh, self.cache_policy != CachePolicy::None);
        Ok(out)
    }

    /// Serves OPEN of `node`, or OPENDIR when `directory`.
    ///
    /// Only a regular file or a directory is opened. A node whose name is gone
    /// is opened through a handle the guest still holds. A request that would
    /// truncate the file a slow request writes is deferred to the worker; see
    /// "Truncation during slow work" in the docs of [`Server`].
    pub(super) fn open(
        &mut self,
        node: u64,
        input: &[u8],
        directory: bool,
    ) -> Result<Vec<u8>, i32> {
        let flags = get_u32(input, 0).ok_or(EINVAL)?;
        let open_flags = get_u32(input, 4).ok_or(EINVAL)?;
        let wants_write = open_wants_write(flags, open_flags);
        if wants_write && !self.writable {
            return Err(EROFS);
        }
        let truncation = self.truncation(flags);
        if !directory && truncation == Truncation::Deferred {
            return Err(self.defer_current());
        }
        // A node the guest unlinked while holding it open has no name left to
        // open through, but `/proc/self/fd/N` in the guest is a path the
        // kernel resolves into an OPEN on this node. The existing handle's
        // descriptor is the only way to reach the file, so the new handle is
        // a dup of it; that fixes the access mode to the one the first open
        // took, and a request for more than it carries is refused rather than
        // quietly granted.
        if self.is_orphan(node) {
            return self.open_orphan(node, flags, open_flags, directory);
        }
        let path = self.node_path(node)?.to_owned();
        // OPENDIR asks what the node is: it is rare next to OPEN, and
        // `insert_dir_handle` resolves the directory anyway. OPEN does not,
        // because the descriptor below answers the same question for less.
        if directory {
            let meta = self.stat_path(&path)?;
            if !meta.is_dir() {
                return Err(ENOTDIR);
            }
        }
        // A descriptor this device already holds costs the budget nothing when
        // the guest opens it again: it moves from `parked` to a handle. Taking
        // it before the gate below is what keeps a working set larger than the
        // budget from spending the caches on every open.
        let reused = if !directory && self.can_reuse_descriptor(flags, open_flags) {
            self.take_parked(node, flags)
        } else {
            None
        };
        let fh = if directory {
            // Marked as used, so making room does not close the directory about
            // to be opened.
            let relative = self.relative_path(&path)?;
            self.dirs.touch(&relative);
            self.try_reserve_descriptor()?;
            self.insert_dir_handle(&path)?
        } else {
            // Only a regular file may be opened here. Opening anything else has
            // effects of its own: it wakes a host writer blocked on a FIFO, and
            // it runs a device's own open handler. So one `fstatat` checks the
            // type by name before the open, on the directory descriptor the
            // walk resolved. A second check after the open reads the descriptor
            // itself. The handle is built from that descriptor, and the file it
            // refers to cannot be swapped.
            //
            // `host::open_flags` also passes O_NONBLOCK, so a FIFO that does
            // get here comes back at once rather than stalling the share.
            let (file, attrs) = match reused {
                Some(reused) => {
                    // Parked descriptors are only ever taken from a successful
                    // open of a regular file, and the file it refers to cannot
                    // change under it, so the type checks below have already
                    // been made about this descriptor. It is counted in the
                    // budget already.
                    self.parked_hits += 1;
                    reused
                }
                None => {
                    let relative = self.node_relative_path(node)?;
                    let (parent, name) = host::split_entry(&relative)?;
                    // Making room for the open, or for its directory in the
                    // cache, can close a descriptor kept for speed, which can
                    // be another export's. So an open that the type check would
                    // refuse is refused first, with its directory resolved
                    // without taking room in the budget.
                    Stat::at(self.dirs.dir_fd_uncached(parent)?, &name)?.check_regular_file()?;
                    // Marked as used, so making room does not close the
                    // directory the open is about to use.
                    self.dirs.touch(parent);
                    self.try_reserve_descriptor()?;
                    self.parked_misses += 1;
                    let host_flags = truncation.host_flags(flags);
                    let file = {
                        let dirfd = self.dir_fd(parent)?;
                        match host::open_file_at(dirfd, &name, host_flags, false, 0) {
                            Ok(file) => file,
                            // O_NOFOLLOW turns a symlink into ELOOP, and a
                            // special file fails its own way, so the errno the
                            // guest saw when the type was checked ahead of the
                            // open is restored here. Only a failed open pays
                            // for it.
                            Err(err) => return Err(host::open_failure_errno_at(dirfd, &name, err)),
                        }
                    };
                    if truncation == Truncation::ByDescriptor && !self.try_truncate(&file)? {
                        // The open is counted when the worker serves it.
                        self.parked_misses -= 1;
                        return Err(self.defer_current());
                    }
                    let meta = Stat::of_file(&file)?;
                    meta.check_regular_file()?;
                    (file, HandleAttrs::of(&meta))
                }
            };
            if open_flags & FUSE_OPEN_KILL_SUIDGID != 0 {
                attr::clear_suid_sgid(&path, &file, self.ids)?;
                self.invalidate_guest_attr(node);
            }
            // The access mode, like CREATE above and the orphan path below.
            // O_TRUNC and KILL_SUIDGID need write access to do their work but
            // are not a request for it, and `node_handle` prefers a handle
            // flagged writable -- so a read-only handle marked this way is
            // chosen over a genuinely writable one and then fails at the host
            // descriptor.
            self.insert_handle(Handle::new(
                file,
                flags & LINUX_O_ACCMODE != 0,
                flags,
                attrs,
                path,
                node,
            ))
        };
        let mut out = Vec::with_capacity(16);
        put_open_out(&mut out, fh, self.cache_policy != CachePolicy::None);
        Ok(out)
    }

    /// Opens an unlinked-but-open node through a descriptor it already has.
    ///
    /// There is no name to open, so the new handle shares the open file
    /// description of an existing one. `F_DUPFD_CLOEXEC` cannot widen the
    /// access mode, so a request for write access is served only when the
    /// node already has a writable handle to dup, and refused otherwise
    /// rather than answered with a descriptor that would fail at the first
    /// write.
    fn open_orphan(
        &mut self,
        node: u64,
        flags: u32,
        open_flags: u32,
        directory: bool,
    ) -> Result<Vec<u8>, i32> {
        // OPENDIR keeps its handles in a table of its own and RELEASEDIR only
        // looks there, so a dup handed out here would sit in the file table
        // with nothing able to release it, and the count would climb until the
        // guest was refused an open it should have had. A guest kernel does
        // not send O_DIRECTORY for a file, which is why this needs saying: the
        // check is against a guest that does. ENOENT is what the path
        // resolution answered before there was an orphan branch at all.
        if directory {
            return Err(ENOENT);
        }
        let writable = flags & LINUX_O_ACCMODE != 0;
        let wants_write =
            writable || flags & LINUX_O_TRUNC != 0 || open_flags & FUSE_OPEN_KILL_SUIDGID != 0;
        let (fh, handle) = self.node_handle(node).ok_or(ENOENT)?;
        if wants_write && !handle.writable {
            return Err(EACCES);
        }
        // Room is made once the request is known to be served, so one that
        // fails anyway costs the caches nothing. Making room leaves the handles
        // as they are, so `fh` still names the one found above.
        self.try_reserve_descriptor()?;
        let handle = self.handles.get(&fh).ok_or(ENOENT)?;
        let path = handle.path.clone();
        // SAFETY: a descriptor this call owns and hands over.
        let file = File::from(host::dup_cloexec(handle.file.as_fd())?);
        if self.truncation(flags) == Truncation::ByDescriptor {
            if !self.try_truncate(&file)? {
                return Err(self.defer_current());
            }
        } else if flags & LINUX_O_TRUNC != 0 {
            file.set_len(0).map_err(host::guest_errno)?;
        }
        if open_flags & FUSE_OPEN_KILL_SUIDGID != 0 {
            attr::clear_suid_sgid(&path, &file, self.ids)?;
            self.invalidate_guest_attr(node);
        }
        // The attributes come from the descriptor, after any bits the open
        // cleared above. There is no name to stat, and the dup names the same
        // open file the guest already holds.
        let attrs = HandleAttrs::of(&Stat::of_file(&file)?);
        // The access mode the guest asked for, not what the open needed to do.
        // A dup of a writable handle can be written through whatever this open
        // requested, so the handle's own flag is the only thing standing
        // between an O_RDONLY open and a later FUSE_WRITE. O_TRUNC and
        // KILL_SUIDGID need write access to proceed without granting it.
        let mut duplicate = Handle::new(file, writable, flags, attrs, path, node);
        if let Some(original) = self.handles.get_mut(&fh) {
            let locked = original.locked;
            let shared = original
                .shared_description
                .get_or_insert_with(|| Arc::new(SharedDescription::new(locked)));
            duplicate.shared_description = Some(Arc::clone(shared));
        }
        let fh = self.insert_handle(duplicate);
        let mut out = Vec::with_capacity(16);
        put_open_out(&mut out, fh, self.cache_policy != CachePolicy::None);
        Ok(out)
    }

    pub(super) fn read(
        &mut self,
        node: u64,
        input: &[u8],
        capacity: usize,
    ) -> Result<Vec<u8>, i32> {
        let fh = get_u64(input, 0).ok_or(EINVAL)?;
        let offset = get_u64(input, 8).ok_or(EINVAL)?;
        let requested = get_u32(input, 16).ok_or(EINVAL)? as usize;
        let mut out = vec![0u8; requested.min(capacity).min(MAX_WRITE as usize)];
        let n = if let Some(handle) = self.handles.get(&fh) {
            handle
                .file
                .read_at(&mut out, offset)
                .map_err(host::guest_errno)?
        } else if fh == 0 {
            // A zero handle preserves compatibility with the earliest
            // stateless backend and is useful for pre-open protocol tests.
            //
            // It opens through the export's descriptors, like every other
            // opener here (#30). The kernel resolves a cached path string, so a
            // guest that replaces a parent directory with a symlink steers that
            // resolution wherever the symlink points. A descriptor walk chooses
            // every hop itself. `node_entry` has no final component to give for
            // the root, and a READ of it is a READ of a directory either way.
            if node == FUSE_ROOT_ID {
                return Err(EISDIR);
            }
            let (dirfd, name) = self.node_entry(node)?;
            let meta = Stat::at(dirfd, &name)?;
            if !meta.is_file() {
                return Err(if meta.is_dir() { EISDIR } else { EINVAL });
            }
            let file = host::open_file_at(dirfd, &name, 0, false, 0)?;
            file.read_at(&mut out, offset).map_err(host::guest_errno)?
        } else {
            return Err(EBADF);
        };
        out.truncate(n);
        Ok(out)
    }

    pub(super) fn write(&mut self, node: u64, input: &[u8]) -> Result<Vec<u8>, i32> {
        self.require_writable()?;
        let fh = get_u64(input, 0).ok_or(EINVAL)?;
        let offset = get_u64(input, 8).ok_or(EINVAL)?;
        let size = get_u32(input, 16).ok_or(EINVAL)? as usize;
        let write_flags = get_u32(input, 20).ok_or(EINVAL)?;
        if size > MAX_WRITE as usize || input.len() < 40 + size {
            return Err(EINVAL);
        }
        let handle = self.handles.get(&fh).ok_or(EBADF)?;
        if !handle.writable {
            return Err(EBADF);
        }
        let n = handle
            .file
            .write_at(&input[40..40 + size], offset)
            .map_err(host::guest_errno)?;
        if write_flags & FUSE_WRITE_KILL_SUIDGID != 0 {
            let handle = self.handles.get(&fh).ok_or(EBADF)?;
            attr::clear_suid_sgid(&handle.path, &handle.file, self.ids)?;
            self.invalidate_guest_attr(node);
        }
        let mut out = Vec::with_capacity(8);
        put_u32(&mut out, n as u32);
        put_u32(&mut out, 0);
        Ok(out)
    }

    /// The zero-copy READ path: `preadv` straight into the guest's output
    /// descriptors past the 16-byte out-header, instead of `read`'s allocate +
    /// `read_at` + a scatter-copy of the reply.
    ///
    /// `None` means "take the buffered path instead" (via `read` above) --
    /// used for anything this shortcut does not handle, including the
    /// `fh == 0` stateless-read compatibility branch and a chain with more
    /// output descriptors than `IOV_MAX`, so as not to duplicate that
    /// handling here.
    pub(super) fn read_direct(
        &self,
        mem: &GuestRam,
        unique: u64,
        declared: usize,
        input: &[(u64, u32)],
        output: &[(u64, u32)],
        max_out: usize,
    ) -> Option<Reply> {
        // fuse_read_in: fh(8) offset(8) size(4), the fields `read` uses.
        // `declared > total_in` mirrors `handle`'s own top-level check (a guest
        // cannot declare more than it physically supplied); without it this
        // shortcut would accept a malformed request the buffered path has
        // always rejected with EINVAL.
        let total_in: usize = input.iter().map(|(_, len)| *len as usize).sum();
        if declared < IN_HEADER_LEN + 20 || declared > total_in {
            return None;
        }
        let mut args = [0u8; 20];
        dispatch::gather(mem, input, IN_HEADER_LEN, &mut args).ok()?;
        let fh = get_u64(&args, 0)?;
        if fh == 0 {
            return None;
        }
        let offset = get_u64(&args, 8)?;
        let requested = get_u32(&args, 16)? as usize;
        let handle = self.handles.get(&fh)?;

        let capacity = max_out.saturating_sub(OUT_HEADER_LEN);
        let want = requested.min(capacity).min(MAX_WRITE as usize);
        let (buffers, _covered) =
            dispatch::direct_buffers(mem, output, OUT_HEADER_LEN, want).ok()?;

        let n = match read_vectored_at_volatile(&handle.file, &buffers, offset) {
            Ok(n) => n,
            Err(e) => {
                return Some(Reply::Buffered(error_response(
                    unique,
                    host::guest_errno(e),
                )))
            }
        };
        self.record_zero_copy_read();
        match write_direct_out_header(mem, output, unique, (OUT_HEADER_LEN + n) as u32) {
            Ok(()) => Some(Reply::Direct(OUT_HEADER_LEN + n)),
            Err(_) => Some(Reply::Buffered(error_response(unique, EIO))),
        }
    }

    /// The zero-copy WRITE path: `pwritev` straight out of the guest's input
    /// descriptors carrying the payload, instead of concatenating every
    /// input descriptor into one growing `Vec` before a single `write_at`.
    ///
    /// `None` falls back to the buffered `write` above, which re-validates
    /// independently -- this includes the security-relevant bound (`size`
    /// must not exceed what the guest actually declared/supplied), so a
    /// mismatch here is always safe to just defer rather than reject
    /// itself.
    pub(super) fn write_direct(
        &mut self,
        mem: &GuestRam,
        node: u64,
        unique: u64,
        declared: usize,
        input: &[(u64, u32)],
    ) -> Option<Reply> {
        if !self.writable {
            return None;
        }
        // The buffered path reaches this through `require_writable` and the
        // non-read-only check in `handle`. This one reaches neither, so it
        // marks the export dirty and drops what was prepared itself.
        self.dirty = true;
        self.drop_prepared();
        let total_in: usize = input.iter().map(|(_, len)| *len as usize).sum();
        if declared < IN_HEADER_LEN || declared > total_in {
            return None;
        }
        // fuse_write_in: fh(8) offset(8) size(4) write_flags(4), matching
        // `write`'s own field offsets below.
        let mut args = [0u8; 24];
        dispatch::gather(mem, input, IN_HEADER_LEN, &mut args).ok()?;
        let fh = get_u64(&args, 0)?;
        let offset = get_u64(&args, 8)?;
        let size = get_u32(&args, 16)? as usize;
        let write_flags = get_u32(&args, 20)?;

        // The security boundary: a guest must not make the daemon write from
        // outside the descriptors it actually offered. Mirrors `write`'s own
        // `size > MAX_WRITE || input.len() < 40 + size` bound exactly, using
        // `declared` (the guest's own claim) rather than the raw descriptor
        // byte count, since trailing descriptor slack past `declared` is not
        // part of the logical request either.
        if size > MAX_WRITE as usize || declared < IN_HEADER_LEN + 40 + size {
            return None;
        }

        let handle = self.handles.get(&fh)?;
        if !handle.writable {
            return None;
        }
        let (buffers, covered) =
            dispatch::direct_buffers(mem, input, IN_HEADER_LEN + 40, size).ok()?;
        if covered < size {
            return None;
        }
        let n = match write_vectored_at_volatile(&handle.file, &buffers, offset) {
            Ok(n) => n,
            Err(e) => {
                return Some(Reply::Buffered(error_response(
                    unique,
                    host::guest_errno(e),
                )))
            }
        };
        self.record_zero_copy_write();
        if write_flags & FUSE_WRITE_KILL_SUIDGID != 0 {
            if let Some(handle) = self.handles.get(&fh) {
                if let Err(errno) = attr::clear_suid_sgid(&handle.path, &handle.file, self.ids) {
                    return Some(Reply::Buffered(error_response(unique, errno)));
                }
            }
            self.invalidate_guest_attr(node);
        }
        let mut payload = Vec::with_capacity(8);
        put_u32(&mut payload, n as u32);
        put_u32(&mut payload, 0);
        Some(Reply::Buffered(success_response(unique, &payload)))
    }

    /// Serves RELEASE, which closes a handle.
    ///
    /// The handle's locks are given up. A temporary file is removed, and the
    /// descriptor of any other file is parked for the next open of it when it
    /// can be used again.
    pub(super) fn release(&mut self, input: &[u8]) -> Result<Vec<u8>, i32> {
        let fh = get_u64(input, 0).ok_or(EINVAL)?;
        let flags = get_u32(input, 12).unwrap_or(0);
        let handle = self.handles.remove(&fh).ok_or(EBADF)?;
        self.release_node(handle.node);
        // A POSIX lock is unlocked here, because a slow request in progress can
        // keep the file open past this release, and the lock with it. The POSIX
        // locks of handles that share a description are unlocked when the last
        // of those handles is released.
        let (locked, last) = match &handle.shared_description {
            Some(shared) => (shared.is_locked(), SharedDescription::is_last(shared)),
            None => (handle.locked, true),
        };
        if locked && last {
            host::unlock_posix(&handle.file);
        }
        if flags & FUSE_RELEASE_FLOCK_UNLOCK != 0 {
            let result = unsafe { libc::flock(handle.file.as_raw_fd(), libc::LOCK_UN) };
            if result != 0 {
                return Err(host::guest_errno(io::Error::last_os_error()));
            }
        }
        if handle.temporary_path.is_some() {
            self.remove_temporary(handle)?;
            return Ok(Vec::new());
        }
        // The descriptor is kept for the guest's next open of the same file
        // rather than closed here. One that carried a lock is closed.
        if self.cache_policy != CachePolicy::None
            && flags & FUSE_RELEASE_FLOCK_UNLOCK == 0
            && !locked
        {
            // A writable handle's attributes are read afresh rather than
            // reused from what the open decided on. The guest's own writes
            // through it move the inode change time, so attributes taken at
            // OPEN no longer describe the file by the time it is parked, and
            // the next open would compare against them and miss. A build
            // writes an object and reopens it, which is exactly that sequence.
            //
            // Nothing the guest can do through a read-only handle moves any of
            // these fields, so that handle pays nothing: one `fstat` per
            // writable park, against one host open per reopen of a file the
            // guest wrote.
            let attrs = if handle.writable {
                Stat::of_file(&handle.file)
                    .map(|meta| HandleAttrs::of(&meta))
                    .unwrap_or(handle.attrs)
            } else {
                handle.attrs
            };
            // A slow request that still uses the file keeps it, and the
            // descriptor closes with that request.
            if let Ok(file) = Arc::try_unwrap(handle.file) {
                self.park_descriptor(handle.node, handle.open_flags, attrs, file);
            }
        }
        Ok(Vec::new())
    }

    /// Removes the tmpfile a released handle owned, through the descriptor of
    /// the directory it was created in.
    ///
    /// The directory is resolved without taking room in the budget, because the
    /// handle's own descriptor is about to close. Making room would close a
    /// descriptor kept for speed, possibly another export's.
    pub(super) fn remove_temporary(&mut self, handle: Handle) -> Result<(), i32> {
        let Some(path) = handle.temporary() else {
            return Ok(());
        };
        let relative = self.relative_path(&path)?;
        // The name can have moved out from under the handle, which is the
        // guest's own doing and not something it can act on: RELEASE answers
        // for the descriptor, and the removal is this device's tidying.
        let (dirfd, name) = match self.path_entry_uncached(&relative) {
            Ok(entry) => entry,
            Err(ENOENT) | Err(ENOTDIR) => return Ok(()),
            Err(err) => return Err(err),
        };
        match host::unlinkat(dirfd, &name, false) {
            Err(err) if err != ENOENT => Err(err),
            _ => Ok(()),
        }
    }

    pub(super) fn flush(&self, input: &[u8]) -> Result<Vec<u8>, i32> {
        let fh = get_u64(input, 0).ok_or(EINVAL)?;
        if !self.handles.contains_key(&fh) {
            return Err(EBADF);
        }
        // FUSE_FLUSH is close(2) error propagation, not durability. Individual
        // writes are already reported synchronously; FSYNC does the host sync.
        Ok(Vec::new())
    }

    pub(super) fn poll(&self, input: &[u8]) -> Result<Vec<u8>, i32> {
        let fh = get_u64(input, 0).ok_or(EINVAL)?;
        if !self.handles.contains_key(&fh) && !self.dir_handles.contains_key(&fh) {
            return Err(EBADF);
        }
        let events = get_u32(input, 20).ok_or(EINVAL)?;
        let mut out = Vec::with_capacity(8);
        put_u32(&mut out, events);
        put_u32(&mut out, 0);
        Ok(out)
    }

    pub(super) fn lseek(&self, input: &[u8]) -> Result<Vec<u8>, i32> {
        let fh = get_u64(input, 0).ok_or(EINVAL)?;
        let offset = get_u64(input, 8).ok_or(EINVAL)?;
        let whence = get_u32(input, 16).ok_or(EINVAL)?;
        let handle = self.handles.get(&fh).ok_or(EBADF)?;
        let host_whence = match whence {
            0 => libc::SEEK_SET,
            1 => libc::SEEK_CUR,
            2 => libc::SEEK_END,
            3 => libc::SEEK_DATA,
            4 => libc::SEEK_HOLE,
            _ => return Err(EINVAL),
        };
        let offset = i64::try_from(offset).map_err(|_| EFBIG)?;
        let result = unsafe { libc::lseek(handle.file.as_raw_fd(), offset, host_whence) };
        if result < 0 {
            return Err(host::guest_errno(io::Error::last_os_error()));
        }
        let mut out = Vec::with_capacity(8);
        put_u64(&mut out, result as u64);
        Ok(out)
    }

    pub(super) fn tmpfile(
        &mut self,
        parent: u64,
        input: &[u8],
        context: RequestContext,
    ) -> Result<Vec<u8>, i32> {
        self.require_writable()?;
        let flags = get_u32(input, 0).ok_or(EINVAL)?;
        let mode = get_u32(input, 4).ok_or(EINVAL)?;
        let parent_path = self.node_path(parent)?.to_owned();
        // As CREATE: the handle holds a descriptor.
        self.try_reserve_descriptor()?;
        let id = self.next_tmpfile;
        self.next_tmpfile = self.next_tmpfile.saturating_add(1).max(1);
        let path = parent_path.join(format!(".hvi-tmp-{}-{id}", std::process::id()));
        let file = {
            let (dirfd, name) = self.path_entry(&self.relative_path(&path)?)?;
            host::open_file_at(
                dirfd,
                &name,
                flags | LINUX_O_EXCL,
                true,
                host::creation_mode(mode, false),
            )?
        };
        {
            let (dirfd, name) = self.path_entry(&self.relative_path(&path)?)?;
            attr::initialize_guest_metadata(dirfd, &name, mode, context)?;
        }
        let meta = Stat::of_file(&file)?;
        let node = self.node_for(path.clone(), &meta);
        self.record_lookup(node);
        let mut out = self.entry_out(node, &path, &meta);
        let attrs = HandleAttrs::of(&meta);
        let handle = Handle {
            temporary_path: Some(path.clone()),
            ..Handle::new(file, true, flags, attrs, path, node)
        };
        let fh = self.insert_handle(handle);
        put_open_out(&mut out, fh, false);
        Ok(out)
    }
}

/// Returns whether an OPEN with these `fuse_open_in` flags may change the
/// file, by writing to it, truncating it or clearing its set-id bits.
pub(super) fn open_wants_write(flags: u32, open_flags: u32) -> bool {
    flags & LINUX_O_ACCMODE != 0
        || flags & LINUX_O_TRUNC != 0
        || open_flags & FUSE_OPEN_KILL_SUIDGID != 0
}

/// Appends a `fuse_open_out` for `fh`, keeping the file's pages cached when
/// `cache` is set.
///
/// A directory reaches this only under `cache=none`, which caches nothing. A
/// caching share answers OPENDIR with ENOSYS, and the kernel then sets
/// FOPEN_CACHE_DIR and FOPEN_KEEP_CACHE on the directory itself.
fn put_open_out(out: &mut Vec<u8>, fh: u64, cache: bool) {
    put_u64(out, fh);
    // Attribute and entry timeouts stay short, so host-side changes are
    // still rediscovered.
    put_u32(out, if cache { 1 << 1 } else { 0 }); // FOPEN_KEEP_CACHE
    put_u32(out, 0); // backing_id (signed on the wire, zero means none)
}

#[cfg(test)]
#[allow(clippy::disallowed_methods)]
mod tests {
    use std::ffi::CString;
    use std::fs;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::MetadataExt as _;
    use std::path::Path;

    use super::super::testing::*;
    use super::*;

    /// Creates `path` on the host and returns the node for it, looking up
    /// each component from the export root the way a guest does.
    fn lookup_node_or_create(dev: &mut Server, root: &Path, path: &Path) -> u64 {
        fs::create_dir_all(path).unwrap();
        let relative = path.strip_prefix(root).expect("inside the export");
        let mut node = FUSE_ROOT_ID;
        for part in relative.components() {
            node = lookup_node(dev, node, part.as_os_str().as_bytes());
        }
        node
    }

    /// Opens, reads and closes every file once, the way a compiler reads a
    /// header it has read before. Returns the host operations it spent.
    fn open_round_cost(dev: &mut Server, files: &[u64]) -> u64 {
        let spent = || host::HOST_META_OPS.with(std::cell::Cell::get);
        let start = spent();
        for &node in files {
            let mut input = vec![0u8; 8];
            input[0..4].copy_from_slice(&0u32.to_le_bytes()); // O_RDONLY
            let out = dev.handle_fuse(&request(OPEN, node, &input), 4096);
            assert_eq!(get_u32(&out, 4), Some(0), "OPEN failed");
            let fh = get_u64(&out, OUT_HEADER_LEN).unwrap();

            let mut read = vec![0u8; 40];
            read[0..8].copy_from_slice(&fh.to_le_bytes());
            read[16..20].copy_from_slice(&8u32.to_le_bytes());
            let out = dev.handle_fuse(&request(READ, node, &read), 4096);
            assert_eq!(get_u32(&out, 4), Some(0), "READ failed");

            let mut flush = vec![0u8; 24];
            flush[0..8].copy_from_slice(&fh.to_le_bytes());
            let out = dev.handle_fuse(&request(FLUSH, node, &flush), 4096);
            assert_eq!(get_u32(&out, 4), Some(0), "FLUSH failed");

            let mut release = vec![0u8; 24];
            release[0..8].copy_from_slice(&fh.to_le_bytes());
            let out = dev.handle_fuse(&request(RELEASE, node, &release), 4096);
            assert_eq!(get_u32(&out, 4), Some(0), "RELEASE failed");
        }
        spent() - start
    }

    // What a build spends most of its requests on: opening the same files
    // again and again.
    //
    // The macro workload's exit report has OPEN at 726,175 requests and
    // 12.9 s of service time against 730,167 RELEASE requests costing 0.67 s,
    // on a tree of 87,101 files. Eight opens per file is a compiler
    // re-reading the same headers, and each one pays for a host open and a
    // host close. This drives that shape with no guest in the way.
    //
    // The tree is nested `DEPTH` directories deep, because the open path
    // resolves a full path and a deep one costs more than a shallow one.
    //
    // Run with:
    //   cargo test --release -- --ignored --nocapture bench_open_workload
    #[test]
    #[ignore]
    fn bench_open_workload() {
        // Enough files that the parked set is the size a real build reaches.
        // At 200 this benchmark could not see an eviction order that was
        // scanned on every hit; at 4,000 that cost 9.5 us of the 9.7 us an
        // open took, and the macro workload agreed to within 4 percent.
        const FILES: usize = 4000;
        const ROUNDS: usize = 3;
        const DEPTH: usize = 8;
        // More directories than `dir_cache_limit` holds, so resolving a path
        // costs what it costs in a real tree rather than always hitting a warm
        // cache.
        const DIRS: usize = 200;

        let (dir, mut dev) = fixture_with_access(true);
        let mut root = dir.join("tree");
        for i in 0..DEPTH {
            root = root.join(format!("d{i}"));
        }
        // Spread over more directories than the descriptor cache holds, the
        // way a source tree is. One directory keeps that cache permanently
        // warm and hides what resolving a path costs.
        let tree_node = lookup_node_or_create(&mut dev, &dir, &root);
        let mut files = Vec::with_capacity(FILES);
        for d in 0..DIRS {
            let sub = root.join(format!("sub-{d:04}"));
            fs::create_dir_all(&sub).unwrap();
            let sub_node = lookup_node(&mut dev, tree_node, format!("sub-{d:04}").as_bytes());
            for i in 0..FILES / DIRS {
                fs::write(sub.join(format!("file-{i:04}")), b"xxxxxxxx").unwrap();
                files.push(lookup_node(
                    &mut dev,
                    sub_node,
                    format!("file-{i:04}").as_bytes(),
                ));
            }
        }
        // One open-read-close of every file, so the host's name cache and the
        // device's directory descriptors are warm before the clock starts.
        open_round_cost(&mut dev, &files);

        let start = std::time::Instant::now();
        let mut cost = 0u64;
        for _ in 0..ROUNDS {
            cost = open_round_cost(&mut dev, &files);
        }
        let elapsed = start.elapsed();
        let opens = (FILES * ROUNDS) as u64;
        println!(
            "BENCH open: {} opens in {:.3} ms => {:.2} us/open",
            opens,
            elapsed.as_secs_f64() * 1e3,
            elapsed.as_secs_f64() * 1e6 / opens as f64
        );
        println!(
            "BENCH open: {} host ops per round ({:.2} per open x {FILES})",
            cost,
            cost as f64 / FILES as f64,
        );
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn open_keep_cache_flag_follows_cache_policy() {
        const FOPEN_KEEP_CACHE: u32 = 1 << 1;
        let mut open = vec![0u8; 8];
        open[0..4].copy_from_slice(&LINUX_O_RDWR.to_le_bytes());

        let (dir, mut dev) = fixture_with_cache(true, CachePolicy::Auto);
        let etc = lookup_node(&mut dev, FUSE_ROOT_ID, b"etc");
        let issue = lookup_node(&mut dev, etc, b"issue");
        let opened = dev.handle_fuse(&request(OPEN, issue, &open), 4096);
        assert_eq!(get_u32(&opened, OUT_HEADER_LEN + 8), Some(FOPEN_KEEP_CACHE));
        let _ = fs::remove_dir_all(dir);

        let (dir, mut dev) = fixture_with_cache(true, CachePolicy::None);
        let etc = lookup_node(&mut dev, FUSE_ROOT_ID, b"etc");
        let issue = lookup_node(&mut dev, etc, b"issue");
        let opened = dev.handle_fuse(&request(OPEN, issue, &open), 4096);
        assert_eq!(get_u32(&opened, OUT_HEADER_LEN + 8), Some(0));
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn create_write_sync_and_release() {
        let (dir, mut dev) = fixture_with_access(true);
        let mut create = vec![0u8; 16];
        create[0..4].copy_from_slice(&(LINUX_O_RDWR | LINUX_O_EXCL).to_le_bytes());
        create[4..8].copy_from_slice(&(S_IFREG | 0o640).to_le_bytes());
        create.extend_from_slice(b"created\0");
        let out = dev.handle_fuse(&request(CREATE, FUSE_ROOT_ID, &create), 4096);
        assert_eq!(get_u32(&out, 4), Some(0));
        let node = get_u64(&out, OUT_HEADER_LEN).unwrap();
        let fh = get_u64(&out, OUT_HEADER_LEN + 128).unwrap();

        let mut write = vec![0u8; 40];
        write[0..8].copy_from_slice(&fh.to_le_bytes());
        write[8..16].copy_from_slice(&3u64.to_le_bytes());
        write[16..20].copy_from_slice(&5u32.to_le_bytes());
        write.extend_from_slice(b"hello");
        let out = dev.handle_fuse(&request(WRITE, node, &write), 4096);
        assert_eq!(get_u32(&out, 4), Some(0));
        assert_eq!(get_u32(&out, OUT_HEADER_LEN), Some(5));

        let mut fsync = vec![0u8; 16];
        fsync[0..8].copy_from_slice(&fh.to_le_bytes());
        let out = dev.handle_fuse(&request(FSYNC, node, &fsync), 4096);
        assert_eq!(get_u32(&out, 4), Some(0));

        let mut release = vec![0u8; 24];
        release[0..8].copy_from_slice(&fh.to_le_bytes());
        let out = dev.handle_fuse(&request(RELEASE, node, &release), 4096);
        assert_eq!(get_u32(&out, 4), Some(0));
        assert_eq!(fs::read(dir.join("created")).unwrap(), b"\0\0\0hello");
        let mode = fs::metadata(dir.join("created")).unwrap().mode() & 0o7777;
        assert_eq!(mode, 0o640);
        let _ = fs::remove_dir_all(dir);
    }

    // `/proc/self/fd/N` in the guest is a path the kernel resolves into an
    // OPEN on a node whose name is gone. There is nothing to open by name,
    // so the node's own descriptor is what serves it.
    #[test]
    fn opening_an_orphan_dups_the_handle_it_already_has() {
        let (dir, mut dev, issue, _fh) = orphan_fixture();
        let reopened = open_rw(&mut dev, issue);

        let mut read = vec![0u8; 40];
        read[0..8].copy_from_slice(&reopened.to_le_bytes());
        read[16..20].copy_from_slice(&6u32.to_le_bytes());
        let out = dev.handle_fuse(&request(READ, issue, &read), 4096);
        assert_eq!(get_u32(&out, 4), Some(0));
        assert_eq!(&out[OUT_HEADER_LEN..OUT_HEADER_LEN + 6], b"hello\n");
        let _ = fs::remove_dir_all(dir);
    }

    // Write access cannot be conjured from a read-only descriptor, so an
    // orphan with nothing writable to dup refuses rather than handing back a
    // descriptor that would fail at the first write.
    #[test]
    fn opening_an_orphan_for_write_needs_a_writable_handle() {
        let (dir, mut dev) = fixture_with_access(true);
        let etc = lookup_node(&mut dev, FUSE_ROOT_ID, b"etc");
        let issue = lookup_node(&mut dev, etc, b"issue");
        let _ro = open_ro(&mut dev, issue);
        dev.handle_fuse(&request(UNLINK, etc, b"issue\0"), 4096);

        let mut input = vec![0u8; 8];
        input[0..4].copy_from_slice(&LINUX_O_RDWR.to_le_bytes());
        assert_eq!(
            i32::from_le_bytes(
                dev.handle_fuse(&request(OPEN, issue, &input), 4096)[4..8]
                    .try_into()
                    .unwrap()
            ),
            -EACCES
        );
        let _ = fs::remove_dir_all(dir);
    }

    // O_TRUNC needs write access to do its work, but it is not a request for
    // write access. The dup comes from a writable handle and can be written
    // through whatever the open asked, so the handle's own flag is the only
    // thing left holding an O_RDONLY open to reading.
    #[test]
    fn a_read_only_orphan_open_that_truncates_cannot_write() {
        let (dir, mut dev, issue, _fh) = orphan_fixture();
        let mut input = vec![0u8; 8];
        input[0..4].copy_from_slice(&LINUX_O_TRUNC.to_le_bytes());
        let out = dev.handle_fuse(&request(OPEN, issue, &input), 4096);
        assert_eq!(get_u32(&out, 4), Some(0), "O_RDONLY|O_TRUNC is served");
        let fh = get_u64(&out, OUT_HEADER_LEN).unwrap();

        let mut write = vec![0u8; 41];
        write[0..8].copy_from_slice(&fh.to_le_bytes());
        write[16..20].copy_from_slice(&1u32.to_le_bytes());
        write[40] = b'x';
        assert_eq!(
            i32::from_le_bytes(
                dev.handle_fuse(&request(WRITE, issue, &write), 4096)[4..8]
                    .try_into()
                    .unwrap()
            ),
            -EBADF,
            "a read-only open must not write, whatever it truncated"
        );
        let _ = fs::remove_dir_all(dir);
    }

    // The ordinary open strips setuid and setgid when the guest asks for it.
    // The orphan path answered success without doing either.
    #[test]
    fn an_orphan_open_that_kills_suid_clears_the_bits() {
        let (dir, mut dev, issue, _fh) = orphan_fixture();
        let mut chmod = vec![0u8; 88];
        chmod[0..4].copy_from_slice(&FATTR_MODE.to_le_bytes());
        chmod[68..72].copy_from_slice(&(0o4755u32).to_le_bytes());
        assert_eq!(
            get_u32(&dev.handle_fuse(&request(SETATTR, issue, &chmod), 4096), 4),
            Some(0)
        );

        let mut input = vec![0u8; 8];
        input[0..4].copy_from_slice(&LINUX_O_RDWR.to_le_bytes());
        input[4..8].copy_from_slice(&FUSE_OPEN_KILL_SUIDGID.to_le_bytes());
        assert_eq!(
            get_u32(&dev.handle_fuse(&request(OPEN, issue, &input), 4096), 4),
            Some(0)
        );

        let out = dev.handle_fuse(&request(GETATTR, issue, &[0u8; 16]), 4096);
        assert_eq!(get_u32(&out, 4), Some(0));
        let mode = get_u32(&out, OUT_HEADER_LEN + 16 + 60).unwrap();
        assert_eq!(mode & 0o6000, 0, "setuid survived the open: {mode:o}");
        assert_eq!(mode & 0o777, 0o755, "the permission bits are untouched");
        let _ = fs::remove_dir_all(dir);
    }

    // O_TRUNC and KILL_SUIDGID need write access to do their work, but an open
    // carrying them is not a request for write access. Marking the handle
    // writable used to be inert, because the host descriptor carried the real
    // mode -- until `node_handle` began preferring a writable handle, which
    // made the mismarked one the preferred answer and then failed on it.
    #[test]
    fn a_read_only_open_with_o_trunc_is_not_a_writable_handle() {
        let (dir, mut dev) = fixture_with_access(true);
        let etc = lookup_node(&mut dev, FUSE_ROOT_ID, b"etc");
        let issue = lookup_node(&mut dev, etc, b"issue");

        // Read-only but truncating, then a genuinely writable handle.
        let mut truncating = vec![0u8; 8];
        truncating[0..4].copy_from_slice(&LINUX_O_TRUNC.to_le_bytes());
        let out = dev.handle_fuse(&request(OPEN, issue, &truncating), 4096);
        assert_eq!(get_u32(&out, 4), Some(0));
        let read_only = get_u64(&out, OUT_HEADER_LEN).unwrap();
        assert!(
            !dev.handles[&read_only].writable,
            "an O_RDONLY open is a read-only handle whatever it truncated"
        );
        let _writable = open_rw(&mut dev, issue);
        dev.handle_fuse(&request(UNLINK, etc, b"issue\0"), 4096);

        // The path form of a truncate has to land on the writable one.
        let mut resize = vec![0u8; 88];
        resize[0..4].copy_from_slice(&FATTR_SIZE.to_le_bytes());
        resize[16..24].copy_from_slice(&3u64.to_le_bytes());
        let out = dev.handle_fuse(&request(SETATTR, issue, &resize), 4096);
        assert_eq!(
            get_u32(&out, 4),
            Some(0),
            "the truncating read-only handle must not be preferred"
        );
        assert_eq!(get_u64(&out, OUT_HEADER_LEN + 16 + 8), Some(3));
        let _ = fs::remove_dir_all(dir);
    }

    // The type is refused before the host open, so a FIFO in the export is
    // never opened. Opening one wakes a host writer blocked on it, and for a
    // device node it would run the driver's own open handler.
    #[test]
    fn fifo_is_not_opened_before_its_type_is_refused() {
        let (dir, mut dev) = fixture_with_access(true);
        let mut mknod = vec![0u8; 16];
        mknod[0..4].copy_from_slice(&(S_IFIFO | 0o644).to_le_bytes());
        mknod.extend_from_slice(b"pipe\0");
        let out = dev.handle_fuse(&request(MKNOD, FUSE_ROOT_ID, &mknod), 4096);
        assert_eq!(get_u32(&out, 4), Some(0));
        let node = get_u64(&out, OUT_HEADER_LEN).unwrap();

        // A host writer blocks in open(2) until a reader arrives. If the device
        // opens the FIFO before refusing it, this open returns.
        let path = dir.join("pipe");
        let (tx, rx) = std::sync::mpsc::channel();
        let writer = std::thread::spawn(move || {
            let opened = File::options().write(true).open(&path);
            let _ = tx.send(opened.is_ok());
        });
        std::thread::sleep(std::time::Duration::from_millis(200));

        let out = dev.handle_fuse(&request(OPEN, node, &[0u8; 8]), 4096);
        assert_eq!(i32::from_le_bytes(out[4..8].try_into().unwrap()), -EPERM);
        assert!(
            rx.try_recv().is_err(),
            "the refused OPEN opened the FIFO and woke the host writer"
        );

        // Let the writer go, so the thread does not outlive the test.
        drop(File::open(dir.join("pipe")).unwrap());
        let _ = rx.recv_timeout(std::time::Duration::from_secs(5));
        let _ = writer.join();
        let _ = fs::remove_dir_all(dir);
    }

    /// Linux reserves the fourth O_ACCMODE value; it was refused before the
    /// hand translation and is refused by it.
    #[test]
    fn a_reserved_access_mode_is_refused() {
        let (dir, dev) = fixture_with_access(true);
        let name = CString::new("bad").unwrap();
        let err = host::open_file_at(dev.dirs.root_fd(), &name, LINUX_O_ACCMODE, true, 0o600)
            .unwrap_err();
        assert_eq!(err, EINVAL);
        assert!(!dir.join("bad").exists());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn tmpfile_can_be_linked_before_release() {
        let (dir, mut dev) = fixture_with_access(true);
        let mut input = vec![0u8; 16];
        input[0..4].copy_from_slice(&LINUX_O_RDWR.to_le_bytes());
        input[4..8].copy_from_slice(&(S_IFREG | 0o600).to_le_bytes());
        let out = dev.handle_fuse(&request(TMPFILE, FUSE_ROOT_ID, &input), 4096);
        assert_eq!(get_u32(&out, 4), Some(0));
        let node = get_u64(&out, OUT_HEADER_LEN).unwrap();
        let fh = get_u64(&out, OUT_HEADER_LEN + 128).unwrap();
        let temporary = dev
            .handles
            .get(&fh)
            .unwrap()
            .temporary_path
            .clone()
            .unwrap();

        let mut link = Vec::new();
        put_u64(&mut link, node);
        link.extend_from_slice(b"linked-temp\0");
        let out = dev.handle_fuse(&request(LINK, FUSE_ROOT_ID, &link), 4096);
        assert_eq!(get_u32(&out, 4), Some(0));

        let mut release = vec![0u8; 24];
        release[0..8].copy_from_slice(&fh.to_le_bytes());
        let out = dev.handle_fuse(&request(RELEASE, node, &release), 4096);
        assert_eq!(get_u32(&out, 4), Some(0));
        assert!(!temporary.exists());
        assert!(dir.join("linked-temp").exists());
        let _ = fs::remove_dir_all(dir);
    }

    /// Opening a FIFO blocks until the other end is opened, and the device
    /// serves a request holding its own mutex, on the vCPU thread for a
    /// shallow queue. A guest that made a FIFO and opened it therefore stopped
    /// the whole VM, not just its own request.
    #[test]
    fn opening_a_fifo_is_refused_rather_than_blocking() {
        let (dir, mut dev) = fixture_with_access(true);
        let mut mknod = vec![0u8; 16];
        mknod[0..4].copy_from_slice(&(S_IFIFO | 0o644).to_le_bytes());
        mknod.extend_from_slice(b"pipe\0");
        let out = dev.handle_fuse(&request(MKNOD, FUSE_ROOT_ID, &mknod), 4096);
        assert_eq!(get_u32(&out, 4), Some(0));
        let node = get_u64(&out, OUT_HEADER_LEN).unwrap();

        // Served on another thread so a regression fails this test instead of
        // hanging the suite the way it would hang a guest.
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let out = dev.handle_fuse(&request(OPEN, node, &[0u8; 8]), 4096);
            let _ = tx.send(i32::from_le_bytes(out[4..8].try_into().unwrap()));
        });
        let errno = rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("opening a FIFO blocked the device");
        assert_eq!(errno, -EPERM);
        let _ = fs::remove_dir_all(dir);
    }

    /// A lock file is opened `O_CREAT|O_RDONLY`: the caller wants an inode to
    /// lock, not the bytes. `flock(1)`, iptables' `xtables.lock` and Go's
    /// `gofrs/flock` all do exactly this. Routing it through `OpenOptions`
    /// rejected the combination before any syscall, and the tools reported it
    /// as `cannot open lock file: Invalid argument` -- which reads as absent
    /// lock support but is nothing of the kind, because the lock is never
    /// reached.
    #[test]
    fn a_read_only_create_can_take_a_lock() {
        let (dir, mut dev) = fixture_with_access(true);
        let mut create = vec![0u8; 16];
        // Access mode O_RDONLY, which is what those callers send.
        create[0..4].copy_from_slice(&0u32.to_le_bytes());
        create[4..8].copy_from_slice(&(S_IFREG | 0o600).to_le_bytes());
        create.extend_from_slice(b"xtables.lock\0");
        let out = dev.handle_fuse(&request(CREATE, FUSE_ROOT_ID, &create), 4096);
        assert_eq!(
            get_u32(&out, 4),
            Some(0),
            "O_CREAT|O_RDONLY has to reach the kernel"
        );
        let node = get_u64(&out, OUT_HEADER_LEN).unwrap();
        let fh = get_u64(&out, OUT_HEADER_LEN + 128).unwrap();
        assert!(dir.join("xtables.lock").exists());

        // flock(2) is indifferent to the access mode, which is the reason
        // lock files can be opened read-only in the first place.
        let mut lock = vec![0u8; 48];
        lock[0..8].copy_from_slice(&fh.to_le_bytes());
        lock[24..32].copy_from_slice(&(i64::MAX as u64).to_le_bytes());
        lock[32..36].copy_from_slice(&LINUX_F_WRLCK.to_le_bytes());
        lock[40..44].copy_from_slice(&FUSE_LK_FLOCK.to_le_bytes());
        let out = dev.handle_fuse(&request(SETLK, node, &lock), 4096);
        assert_eq!(get_u32(&out, 4), Some(0));
        let _ = fs::remove_dir_all(dir);
    }

    /// `OpenOptions` set O_CLOEXEC for us. Opening by hand makes it ours to
    /// remember, so it needs a test that fails if anyone forgets: a host
    /// descriptor opened on the guest's behalf must not survive into a child.
    #[test]
    fn guest_descriptors_are_close_on_exec() {
        let (dir, dev) = fixture_with_access(true);
        let name = CString::new("cloexec-probe").unwrap();
        let file = host::open_file_at(dev.dirs.root_fd(), &name, 0, true, 0o600).unwrap();
        // SAFETY: querying descriptor flags on a descriptor we own.
        let descriptor_flags = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFD) };
        assert!(descriptor_flags >= 0);
        assert_ne!(
            descriptor_flags & libc::FD_CLOEXEC,
            0,
            "a guest descriptor would leak into any process hvi spawns"
        );
        let _ = fs::remove_dir_all(dir);
    }
}
