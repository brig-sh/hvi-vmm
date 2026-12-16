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

//! The tree of an export as the guest knows it.
//!
//! The methods here map a node to its host path and directory, serve LOOKUP
//! and FORGET, and serve the requests that add, remove and rename entries.

use std::ffi::{CString, OsStr};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::io::{AsFd, BorrowedFd, OwnedFd};
use std::path::{Path, PathBuf};

use super::attr::{self, GuestAttr};
use super::dispatch::{self, RequestContext};
use super::fuse::*;
use super::host::{self, Stat};
use super::wire::{get_u32, get_u64};
use super::{file, Server};

/// The `st_dev` synthetic inodes are numbered under.
///
/// `inode_ids` is keyed by the host's `(dev, ino)`, so a synthetic node needs
/// a device number no `stat` can return. macOS `dev_t` is 32-bit, so the top
/// of the 64-bit space cannot collide.
const SOCKET_DEV: u64 = u64::MAX;

/// Most paths one node will remember at once (#34).
///
/// A node keeps every path that resolves to its inode, because a hard link
/// gives the same file another name and the guest may use any of them.
/// Nothing removed one, so the list only ever grew, and `node_path` walks it
/// on every resolution.
///
/// A guest reaches this by hard-linking one inode under many names and
/// looking each one up. A guest *rename* does not: `rewrite_node_paths`
/// updates the existing entry in place. Host-side churn inside the export
/// reaches it too, since a new name for a known inode is a new alias however
/// it was made.
///
/// Sixteen is well past what a real tree needs -- a file with sixteen live
/// hard links is already unusual -- and small enough that the walk stays
/// cheap.
const MAX_NODE_ALIASES: usize = 16;

/// A guest-created Unix socket, held in the device rather than on the host. See
/// `Server::sockets`.
#[derive(Clone, Copy)]
pub(super) struct SocketNode {
    /// `S_IFSOCK` and the permission bits. Kept here so `chmod` on a socket
    /// works: a caller may well insist on 0700 before it will use one.
    pub(super) mode: u32,
    pub(super) uid: u32,
    pub(super) gid: u32,
    /// Stable for the socket's whole life. A guest that looks the path up
    /// again after its cache is dropped has to arrive at the same inode, or
    /// the socket the server is bound to becomes unreachable.
    pub(super) ino: u64,
    /// Seconds and nanoseconds since the epoch, reported for all three of
    /// atime, mtime and ctime.
    ///
    /// There is no host file to read a time off, and reporting zero -- which
    /// this did at first -- dates every socket to 1 January 1970. That is
    /// visibly wrong in a listing and worse than cosmetic for anything that
    /// ages or sorts what it finds in a directory, `/tmp` reapers being the
    /// obvious example.
    pub(super) time: (u64, u32),
}

pub(super) struct Node {
    pub(super) key: (u64, u64),
    pub(super) paths: Vec<PathBuf>,
    pub(super) lookups: u64,
    /// How many open file handles name this node. FORGET is the most frequent
    /// request a build sends, and both it and every unlink ask whether the
    /// node is still held; counting here answers that without walking the
    /// handle table each time.
    pub(super) open_handles: u64,
    /// Cached `com.nofire.hvi.linux-attr`. `Some(None)` means "checked, not
    /// present" so a miss costs no syscall either. Invalidated whenever this
    /// module writes the xattr or changes ownership/mode. macOS only; on
    /// Linux `guest_attr` has no xattr path, so this is simply never filled.
    pub(super) guest_attr: Option<Option<GuestAttr>>,
}

impl Server {
    /// Returns whether the guest bound a socket in the directory `dir`.
    pub(super) fn has_socket(&self, dir: &Path) -> bool {
        self.sockets
            .keys()
            .any(|socket_path| socket_path.parent() == Some(dir))
    }

    pub(super) fn lookup(&mut self, parent: u64, input: &[u8]) -> Result<Vec<u8>, i32> {
        let end = input.iter().position(|b| *b == 0).ok_or(EINVAL)?;
        let name = &input[..end];
        if name.is_empty() || name.contains(&b'/') {
            return Err(EINVAL);
        }
        let parent_path = self.node_path(parent)?.to_owned();
        let path = if name == b"." {
            parent_path
        } else if name == b".." {
            if parent_path == self.root {
                self.root.clone()
            } else {
                parent_path.parent().unwrap_or(&self.root).to_owned()
            }
        } else {
            parent_path.join(OsStr::from_bytes(name))
        };
        // A socket this device holds has no host entry to stat, so it is
        // looked for before the error is reported rather than after.
        if let Some(socket) = self.sockets.get(&path).copied() {
            let node = self.socket_node_id(&path, socket.ino);
            self.record_lookup(node);
            return Ok(attr::socket_entry_out(node, socket));
        }
        let meta = match self.stat_path(&path) {
            Ok(meta) => meta,
            // A name that is not there. Under a caching policy the guest is
            // told so in a reply it may cache, rather than with ENOENT, which
            // it may not. A build spends most of its lookups on names that do
            // not exist (the compiler walking an include path, make stat'ing
            // every implicit rule), and without this every one of them is a
            // fresh round trip.
            //
            // The cost is a name created on the host that stays invisible to
            // the guest until the entry expires, which is why this validity is
            // capped rather than taken from `cache_seconds`. See
            // [`attr::NEGATIVE_CACHE_SECS`].
            Err(ENOENT) if self.negative_cache_seconds() > 0 => {
                return Ok(attr::negative_entry_out(self.negative_cache_seconds()))
            }
            Err(err) => return Err(err),
        };
        let node = self.node_for(path.clone(), &meta);
        self.record_lookup(node);
        Ok(self.entry_out(node, &path, &meta))
    }

    /// Returns the path of a name the guest asked for below `parent`.
    ///
    /// Naming a child is all this does. The walk each caller runs next is
    /// what decides whether the parent is a directory inside the export, and
    /// answering that here as well would be a second walk for the same
    /// question. A directory symlink inside the export is expanded by that
    /// walk, so a mutation below one still lands where the guest means.
    pub(super) fn child_path(&self, parent: u64, name: &[u8]) -> Result<PathBuf, i32> {
        dispatch::validate_mutation_name(name)?;
        let parent = self.node_path(parent)?;
        Ok(parent.join(OsStr::from_bytes(name)))
    }

    fn new_entry(&mut self, path: PathBuf) -> Result<Vec<u8>, i32> {
        let meta = self.stat_path(&path)?;
        let node = self.node_for(path.clone(), &meta);
        self.record_lookup(node);
        Ok(self.entry_out(node, &path, &meta))
    }

    /// Serves MKNOD, which makes a regular file, a FIFO or a socket in the
    /// directory `parent`.
    ///
    /// A socket is kept in the server and not made on the host. Any other kind
    /// of node is refused.
    pub(super) fn mknod(
        &mut self,
        parent: u64,
        input: &[u8],
        context: RequestContext,
    ) -> Result<Vec<u8>, i32> {
        self.require_writable()?;
        let mode = get_u32(input, 0).ok_or(EINVAL)?;
        let name = dispatch::nul_name(input, 16)?;
        let path = self.child_path(parent, name)?;
        let host_mode = host::creation_mode(mode, false);
        match mode & S_IFMT {
            S_IFREG => {
                let (dirfd, name) = self.path_entry(&self.relative_path(&path)?)?;
                host::open_file_at(dirfd, &name, LINUX_O_WRONLY | LINUX_O_EXCL, true, host_mode)?;
            }
            S_IFIFO => {
                let (dirfd, name) = self.path_entry(&self.relative_path(&path)?)?;
                host::mkfifoat(dirfd, &name, host_mode)?;
            }
            // A socket is served from this device rather than created on the
            // host: see `Server::sockets`. `bind(2)` in the guest is what lands
            // here, and it expects the entry to exist afterwards.
            S_IFSOCK => return self.create_socket(path, mode, context),
            // Never create host device nodes from a guest.
            _ => return Err(EPERM),
        }
        {
            let (dirfd, name) = self.path_entry(&self.relative_path(&path)?)?;
            attr::initialize_guest_metadata(dirfd, &name, mode, context)?;
        }
        self.new_entry(path)
    }

    /// Records a socket at `path` and answers as if it had been created.
    fn create_socket(
        &mut self,
        path: PathBuf,
        mode: u32,
        context: RequestContext,
    ) -> Result<Vec<u8>, i32> {
        // A host entry at the same name wins: the guest asked to create
        // something that is already there, whatever its type.
        let taken = {
            let (dirfd, entry) = self.path_entry(&self.relative_path(&path)?)?;
            host::exists_at(dirfd, &entry).is_ok()
        };
        if taken || self.sockets.contains_key(&path) {
            return Err(EEXIST);
        }
        let ino = self.next_socket_ino;
        self.next_socket_ino = self.next_socket_ino.saturating_add(1);
        let socket = SocketNode {
            mode: S_IFSOCK | (mode & 0o7777),
            uid: context.uid,
            gid: context.gid,
            ino,
            time: host::now_parts(),
        };
        self.sockets.insert(path.clone(), socket);
        let node = self.socket_node_id(&path, ino);
        self.record_lookup(node);
        Ok(attr::socket_entry_out(node, socket))
    }

    /// The node id for a socket, allocated once and then remembered, so a
    /// lookup after the guest dropped its cache lands on the same inode.
    pub(super) fn socket_node_id(&mut self, path: &Path, ino: u64) -> u64 {
        let key = (SOCKET_DEV, ino);
        if let Some(node) = self.inode_ids.get(&key) {
            return *node;
        }
        let node = self.next_node;
        self.next_node = self.next_node.saturating_add(1);
        self.inode_ids.insert(key, node);
        self.nodes.insert(
            node,
            Node {
                key,
                paths: vec![path.to_owned()],
                lookups: 0,
                open_handles: 0,
                guest_attr: None,
            },
        );
        node
    }

    /// The socket at `node`, if that node is one.
    pub(super) fn socket_at(&self, node: u64) -> Option<(PathBuf, SocketNode)> {
        let remembered = self.nodes.get(&node)?;
        if remembered.key.0 != SOCKET_DEV {
            return None;
        }
        let path = remembered.paths.first()?;
        self.sockets.get(path).map(|s| (path.clone(), *s))
    }

    pub(super) fn mkdir(
        &mut self,
        parent: u64,
        input: &[u8],
        context: RequestContext,
    ) -> Result<Vec<u8>, i32> {
        self.require_writable()?;
        let mode = get_u32(input, 0).ok_or(EINVAL)?;
        let name = dispatch::nul_name(input, 8)?;
        let path = self.child_path(parent, name)?;
        let host_mode = host::creation_mode(mode, true);
        let (dirfd, entry) = self.path_entry(&self.relative_path(&path)?)?;
        host::mkdirat(dirfd, &entry, host_mode)?;
        {
            let (dirfd, name) = self.path_entry(&self.relative_path(&path)?)?;
            attr::initialize_guest_metadata(dirfd, &name, mode, context)?;
        }
        self.new_entry(path)
    }

    pub(super) fn symlink(
        &mut self,
        parent: u64,
        input: &[u8],
        context: RequestContext,
    ) -> Result<Vec<u8>, i32> {
        self.require_writable()?;
        let (name, next) = dispatch::nul_name_with_end(input, 0)?;
        let target = dispatch::nul_name(input, next)?;
        let path = self.child_path(parent, name)?;
        let (dirfd, entry) = self.path_entry(&self.relative_path(&path)?)?;
        host::symlinkat(target, dirfd, &entry)?;
        {
            let (dirfd, name) = self.path_entry(&self.relative_path(&path)?)?;
            attr::initialize_guest_metadata(dirfd, &name, 0o777, context)?;
        }
        self.new_entry(path)
    }

    pub(super) fn link(&mut self, new_parent: u64, input: &[u8]) -> Result<Vec<u8>, i32> {
        self.require_writable()?;
        let old_node = get_u64(input, 0).ok_or(EINVAL)?;
        let name = dispatch::nul_name(input, 8)?;
        let old_path = self.node_path(old_node)?.to_owned();
        let new_path = self.child_path(new_parent, name)?;
        let (old_fd, old_name, new_fd, new_name) = self.path_entries(&old_path, &new_path)?;
        host::link(old_fd.as_fd(), &old_name, new_fd.as_fd(), &new_name)?;
        self.new_entry(new_path)
    }

    pub(super) fn remove(
        &mut self,
        parent: u64,
        input: &[u8],
        directory: bool,
    ) -> Result<Vec<u8>, i32> {
        self.require_writable()?;
        let name = dispatch::nul_name(input, 0)?;
        let path = self.child_path(parent, name)?;
        // Unlinking a socket takes it out of this device and leaves the host
        // alone, because putting it there was never part of creating it.
        if !directory && self.sockets.remove(&path).is_some() {
            let stale: Vec<u64> = self
                .nodes
                .iter()
                .filter(|(_, node)| node.key.0 == SOCKET_DEV && node.paths.contains(&path))
                .map(|(id, _)| *id)
                .collect();
            for id in stale {
                if let Some(node) = self.nodes.remove(&id) {
                    self.inode_ids.remove(&node.key);
                }
            }
            return Ok(Vec::new());
        }
        let (dirfd, entry) = self.path_entry(&self.relative_path(&path)?)?;
        let meta = Stat::at(dirfd, &entry)?;
        host::unlinkat(dirfd, &entry, directory)?;
        self.invalidate_path(&path, meta.is_dir());
        self.forget_node_path(&path, &meta);
        Ok(Vec::new())
    }

    pub(super) fn rename(
        &mut self,
        old_parent: u64,
        input: &[u8],
        version2: bool,
    ) -> Result<Vec<u8>, i32> {
        self.require_writable()?;
        let new_parent = get_u64(input, 0).ok_or(EINVAL)?;
        let (flags, names_at) = if version2 {
            (get_u32(input, 8).ok_or(EINVAL)?, 16)
        } else {
            (0, 8)
        };
        if flags & !(RENAME_NOREPLACE | RENAME_EXCHANGE | RENAME_WHITEOUT) != 0
            || flags & RENAME_WHITEOUT != 0
            || flags & RENAME_NOREPLACE != 0 && flags & RENAME_EXCHANGE != 0
        {
            return Err(EOPNOTSUPP);
        }
        let (old_name, next) = dispatch::nul_name_with_end(input, names_at)?;
        let new_name = dispatch::nul_name(input, next)?;
        let old_path = self.child_path(old_parent, old_name)?;
        let new_path = self.child_path(new_parent, new_name)?;
        let (old_fd, old_name, new_fd, new_name) = self.path_entries(&old_path, &new_path)?;
        let old_meta = Stat::at(old_fd.as_fd(), &old_name)?;
        let replaced = Stat::at(new_fd.as_fd(), &new_name).ok();
        host::rename(old_fd.as_fd(), &old_name, new_fd.as_fd(), &new_name, flags)?;
        // Both ends now refer to something other than they did, and for a
        // directory that is true of everything beneath them too.
        let moves_directories =
            old_meta.is_dir() || replaced.map(|meta| meta.is_dir()).unwrap_or(false);
        self.invalidate_path(&old_path, moves_directories);
        self.invalidate_path(&new_path, moves_directories);
        if flags & RENAME_EXCHANGE != 0 {
            self.exchange_node_paths(&old_path, &new_path);
            return Ok(Vec::new());
        }
        if let Some(meta) = replaced {
            if (meta.dev(), meta.ino()) == (old_meta.dev(), old_meta.ino()) {
                return Ok(Vec::new());
            }
            self.forget_node_path(&new_path, &meta);
        }
        self.rewrite_renamed_paths(&old_path, &new_path, &old_meta);
        Ok(Vec::new())
    }

    /// Moves the recorded paths of whatever was renamed.
    ///
    /// Renaming a directory moves every path beneath it, and finding those
    /// means looking at all of them. Renaming anything else moves exactly one
    /// path of one node, and that node is the one the inode index already
    /// names -- so the common case, a compiler renaming a temporary over its
    /// object, does not walk the table. The walk cost 15 ms per rename on a
    /// tree of 87,101 files, which was the most expensive request the macro
    /// workload made.
    fn rewrite_renamed_paths(&mut self, old: &Path, new: &Path, old_meta: &Stat) {
        if old_meta.is_dir() {
            self.rewrite_node_paths(old, new);
            return;
        }
        // The stat above reads whatever the old name led to at that moment,
        // which is not always the file the guest looked up: a host process can
        // replace it within the guest's attribute validity window. The index
        // then names no node for this inode, and the node that still records
        // the old path would keep it and answer ENOENT.
        let node_id = self
            .inode_ids
            .get(&(old_meta.dev(), old_meta.ino()))
            .copied();
        let Some(node) = node_id.and_then(|id| self.nodes.get_mut(&id)) else {
            self.rewrite_node_paths(old, new);
            return;
        };
        for path in &mut node.paths {
            if path == old {
                *path = new.to_owned();
            }
        }
    }

    fn rewrite_node_paths(&mut self, old: &Path, new: &Path) {
        for node in self.nodes.values_mut() {
            for path in &mut node.paths {
                let Ok(suffix) = path.strip_prefix(old) else {
                    continue;
                };
                *path = if suffix.as_os_str().is_empty() {
                    new.to_owned()
                } else {
                    new.join(suffix)
                };
            }
        }
    }

    fn exchange_node_paths(&mut self, left: &Path, right: &Path) {
        for node in self.nodes.values_mut() {
            for path in &mut node.paths {
                if let Ok(suffix) = path.strip_prefix(left) {
                    *path = if suffix.as_os_str().is_empty() {
                        right.to_owned()
                    } else {
                        right.join(suffix)
                    };
                } else if let Ok(suffix) = path.strip_prefix(right) {
                    *path = if suffix.as_os_str().is_empty() {
                        left.to_owned()
                    } else {
                        left.join(suffix)
                    };
                }
            }
        }
    }

    /// Reads a symlink through the export's descriptors (#30).
    ///
    /// The explicit "is it a symlink" check is gone rather than lost:
    /// `readlinkat` answers EINVAL for anything that is not one, which is the
    /// errno the check was producing by hand, and it answers it without a
    /// second syscall that could disagree with the first.
    pub(super) fn readlink(&mut self, node: u64) -> Result<Vec<u8>, i32> {
        let (dirfd, name) = self.node_entry(node)?;
        host::readlinkat(dirfd, &name)
    }

    /// A node's path relative to the export root.
    ///
    /// The node map still stores absolute paths, so this is the bridge between
    /// it and the descriptor cache while the call sites move over (#30). The
    /// root itself yields an empty path, which the cache reads as "the root".
    pub(super) fn node_relative_path(&self, node: u64) -> Result<PathBuf, i32> {
        let path = self.node_path(node)?;
        // A node path that is not below the root is a bug in the node
        // bookkeeping rather than something to resolve around, and answering
        // EINVAL is better than walking from somewhere unintended.
        Ok(path
            .strip_prefix(&self.root)
            .map_err(|_| EINVAL)?
            .to_owned())
    }

    /// The path form of [`Self::node_relative_path`], for the mutations that
    /// have built a child path but have no node for it yet.
    pub(super) fn relative_path(&self, path: &Path) -> Result<PathBuf, i32> {
        Ok(path
            .strip_prefix(&self.root)
            .map_err(|_| EINVAL)?
            .to_owned())
    }

    /// The parent's directory descriptor and the final component, which is the
    /// pair every `*at()` call takes.
    ///
    /// Errors for the export root, which has no final component. Callers that
    /// can be handed the root deal with it before asking.
    pub(super) fn node_entry(&mut self, node: u64) -> Result<(BorrowedFd<'_>, CString), i32> {
        let relative = self.node_relative_path(node)?;
        self.path_entry(&relative)
    }

    /// The same pair for a path already known relative to the export root.
    ///
    /// LOOKUP needs this rather than the node form: the entry it is asked
    /// about has no node yet, which is the whole point of the request.
    pub(super) fn path_entry(&mut self, relative: &Path) -> Result<(BorrowedFd<'_>, CString), i32> {
        let (parent, name) = host::split_entry(relative)?;
        let dirfd = self.dir_fd(parent)?;
        Ok((dirfd, name))
    }

    /// Returns the same pair as [`path_entry`](Self::path_entry), with the
    /// parent resolved without changing the directory cache.
    ///
    /// Nothing is closed to make room for the parent.
    pub(super) fn path_entry_uncached(
        &mut self,
        relative: &Path,
    ) -> Result<(BorrowedFd<'_>, CString), i32> {
        let (parent, name) = host::split_entry(relative)?;
        let dirfd = self.dirs.dir_fd_uncached(parent)?;
        Ok((dirfd, name))
    }

    /// Both ends of a two-path operation, resolved together.
    ///
    /// Returns each parent's descriptor owned rather than borrowed, because
    /// the borrowed form can only hand out one at a time.
    fn path_entries(
        &mut self,
        old: &Path,
        new: &Path,
    ) -> Result<(OwnedFd, CString, OwnedFd, CString), i32> {
        let old_rel = self.relative_path(old)?;
        let new_rel = self.relative_path(new)?;
        let old_name =
            CString::new(old_rel.file_name().ok_or(EINVAL)?.as_bytes()).map_err(|_| EINVAL)?;
        let new_name =
            CString::new(new_rel.file_name().ok_or(EINVAL)?.as_bytes()).map_err(|_| EINVAL)?;
        let old_parent = old_rel.parent().unwrap_or(Path::new("")).to_owned();
        let new_parent = new_rel.parent().unwrap_or(Path::new("")).to_owned();
        let old_fd = self.dir_fd_owned(&old_parent)?;
        let new_fd = self.dir_fd_owned(&new_parent)?;
        Ok((old_fd, old_name, new_fd, new_name))
    }

    /// Opens the entry a node names, for attribute work.
    ///
    /// The export root has no parent to be asked through, so it is opened
    /// from its own descriptor; everything else goes through its parent's.
    ///
    /// A node the guest unlinked while holding it open has no parent entry
    /// left to open, and every caller here -- the xattr handlers and the
    /// cached guest-attribute read -- would otherwise fail with ENOENT for a
    /// file the guest can still reach through its descriptor. Such a node
    /// resolves to a dup of one of its handles instead. Putting the fallback
    /// in the resolver rather than in each handler is what keeps the next
    /// descriptor-reachable request working without a fifth copy of it.
    pub(super) fn open_node(&mut self, node: u64) -> Result<OwnedFd, i32> {
        if self.is_orphan(node) {
            let (_, handle) = self.node_handle(node).ok_or(ENOENT)?;
            return host::dup_cloexec(handle.file.as_fd());
        }
        if self.node_relative_path(node)?.as_os_str().is_empty() {
            return host::dup_cloexec(self.dirs.root_fd());
        }
        let (dirfd, name) = self.node_entry(node)?;
        host::open_entry_nofollow(dirfd, &name)
    }

    /// Stats an absolute path inside the export by descriptor.
    ///
    /// The export root is the case that has no parent to be asked through, so
    /// it is stated from the root descriptor itself. Everything below it is a
    /// `fstatat` on its parent.
    pub(super) fn stat_path(&mut self, path: &Path) -> Result<Stat, i32> {
        let relative = path
            .strip_prefix(&self.root)
            .map_err(|_| EINVAL)?
            .to_owned();
        if relative.as_os_str().is_empty() {
            return Stat::of_fd(self.dirs.root_fd());
        }
        let (dirfd, name) = self.path_entry(&relative)?;
        Stat::at(dirfd, &name)
    }

    /// Stats a path inside the export without the descriptor cache, for the
    /// resolutions that happen behind `&self`.
    fn stat_path_uncached(&self, path: &Path) -> Result<Stat, i32> {
        let relative = path.strip_prefix(&self.root).map_err(|_| EINVAL)?;
        if relative.as_os_str().is_empty() {
            return Stat::of_fd(self.dirs.root_fd());
        }
        let name =
            CString::new(relative.file_name().ok_or(EINVAL)?.as_bytes()).map_err(|_| EINVAL)?;
        match relative.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => {
                let dirfd = self.dirs.walk(parent)?;
                Stat::at(dirfd.as_fd(), &name)
            }
            _ => Stat::at(self.dirs.root_fd(), &name),
        }
    }

    pub(super) fn node_path(&self, node: u64) -> Result<&Path, i32> {
        let remembered = self.nodes.get(&node).ok_or(ENOENT)?;
        // With one alias there is nothing to disambiguate: a stale path still
        // fails at the caller's real syscall with the same errno, so skipping
        // the validating stat here does not change observable behaviour. Only
        // hard links / concurrent renames leave more than one path, and only
        // then is the scan below needed.
        if let [only] = remembered.paths.as_slice() {
            return Ok(only.as_path());
        }
        remembered
            .paths
            .iter()
            .find(|path| {
                self.stat_path_uncached(path)
                    .map(|meta| (meta.dev(), meta.ino()) == remembered.key)
                    .unwrap_or(false)
            })
            .map(PathBuf::as_path)
            .ok_or(ENOENT)
    }

    pub(super) fn node_for(&mut self, path: PathBuf, meta: &Stat) -> u64 {
        let key = (meta.dev(), meta.ino());
        if let Some(node) = self.inode_ids.get(&key).copied() {
            let crowded = match self.nodes.get(&node) {
                Some(remembered) => {
                    !remembered.paths.contains(&path) && remembered.paths.len() >= MAX_NODE_ALIASES
                }
                None => false,
            };
            // Copied only here, where the list is about to be shortened: the
            // scan below resolves through `&self`, which the borrow of the
            // node entry would otherwise hold.
            let stale = if crowded {
                let candidates = self
                    .nodes
                    .get(&node)
                    .map(|remembered| remembered.paths.clone())
                    .unwrap_or_default();
                candidates
                    .iter()
                    .position(|candidate| {
                        self.stat_path_uncached(candidate)
                            .map(|meta| (meta.dev(), meta.ino()) != key)
                            .unwrap_or(true)
                    })
                    .or(Some(0))
            } else {
                None
            };
            if let Some(remembered) = self.nodes.get_mut(&node) {
                if !remembered.paths.contains(&path) {
                    // A path we have not seen before resolving to an inode we
                    // already know is either a new alias or, after an unlink
                    // whose FORGET has not arrived yet, the host reusing the
                    // inode number for a different file. The cached xattr
                    // described the old occupant, so drop it: this is the one
                    // place a node can start referring to something the cache
                    // does not describe. A repeat lookup of an already-known
                    // path keeps its cache, which is the hot path.
                    // Bounded (#34). A guest that hard-links one inode under
                    // many names, then looks each up, reaches this push every
                    // time and nothing ever shrank the list. `node_path`
                    // walks it on every resolution, so it costs lookups as
                    // well as memory.
                    //
                    // Evict a name that no longer resolves to this inode
                    // before one that does: a stale entry is already skipped
                    // by `node_path`, so losing it costs nothing, while
                    // losing a live one takes away a name the guest may still
                    // be using. Only when every name is live does the oldest
                    // go.
                    if let Some(stale) = stale {
                        remembered.paths.remove(stale);
                    }
                    remembered.paths.push(path);
                    remembered.guest_attr = None;
                }
            }
            return node;
        }
        let node = self.next_node;
        self.next_node = self.next_node.saturating_add(1);
        self.nodes.insert(
            node,
            Node {
                key,
                paths: vec![path],
                lookups: 0,
                open_handles: 0,
                guest_attr: None,
            },
        );
        self.inode_ids.insert(key, node);
        node
    }

    pub(super) fn record_lookup(&mut self, node: u64) {
        if let Some(remembered) = self.nodes.get_mut(&node) {
            remembered.lookups = remembered.lookups.saturating_add(1);
        }
    }

    pub(super) fn forget(&mut self, node: u64, input: &[u8]) {
        let count = get_u64(input, 0).unwrap_or(0);
        self.forget_count(node, count);
    }

    pub(super) fn batch_forget(&mut self, input: &[u8]) {
        let count = get_u32(input, 0).unwrap_or(0) as usize;
        for index in 0..count {
            let Some(offset) = 8usize.checked_add(index.saturating_mul(16)) else {
                break;
            };
            let (Some(node), Some(lookups)) = (get_u64(input, offset), get_u64(input, offset + 8))
            else {
                break;
            };
            self.forget_count(node, lookups);
        }
    }

    fn forget_count(&mut self, node: u64, count: u64) {
        if node == FUSE_ROOT_ID {
            return;
        }
        let Some(remembered) = self.nodes.get_mut(&node) else {
            return;
        };
        remembered.lookups = remembered.lookups.saturating_sub(count);
        if remembered.lookups != 0 {
            return;
        }
        // A node the guest has forgotten but still holds a descriptor for
        // stays: the handle answers requests that name the node, and the
        // descriptor outlives the guest's dentry either way. Its inode key
        // stays with it so a fresh lookup of the same file lands back on this
        // node rather than minting a second one for the same inode. RELEASE
        // of the last handle removes both.
        if remembered.open_handles != 0 {
            return;
        }
        let key = remembered.key;
        self.nodes.remove(&node);
        if self.inode_ids.get(&key) == Some(&node) {
            self.inode_ids.remove(&key);
        }
        // Node ids are never reissued, so a descriptor parked under this one
        // could not be matched again, and it would pin the inode until the
        // cache filled. A later lookup of the same file mints a new id
        // and would not reach it. The same holds for a listing.
        self.drop_parked(node);
        self.drop_fh0_listing(node);
    }

    /// Records that a new handle names `node`.
    pub(super) fn hold_node(&mut self, node: u64) {
        if let Some(remembered) = self.nodes.get_mut(&node) {
            remembered.open_handles = remembered.open_handles.saturating_add(1);
        }
    }

    /// Records that a handle naming `node` has gone, and drops the node if
    /// that was the last thing referring to it.
    ///
    /// This is the other half of the rule in `forget_count`: whichever of the
    /// two arrives last does the removal. The kernel takes an `igrab` across
    /// RELEASE, so a guest that behaves sends FORGET afterwards and the node
    /// goes there; a guest that does not still leaves nothing behind.
    pub(super) fn release_node(&mut self, node: u64) {
        let Some(remembered) = self.nodes.get_mut(&node) else {
            return;
        };
        remembered.open_handles = remembered.open_handles.saturating_sub(1);
        if remembered.open_handles != 0 || remembered.lookups != 0 || node == FUSE_ROOT_ID {
            return;
        }
        let key = remembered.key;
        self.nodes.remove(&node);
        if self.inode_ids.get(&key) == Some(&node) {
            self.inode_ids.remove(&key);
        }
    }

    fn forget_node_path(&mut self, path: &Path, meta: &Stat) {
        let key = (meta.dev(), meta.ino());
        let Some(node_id) = self.inode_ids.get(&key).copied() else {
            return;
        };
        // Whatever happens to the node below, the name this descriptor was
        // parked under no longer leads to the file it refers to.
        self.drop_parked(node_id);
        let mut empty = false;
        if let Some(node) = self.nodes.get_mut(&node_id) {
            node.paths.retain(|candidate| candidate != path);
            empty = node.paths.is_empty();
        }
        if empty && node_id != FUSE_ROOT_ID {
            // The host inode may be reused by a later file, which must get a
            // node of its own, so the key goes now. The node itself stays
            // while the guest still refers to it (an open handle, or lookups
            // the kernel has not forgotten): FUSE names inodes by node id,
            // and an unlinked-but-open file is still an inode to the guest.
            // FORGET, or the release of the last handle once forgotten,
            // removes it. A directory's listing goes now: the guest cannot
            // read a directory that is gone.
            self.inode_ids.remove(&key);
            self.drop_fh0_listing(node_id);
            let held = self
                .nodes
                .get(&node_id)
                .map(|node| node.lookups > 0 || node.open_handles > 0)
                .unwrap_or(false);
            if !held {
                self.nodes.remove(&node_id);
            }
        }
    }

    /// Returns whether `node` is one the guest unlinked while still holding it.
    ///
    /// Such a node is still in the table, but no path leads to it any more.
    pub(super) fn is_orphan(&self, node: u64) -> bool {
        self.nodes
            .get(&node)
            .map(|remembered| remembered.paths.is_empty())
            .unwrap_or(false)
    }

    /// Returns some open handle of `node`, for requests that name an orphan by
    /// node.
    ///
    /// A writable handle is preferred over a read-only one. The choice
    /// matters for exactly one caller: a size change arrives with FATTR_SIZE
    /// and no FATTR_FH when the guest truncates through a path rather than a
    /// descriptor (`truncate("/proc/self/fd/N")`), and the size branch
    /// refuses a handle that was not opened for writing. Everything else a
    /// handle answers here -- fstat, times, mode, ownership, xattrs -- is
    /// inode-scoped and works on any of them. Hash-map order is otherwise
    /// arbitrary, so without this the same request would succeed or fail
    /// depending on which handle came out first.
    pub(super) fn node_handle(&self, node: u64) -> Option<(u64, &file::Handle)> {
        let mut any = None;
        for (fh, handle) in &self.handles {
            if handle.node != node {
                continue;
            }
            if handle.writable {
                return Some((*fh, handle));
            }
            any.get_or_insert((*fh, handle));
        }
        any
    }
}

#[cfg(test)]
#[allow(clippy::disallowed_methods)]
mod tests {
    use std::ffi::OsString;
    use std::fs;
    use std::os::unix::ffi::OsStringExt;
    use std::os::unix::fs::MetadataExt as _;
    use std::os::unix::io::RawFd;

    use super::super::testing::*;
    use super::super::wire::{put_u32, put_u64};
    use super::*;
    use crate::config::CachePolicy;
    use crate::devices::virtio::fs::builtin::device::VirtioFs;
    use crate::memory::GuestRam;

    /// The root node's key comes from the descriptor the walks start from,
    /// not from a second look at the path.
    #[test]
    fn root_node_key_is_the_root_descriptor() {
        let (_dir, dev) = fixture();
        let stat = Stat::of_fd(dev.dirs.root_fd()).unwrap();
        assert_eq!(dev.nodes[&FUSE_ROOT_ID].key, (stat.dev(), stat.ino()));
        assert_eq!(dev.inode_ids[&(stat.dev(), stat.ino())], FUSE_ROOT_ID);
    }

    /// A guest binding a Unix socket sends MKNOD with S_IFSOCK. It has to
    /// succeed, and nothing may appear on the host: a socket needs the
    /// filesystem only for an inode of the right type, because the rendezvous
    /// and the data are the guest kernel's own business. Proven on Linux
    /// against a FUSE filesystem whose sockets were backed by nothing at all --
    /// bind, connect and a round trip between two processes all worked.
    #[test]
    fn a_guest_socket_is_served_without_touching_the_host() {
        let (dir, mut dev) = fixture_with_access(true);
        let mut payload = Vec::new();
        put_u32(&mut payload, S_IFSOCK | 0o700);
        put_u32(&mut payload, 0); // rdev
        put_u32(&mut payload, 0); // umask
        put_u32(&mut payload, 0); // padding
        payload.extend_from_slice(b"control.sock\0");

        let out = dev.handle_fuse(&request(MKNOD, FUSE_ROOT_ID, &payload), 4096);
        assert_eq!(
            i32::from_le_bytes(out[4..8].try_into().unwrap()),
            0,
            "MKNOD of a socket was refused"
        );

        // The host has nothing, which is the whole point.
        assert!(
            !dir.join("control.sock").exists(),
            "a socket reached the host filesystem"
        );

        // The guest sees it, with the type and mode it asked for.
        let node = lookup_node(&mut dev, FUSE_ROOT_ID, b"control.sock\0");
        let attrs = dev.handle_fuse(&request(GETATTR, node, &[0u8; 16]), 4096);
        let mode = u32::from_le_bytes(attrs[92..96].try_into().unwrap());
        assert_eq!(mode & S_IFMT, S_IFSOCK, "not reported as a socket");
        assert_eq!(mode & 0o7777, 0o700, "mode was not preserved");

        let _ = fs::remove_dir_all(dir);
    }

    /// A socket reported zero for atime, mtime and ctime when it was first
    /// served from here, which dates every one of them to 1 January 1970 in
    /// a listing -- visible in `ls -l`, and worse than cosmetic for anything
    /// that ages what it finds in a directory.
    #[test]
    fn a_socket_is_stamped_with_a_real_time() {
        let (dir, mut dev) = fixture_with_access(true);
        let before = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();

        let mut payload = Vec::new();
        put_u32(&mut payload, S_IFSOCK | 0o700);
        put_u32(&mut payload, 0);
        put_u32(&mut payload, 0);
        put_u32(&mut payload, 0);
        payload.extend_from_slice(b"dated.sock\0");
        dev.handle_fuse(&request(MKNOD, FUSE_ROOT_ID, &payload), 4096);

        let node = lookup_node(&mut dev, FUSE_ROOT_ID, b"dated.sock\0");
        let attrs = dev.handle_fuse(&request(GETATTR, node, &[0u8; 16]), 4096);
        // put_attr's layout: the out header is 16 bytes, attr_out adds 16,
        // then ino/size/blocks precede the three timestamps.
        let atime = u64::from_le_bytes(attrs[56..64].try_into().unwrap());
        let mtime = u64::from_le_bytes(attrs[64..72].try_into().unwrap());
        let ctime = u64::from_le_bytes(attrs[72..80].try_into().unwrap());

        assert!(atime >= before, "atime is not a real time: {atime}");
        assert_eq!(mtime, atime, "mtime should match");
        assert_eq!(ctime, atime, "ctime should match");

        let _ = fs::remove_dir_all(dir);
    }

    /// The identity requirement. A guest that drops its cache and looks the
    /// path up again must arrive at the same inode, or the socket its server
    /// is bound to becomes unreachable. Verified on Linux by dropping the
    /// kernel's dentry cache under a live bind and reconnecting.
    #[test]
    fn a_socket_keeps_its_identity_across_lookups() {
        let (dir, mut dev) = fixture_with_access(true);
        let mut payload = Vec::new();
        put_u32(&mut payload, S_IFSOCK | 0o700);
        put_u32(&mut payload, 0);
        put_u32(&mut payload, 0);
        put_u32(&mut payload, 0);
        payload.extend_from_slice(b"keep.sock\0");
        dev.handle_fuse(&request(MKNOD, FUSE_ROOT_ID, &payload), 4096);

        let first = lookup_node(&mut dev, FUSE_ROOT_ID, b"keep.sock\0");
        let second = lookup_node(&mut dev, FUSE_ROOT_ID, b"keep.sock\0");
        assert_eq!(first, second, "the same socket resolved to two nodes");

        let _ = fs::remove_dir_all(dir);
    }

    /// Unlinking takes the socket out of the device, and the host -- which
    /// never had it -- is left alone.
    #[test]
    fn unlinking_a_socket_removes_it() {
        let (dir, mut dev) = fixture_with_access(true);
        let mut payload = Vec::new();
        put_u32(&mut payload, S_IFSOCK | 0o700);
        put_u32(&mut payload, 0);
        put_u32(&mut payload, 0);
        put_u32(&mut payload, 0);
        payload.extend_from_slice(b"gone.sock\0");
        dev.handle_fuse(&request(MKNOD, FUSE_ROOT_ID, &payload), 4096);

        let out = dev.handle_fuse(&request(UNLINK, FUSE_ROOT_ID, b"gone.sock\0"), 4096);
        assert_eq!(i32::from_le_bytes(out[4..8].try_into().unwrap()), 0);

        // The fixture caches, so the absence comes back as a negative entry
        // rather than ENOENT; either way the name resolves to nothing.
        let out = dev.handle_fuse(&request(LOOKUP, FUSE_ROOT_ID, b"gone.sock\0"), 4096);
        assert_eq!(i32::from_le_bytes(out[4..8].try_into().unwrap()), 0);
        assert_eq!(
            get_u64(&out, OUT_HEADER_LEN).unwrap(),
            0,
            "the socket outlived its unlink"
        );

        let _ = fs::remove_dir_all(dir);
    }

    // What a compiler does at the end of every object it writes: rename a
    // temporary over the previous one.
    //
    // The macro workload's report has RENAME at 118 requests and 1,816 ms --
    // 15 ms each, the most expensive call in it by a wide margin. The cost is
    // not the host rename; it is what the device does to its own node table
    // afterwards, which is why this benchmark fills that table first.
    //
    // Run with:
    //   cargo test --release -- --ignored --nocapture bench_rename_workload
    #[test]
    #[ignore]
    fn bench_rename_workload() {
        const NODES: usize = 4000;
        const RENAMES: usize = 200;

        let (dir, mut dev) = fixture_with_access(true);
        let tree = dir.join("tree");
        fs::create_dir_all(&tree).unwrap();
        for i in 0..NODES {
            fs::write(tree.join(format!("file-{i:04}")), b"x").unwrap();
        }
        let tree_node = lookup_node(&mut dev, FUSE_ROOT_ID, b"tree");
        // Look every file up, so the node table is the size a build reaches.
        for i in 0..NODES {
            lookup_node(&mut dev, tree_node, format!("file-{i:04}").as_bytes());
        }

        for i in 0..RENAMES {
            fs::write(tree.join(format!("obj-{i:04}.tmp")), b"objbytes").unwrap();
            lookup_node(&mut dev, tree_node, format!("obj-{i:04}.tmp").as_bytes());
        }

        let spent = || host::HOST_META_OPS.with(std::cell::Cell::get);
        let before = spent();
        let start = std::time::Instant::now();
        for i in 0..RENAMES {
            let mut input = Vec::new();
            put_u64(&mut input, tree_node);
            input.extend_from_slice(format!("obj-{i:04}.tmp\0").as_bytes());
            input.extend_from_slice(format!("obj-{i:04}\0").as_bytes());
            let out = dev.handle_fuse(&request(RENAME, tree_node, &input), 4096);
            assert_eq!(get_u32(&out, 4), Some(0), "RENAME failed");
        }
        let elapsed = start.elapsed();
        println!(
            "BENCH rename: {} renames over {NODES} nodes in {:.3} ms => {:.2} us/rename",
            RENAMES,
            elapsed.as_secs_f64() * 1e3,
            elapsed.as_secs_f64() * 1e6 / RENAMES as f64
        );
        println!(
            "BENCH rename: {:.2} host ops per rename",
            (spent() - before) as f64 / RENAMES as f64
        );
        let _ = fs::remove_dir_all(dir);
    }

    // A build asks for far more names than exist. Under a caching policy the
    // absence is an answer the guest may keep; under `None` it is an error it
    // must ask about again.
    #[test]
    fn lookup_of_a_missing_name_is_cacheable_under_auto_and_enoent_under_none() {
        let (dir, mut dev) = fixture_with_cache(true, CachePolicy::Auto);
        let out = dev.handle_fuse(&request(LOOKUP, FUSE_ROOT_ID, b"nope\0"), 4096);
        assert_eq!(
            get_u32(&out, 4),
            Some(0),
            "a negative entry is a reply, not an error"
        );
        assert_eq!(
            get_u64(&out, OUT_HEADER_LEN).unwrap(),
            0,
            "nodeid zero is how the reply says the name is absent"
        );
        let entry_valid = get_u64(&out, OUT_HEADER_LEN + 16).unwrap();
        assert!(
            entry_valid > 0,
            "the guest may cache the miss: {entry_valid}"
        );
        let _ = fs::remove_dir_all(dir);

        let (dir, mut dev) = fixture_with_cache(true, CachePolicy::None);
        let out = dev.handle_fuse(&request(LOOKUP, FUSE_ROOT_ID, b"nope\0"), 4096);
        assert_eq!(get_u32(&out, 4).map(|e| -(e as i32)), Some(ENOENT));
        let _ = fs::remove_dir_all(dir);
    }

    // A read-only share claims a minute for a name that exists. A name that
    // does not must not inherit that: the guest cannot create it to drop the
    // dentry, so nothing shortens the window from its side.
    #[test]
    fn a_missing_name_is_cached_for_the_same_short_window_on_both_share_modes() {
        for writable in [true, false] {
            let (dir, mut dev) = fixture_with_cache(writable, CachePolicy::Auto);
            let out = dev.handle_fuse(&request(LOOKUP, FUSE_ROOT_ID, b"nope\0"), 4096);
            assert_eq!(get_u32(&out, 4), Some(0));
            assert_eq!(get_u64(&out, OUT_HEADER_LEN), Some(0));
            assert_eq!(
                get_u64(&out, OUT_HEADER_LEN + 16),
                Some(attr::NEGATIVE_CACHE_SECS),
                "writable={writable}: a miss is valid for {}s",
                attr::NEGATIVE_CACHE_SECS
            );
            // The rest of the reply says there is nothing to describe. A
            // nonzero attribute validity would invite the guest to keep an
            // attribute block that was never filled in.
            assert_eq!(
                get_u64(&out, OUT_HEADER_LEN + 24),
                Some(0),
                "writable={writable}: no attribute validity on a miss"
            );
            assert_eq!(get_u32(&out, OUT_HEADER_LEN + 32), Some(0));
            assert_eq!(get_u32(&out, OUT_HEADER_LEN + 36), Some(0));
            assert!(
                out[OUT_HEADER_LEN + 40..].iter().all(|byte| *byte == 0),
                "writable={writable}: the attribute block is zeroed"
            );
            assert_eq!(
                out.len(),
                OUT_HEADER_LEN + 40 + attr::FUSE_ATTR_LEN,
                "writable={writable}: a negative entry is a full fuse_entry_out"
            );

            // A name that is there still gets the share's own validity.
            let out = dev.handle_fuse(&request(LOOKUP, FUSE_ROOT_ID, b"etc\0"), 4096);
            assert_eq!(get_u32(&out, 4), Some(0));
            let expected = if writable {
                attr::WRITABLE_CACHE_SECS
            } else {
                attr::READ_ONLY_CACHE_SECS
            };
            assert_eq!(get_u64(&out, OUT_HEADER_LEN + 16), Some(expected));
            let _ = fs::remove_dir_all(dir);
        }
    }

    #[test]
    fn lookup_and_read_regular_file() {
        let (dir, mut dev) = fixture();
        let lookup = dev.handle_fuse(&request(LOOKUP, FUSE_ROOT_ID, b"etc\0"), 4096);
        let etc_node = get_u64(&lookup, OUT_HEADER_LEN).unwrap();
        let lookup = dev.handle_fuse(&request(LOOKUP, etc_node, b"issue\0"), 4096);
        let issue_node = get_u64(&lookup, OUT_HEADER_LEN).unwrap();
        let mut read_in = vec![0u8; 40];
        read_in[16..20].copy_from_slice(&32u32.to_le_bytes());
        let out = dev.handle_fuse(&request(READ, issue_node, &read_in), 4096);
        assert_eq!(&out[OUT_HEADER_LEN..], b"hello\n");
        let _ = fs::remove_dir_all(dir);
    }

    // The fast path stats the old name, which is not always the file the guest
    // looked up: a host process can replace it inside the attribute validity
    // window. The index then names no node for that inode, and the node that
    // still records the old path has to be found by the walk instead.
    #[test]
    fn rename_of_a_replaced_name_still_moves_the_node() {
        let (dir, mut dev) = fixture_with_access(true);
        fs::write(dir.join("obj.tmp"), b"first").unwrap();
        let node = lookup_node(&mut dev, FUSE_ROOT_ID, b"obj.tmp");

        // What a host-side build step does: write a new file and rename it
        // over.
        fs::write(dir.join("other"), b"second").unwrap();
        fs::rename(dir.join("other"), dir.join("obj.tmp")).unwrap();

        let mut rename = Vec::new();
        put_u64(&mut rename, FUSE_ROOT_ID);
        rename.extend_from_slice(b"obj.tmp\0obj\0");
        let out = dev.handle_fuse(&request(RENAME, FUSE_ROOT_ID, &rename), 4096);
        assert_eq!(get_u32(&out, 4), Some(0), "RENAME failed");

        let out = dev.handle_fuse(&request(GETATTR, node, &[0u8; 16]), 4096);
        assert_eq!(
            get_u32(&out, 4),
            Some(0),
            "the node kept a path the rename moved away"
        );
        let _ = fs::remove_dir_all(dir);
    }

    // Moving a directory away drops the cached descriptors of the
    // directories under it, so a path rebuilt at the same name does not
    // resolve through the descriptor of the directory that used to be there.
    #[test]
    fn renaming_a_directory_retires_the_cached_descriptors_beneath_it() {
        let (dir, mut dev) = fixture_with_access(true);
        fs::create_dir_all(dir.join("a/b")).unwrap();
        fs::write(dir.join("a/b/f"), b"x").unwrap();

        // Resolving these is what puts "a" and "a/b" in the descriptor cache.
        let a = lookup_node(&mut dev, FUSE_ROOT_ID, b"a");
        let b = lookup_node(&mut dev, a, b"b");
        lookup_node(&mut dev, b, b"f");

        let mut rename = Vec::new();
        put_u64(&mut rename, FUSE_ROOT_ID);
        rename.extend_from_slice(b"a\0moved\0");
        let out = dev.handle_fuse(&request(RENAME, FUSE_ROOT_ID, &rename), 4096);
        assert_eq!(get_u32(&out, 4), Some(0), "RENAME failed");

        // A different tree at the same names. Its file is not in the one that
        // was moved away, so a stale descriptor cannot find it.
        fs::create_dir_all(dir.join("a/b")).unwrap();
        fs::write(dir.join("a/b/g"), b"y").unwrap();

        let a = lookup_node(&mut dev, FUSE_ROOT_ID, b"a");
        let b = lookup_node(&mut dev, a, b"b");
        let mut payload = b"g".to_vec();
        payload.push(0);
        let out = dev.handle_fuse(&request(LOOKUP, b, &payload), 4096);
        assert_eq!(get_u32(&out, 4), Some(0), "LOOKUP failed");
        // Under a caching policy a name that is not there comes back as a
        // successful reply with node zero, so the node is what says whether
        // the name resolved.
        assert_ne!(
            get_u64(&out, OUT_HEADER_LEN),
            Some(0),
            "the rebuilt directory resolved through a fresh descriptor, \
             not the one cached for the directory that was moved away"
        );
        let _ = fs::remove_dir_all(dir);
    }

    // Renaming a directory moves the recorded path of everything under it,
    // not just its own.
    //
    // A file rename takes a fast path that touches one node; a directory
    // rename cannot, and this is what says so.
    #[test]
    fn renaming_a_directory_moves_the_paths_of_the_nodes_beneath_it() {
        let (dir, mut dev) = fixture_with_access(true);
        fs::create_dir_all(dir.join("a/deep")).unwrap();
        fs::write(dir.join("a/deep/f"), b"x").unwrap();

        let a = lookup_node(&mut dev, FUSE_ROOT_ID, b"a");
        let deep = lookup_node(&mut dev, a, b"deep");
        let f = lookup_node(&mut dev, deep, b"f");

        let mut rename = Vec::new();
        put_u64(&mut rename, FUSE_ROOT_ID);
        rename.extend_from_slice(b"a\0b\0");
        let out = dev.handle_fuse(&request(RENAME, FUSE_ROOT_ID, &rename), 4096);
        assert_eq!(get_u32(&out, 4), Some(0), "RENAME failed");

        let root = fs::canonicalize(&dir).unwrap();
        assert_eq!(dev.node_path(a).unwrap(), root.join("b"));
        assert_eq!(
            dev.node_path(deep).unwrap(),
            root.join("b/deep"),
            "the directory beneath the renamed one moved with it"
        );
        assert_eq!(
            dev.node_path(f).unwrap(),
            root.join("b/deep/f"),
            "so did the file two levels down"
        );
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn writable_namespace_operations_update_node_paths() {
        let (dir, mut dev) = fixture_with_access(true);
        let mut mkdir = vec![0u8; 8];
        mkdir[0..4].copy_from_slice(&0o750u32.to_le_bytes());
        mkdir.extend_from_slice(b"work\0");
        let out = dev.handle_fuse(&request(MKDIR, FUSE_ROOT_ID, &mkdir), 4096);
        let work_node = get_u64(&out, OUT_HEADER_LEN).unwrap();

        let mut create = vec![0u8; 16];
        create[0..4].copy_from_slice(&(LINUX_O_RDWR | LINUX_O_EXCL).to_le_bytes());
        create[4..8].copy_from_slice(&(S_IFREG | 0o600).to_le_bytes());
        create.extend_from_slice(b"old\0");
        let out = dev.handle_fuse(&request(CREATE, work_node, &create), 4096);
        let file_node = get_u64(&out, OUT_HEADER_LEN).unwrap();

        let mut rename = Vec::new();
        put_u64(&mut rename, work_node);
        rename.extend_from_slice(b"old\0new\0");
        let out = dev.handle_fuse(&request(RENAME, work_node, &rename), 4096);
        assert_eq!(get_u32(&out, 4), Some(0));
        assert_eq!(
            dev.node_path(file_node).unwrap(),
            fs::canonicalize(&dir).unwrap().join("work/new")
        );

        let out = dev.handle_fuse(&request(UNLINK, work_node, b"new\0"), 4096);
        assert_eq!(get_u32(&out, 4), Some(0));
        let out = dev.handle_fuse(&request(RMDIR, FUSE_ROOT_ID, b"work\0"), 4096);
        assert_eq!(get_u32(&out, 4), Some(0));
        assert!(!dir.join("work").exists());
        let _ = fs::remove_dir_all(dir);
    }

    /// A device node is refused, and stays refused now that MKNOD creates
    /// through a descriptor. Letting a guest make one on the host is the thing
    /// this handler exists to prevent.
    #[test]
    fn mknod_still_refuses_a_device_node() {
        let (dir, mut dev) = fixture_with_access(true);
        // S_IFCHR, which is not one of the three kinds this device serves.
        let mut mknod = vec![0u8; 16];
        mknod[0..4].copy_from_slice(&(0o020000u32 | 0o666).to_le_bytes());
        mknod.extend_from_slice(b"null\0");
        let out = dev.handle_fuse(&request(MKNOD, FUSE_ROOT_ID, &mknod), 4096);
        assert_eq!(
            i32::from_le_bytes(out[4..8].try_into().unwrap()),
            -EPERM,
            "a guest must not create a host device node"
        );
        assert!(!dir.join("null").exists());
        let _ = fs::remove_dir_all(dir);
    }

    /// Every mutation below a directory symlink, not just CREATE.
    ///
    /// `writable_operations_follow_directory_symlinks` covers CREATE alone,
    /// and that gap let the descriptor walk refuse MKDIR, SYMLINK and UNLINK
    /// there with ENOTDIR while the suite stayed green.
    #[test]
    fn every_mutation_works_below_a_directory_symlink() {
        let (dir, mut dev) = fixture_with_access(true);
        std::os::unix::fs::symlink("etc", dir.join("include")).unwrap();
        let include = lookup_node(&mut dev, FUSE_ROOT_ID, b"include");

        let mut mkdir = vec![0u8; 8];
        mkdir[0..4].copy_from_slice(&0o755u32.to_le_bytes());
        mkdir.extend_from_slice(b"sub\0");
        assert_eq!(
            get_u32(&dev.handle_fuse(&request(MKDIR, include, &mkdir), 4096), 4),
            Some(0),
            "MKDIR below a directory symlink"
        );
        assert!(dir.join("etc/sub").is_dir());

        assert_eq!(
            get_u32(
                &dev.handle_fuse(&request(SYMLINK, include, b"lnk\0target\0"), 4096),
                4
            ),
            Some(0),
            "SYMLINK below a directory symlink"
        );

        fs::write(dir.join("etc/doomed"), b"x").unwrap();
        assert_eq!(
            get_u32(
                &dev.handle_fuse(&request(UNLINK, include, b"doomed\0"), 4096),
                4
            ),
            Some(0),
            "UNLINK below a directory symlink"
        );
        assert!(!dir.join("etc/doomed").exists());
        let _ = fs::remove_dir_all(dir);
    }

    /// An absolute symlink target names the guest's root, which is the export,
    /// and never the host's.
    ///
    /// This is the shape every container rootfs is full of --
    /// `/usr/lib/ssl/certs -> /etc/ssl/certs` -- and reading it the host's way
    /// is what made the removed containment check refuse ordinary paths and
    /// hang a boot.
    #[test]
    fn an_absolute_symlink_target_is_rooted_at_the_export() {
        let (dir, mut dev) = fixture_with_access(true);
        fs::create_dir_all(dir.join("usr/lib/ssl")).unwrap();
        fs::create_dir_all(dir.join("etc/ssl/certs")).unwrap();
        fs::write(dir.join("etc/ssl/certs/ca.pem"), b"cert").unwrap();
        // Exactly the rootfs shape, absolute target and all.
        std::os::unix::fs::symlink("/etc/ssl/certs", dir.join("usr/lib/ssl/certs")).unwrap();

        let usr = lookup_node(&mut dev, FUSE_ROOT_ID, b"usr");
        let lib = lookup_node(&mut dev, usr, b"lib");
        let ssl = lookup_node(&mut dev, lib, b"ssl");
        let certs = lookup_node(&mut dev, ssl, b"certs");

        // Reading through it lands inside the export, on the guest's own
        // /etc rather than the host's.
        let out = dev.handle_fuse(&request(LOOKUP, certs, b"ca.pem\0"), 4096);
        assert_eq!(
            get_u32(&out, 4),
            Some(0),
            "an absolute target must resolve against the export root"
        );
        let _ = fs::remove_dir_all(dir);
    }

    /// A target that climbs cannot climb out: the export is the guest's whole
    /// world, so `..` at its root has nowhere above to reach.
    #[test]
    fn a_climbing_symlink_target_is_clamped_at_the_export_root() {
        let (dir, mut dev) = fixture_with_access(true);
        let outside = outside_path("climb-target");
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("secret"), b"host-only").unwrap();

        // Enough "../" to leave the export several times over.
        std::os::unix::fs::symlink("../../../../../../../../etc", dir.join("climb")).unwrap();
        let climb = lookup_node(&mut dev, FUSE_ROOT_ID, b"climb");

        // It lands on the export's own etc, not anywhere above it.
        let out = dev.handle_fuse(&request(LOOKUP, climb, b"issue\0"), 4096);
        assert_eq!(
            get_u32(&out, 4),
            Some(0),
            "the climb must clamp at the export root and find its etc/issue"
        );

        // And a mutation through it cannot reach the host directory.
        let mut mkdir = vec![0u8; 8];
        mkdir[0..4].copy_from_slice(&0o755u32.to_le_bytes());
        mkdir.extend_from_slice(b"planted\0");
        dev.handle_fuse(&request(MKDIR, climb, &mkdir), 4096);
        assert!(
            !outside.join("planted").exists(),
            "a climbing target reached outside the export"
        );

        let _ = fs::remove_dir_all(&outside);
        let _ = fs::remove_dir_all(dir);
    }

    /// Two symlinks naming each other terminate rather than spinning.
    #[test]
    fn a_symlink_loop_is_refused_rather_than_walked_forever() {
        let (dir, mut dev) = fixture_with_access(true);
        std::os::unix::fs::symlink("b", dir.join("a")).unwrap();
        std::os::unix::fs::symlink("a", dir.join("b")).unwrap();

        let a = lookup_node(&mut dev, FUSE_ROOT_ID, b"a");
        let out = dev.handle_fuse(&request(LOOKUP, a, b"anything\0"), 4096);
        let errno = i32::from_le_bytes(out[4..8].try_into().unwrap());
        assert_eq!(errno, -ELOOP, "a symlink loop must terminate as ELOOP");
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn writable_operations_follow_directory_symlinks() {
        let (dir, mut dev) = fixture_with_access(true);
        std::os::unix::fs::symlink("etc", dir.join("include")).expect("create directory symlink");

        let lookup = dev.handle_fuse(&request(LOOKUP, FUSE_ROOT_ID, b"include\0"), 4096);
        assert_eq!(get_u32(&lookup, 4), Some(0));
        let include_node = get_u64(&lookup, OUT_HEADER_LEN).unwrap();

        let mut create = vec![0u8; 16];
        create[0..4].copy_from_slice(&(LINUX_O_RDWR | LINUX_O_EXCL).to_le_bytes());
        create[4..8].copy_from_slice(&(S_IFREG | 0o600).to_le_bytes());
        create.extend_from_slice(b"from-link\0");
        let out = dev.handle_fuse(&request(CREATE, include_node, &create), 4096);
        assert_eq!(get_u32(&out, 4), Some(0));
        assert!(dir.join("etc/from-link").exists());

        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn writable_symlink_and_hardlink() {
        let (dir, mut dev) = fixture_with_access(true);
        let lookup = dev.handle_fuse(&request(LOOKUP, FUSE_ROOT_ID, b"etc\0"), 4096);
        let etc_node = get_u64(&lookup, OUT_HEADER_LEN).unwrap();
        let lookup = dev.handle_fuse(&request(LOOKUP, etc_node, b"issue\0"), 4096);
        let issue_node = get_u64(&lookup, OUT_HEADER_LEN).unwrap();

        let out = dev.handle_fuse(&request(SYMLINK, etc_node, b"current\0issue\0"), 4096);
        assert_eq!(get_u32(&out, 4), Some(0));
        assert_eq!(
            fs::read_link(dir.join("etc/current")).unwrap(),
            Path::new("issue")
        );

        let mut link = Vec::new();
        put_u64(&mut link, issue_node);
        link.extend_from_slice(b"banner\0");
        let out = dev.handle_fuse(&request(LINK, etc_node, &link), 4096);
        assert_eq!(get_u64(&out, OUT_HEADER_LEN), Some(issue_node));
        assert_eq!(fs::read(dir.join("etc/banner")).unwrap(), b"hello\n");
        let _ = fs::remove_dir_all(dir);
    }

    // Whichever of FORGET and RELEASE arrives last removes the node. The
    // kernel takes an `igrab` across RELEASE and so sends FORGET afterwards,
    // but a node held by a descriptor must survive the other order too --
    // and must not survive it for good.
    #[test]
    fn a_forget_before_the_last_release_leaves_nothing_behind() {
        let (dir, mut dev, issue, fh) = orphan_fixture();
        let lookups = dev.nodes.get(&issue).unwrap().lookups;
        let mut forget = Vec::new();
        put_u64(&mut forget, lookups);
        dev.handle_fuse(&request(FORGET, issue, &forget), 4096);
        assert!(
            dev.nodes.contains_key(&issue),
            "a node with an open descriptor outlives the FORGET"
        );
        assert_eq!(
            get_u32(
                &dev.handle_fuse(&request(GETATTR, issue, &[0u8; 16]), 4096),
                4
            ),
            Some(0),
            "and still answers through its handle"
        );

        let mut release = vec![0u8; 24];
        release[0..8].copy_from_slice(&fh.to_le_bytes());
        dev.handle_fuse(&request(RELEASE, issue, &release), 4096);
        assert!(
            !dev.nodes.contains_key(&issue),
            "the last release of a forgotten node removes it"
        );
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn writable_names_cannot_escape_the_export() {
        let (dir, mut dev) = fixture_with_access(true);
        let mut mkdir = vec![0u8; 8];
        mkdir[0..4].copy_from_slice(&0o755u32.to_le_bytes());
        mkdir.extend_from_slice(b"..\0");
        let out = dev.handle_fuse(&request(MKDIR, FUSE_ROOT_ID, &mkdir), 4096);
        assert_eq!(i32::from_le_bytes(out[4..8].try_into().unwrap()), -EINVAL);

        let mut rename = Vec::new();
        put_u64(&mut rename, FUSE_ROOT_ID);
        rename.extend_from_slice(b"etc\0../outside\0");
        let out = dev.handle_fuse(&request(RENAME, FUSE_ROOT_ID, &rename), 4096);
        assert_eq!(i32::from_le_bytes(out[4..8].try_into().unwrap()), -EINVAL);
        assert!(dir.join("etc").is_dir());
        let _ = fs::remove_dir_all(dir);
    }

    /// The two-path operations resolve both ends through descriptors, so a
    /// symlinked parent refuses them for the same structural reason a
    /// one-path mutation does.
    #[test]
    fn link_and_rename_cannot_reach_through_a_symlinked_directory() {
        let (dir, mut dev) = fixture_with_access(true);
        let outside = outside_path("two-path-escape");
        fs::create_dir_all(&outside).unwrap();
        std::os::unix::fs::symlink(&outside, dir.join("out")).unwrap();
        let etc = lookup_node(&mut dev, FUSE_ROOT_ID, b"etc");
        let issue = lookup_node(&mut dev, etc, b"issue");
        let out_node = lookup_node(&mut dev, FUSE_ROOT_ID, b"out");

        // LINK into a directory reached through the symlink.
        let mut link = vec![0u8; 8];
        link[0..8].copy_from_slice(&issue.to_le_bytes());
        link.extend_from_slice(b"planted\0");
        dev.handle_fuse(&request(LINK, out_node, &link), 4096);
        assert!(
            !outside.join("planted").exists(),
            "a hard link escaped through a symlinked directory"
        );

        // RENAME into the same place.
        let mut rename = vec![0u8; 8];
        rename[0..8].copy_from_slice(&out_node.to_le_bytes());
        rename.extend_from_slice(b"issue\0");
        rename.extend_from_slice(b"moved\0");
        dev.handle_fuse(&request(RENAME, etc, &rename), 4096);
        assert!(
            !outside.join("moved").exists(),
            "a rename escaped through a symlinked directory"
        );
        assert!(dir.join("etc/issue").exists(), "and the source survived");

        let _ = fs::remove_dir_all(&outside);
        let _ = fs::remove_dir_all(dir);
    }

    /// Returns the path descriptor `fd` refers to, or `None` when it is
    /// closed or the host cannot say.
    fn descriptor_path(fd: RawFd) -> Option<PathBuf> {
        let mut buf = vec![0u8; libc::PATH_MAX as usize];
        // SAFETY: F_GETPATH writes at most PATH_MAX bytes into `buf`, which
        // is that long.
        if unsafe { libc::fcntl(fd, libc::F_GETPATH, buf.as_mut_ptr()) } != 0 {
            return None;
        }
        let len = buf.iter().position(|&byte| byte == 0)?;
        buf.truncate(len);
        Some(PathBuf::from(OsString::from_vec(buf)))
    }

    /// Returns how many of the process's descriptors refer to `root` or
    /// something under it.
    fn descriptors_under(root: &Path) -> usize {
        let root = fs::canonicalize(root).unwrap();
        let fds: Vec<RawFd> = fs::read_dir("/dev/fd")
            .unwrap()
            .filter_map(|entry| entry.ok()?.file_name().to_str()?.parse().ok())
            .collect();
        fds.into_iter()
            .filter(|&fd| descriptor_path(fd).is_some_and(|path| path.starts_with(&root)))
            .count()
    }

    // Each two-path operation duplicates two descriptors. Duplicates that are
    // not released are how this device reaches EMFILE and reports nonsense on
    // unrelated files (#34), so the count must come back to where it started.
    #[test]
    fn two_path_operations_do_not_leak_descriptors() {
        let (dir, mut dev) = fixture_with_access(true);
        let open_now = || descriptors_under(&dir);

        // Warm the cache and the fixture so the baseline is steady.
        for round in 0..4u32 {
            fs::write(dir.join(format!("f{round}")), b"x").unwrap();
            let mut rename = vec![0u8; 8];
            rename[0..8].copy_from_slice(&FUSE_ROOT_ID.to_le_bytes());
            rename.extend_from_slice(format!("f{round}\0").as_bytes());
            rename.extend_from_slice(format!("g{round}\0").as_bytes());
            dev.handle_fuse(&request(RENAME, FUSE_ROOT_ID, &rename), 4096);
        }
        let before = open_now();

        for round in 100..160u32 {
            fs::write(dir.join(format!("f{round}")), b"x").unwrap();
            let mut rename = vec![0u8; 8];
            rename[0..8].copy_from_slice(&FUSE_ROOT_ID.to_le_bytes());
            rename.extend_from_slice(format!("f{round}\0").as_bytes());
            rename.extend_from_slice(format!("g{round}\0").as_bytes());
            let out = dev.handle_fuse(&request(RENAME, FUSE_ROOT_ID, &rename), 4096);
            assert_eq!(get_u32(&out, 4), Some(0), "rename {round} failed");
        }
        let after = open_now();
        // Only descriptors into this fixture count, so the tests running
        // beside it cannot move the number. A leak is one duplicate per
        // operation or more, sixty at least, which the bound leaves far below
        // it.
        let growth = after.saturating_sub(before);
        assert!(
            growth < 20,
            "sixty renames leaked descriptors: {before} -> {after} (+{growth})"
        );
        let _ = fs::remove_dir_all(dir);
    }

    /// A descriptor cached for a directory must not outlive that directory.
    ///
    /// Remove the directory and make a new one by the same name and the path
    /// string is unchanged while the inode behind it is not. A descriptor kept
    /// from before still refers to the dead one, so everything asked through
    /// it is answered about a directory that no longer exists. Caching this
    /// without invalidating was a real bug, and this is the case that finds
    /// it: the guest does the removal itself, so the device sees it and has no
    /// excuse.
    #[test]
    fn a_directory_the_guest_removed_does_not_leave_a_live_descriptor() {
        let (dir, mut dev) = fixture_with_access(true);

        let mut mkdir = vec![0u8; 8];
        mkdir[0..4].copy_from_slice(&0o755u32.to_le_bytes());
        mkdir.extend_from_slice(b"work\0");
        assert_eq!(
            get_u32(
                &dev.handle_fuse(&request(MKDIR, FUSE_ROOT_ID, &mkdir), 4096),
                4
            ),
            Some(0)
        );

        // Look through it, which is what puts its descriptor in the cache.
        let work = lookup_node(&mut dev, FUSE_ROOT_ID, b"work");
        fs::write(dir.join("work/before"), b"1").unwrap();
        lookup_node(&mut dev, work, b"before");

        // The guest removes it and makes another by the same name.
        fs::remove_file(dir.join("work/before")).unwrap();
        assert_eq!(
            get_u32(
                &dev.handle_fuse(&request(RMDIR, FUSE_ROOT_ID, b"work\0"), 4096),
                4
            ),
            Some(0)
        );
        assert_eq!(
            get_u32(
                &dev.handle_fuse(&request(MKDIR, FUSE_ROOT_ID, &mkdir), 4096),
                4
            ),
            Some(0)
        );
        fs::write(dir.join("work/after"), b"2").unwrap();

        let work = lookup_node(&mut dev, FUSE_ROOT_ID, b"work");
        let out = dev.handle_fuse(&request(LOOKUP, work, b"after\0"), 4096);
        assert_eq!(
            get_u32(&out, 4),
            Some(0),
            "a file in the new directory must be found, not looked for in the old one"
        );
        let _ = fs::remove_dir_all(dir);
    }

    /// The same replacement done *host-side*, which the device cannot observe.
    ///
    /// `CachePolicy::None` is the policy whose contract is that every lookup
    /// reaches the host, so under it the descriptor cache is bypassed and a
    /// host-side replacement is picked up on the next request. Under `Auto`
    /// it would not be, and that is not a bug: `cache_seconds` already tells
    /// the guest to hold attributes, so a host-side change is not immediately
    /// visible there by design.
    #[test]
    fn a_host_side_replacement_is_seen_when_the_policy_promises_it() {
        let (dir, mut dev) = fixture_with_cache(true, CachePolicy::None);
        fs::create_dir_all(dir.join("work")).unwrap();
        fs::write(dir.join("work/before"), b"1").unwrap();

        let work = lookup_node(&mut dev, FUSE_ROOT_ID, b"work");
        lookup_node(&mut dev, work, b"before");

        // Entirely behind the device's back.
        fs::remove_file(dir.join("work/before")).unwrap();
        fs::remove_dir(dir.join("work")).unwrap();
        fs::create_dir(dir.join("work")).unwrap();
        fs::write(dir.join("work/after"), b"2").unwrap();

        let work = lookup_node(&mut dev, FUSE_ROOT_ID, b"work");
        let out = dev.handle_fuse(&request(LOOKUP, work, b"after\0"), 4096);
        assert_eq!(
            get_u32(&out, 4),
            Some(0),
            "under CachePolicy::None every lookup must reach the host"
        );
        let _ = fs::remove_dir_all(dir);
    }

    /// `.` and `..` do not resolve to `parent/name`, so they take a different
    /// route to a descriptor than every other lookup: `..` at the export root
    /// is the root, which has no parent to be asked through and is stated from
    /// its own descriptor.
    #[test]
    fn lookup_of_dot_and_dotdot_resolves_by_descriptor() {
        let (dir, mut dev) = fixture();

        let out = dev.handle_fuse(&request(LOOKUP, FUSE_ROOT_ID, b".\0"), 4096);
        assert_eq!(get_u32(&out, 4), Some(0));
        assert_eq!(get_u64(&out, OUT_HEADER_LEN), Some(FUSE_ROOT_ID));

        // `..` at the root stays at the root rather than climbing out.
        let out = dev.handle_fuse(&request(LOOKUP, FUSE_ROOT_ID, b"..\0"), 4096);
        assert_eq!(get_u32(&out, 4), Some(0));
        assert_eq!(get_u64(&out, OUT_HEADER_LEN), Some(FUSE_ROOT_ID));
        // The device reports node ids as inodes, never host ones, so the
        // stat is checked by its mode instead: fuse_entry_out is nodeid,
        // generation and the two validity pairs, then fuse_attr, whose mode
        // sits at +100. A directory here means the root descriptor really was
        // stated rather than a zeroed attr going out.
        assert_eq!(
            get_u32(&out, OUT_HEADER_LEN + 100).map(|m| m & S_IFMT),
            Some(S_IFDIR),
            "the root must come back stated as a directory"
        );

        // `..` from a subdirectory climbs to the root and no further.
        let etc = lookup_node(&mut dev, FUSE_ROOT_ID, b"etc");
        let out = dev.handle_fuse(&request(LOOKUP, etc, b"..\0"), 4096);
        assert_eq!(get_u32(&out, 4), Some(0));
        assert_eq!(get_u64(&out, OUT_HEADER_LEN), Some(FUSE_ROOT_ID));
        let _ = fs::remove_dir_all(dir);
    }

    /// Descending through a symlinked directory works, and lands inside.
    ///
    /// I wrote this test the other way round in the stage that moved LOOKUP
    /// onto descriptors, asserting the refusal as a deliberate change and
    /// arguing a guest would never ask. A guest does ask: `child_path` has
    /// always followed a symlinked parent on purpose, and the CREATE case had
    /// a test for it that the change did not run. The refusal was a
    /// regression wearing a comment.
    #[test]
    fn descending_through_a_symlinked_directory_lands_inside() {
        let (dir, mut dev) = fixture_with_access(true);
        fs::create_dir_all(dir.join("real")).unwrap();
        fs::write(dir.join("real/f"), b"hello").unwrap();
        std::os::unix::fs::symlink("real", dir.join("link")).unwrap();

        // The link itself still reads back as a symlink.
        let link = lookup_node(&mut dev, FUSE_ROOT_ID, b"link");
        let out = dev.handle_fuse(&request(READLINK, link, &[]), 4096);
        assert_eq!(get_u32(&out, 4), Some(0));
        assert_eq!(&out[OUT_HEADER_LEN..], b"real");

        // And a child under it resolves to the real directory's entry.
        let through = lookup_node(&mut dev, link, b"f");
        let direct_parent = lookup_node(&mut dev, FUSE_ROOT_ID, b"real");
        let direct = lookup_node(&mut dev, direct_parent, b"f");
        assert_eq!(
            through, direct,
            "the same file reached both ways must be the same node"
        );
        let _ = fs::remove_dir_all(dir);
    }

    /// READLINK had no test at all, so moving it onto `readlinkat` would have
    /// been covered by nothing. The target is read back exactly, including one
    /// long enough to force the buffer to grow past its first guess.
    #[test]
    fn readlink_returns_the_target_through_a_descriptor() {
        let (dir, mut dev) = fixture_with_access(true);
        std::os::unix::fs::symlink("etc/issue", dir.join("short")).unwrap();
        let long_target = "d/".repeat(200) + "leaf";
        std::os::unix::fs::symlink(&long_target, dir.join("long")).unwrap();

        let node = lookup_node(&mut dev, FUSE_ROOT_ID, b"short");
        let out = dev.handle_fuse(&request(READLINK, node, &[]), 4096);
        assert_eq!(get_u32(&out, 4), Some(0));
        assert_eq!(&out[OUT_HEADER_LEN..], b"etc/issue");

        let node = lookup_node(&mut dev, FUSE_ROOT_ID, b"long");
        let out = dev.handle_fuse(&request(READLINK, node, &[]), 8192);
        assert_eq!(get_u32(&out, 4), Some(0));
        assert_eq!(
            &out[OUT_HEADER_LEN..],
            long_target.as_bytes(),
            "a target longer than the first buffer must not come back truncated"
        );
        let _ = fs::remove_dir_all(dir);
    }

    /// `readlinkat` answers EINVAL for a non-symlink, which is the errno the
    /// removed hand-rolled check produced. Pinned so the simplification is not
    /// a behaviour change.
    #[test]
    fn readlink_on_a_regular_file_is_einval() {
        let (dir, mut dev) = fixture();
        let etc = lookup_node(&mut dev, FUSE_ROOT_ID, b"etc");
        let issue = lookup_node(&mut dev, etc, b"issue");
        let out = dev.handle_fuse(&request(READLINK, issue, &[]), 4096);
        assert_eq!(get_u32(&out, 4).map(|e| e as i32), Some(-EINVAL));
        let _ = fs::remove_dir_all(dir);
    }

    /// Hard linking a symlink must link the symlink, never the file it names.
    /// macOS `link(2)` follows symlinks, so a guest that pointed a symlink at
    /// a host file and then hard linked it got a real directory entry inside
    /// the export sharing that file's inode.
    #[test]
    fn hard_linking_a_symlink_does_not_capture_its_target() {
        let (dir, mut dev) = fixture_with_access(true);
        let outside = outside_path("file");
        fs::write(&outside, b"host only\n").unwrap();

        let mut symlink = Vec::new();
        symlink.extend_from_slice(b"escape\0");
        symlink.extend_from_slice(outside.as_os_str().as_bytes());
        symlink.push(0);
        let out = dev.handle_fuse(&request(SYMLINK, FUSE_ROOT_ID, &symlink), 4096);
        assert_eq!(get_u32(&out, 4), Some(0));
        let escape = get_u64(&out, OUT_HEADER_LEN).unwrap();

        let mut link = Vec::new();
        put_u64(&mut link, escape);
        link.extend_from_slice(b"captured\0");
        let out = dev.handle_fuse(&request(LINK, FUSE_ROOT_ID, &link), 4096);

        assert_eq!(get_u32(&out, 4), Some(0));

        // The link is to the symlink inode, so the new name is itself a
        // symlink and shares nothing with the file outside the export.
        let captured = fs::symlink_metadata(dir.join("captured")).unwrap();
        assert!(
            captured.file_type().is_symlink(),
            "hard link resolved the symlink instead of linking it"
        );
        assert_ne!(
            captured.ino(),
            fs::metadata(&outside).unwrap().ino(),
            "the file outside the export is reachable from inside it"
        );
        let _ = fs::remove_file(&outside);
        let _ = fs::remove_dir_all(dir);
    }

    /// A mutation whose parent resolves through a symlink must not land
    /// outside the export. `child_path` follows the parent on purpose, so the
    /// joined path can sit under the root as a string while the syscall
    /// resolves somewhere else entirely.
    ///
    /// Live again, and by a different mechanism than the one that first
    /// satisfied it. That one resolved the parent host-side and compared the
    /// result to the root, which refused ordinary guest paths too -- an
    /// absolute symlink in a container rootfs names the guest's filesystem,
    /// not ours -- and broke booting a stock image, so it was removed in #40
    /// and this test was ignored rather than deleted.
    ///
    /// It passes now without any check at all. The mutation resolves through
    /// its parent's descriptor, and the walk that produced that descriptor
    /// opened every component with `O_NOFOLLOW`, so a symlinked directory
    /// cannot be descended in the first place. Containment stopped being
    /// something asked and became something true (#30).
    #[test]
    fn a_symlinked_directory_cannot_take_a_mutation_outside_the_export() {
        let (dir, mut dev) = fixture_with_access(true);
        let outside = outside_path("dir");
        fs::create_dir_all(&outside).unwrap();
        std::os::unix::fs::symlink(&outside, dir.join("out")).unwrap();

        let node = lookup_node(&mut dev, FUSE_ROOT_ID, b"out");
        let mut mkdir = vec![0u8; 8];
        mkdir[0..4].copy_from_slice(&0o755u32.to_le_bytes());
        mkdir.extend_from_slice(b"planted\0");
        dev.handle_fuse(&request(MKDIR, node, &mkdir), 4096);

        assert!(
            !outside.join("planted").exists(),
            "mutation escaped the export through a symlinked directory"
        );
        let _ = fs::remove_dir_all(&outside);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn hard_links_share_one_fuse_node() {
        let (dir, mut dev) = fixture();
        fs::hard_link(dir.join("etc/issue"), dir.join("etc/banner")).unwrap();
        let lookup = dev.handle_fuse(&request(LOOKUP, FUSE_ROOT_ID, b"etc\0"), 4096);
        let etc_node = get_u64(&lookup, OUT_HEADER_LEN).unwrap();
        let issue = dev.handle_fuse(&request(LOOKUP, etc_node, b"issue\0"), 4096);
        let banner = dev.handle_fuse(&request(LOOKUP, etc_node, b"banner\0"), 4096);
        assert_eq!(
            get_u64(&issue, OUT_HEADER_LEN),
            get_u64(&banner, OUT_HEADER_LEN)
        );
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn hard_link_removal_leaves_the_remaining_alias_addressable() {
        let (dir, mut dev) = fixture_with_access(true);
        fs::write(dir.join("primary"), b"data").unwrap();
        fs::hard_link(dir.join("primary"), dir.join("secondary")).unwrap();
        let primary = lookup_node(&mut dev, FUSE_ROOT_ID, b"primary");
        let secondary = lookup_node(&mut dev, FUSE_ROOT_ID, b"secondary");
        assert_eq!(primary, secondary);

        let out = dev.handle_fuse(&request(UNLINK, FUSE_ROOT_ID, b"primary\0"), 4096);
        assert_eq!(get_u32(&out, 4), Some(0));

        // Exercises the multi-alias validating scan in node_path: the
        // single-alias fast path (2a) must not be taken while `primary` is
        // still a (now stale) entry in this node's path list.
        assert_eq!(
            dev.node_path(secondary).unwrap(),
            dev.root().join("secondary")
        );
        let getattr = dev.handle_fuse(&request(GETATTR, secondary, &[]), 4096);
        assert_eq!(get_u32(&getattr, 4), Some(0));
        assert_eq!(get_u64(&getattr, OUT_HEADER_LEN + 24), Some(4)); // size
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn rename_exchange_and_hardlink_aliases_remain_addressable() {
        let (dir, mut dev) = fixture_with_access(true);
        fs::write(dir.join("left"), b"left").unwrap();
        fs::write(dir.join("right"), b"right").unwrap();
        let left = lookup_node(&mut dev, FUSE_ROOT_ID, b"left");
        let right = lookup_node(&mut dev, FUSE_ROOT_ID, b"right");
        let mut rename = Vec::new();
        put_u64(&mut rename, FUSE_ROOT_ID);
        put_u32(&mut rename, RENAME_EXCHANGE);
        put_u32(&mut rename, 0);
        rename.extend_from_slice(b"left\0right\0");
        let out = dev.handle_fuse(&request(RENAME2, FUSE_ROOT_ID, &rename), 4096);
        assert_eq!(get_u32(&out, 4), Some(0));
        assert_eq!(fs::read(dir.join("left")).unwrap(), b"right");
        assert_eq!(fs::read(dir.join("right")).unwrap(), b"left");
        assert_eq!(dev.node_path(left).unwrap(), dev.root().join("right"));
        assert_eq!(dev.node_path(right).unwrap(), dev.root().join("left"));

        fs::hard_link(dir.join("right"), dir.join("alias")).unwrap();
        assert_eq!(lookup_node(&mut dev, FUSE_ROOT_ID, b"alias"), left);
        let out = dev.handle_fuse(&request(UNLINK, FUSE_ROOT_ID, b"right\0"), 4096);
        assert_eq!(get_u32(&out, 4), Some(0));
        assert_eq!(dev.node_path(left).unwrap(), dev.root().join("alias"));
        let _ = fs::remove_dir_all(dir);
    }

    // RELEASE answers for the handle, not for the name its tmpfile was
    // created under. A RENAME of the parent leaves that name unresolvable,
    // which is the guest's own doing and not an error it can act on.
    #[test]
    fn release_after_the_tmpfile_parent_is_renamed_still_succeeds() {
        let (dir, mut dev) = fixture_with_access(true);
        fs::create_dir(dir.join("d")).unwrap();
        let d = lookup_node(&mut dev, FUSE_ROOT_ID, b"d");

        let mut input = vec![0u8; 16];
        input[0..4].copy_from_slice(&LINUX_O_RDWR.to_le_bytes());
        input[4..8].copy_from_slice(&(S_IFREG | 0o600).to_le_bytes());
        let out = dev.handle_fuse(&request(TMPFILE, d, &input), 4096);
        assert_eq!(get_u32(&out, 4), Some(0), "TMPFILE");
        let node = get_u64(&out, OUT_HEADER_LEN).unwrap();
        let fh = get_u64(&out, OUT_HEADER_LEN + 128).unwrap();

        let mut rename = vec![0u8; 8];
        rename[0..8].copy_from_slice(&FUSE_ROOT_ID.to_le_bytes());
        rename.extend_from_slice(b"d\0e\0");
        let out = dev.handle_fuse(&request(RENAME, FUSE_ROOT_ID, &rename), 4096);
        assert_eq!(get_u32(&out, 4), Some(0), "RENAME");

        let mut release = vec![0u8; 24];
        release[0..8].copy_from_slice(&fh.to_le_bytes());
        let out = dev.handle_fuse(&request(RELEASE, node, &release), 4096);
        assert_eq!(get_u32(&out, 4), Some(0), "RELEASE after the parent moved");

        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn forget_releases_inode_state_and_a_new_lookup_gets_a_fresh_node() {
        let (dir, mut dev) = fixture_with_access(true);
        let etc = lookup_node(&mut dev, FUSE_ROOT_ID, b"etc");
        let issue = lookup_node(&mut dev, etc, b"issue");
        let mut forget = Vec::new();
        put_u64(&mut forget, 1);
        assert!(dev
            .handle_fuse(&request(FORGET, issue, &forget), 4096)
            .is_empty());
        assert!(!dev.nodes.contains_key(&issue));
        let replacement = lookup_node(&mut dev, etc, b"issue");
        assert_ne!(replacement, issue);
        let _ = fs::remove_dir_all(dir);
    }

    // The test above this one calls `handle_fuse` directly, so it never reaches
    // the check in `dispatch::Request::parse` that refuses a chain with nowhere
    // to put a reply. This one goes through the queue. The device serves every
    // queue through `serve`, so this is the same path a FORGET takes on the
    // hiprio queue Linux sends it on.
    #[test]
    fn forget_arrives_without_a_writable_descriptor() {
        let (dir, mut dev) = fixture_with_access(true);
        let etc = lookup_node(&mut dev, FUSE_ROOT_ID, b"etc");
        let issue = lookup_node(&mut dev, etc, b"issue");
        assert!(dev.nodes.contains_key(&issue), "the node is resident");

        let base = 0x4000_0000u64;
        let mem = GuestRam::from_ranges(&[(base, 0x10000)]);
        let (desc, avail, used, in_buf) = (base, base + 0x100, base + 0x200, base + 0x1000);
        let mut dev = VirtioFs::new(dev, "rootfs").unwrap();
        set_ready_queue(&mut dev, &mem, 8, desc, avail, used);

        // fuse_forget_in is one u64, so the request is header + 8 bytes.
        let mut req = fuse_in_header((IN_HEADER_LEN + 8) as u32, FORGET, 0xf0, issue);
        req.extend_from_slice(&1u64.to_le_bytes());
        mem.write(in_buf, &req).unwrap();

        // One descriptor, readable only. No VIRTQ_DESC_F_WRITE anywhere in the
        // chain.
        write_desc(&mem, desc, 0, in_buf, req.len() as u32, 0, 0);
        notify_head(&mut dev, &mem, avail, 0);

        assert!(
            !dev.lock().nodes.contains_key(&issue),
            "the node survived a FORGET that arrived with no writable descriptor"
        );
        // The descriptor still has to come back, with a zero-length reply.
        assert_eq!(used_len(&mem, used), 0);
        assert_eq!(mem.read_u32(used + 4).unwrap(), 0, "head 0 was returned");

        // A request that does expect a reply is still refused when the guest
        // gives it nowhere to put one, so this is not a blanket relaxation.
        let before = dev.lock().nodes.len();
        let mut req = fuse_in_header(IN_HEADER_LEN as u32 + 6, LOOKUP, 0xf1, etc);
        req.extend_from_slice(b"issue\0");
        mem.write(in_buf, &req).unwrap();
        write_desc(&mem, desc, 0, in_buf, req.len() as u32, 0, 0);
        mem.write_u16(avail + 2, 2).unwrap();
        mem.write_u16(avail + 6, 0).unwrap();
        dev.drain_notified(&mem);
        assert_eq!(
            dev.lock().nodes.len(),
            before,
            "the reply-less LOOKUP was refused"
        );

        let _ = fs::remove_dir_all(dir);
    }

    // Includes an unlinked tmpfile, which must leave the host with its handle,
    // and a lookup by the next session against the surviving root node.
    #[test]
    fn reset_releases_handles_and_nodes() {
        let (dir, mut dev) = fixture_with_access(true);
        fs::write(dir.join("f"), b"x").unwrap();
        let node = lookup_node(&mut dev, FUSE_ROOT_ID, b"f");
        let input = vec![0u8; 8]; // O_RDONLY
        let out = dev.handle_fuse(&request(OPEN, node, &input), 4096);
        assert_eq!(get_u32(&out, 4), Some(0), "the open succeeded");

        let mut input = vec![0u8; 16];
        input[0..4].copy_from_slice(&LINUX_O_RDWR.to_le_bytes());
        input[4..8].copy_from_slice(&(S_IFREG | 0o600).to_le_bytes());
        let out = dev.handle_fuse(&request(TMPFILE, FUSE_ROOT_ID, &input), 4096);
        assert_eq!(get_u32(&out, 4), Some(0), "the tmpfile was created");
        let fh = get_u64(&out, OUT_HEADER_LEN + 128).unwrap();
        let temporary = dev.handles[&fh].temporary_path.clone().unwrap();
        assert!(temporary.exists());
        assert_eq!(dev.open_handle_count(), 2);

        dev.end_session();
        assert_eq!(dev.open_handle_count(), 0, "the handles were released");
        assert!(!temporary.exists(), "the unlinked tmpfile was removed");
        assert!(!dev.nodes.contains_key(&node), "the node was dropped");
        assert_eq!(dev.nodes.len(), 1, "only the root remains");
        assert_eq!(dev.inode_ids.len(), 1);

        let again = lookup_node(&mut dev, FUSE_ROOT_ID, b"f");
        assert!(
            dev.nodes.contains_key(&again),
            "a new session can look it up"
        );
        let _ = fs::remove_dir_all(dir);
    }

    /// A node's alias list is bounded, driven the way a guest reaches it.
    ///
    /// Every hard link is another name for the same inode, and looking the
    /// new name up is what records the alias. A guest can do that in a loop.
    /// A guest *rename* cannot: `rewrite_node_paths` updates the existing
    /// entry in place, so LINK is what grows this list.
    #[test]
    fn a_nodes_alias_list_is_bounded() {
        let (dir, mut dev) = fixture_with_access(true);
        fs::write(dir.join("target"), b"x").unwrap();
        let node = lookup_node(&mut dev, FUSE_ROOT_ID, b"target");

        for i in 0..(MAX_NODE_ALIASES * 3) {
            let name = format!("link-{i:04}");
            let mut payload = node.to_le_bytes().to_vec();
            payload.extend_from_slice(name.as_bytes());
            payload.push(0);
            let out = dev.handle_fuse(&request(LINK, FUSE_ROOT_ID, &payload), 4096);
            assert_eq!(get_u32(&out, 4), Some(0), "LINK {name} failed");
            let same = lookup_node(&mut dev, FUSE_ROOT_ID, name.as_bytes());
            assert_eq!(same, node, "the link resolves to the same inode");
        }

        let aliases = dev
            .nodes
            .get(&node)
            .expect("the node is resident")
            .paths
            .len();
        assert!(
            aliases <= MAX_NODE_ALIASES,
            "the alias list grew to {aliases}, past the {MAX_NODE_ALIASES} cap"
        );
        // A bounded list still has to be a usable one.
        assert!(
            dev.node_path(node).is_ok(),
            "no remaining alias resolves to the node"
        );
        let _ = fs::remove_dir_all(dir);
    }

    /// Eviction drops a name that no longer resolves before one that does,
    /// so a cap cannot take away the name a guest is still using.
    #[test]
    fn a_stale_alias_is_evicted_before_a_live_one() {
        let (dir, mut dev) = fixture_with_access(true);
        fs::write(dir.join("target"), b"x").unwrap();
        let node = lookup_node(&mut dev, FUSE_ROOT_ID, b"target");

        let link = |dev: &mut Server, name: &str| {
            let mut payload = node.to_le_bytes().to_vec();
            payload.extend_from_slice(name.as_bytes());
            payload.push(0);
            dev.handle_fuse(&request(LINK, FUSE_ROOT_ID, &payload), 4096);
            lookup_node(dev, FUSE_ROOT_ID, name.as_bytes());
        };

        // Fill to one short of the cap, all live.
        for i in 0..(MAX_NODE_ALIASES - 1) {
            link(&mut dev, &format!("keep-{i:04}"));
        }
        // Break one behind the device's back: still remembered, no longer
        // resolving.
        fs::remove_file(dir.join("keep-0003")).unwrap();
        // One more alias forces an eviction.
        link(&mut dev, "one-more");

        let paths = &dev.nodes.get(&node).expect("resident").paths;
        assert!(paths.len() <= MAX_NODE_ALIASES);
        assert!(
            !paths.iter().any(|p| p.ends_with("keep-0003")),
            "the stale name should have been the one dropped"
        );
        assert!(
            paths.iter().any(|p| p.ends_with("target")),
            "the original live name survived"
        );
        let _ = fs::remove_dir_all(dir);
    }

    // The sequence from CVE-2026-77179: open a file, delete it, replace its
    // parent directory with a symlink out of the share, then write through
    // the handle that is still open.
    #[test]
    fn a_write_after_the_parent_is_swapped_stays_on_the_pinned_fd() {
        let (dir, mut dev) = fixture_with_access(true);
        let outside = outside_path("sailor-write");
        fs::create_dir_all(&outside).unwrap();

        // mkdir pv
        let mut mkdir = vec![0u8; 8];
        mkdir[0..4].copy_from_slice(&(0o755u32).to_le_bytes());
        mkdir.extend_from_slice(b"pv\0");
        let out = dev.handle_fuse(&request(MKDIR, FUSE_ROOT_ID, &mkdir), 4096);
        assert_eq!(get_u32(&out, 4), Some(0), "MKDIR pv");
        let pv = get_u64(&out, OUT_HEADER_LEN).unwrap();

        // : > pv/.canary && exec 9<> pv/.canary
        let mut create = vec![0u8; 16];
        create[0..4].copy_from_slice(&(LINUX_O_RDWR | LINUX_O_EXCL).to_le_bytes());
        create[4..8].copy_from_slice(&(S_IFREG | 0o600).to_le_bytes());
        create.extend_from_slice(b".canary\0");
        let out = dev.handle_fuse(&request(CREATE, pv, &create), 4096);
        assert_eq!(get_u32(&out, 4), Some(0), "CREATE pv/.canary");
        let canary = get_u64(&out, OUT_HEADER_LEN).unwrap();
        let fh = get_u64(&out, OUT_HEADER_LEN + 128).unwrap();

        // rm pv/.canary; rmdir pv
        let out = dev.handle_fuse(&request(UNLINK, pv, b".canary\0"), 4096);
        assert_eq!(get_u32(&out, 4), Some(0), "UNLINK pv/.canary");
        let out = dev.handle_fuse(&request(RMDIR, FUSE_ROOT_ID, b"pv\0"), 4096);
        assert_eq!(get_u32(&out, 4), Some(0), "RMDIR pv");

        // ln -s /Users/Shared pv
        let mut link = Vec::new();
        link.extend_from_slice(b"pv\0");
        link.extend_from_slice(outside.as_os_str().as_bytes());
        link.push(0);
        let out = dev.handle_fuse(&request(SYMLINK, FUSE_ROOT_ID, &link), 4096);
        assert_eq!(get_u32(&out, 4), Some(0), "SYMLINK pv -> outside");

        // echo CONFIRMED > /proc/self/fd/9
        let mut write = vec![0u8; 40];
        write[0..8].copy_from_slice(&fh.to_le_bytes());
        write[8..16].copy_from_slice(&0u64.to_le_bytes());
        write[16..20].copy_from_slice(&9u32.to_le_bytes());
        write.extend_from_slice(b"CONFIRMED");
        let out = dev.handle_fuse(&request(WRITE, canary, &write), 4096);
        assert_eq!(
            get_u32(&out, 4),
            Some(0),
            "the write failed, so it proves nothing about where it landed"
        );

        let leaked: Vec<_> = fs::read_dir(&outside)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert!(leaked.is_empty(), "the write escaped the share: {leaked:?}");

        let _ = fs::remove_dir_all(&outside);
        let _ = fs::remove_dir_all(dir);
    }

    // An absolute symlink target names the guest's root, so a mutation below
    // one resolves inside the export.
    #[test]
    fn a_mutation_below_a_swapped_parent_is_clamped() {
        let (dir, mut dev) = fixture_with_access(true);
        let outside = outside_path("sailor-create");
        fs::create_dir_all(&outside).unwrap();

        let mut link = Vec::new();
        link.extend_from_slice(b"pv\0");
        link.extend_from_slice(outside.as_os_str().as_bytes());
        link.push(0);
        let out = dev.handle_fuse(&request(SYMLINK, FUSE_ROOT_ID, &link), 4096);
        assert_eq!(get_u32(&out, 4), Some(0));
        let pv = lookup_node(&mut dev, FUSE_ROOT_ID, b"pv");

        let mut create = vec![0u8; 16];
        create[0..4].copy_from_slice(&LINUX_O_RDWR.to_le_bytes());
        create[4..8].copy_from_slice(&(S_IFREG | 0o600).to_le_bytes());
        create.extend_from_slice(b"planted\0");
        let out = dev.handle_fuse(&request(CREATE, pv, &create), 4096);
        assert_ne!(
            i32::from_le_bytes(out[4..8].try_into().unwrap()),
            0,
            "CREATE below the swapped parent succeeded"
        );
        let leaked: Vec<_> = fs::read_dir(&outside)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert!(
            leaked.is_empty(),
            "a mutation below the swapped parent reached the host: {leaked:?}"
        );

        let _ = fs::remove_dir_all(&outside);
        let _ = fs::remove_dir_all(dir);
    }

    // The swap happens host-side here, so a forgotten node or a removed entry
    // cannot mask the answer the way it can when the guest drives every step.
    #[test]
    fn a_cached_path_through_a_swapped_directory_reaches_nothing() {
        let (dir, mut dev) = fixture_with_access(true);
        let outside = outside_path("sailor-primitive");
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("f"), b"HOST-SECRET").unwrap();

        fs::create_dir(dir.join("d")).unwrap();
        fs::write(dir.join("d/f"), b"inside").unwrap();
        let d = lookup_node(&mut dev, FUSE_ROOT_ID, b"d");
        let f = lookup_node(&mut dev, d, b"f");

        // The swap, behind the device's back.
        fs::remove_file(dir.join("d/f")).unwrap();
        fs::remove_dir(dir.join("d")).unwrap();
        std::os::unix::fs::symlink(&outside, dir.join("d")).unwrap();
        assert_eq!(
            fs::read(dir.join("d/f")).unwrap(),
            b"HOST-SECRET",
            "the host path this test aims at does not resolve, so a refusal \
             below would prove nothing"
        );

        // The one READ that used to resolve that string.
        let mut read = vec![0u8; 24];
        read[16..20].copy_from_slice(&64u32.to_le_bytes());
        let out = dev.handle_fuse(&request(READ, f, &read), 4096);
        assert!(
            !out.windows(11).any(|w| w == b"HOST-SECRET"),
            "the stateless read followed the swapped directory out of the export"
        );

        // The root has no final component, so it answers for the directory it
        // is rather than for the entry it has not got.
        let out = dev.handle_fuse(&request(READ, FUSE_ROOT_ID, &read), 4096);
        assert_eq!(
            i32::from_le_bytes(out[4..8].try_into().unwrap()),
            -EISDIR,
            "a stateless read of the root"
        );

        let _ = fs::remove_file(dir.join("d"));
        let _ = fs::remove_dir_all(&outside);
        let _ = fs::remove_dir_all(dir);
    }

    // Every handler that takes a node id, asked whether it reaches outside
    // the export once that node's cached path runs through a swapped
    // directory.
    #[test]
    fn no_handler_reaches_outside_through_a_swapped_directory() {
        let (dir, mut dev) = fixture_with_access(true);
        let outside = outside_path("sailor-surface");
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("f"), b"HOST-SECRET").unwrap();
        fs::write(outside.join("witness"), b"x").unwrap();

        fs::create_dir(dir.join("d")).unwrap();
        fs::write(dir.join("d/f"), b"inside").unwrap();
        let d = lookup_node(&mut dev, FUSE_ROOT_ID, b"d");
        let f = lookup_node(&mut dev, d, b"f");

        fs::remove_file(dir.join("d/f")).unwrap();
        fs::remove_dir(dir.join("d")).unwrap();
        std::os::unix::fs::symlink(&outside, dir.join("d")).unwrap();

        let status = |out: &[u8]| i32::from_le_bytes(out[4..8].try_into().unwrap());
        let outside_mode =
            |name: &str| fs::symlink_metadata(outside.join(name)).unwrap().mode() & 0o777;
        let planted_mode = outside_mode("f");

        // OPENDIR, which lists a directory, and READDIR through whatever it
        // returns.
        let out = dev.handle_fuse(&request(OPENDIR, d, &[0u8; 8]), 4096);
        assert_ne!(status(&out), 0, "OPENDIR opened the swapped directory");

        // SETATTR, which changes a mode. `mode` is at offset 68 of
        // fuse_setattr_in.
        let mut setattr = vec![0u8; 88];
        setattr[0..4].copy_from_slice(&FATTR_MODE.to_le_bytes());
        setattr[68..72].copy_from_slice(&0o777u32.to_le_bytes());
        let out = dev.handle_fuse(&request(SETATTR, f, &setattr), 4096);
        assert_ne!(status(&out), 0, "SETATTR reached the stale node");
        assert_eq!(
            outside_mode("f"),
            planted_mode,
            "SETATTR changed a host file outside the export"
        );

        let out = dev.handle_fuse(&request(GETATTR, f, &[0u8; 16]), 4096);
        assert_ne!(status(&out), 0, "GETATTR stat'd through the swapped parent");

        let mut open = vec![0u8; 8];
        open[0..4].copy_from_slice(&LINUX_O_RDWR.to_le_bytes());
        let out = dev.handle_fuse(&request(OPEN, f, &open), 4096);
        assert_ne!(status(&out), 0, "OPEN opened through the swapped parent");

        // STATX, which answers from the same node.
        let out = dev.handle_fuse(&request(STATX, f, &[0u8; 16]), 4096);
        assert_ne!(
            status(&out),
            0,
            "STATX reported a host file outside the export"
        );

        // SETATTR's times branch, which mutates.
        let planted = fs::symlink_metadata(outside.join("f")).unwrap().mtime();
        let mut times = vec![0u8; 88];
        times[0..4].copy_from_slice(&FATTR_MTIME.to_le_bytes());
        times[40..48].copy_from_slice(&1u64.to_le_bytes());
        let out = dev.handle_fuse(&request(SETATTR, f, &times), 4096);
        assert_ne!(status(&out), 0, "SETATTR times reached the stale node");
        assert_eq!(
            fs::symlink_metadata(outside.join("f")).unwrap().mtime(),
            planted,
            "SETATTR times changed a host file outside the export"
        );

        // TMPFILE, which creates. The name is this device's own, so a refusal
        // is not enough on its own: the directory has to stay as it was.
        let mut tmpfile = vec![0u8; 16];
        tmpfile[0..4].copy_from_slice(&LINUX_O_RDWR.to_le_bytes());
        tmpfile[4..8].copy_from_slice(&(S_IFREG | 0o600).to_le_bytes());
        let out = dev.handle_fuse(&request(TMPFILE, d, &tmpfile), 4096);
        assert_ne!(
            status(&out),
            0,
            "TMPFILE created through the swapped parent"
        );

        // The host-only entries are still the only ones there, and the guest
        // never saw them.
        let mut names: Vec<_> = fs::read_dir(&outside)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        names.sort();
        assert_eq!(names, ["f", "witness"], "the export reached outside");

        let _ = fs::remove_file(dir.join("d"));
        let _ = fs::remove_dir_all(&outside);
        let _ = fs::remove_dir_all(dir);
    }
}
