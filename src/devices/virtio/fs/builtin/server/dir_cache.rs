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

//! The cache of the directories of an export that the server has open.

use std::collections::{HashMap, VecDeque};
use std::ffi::{CString, OsString};
use std::io;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::io::{AsFd, AsRawFd, BorrowedFd, OwnedFd};
use std::path::{Component, Path, PathBuf};

use super::fuse::{EINVAL, ELOOP, ENOTDIR};
use super::{host, Server};

/// Directory descriptors for the export, keyed by path below the export root.
///
/// # Why descriptors rather than paths
///
/// Resolving a path string asks the host to interpret names that mean
/// something in the guest. An absolute symlink inside a container rootfs --
/// `/usr/lib/ssl/certs -> /etc/ssl/certs` -- names the guest's `/etc`, and
/// the host reads the same bytes as its own. Refusing what that resolves to
/// refuses ordinary guest paths, which is what broke booting a stock image
/// and what #40 removed.
///
/// Descending by descriptor asks no such question. Each component is opened
/// relative to the one before it with `O_NOFOLLOW`, so a symlink cannot
/// redirect the walk, and every descriptor here is reachable from the root by
/// a chain of non-following opens. Containment stops being a check that can be
/// wrong and becomes a property of how the descriptor was obtained.
///
/// It also closes a race the old check documented and could not fix: that one
/// resolved a path and then let the syscall resolve it again, so anything
/// host-side could swap a component in between.
pub(super) struct DirCache {
    /// The export root. Pinned: never evicted, and the origin of every walk.
    pub(super) root: OwnedFd,
    /// The descriptor for each cached path, with the order stamp that says
    /// which of its entries in `lru` is the live one.
    pub(super) open: HashMap<PathBuf, (OwnedFd, u64)>,
    /// Off under `CachePolicy::None`, whose contract is that every lookup
    /// reaches the host. Holding a descriptor would quietly break that: a
    /// directory replaced host-side keeps the same path and gets a new inode,
    /// and a kept descriptor still refers to the old one. With caching off
    /// every resolution re-walks, so a host-side replacement is picked up on
    /// the next request, which is what that policy promises.
    caching: bool,
    /// The descriptor of the last directory resolved without caching, with its
    /// path, so a borrowed descriptor can still be handed out.
    scratch: Option<(PathBuf, OwnedFd)>,
    /// Least-recently-used first, stamped with the order the entry was last
    /// used at.
    ///
    /// A path appears once per use and the stale appearances are left behind,
    /// because removing one by value is a scan of the whole queue comparing
    /// whole paths -- and this runs on every resolution the device makes, so
    /// it was the most-walked loop in the device. Eviction drops the stamps
    /// that no longer match, and the queue is compacted when they take it
    /// over.
    lru: VecDeque<(PathBuf, u64)>,
    /// Counts uses, so an entry's newest appearance in `lru` can be told from
    /// the ones it has left behind.
    ticks: u64,
    pub(super) limit: usize,
}

impl DirCache {
    pub(super) fn new(root: &Path, limit: usize, caching: bool) -> io::Result<Self> {
        let root = host::open_dir_nofollow_at(None, root.as_os_str().as_bytes())
            .map_err(io::Error::from_raw_os_error)?;
        Ok(Self {
            root,
            open: HashMap::new(),
            caching,
            scratch: None,
            lru: VecDeque::new(),
            ticks: 0,
            limit: limit.max(1),
        })
    }

    /// Returns a descriptor for the directory at `relative`, a path below the
    /// export root.
    ///
    /// Keyed by that path rather than by node id, which is what the first
    /// caller wanted: a lookup needs its *parent's* descriptor, and a child
    /// node does not know its parent's id. Paths also invalidate naturally,
    /// since a rename is exactly what changes them.
    ///
    /// A full cache replaces its least recently used entry, so it holds no more
    /// than before. Below its bound a new entry is one more descriptor, and
    /// `room` says whether the cache may hold it. Without room the new entry
    /// replaces the least recently used one too, and an empty cache leaves the
    /// directory in `scratch`, as under `CachePolicy::None`.
    ///
    /// The borrow is what makes this safe to hand out: it holds `&mut self` for
    /// as long as the descriptor is alive, so nothing can evict the entry
    /// underneath the caller.
    pub(super) fn dir_fd(
        &mut self,
        relative: &Path,
        room: impl FnOnce() -> bool,
    ) -> Result<BorrowedFd<'_>, i32> {
        if relative.as_os_str().is_empty() {
            return Ok(self.root.as_fd());
        }
        if self.caching && self.open.contains_key(relative) {
            self.touch(relative);
            return Ok(self.open.get(relative).expect("just touched").0.as_fd());
        }
        let fd = self.take_walked(relative)?;
        let grows = self.open.len() < self.limit;
        if !self.caching || (grows && !room() && !self.evict_one()) {
            return Ok(self.keep_walked(relative, fd));
        }
        self.admit(relative.to_path_buf(), fd);
        Ok(self.open.get(relative).expect("just inserted").0.as_fd())
    }

    /// Returns a descriptor for the directory at `relative` without changing
    /// what the cache holds: its own, or one walked for this request alone and
    /// left in `scratch`.
    pub(super) fn dir_fd_uncached(&mut self, relative: &Path) -> Result<BorrowedFd<'_>, i32> {
        if relative.as_os_str().is_empty() {
            return Ok(self.root.as_fd());
        }
        if self.caching && self.open.contains_key(relative) {
            return Ok(self.open.get(relative).expect("just checked").0.as_fd());
        }
        let fd = self.take_walked(relative)?;
        Ok(self.keep_walked(relative, fd))
    }

    /// Keeps `fd`, walked to the directory at `relative`, in `scratch` for the
    /// rest of the request.
    ///
    /// Returns a borrow of it.
    fn keep_walked(&mut self, relative: &Path, fd: OwnedFd) -> BorrowedFd<'_> {
        self.scratch.insert((relative.to_path_buf(), fd)).1.as_fd()
    }

    /// Takes the descriptor this request left in `scratch` for the directory at
    /// `relative`, or walks to the directory when there is none.
    fn take_walked(&mut self, relative: &Path) -> Result<OwnedFd, i32> {
        match self.scratch.take() {
            Some((walked, fd)) if walked == relative => Ok(fd),
            _ => self.walk(relative),
        }
    }

    /// Opens each component in turn, resolving symlinks inside the export's
    /// own namespace.
    ///
    /// A symlink stored in a share names something the *guest* means, and the
    /// guest sees the export as its root. `/etc/ssl/certs` therefore means
    /// this export's `etc/ssl/certs`, not the host's `/etc` -- reading it the
    /// host's way is what made the removed containment check refuse ordinary
    /// container paths (#40).
    ///
    /// Resolving them the guest's way is both correct and contained: an
    /// absolute target restarts at the export root, a relative one continues
    /// from where it was found, and `..` cannot climb above the root because
    /// there is nothing above it to climb to. No path leaves the share, so
    /// nothing has to be checked afterwards to notice that it did.
    ///
    /// Every open is still `O_NOFOLLOW`. The kernel never follows anything on
    /// this device's behalf; each hop is one this walk decided to take.
    pub(super) fn walk(&self, relative: &Path) -> Result<OwnedFd, i32> {
        // Bounds the mutual recursion a pair of symlinks pointing at each
        // other would otherwise be, and matches what a kernel reports for it.
        const MAX_EXPANSIONS: usize = 40;

        let mut pending: VecDeque<OsString> = VecDeque::new();
        for component in relative.components() {
            match component {
                Component::Normal(name) => pending.push_back(name.to_owned()),
                // The caller's path is built from the node map and should hold
                // neither. A target's may, and is handled below.
                _ => return Err(EINVAL),
            }
        }

        let mut resolved: Vec<OsString> = Vec::new();
        // The directory `resolved` names, or `None` at the root.
        let mut parent: Option<OwnedFd> = None;
        let mut expansions = 0usize;

        while let Some(name) = pending.pop_front() {
            if name == "." {
                continue;
            }
            if name == ".." {
                // Clamped at the root: the export is the guest's whole world.
                resolved.pop();
                parent = self.open_resolved(&resolved)?;
                continue;
            }
            let parent_fd = parent
                .as_ref()
                .map(|fd| fd.as_raw_fd())
                .unwrap_or_else(|| self.root.as_raw_fd());
            match host::open_dir_nofollow_at(Some(parent_fd), name.as_bytes()) {
                Ok(fd) => {
                    resolved.push(name);
                    parent = Some(fd);
                }
                Err(err) if err == ENOTDIR || err == ELOOP => {
                    // Not a directory. A symlink is the case worth handling;
                    // anything else keeps the error the open already gave.
                    let borrowed = match parent.as_ref() {
                        Some(fd) => fd.as_fd(),
                        None => self.root.as_fd(),
                    };
                    let c_name = CString::new(name.as_bytes()).map_err(|_| EINVAL)?;
                    let target = host::readlinkat(borrowed, &c_name).map_err(|_| err)?;
                    expansions += 1;
                    if expansions > MAX_EXPANSIONS {
                        return Err(ELOOP);
                    }
                    let target = PathBuf::from(OsString::from_vec(target));
                    if target.is_absolute() {
                        // The guest's root is this export's root.
                        resolved.clear();
                        parent = None;
                    }
                    for component in target.components().rev() {
                        match component {
                            Component::Normal(part) => pending.push_front(part.to_owned()),
                            Component::ParentDir => pending.push_front(OsString::from("..")),
                            Component::CurDir => {}
                            // A target's leading "/" is the restart above.
                            Component::RootDir | Component::Prefix(_) => {}
                        }
                    }
                }
                Err(err) => return Err(err),
            }
        }

        parent.ok_or(EINVAL)
    }

    /// Opens a chain of already-resolved component names from the root.
    ///
    /// `None` for the empty chain, which is the root itself and is pinned
    /// rather than reopened.
    fn open_resolved(&self, names: &[OsString]) -> Result<Option<OwnedFd>, i32> {
        let mut current: Option<OwnedFd> = None;
        for name in names {
            let parent = current
                .as_ref()
                .map(|fd| fd.as_raw_fd())
                .unwrap_or_else(|| self.root.as_raw_fd());
            current = Some(host::open_dir_nofollow_at(Some(parent), name.as_bytes())?);
        }
        Ok(current)
    }

    pub(super) fn touch(&mut self, relative: &Path) {
        self.ticks += 1;
        let tick = self.ticks;
        if let Some(entry) = self.open.get_mut(relative) {
            entry.1 = tick;
            self.lru.push_back((relative.to_path_buf(), tick));
        }
        self.compact_lru();
    }

    fn admit(&mut self, relative: PathBuf, fd: OwnedFd) {
        while self.open.len() >= self.limit {
            if !self.evict_one() {
                break;
            }
        }
        self.ticks += 1;
        let tick = self.ticks;
        self.lru.push_back((relative.clone(), tick));
        self.open.insert(relative, (fd, tick));
    }

    /// Closes the least recently used descriptor. Returns whether one went.
    pub(super) fn evict_one(&mut self) -> bool {
        while let Some((path, tick)) = self.lru.pop_front() {
            // An appearance the entry has since been used past is not its
            // place in the order, so it says nothing about what to evict.
            if self.open.get(&path).map(|entry| entry.1) != Some(tick) {
                continue;
            }
            // Dropping the descriptor closes it, which is the whole point of
            // the bound.
            drop(self.open.remove(&path));
            return true;
        }
        false
    }

    /// Closes the less recently used half of the cached descriptors, rounded
    /// up.
    pub(super) fn evict_half(&mut self) {
        for _ in 0..self.open.len().div_ceil(2) {
            self.evict_one();
        }
    }

    /// Drops the appearances entries have been used past, once they outnumber
    /// the live ones. Amortised: each compaction is paid for by the pushes
    /// that made it necessary.
    fn compact_lru(&mut self) {
        if self.lru.len() <= 4 * self.open.len().max(1) {
            return;
        }
        let used = std::mem::take(&mut self.lru);
        self.lru = used
            .into_iter()
            .filter(|(path, tick)| self.open.get(path).map(|entry| entry.1) == Some(*tick))
            .collect();
    }

    /// Drops the descriptor for `relative` and for everything beneath it.
    ///
    /// A path and the inode behind it are not the same thing, and a mutation
    /// is where they come apart: remove a directory and make another by the
    /// same name and every descriptor cached under that name still refers to
    /// the dead one. The subtree goes too, because removing or renaming a
    /// directory takes its whole contents with it.
    pub(super) fn forget_subtree(&mut self, relative: &Path) {
        let doomed: Vec<PathBuf> = self
            .open
            .keys()
            .filter(|cached| cached.as_path() == relative || cached.starts_with(relative))
            .cloned()
            .collect();
        for path in doomed {
            self.forget(&path);
        }
        if self
            .scratch
            .as_ref()
            .is_some_and(|(walked, _)| walked.starts_with(relative))
        {
            self.scratch = None;
        }
    }

    /// Closes the descriptor left in `scratch`, so no later request reuses it.
    pub(super) fn clear_scratch(&mut self) {
        self.scratch = None;
    }

    /// Drops the descriptor cached for `relative`, for a rename, unlink or
    /// rmdir that invalidates the path.
    pub(super) fn forget(&mut self, relative: &Path) {
        // Whatever it has left in `lru` no longer matches an entry, so it is
        // skipped at eviction and dropped at the next compaction.
        self.open.remove(relative);
    }

    pub(super) fn root_fd(&self) -> BorrowedFd<'_> {
        self.root.as_fd()
    }

    #[cfg(test)]
    fn resident(&self) -> usize {
        self.open.len()
    }

    /// Returns how many host descriptors this cache is holding.
    pub(super) fn held_count(&self) -> usize {
        self.open.len()
    }
}

impl Server {
    /// Returns the descriptor of the directory at `relative`, a path below the
    /// export root.
    ///
    /// The cache grows by a directory only while the VM's budget has room for
    /// it, after closing a parked descriptor if the budget is spent. A request
    /// that resolves a path must not take more than the budget allows, and a
    /// walk needs no cache to work. Without room the directory replaces the
    /// least recently used one. With none cached, it is resolved for this
    /// request alone.
    pub(super) fn dir_fd(&mut self, relative: &Path) -> Result<BorrowedFd<'_>, i32> {
        let held = self.exclusive_count();
        let (budget, own) = (&self.budget, &self.own);
        self.dirs.dir_fd(relative, || budget.reclaim(own, held))
    }

    /// Returns a descriptor of the directory at `relative` that the caller
    /// owns.
    ///
    /// Unlike [`dir_fd`](Self::dir_fd), the result does not borrow `self`, so a
    /// request can hold two at once or hand one to a call that takes it over.
    pub(super) fn dir_fd_owned(&mut self, relative: &Path) -> Result<OwnedFd, i32> {
        host::dup_cloexec(self.dir_fd(relative)?)
    }
}

#[cfg(test)]
#[allow(clippy::disallowed_methods)]
mod tests {
    use std::fs;
    use std::os::unix::fs::MetadataExt as _;

    use super::super::descriptor;
    use super::super::fuse::ENOENT;
    use super::super::host::Stat;
    use super::super::testing::*;
    use super::*;

    /// A tree to walk, returned with its own resolved root so the assertions
    /// compare like with like on a macOS `/var` -> `/private/var` temp dir.
    fn dircache_fixture() -> (PathBuf, DirCache) {
        let dir = outside_path("dircache");
        fs::create_dir_all(dir.join("usr/lib/ssl")).unwrap();
        fs::create_dir_all(dir.join("etc")).unwrap();
        let dir = fs::canonicalize(&dir).unwrap();
        let cache = DirCache::new(&dir, descriptor::dir_cache_limit(16_384), true).unwrap();
        (dir, cache)
    }

    /// The root is the origin of every walk and is never keyed or evicted.
    #[test]
    fn dircache_serves_the_root_without_walking() {
        let (dir, mut cache) = dircache_fixture();
        let fd = cache.dir_fd(Path::new(""), || true).unwrap();
        assert!(fd.as_raw_fd() >= 0);
        assert_eq!(cache.resident(), 0, "the root is pinned, not cached");
        let _ = fs::remove_dir_all(dir);
    }

    /// A descriptor for a nested directory, and the second ask is a hit.
    #[test]
    fn dircache_walks_then_reuses() {
        let (dir, mut cache) = dircache_fixture();
        let first = cache
            .dir_fd(Path::new("usr/lib/ssl"), || true)
            .unwrap()
            .as_raw_fd();
        assert_eq!(cache.resident(), 1);
        let second = cache
            .dir_fd(Path::new("usr/lib/ssl"), || true)
            .unwrap()
            .as_raw_fd();
        assert_eq!(
            first, second,
            "a hit must hand back the descriptor already open, not walk again"
        );
        assert_eq!(cache.resident(), 1);
        let _ = fs::remove_dir_all(dir);
    }

    /// A symlink naming somewhere outside cannot reach it.
    ///
    /// Not by refusing to follow -- the walk does follow, because a guest that
    /// stores `include -> etc` means it -- but because the target is read the
    /// way the guest means it. An absolute target names the guest's root,
    /// which is this export, so a host path stored in a symlink resolves to
    /// the same path *inside* the share and simply is not there.
    ///
    /// This test asserted ENOTDIR when the walk refused to follow anything.
    /// That was a behaviour I reasoned into and it was wrong: hvi has always
    /// followed directory symlinks on purpose, for the distro include trees
    /// `child_path` documents. The property it was reaching for survives; the
    /// mechanism and the errno are different.
    #[test]
    fn dircache_cannot_walk_through_a_symlink_out_of_the_export() {
        let (dir, mut cache) = dircache_fixture();
        let outside = outside_path("escape-target");
        fs::create_dir_all(&outside).unwrap();
        std::os::unix::fs::symlink(&outside, dir.join("out")).unwrap();

        // Rooted at the export, the host path names nothing.
        let err = cache.dir_fd(Path::new("out"), || true).unwrap_err();
        assert_eq!(
            err, ENOENT,
            "an absolute target must resolve inside the export, where it is absent"
        );
        assert_eq!(cache.resident(), 0, "nothing may be admitted on failure");

        // And it stays absent for a component in the middle of a path.
        fs::create_dir_all(outside.join("deeper")).unwrap();
        assert_eq!(
            cache.dir_fd(Path::new("out/deeper"), || true).unwrap_err(),
            ENOENT
        );

        // The escape is what must not happen, whatever the errno: making the
        // same path inside the export is what the target actually names.
        let inside = dir.join(outside.strip_prefix("/").unwrap());
        fs::create_dir_all(&inside).unwrap();
        assert!(
            cache.dir_fd(Path::new("out"), || true).is_ok(),
            "with the target present inside the export, the walk lands there"
        );

        let _ = fs::remove_dir_all(&outside);
        let _ = fs::remove_dir_all(dir);
    }

    /// `..` is the component that would climb out of the export, so the walk
    /// refuses it rather than trusting whoever built the path.
    #[test]
    fn dircache_refuses_a_parent_component() {
        let (dir, mut cache) = dircache_fixture();
        assert_eq!(
            cache.dir_fd(Path::new("usr/../etc"), || true).unwrap_err(),
            EINVAL
        );
        assert_eq!(
            cache.dir_fd(Path::new("/etc"), || true).unwrap_err(),
            EINVAL
        );
        assert_eq!(cache.resident(), 0);
        let _ = fs::remove_dir_all(dir);
    }

    // A walk that opened the directories above each component again would make
    // more opens the deeper the path is.
    #[test]
    fn dircache_walk_opens_each_component_once() {
        let (dir, cache) = dircache_fixture();
        fs::create_dir_all(dir.join("a/b/c/d")).unwrap();
        let spent = || host::HOST_META_OPS.with(std::cell::Cell::get);
        let before = spent();
        cache.walk(Path::new("a/b/c/d")).unwrap();
        assert_eq!(spent() - before, 4);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn dircache_walk_resolves_a_parent_component_of_a_symlink_target() {
        let (dir, cache) = dircache_fixture();
        fs::create_dir_all(dir.join("a/b")).unwrap();
        fs::create_dir_all(dir.join("a/x/y")).unwrap();
        std::os::unix::fs::symlink("../x", dir.join("a/b/back")).unwrap();
        let walked = cache.walk(Path::new("a/b/back/y")).unwrap();
        let walked = Stat::of_fd(walked.as_fd()).unwrap();
        let direct = fs::metadata(dir.join("a/x/y")).unwrap();
        assert_eq!((walked.dev(), walked.ino()), (direct.dev(), direct.ino()));
        let _ = fs::remove_dir_all(dir);
    }

    /// The bound is the reason this cannot spend the descriptor budget the
    /// device already shares with open guest handles (#34).
    #[test]
    fn dircache_holds_no_more_than_its_limit() {
        let dir = outside_path("dircache-bound");
        for i in 0..8 {
            fs::create_dir_all(dir.join(format!("d{i}"))).unwrap();
        }
        let dir = fs::canonicalize(&dir).unwrap();
        let mut cache = DirCache::new(&dir, 3, true).unwrap();
        for i in 0..8u64 {
            cache.dir_fd(Path::new(&format!("d{i}")), || true).unwrap();
            assert!(
                cache.resident() <= 3,
                "cache grew past its limit at {i}: {}",
                cache.resident()
            );
        }
        assert_eq!(cache.resident(), 3);
        let _ = fs::remove_dir_all(dir);
    }

    /// Eviction is least-recently-used, so a directory kept warm survives a
    /// sweep through colder ones.
    #[test]
    fn dircache_evicts_the_least_recently_used() {
        let dir = outside_path("dircache-lru");
        for name in ["hot", "a", "b", "c"] {
            fs::create_dir_all(dir.join(name)).unwrap();
        }
        let dir = fs::canonicalize(&dir).unwrap();
        let mut cache = DirCache::new(&dir, 2, true).unwrap();

        let hot = cache.dir_fd(Path::new("hot"), || true).unwrap().as_raw_fd();
        for name in ["a", "b", "c"] {
            cache.dir_fd(Path::new(name), || true).unwrap();
            // Keep `hot` warm across each admission.
            let again = cache.dir_fd(Path::new("hot"), || true).unwrap().as_raw_fd();
            assert_eq!(again, hot, "the warm entry was evicted after {name}");
        }
        let _ = fs::remove_dir_all(dir);
    }

    /// FORGET and the invalidating mutations need a way to drop a descriptor.
    #[test]
    fn dircache_forget_releases_the_descriptor() {
        let (dir, mut cache) = dircache_fixture();
        cache.dir_fd(Path::new("etc"), || true).unwrap();
        assert_eq!(cache.resident(), 1);
        cache.forget(Path::new("etc"));
        assert_eq!(cache.resident(), 0);
        cache.forget(Path::new("etc")); // idempotent
        assert_eq!(cache.resident(), 0);
        let _ = fs::remove_dir_all(dir);
    }
}
