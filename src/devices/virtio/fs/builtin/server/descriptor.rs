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

//! The file handles of the guest, and the host descriptors the server holds
//! for them.

use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::fs::File;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use super::file::{self, HandleAttrs};
use super::fuse::*;
use super::host::{self, Stat};
use super::{readahead, Server};
use crate::config::CachePolicy;
use crate::devices::virtio::fs::builtin::budget::Bound;
use crate::LOG_PREFIX;

/// The most descriptors one export holds outside the descriptor budget.
///
/// They are its root, the two ends of the pipe that wakes its worker, a parent
/// for each directory queued for readahead, two for each readahead worker while
/// it opens a directory, four for the request being served, and two for the
/// slow request its worker runs meanwhile. A SETATTR that truncates a file by
/// name holds four: the directory it walked to, a duplicate of it, the file,
/// and the file opened for the truncate. A COPY_FILE_RANGE keeps its two files
/// open while it copies, even after the guest releases their handles.
pub(crate) const UNBUDGETED_DESCRIPTORS: usize =
    9 + readahead::READAHEAD_MAX_QUEUED + 2 * readahead::READAHEAD_WORKERS;

/// A host descriptor kept after the guest closed the file, so that the next
/// open of the same node does not pay for another host open.
///
/// A build opens the same files over and over: the macro workload's report has
/// 726,175 OPENs over a tree of 87,101 files, and the host open is 8.4 us of
/// the 10.6 us each one cost. What the guest closes is therefore parked here
/// rather than closed, and handed back when the same node is opened again the
/// same way.
///
/// The attributes are what the open would have been decided on. A host open
/// consults the file's mode, owner and group; if all three still read the same
/// and the name still leads to the same inode, the open the device is skipping
/// would have succeeded and returned this descriptor.
struct Parked {
    file: File,
    /// The open flags this descriptor carries, masked to the ones that change
    /// what reads and writes through it do. A descriptor is reused only for an
    /// open that asks for exactly these.
    flags: u32,
    attrs: HandleAttrs,
    /// The stamp of this entry's live appearance in `ParkedCache::order`.
    tick: u64,
}

/// The descriptors one export keeps only for speed, which the guest closed and
/// may open again.
///
/// The cache is kept apart from the device, under a lock of its own, so another
/// export of the same VM can close the descriptors when the VM's budget is
/// spent. That lock is a leaf: nothing else is locked while it is held, so
/// taking it from another export's request cannot deadlock against this
/// export's.
///
/// The cache closes no descriptor itself. It returns each one it gives up, and
/// the caller drops it after it has released the lock, so a slow `close` holds
/// up no other export.
struct ParkedCache {
    /// The parked descriptors, by node.
    map: HashMap<u64, Parked>,
    /// The park order, oldest first, which eviction takes from.
    ///
    /// Each entry carries the stamp it was pushed at, as `DirCache::lru` does.
    /// Entries are left behind when a descriptor is taken or dropped, because
    /// removing one by value is a scan of the whole queue. Most of a build's
    /// opens are served from here, and a scan of every parked entry on each of
    /// them costs more than the host open it replaces. The stamp is what
    /// separates a live entry from one the node has been parked past, so
    /// eviction drops the stale ones rather than closing a descriptor that has
    /// since been re-parked.
    order: VecDeque<(u64, u64)>,
    /// Stamp counter for `order`.
    ticks: u64,
    /// How many descriptors may sit parked at once.
    ///
    /// They are host descriptors like any other, so they count against the same
    /// budget as the guest's own handles rather than adding to it.
    limit: usize,
    /// How many descriptors were evicted to make room since the device was
    /// made, for the stop report.
    evictions: u64,
}

impl ParkedCache {
    fn new(limit: usize) -> Self {
        Self {
            map: HashMap::new(),
            order: VecDeque::new(),
            ticks: 0,
            limit,
            evictions: 0,
        }
    }

    fn len(&self) -> usize {
        self.map.len()
    }

    /// Parks `file` for `node`.
    ///
    /// Returns the descriptor that had to go: the one `node` had parked before,
    /// or else the oldest when the cache is full. A cache with a limit of zero
    /// returns `file` itself. The cache never holds more than its limit, so
    /// taking out `node`'s own descriptor or one eviction always makes room.
    #[must_use]
    fn insert(&mut self, node: u64, flags: u32, attrs: HandleAttrs, file: File) -> Option<File> {
        let mut evicted = self.remove(node);
        if evicted.is_none() && self.map.len() >= self.limit {
            evicted = self.evict_one();
            if evicted.is_none() {
                return Some(file);
            }
        }
        self.ticks += 1;
        let tick = self.ticks;
        self.map.insert(
            node,
            Parked {
                file,
                flags,
                attrs,
                tick,
            },
        );
        self.order.push_back((node, tick));
        self.compact();
        evicted
    }

    /// Takes the descriptor parked for `node` out of the cache.
    #[must_use]
    fn remove(&mut self, node: u64) -> Option<File> {
        self.map.remove(&node).map(|parked| parked.file)
    }

    /// Takes the descriptor parked for `node` out of the cache, but only if
    /// `predicate` returns `true` for it.
    #[must_use]
    fn take_if(&mut self, node: u64, predicate: impl FnOnce(&Parked) -> bool) -> Option<Parked> {
        if !predicate(self.map.get(&node)?) {
            return None;
        }
        self.map.remove(&node)
    }

    /// Takes the oldest parked descriptor out of the cache.
    #[must_use]
    fn evict_one(&mut self) -> Option<File> {
        while let Some((node, tick)) = self.order.pop_front() {
            // The node was taken out or parked again after this appearance was
            // pushed, so the appearance is stale.
            if self.map.get(&node).map(|p| p.tick) != Some(tick) {
                continue;
            }
            self.evictions += 1;
            return self.remove(node);
        }
        None
    }

    /// Takes the older half of the parked descriptors out of the cache, rounded
    /// up.
    #[must_use]
    fn evict_half(&mut self) -> Vec<File> {
        (0..self.map.len().div_ceil(2))
            .map_while(|_| self.evict_one())
            .collect()
    }

    /// Drops the appearances nodes have been parked past, once they outnumber
    /// the live ones.
    ///
    /// Amortized, as `DirCache::compact_lru` is: each compaction is paid for by
    /// the pushes that made it necessary.
    fn compact(&mut self) {
        if self.order.len() <= 4 * self.map.len().max(1) {
            return;
        }
        let map = &self.map;
        let order = std::mem::take(&mut self.order);
        self.order = order
            .into_iter()
            .filter(|&(node, tick)| map.get(&node).map(|p| p.tick) == Some(tick))
            .collect();
    }

    /// Takes every parked descriptor out of the cache.
    #[must_use]
    fn clear(&mut self) -> Vec<File> {
        self.order.clear();
        self.map.drain().map(|(_, parked)| parked.file).collect()
    }
}

/// An export's parked cache, locked.
///
/// It stores the cache's length and its count of evictions in the export when
/// it unlocks, so both can be read without the lock.
struct ParkedGuard<'a> {
    cache: MutexGuard<'a, ParkedCache>,
    len: &'a AtomicUsize,
    evictions: &'a AtomicU64,
}

impl std::ops::Deref for ParkedGuard<'_> {
    type Target = ParkedCache;

    fn deref(&self) -> &ParkedCache {
        &self.cache
    }
}

impl std::ops::DerefMut for ParkedGuard<'_> {
    fn deref_mut(&mut self) -> &mut ParkedCache {
        &mut self.cache
    }
}

impl Drop for ParkedGuard<'_> {
    fn drop(&mut self) {
        self.len.store(self.cache.len(), Ordering::Relaxed);
        self.evictions
            .store(self.cache.evictions, Ordering::Relaxed);
    }
}

/// What one export holds, as the other exports of its VM see it.
pub(super) struct Usage {
    /// The number of descriptors only this export can close.
    ///
    /// They are its open file and directory handles, its cached directories,
    /// and one that a request has made room for or taken out of `parked`, until
    /// the request ends. The export stores it during each request, so another
    /// export reads a count at most one request old.
    exclusive: AtomicUsize,
    /// The descriptors the export keeps for speed, which any export of the VM
    /// may close.
    parked: Mutex<ParkedCache>,
    /// The number of descriptors in `parked`, stored each time its lock is
    /// released.
    ///
    /// The budget is summed from it, so an open that the budget gates takes no
    /// export's parked lock to count.
    parked_len: AtomicUsize,
    /// The number of descriptors `parked` has evicted, stored each time its
    /// lock is released.
    ///
    /// The stop report reads it, and must not wait for a lock that another
    /// export's worker can hold.
    parked_evictions: AtomicU64,
}

impl Usage {
    pub(super) fn new(parked_limit: usize) -> Self {
        Self {
            exclusive: AtomicUsize::new(0),
            parked: Mutex::new(ParkedCache::new(parked_limit)),
            parked_len: AtomicUsize::new(0),
            parked_evictions: AtomicU64::new(0),
        }
    }

    /// Locks the parked cache.
    ///
    /// A guard taken inside an expression lives to the end of that statement,
    /// so a descriptor the cache gives up there closes under the lock. Code
    /// that takes descriptors out uses [`with_parked`](Self::with_parked).
    ///
    /// A panic while it was locked left a cache of open descriptors and nothing
    /// half-written that matters, so poison is ignored.
    fn lock_parked(&self) -> ParkedGuard<'_> {
        ParkedGuard {
            cache: self.parked.lock().unwrap_or_else(PoisonError::into_inner),
            len: &self.parked_len,
            evictions: &self.parked_evictions,
        }
    }

    /// Runs `f` on the locked parked cache.
    ///
    /// The lock is released before `f`'s result is returned, so the descriptors
    /// `f` gives up close outside the lock.
    fn with_parked<R>(&self, f: impl FnOnce(&mut ParkedCache) -> R) -> R {
        f(&mut self.lock_parked())
    }

    /// Returns how many descriptors the export holds, as last stored.
    fn held_count(&self) -> usize {
        self.exclusive.load(Ordering::Relaxed) + self.parked_len.load(Ordering::Relaxed)
    }
}

/// The host descriptors one VM's exports may hold between them.
///
/// The descriptor table is the process's, and one hvi process is one VM. A
/// budget per export would let a VM with a root filesystem export and a project
/// export ask for twice what the process can hold, and the export that met the
/// host's limit could not make the other close anything. So every export counts
/// against one limit, and an export that needs room can close what another
/// keeps only for speed.
pub(crate) struct Budget {
    /// The most descriptors the exports may hold together, fixed when the VM
    /// starts.
    limit: usize,
    /// Every export that draws on this budget.
    ///
    /// It is locked before an export's parked cache and never after one, so the
    /// order is always the same.
    exports: Mutex<Vec<Arc<Usage>>>,
    /// Whether the budget has refused a request, so that is logged once.
    refused: AtomicBool,
    /// The limit that bounds the budget.
    bound: Bound,
}

impl Budget {
    /// Returns a budget of `limit` descriptors that no export draws on yet, and
    /// that the process's open-file limit bounds.
    #[cfg(test)]
    pub(crate) fn new(limit: usize) -> Self {
        Self::with_bound(limit, Bound::Process)
    }

    /// Returns a budget of `limit` descriptors that no export draws on yet, and
    /// that `bound` bounds.
    pub(crate) fn with_bound(limit: usize, bound: Bound) -> Self {
        Self {
            limit,
            exports: Mutex::new(Vec::new()),
            refused: AtomicBool::new(false),
            bound,
        }
    }

    /// Logs the first refusal, so the operator of a guest that sees ENFILE can
    /// tell which limit it met and what raises it.
    fn log_refusal(&self) {
        if !self.refused.swap(true, Ordering::Relaxed) {
            stderrln!(
                "{LOG_PREFIX} virtio-fs: the VM's exports reached their budget of {} open \
                 files, and an open got ENFILE; {}",
                self.limit,
                self.bound.remedy()
            );
        }
    }

    /// Locks the list of exports.
    fn exports(&self) -> MutexGuard<'_, Vec<Arc<Usage>>> {
        self.exports.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(super) fn register(&self, export: Arc<Usage>) {
        self.exports().push(export);
    }

    /// Returns the most descriptors the VM's exports may hold together.
    pub(crate) fn limit(&self) -> usize {
        self.limit
    }

    /// Returns how many descriptors the VM's exports hold together.
    fn held_count(&self) -> usize {
        self.exports()
            .iter()
            .map(|export| export.held_count())
            .sum()
    }

    /// Closes parked descriptors until the budget has room for one more.
    ///
    /// Returns whether the budget has room. `own` holds `exclusive` descriptors
    /// that only it can close. Its own parked descriptors are closed first,
    /// then the other exports', one at a time and only while the budget is
    /// spent.
    pub(super) fn reclaim(&self, own: &Arc<Usage>, exclusive: usize) -> bool {
        own.exclusive.store(exclusive, Ordering::Relaxed);
        while self.held_count() >= self.limit {
            let evicted = own.with_parked(ParkedCache::evict_one);
            if evicted.is_none() && !self.evict_other(own) {
                return false;
            }
        }
        true
    }

    /// Closes the oldest parked descriptor of an export other than `own`.
    ///
    /// Returns whether it closed one. The export with the most parked gives one
    /// up first, so no export loses its whole cache before another has lost
    /// any.
    fn evict_other(&self, own: &Arc<Usage>) -> bool {
        let evicted = {
            let exports = self.exports();
            let others = || exports.iter().filter(|export| !Arc::ptr_eq(export, own));
            // When no other export has anything parked, none of their locks is
            // taken.
            let Some(most) = others()
                .max_by_key(|export| export.parked_len.load(Ordering::Relaxed))
                .filter(|export| export.parked_len.load(Ordering::Relaxed) > 0)
            else {
                return false;
            };
            most.with_parked(ParkedCache::evict_one)
                // The count is read without the lock, so the export it names
                // can have nothing parked while another still has.
                .or_else(|| others().find_map(|export| export.with_parked(ParkedCache::evict_one)))
        };
        // Closed here, after both locks are released.
        evicted.is_some()
    }

    /// Closes the older half of every export's parked descriptors, rounded up.
    ///
    /// Returns whether it closed any.
    fn shrink_parked(&self) -> bool {
        let evicted: Vec<File> = {
            let exports = self.exports();
            exports
                .iter()
                .flat_map(|export| export.with_parked(ParkedCache::evict_half))
                .collect()
        };
        let closed = !evicted.is_empty();
        // Closed here, after the locks are released: half a cache can be
        // thousands of descriptors, and every other export's opens would wait
        // on the lock meanwhile.
        drop(evicted);
        closed
    }
}

/// What an export's parked cache did since its device was made.
///
/// The cache is sized as a part of the descriptor budget, so `evicted` shows
/// what that bound costs a workload. `held` is a count at one moment and the
/// others are totals, so after a device reset `held` can be small while the
/// totals are large.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ParkedStats {
    /// Opens served from a parked descriptor.
    pub(crate) hits: u64,
    /// Opens that reached the host, which are a file's first open, an open that
    /// may not reuse a descriptor, and an open whose descriptor was closed.
    pub(crate) misses: u64,
    /// Parked descriptors closed to make room, for the cache's own bound, for
    /// the VM's budget or after the host refused a descriptor, whichever export
    /// needed the room.
    pub(crate) evicted: u64,
    /// Descriptors parked now.
    pub(crate) held: usize,
}

/// The counts as `name=value` pairs, in field order.
impl fmt::Display for ParkedStats {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "hits={} misses={} evicted={} held={}",
            self.hits, self.misses, self.evicted, self.held
        )
    }
}

impl Server {
    /// Closes half of every export's parked descriptors, or half of this
    /// export's cached directories when no export has a descriptor parked.
    ///
    /// The device calls it after the host refused a descriptor, and the guest
    /// gets that refusal either way. The oldest go first, and a half is rounded
    /// up. The cached directories go last because a cached directory saves a
    /// walk on every later request under it, where a parked descriptor saves
    /// one host open.
    ///
    /// The host refuses below the budget only for a cause that
    /// [`vmm_reserve`](super::super::budget::vmm_reserve) does not cover:
    /// another process has filled the system-wide table, or a program that
    /// embeds hvi holds the room. The parked descriptors and cached directories
    /// are kept only for speed, so closing them takes nothing the guest holds,
    /// and the requests after the refusal find room.
    ///
    /// Only half is closed, because the refusal says the table is full now, not
    /// how much room the next requests need. Closing all of both caches would
    /// send every later open back to the host.
    ///
    /// The readahead queue also holds descriptors the guest does not hold, a
    /// parent for each queued directory. They stay open: there are at most
    /// [`readahead::READAHEAD_MAX_QUEUED`], few next to what the caches hold,
    /// and closing them would drop directories queued for the guest's walk.
    pub(super) fn shrink_caches(&mut self) {
        if !self.budget.shrink_parked() {
            self.dirs.evict_half();
        }
    }

    pub(super) fn next_handle(&mut self) -> u64 {
        let fh = self.next_handle;
        self.next_handle = self.next_handle.saturating_add(1).max(1);
        fh
    }

    /// Host descriptors this export currently pins for guest handles.
    pub(super) fn open_handle_count(&self) -> usize {
        self.handles.len() + self.dir_handles.len()
    }

    /// Returns the number of descriptors only this export can close; see
    /// [`Usage::exclusive`].
    pub(super) fn exclusive_count(&self) -> usize {
        self.open_handle_count() + self.dirs.held_count() + usize::from(self.claimed)
    }

    /// Stores the number of descriptors only this export can close, for the
    /// VM's other exports to count.
    pub(super) fn publish_exclusive(&self) {
        self.own
            .exclusive
            .store(self.exclusive_count(), Ordering::Relaxed);
    }

    /// Makes room under the VM's budget for one more descriptor of this export.
    ///
    /// While the budget is spent, descriptors kept only for speed are closed
    /// one at a time: this export's parked descriptors, then the other exports'
    /// parked descriptors, then this export's cached directories. A cached
    /// directory goes last because it saves a walk on every later request under
    /// it, where a parked descriptor saves one host open.
    ///
    /// The cached directories of the VM's other exports count against the
    /// budget as well, and only the export that owns them can close them. An
    /// export can therefore be refused while another export holds directories
    /// kept only for speed, up to the bound of that export's directory cache.
    ///
    /// # Errors
    ///
    /// Returns ENFILE when the budget is spent and nothing is left to close.
    /// ENFILE is the errno for "the host is out", and the host itself would
    /// answer EMFILE.
    pub(super) fn try_reserve_descriptor(&mut self) -> Result<(), i32> {
        self.claimed = false;
        while !self.budget.reclaim(&self.own, self.exclusive_count()) {
            if !self.dirs.evict_one() {
                self.budget.log_refusal();
                return Err(ENFILE);
            }
        }
        self.claimed = true;
        self.publish_exclusive();
        Ok(())
    }

    /// Records the high-water mark, so the stop report can name it. The issue
    /// asks for the measurement before the limit is tightened, and this is
    /// where the number comes from.
    pub(super) fn record_handle_peak(&mut self) {
        self.peak_handles = self.peak_handles.max(self.open_handle_count());
    }

    /// The most handles this export has held at once.
    #[must_use]
    pub(crate) fn peak_handles(&self) -> usize {
        self.peak_handles
    }

    /// Returns the most descriptors the VM's exports may hold together; see
    /// `Budget`.
    #[must_use]
    pub(crate) fn descriptor_budget(&self) -> usize {
        self.budget.limit()
    }

    /// Returns the open flags that decide what reads and writes through a
    /// descriptor do.
    ///
    /// A parked descriptor is reused only for an open asking for exactly these,
    /// so the guest never gets an append-only descriptor where it asked for a
    /// plain one, or the other way round.
    fn parked_flag_key(flags: u32) -> u32 {
        flags & (LINUX_O_ACCMODE | LINUX_O_APPEND)
    }

    /// Returns whether an open may be served from a parked descriptor at all.
    ///
    /// O_TRUNC has to reach the host, because reuse would skip the truncation.
    /// Killing suid needs the open's own path too. Under `cache=none` nothing
    /// is parked: that policy's contract is that the host is consulted for
    /// every request, and a descriptor opened a while ago is the opposite of
    /// that.
    pub(super) fn can_reuse_descriptor(&self, flags: u32, open_flags: u32) -> bool {
        self.cache_policy != CachePolicy::None
            && flags & LINUX_O_TRUNC == 0
            && open_flags & FUSE_OPEN_KILL_SUIDGID == 0
    }

    /// Hands back a descriptor the guest closed earlier, if the file it refers
    /// to is still the file this open would have reached.
    ///
    /// The check costs one `fstatat` against the host open it replaces. The
    /// name must still lead to the same inode, so a file replaced on the host
    /// is not served from the descriptor of the file it replaced; and the
    /// mode, owner and group must be unchanged, so an open the host would now
    /// refuse is not answered from a descriptor it granted earlier.
    pub(super) fn take_parked(&mut self, node: u64, flags: u32) -> Option<(File, HandleAttrs)> {
        // The descriptor leaves the cache before the check and counts as this
        // request's claim meanwhile. Resolving the file's directory can make
        // room in the budget, which closes the oldest parked descriptor, and
        // that must not be this one.
        let key = Self::parked_flag_key(flags);
        let parked = self
            .own
            .with_parked(|cache| cache.take_if(node, |parked| parked.flags == key))?;
        self.claimed = true;
        self.publish_exclusive();
        // A node whose name no longer resolves, or whose entry the host has
        // removed, will never match again, so a descriptor that fails the check
        // is closed rather than parked again. As for the type check in `open`,
        // the directory is resolved without taking room in the budget. It is
        // cached only for an open that is served, from the walk the check made.
        let matched = self.node_relative_path(node).and_then(|relative| {
            let (parent, name) = host::split_entry(&relative)?;
            let meta = Stat::at(self.dirs.dir_fd_uncached(parent)?, &name)?;
            if HandleAttrs::of(&meta) != parked.attrs {
                return Ok(false);
            }
            let _ = self.dir_fd(parent);
            Ok(true)
        });
        if matched == Ok(true) {
            return Some((parked.file, parked.attrs));
        }
        self.claimed = false;
        None
    }

    /// Keeps a descriptor the guest has finished with, for its next open.
    ///
    /// Only a descriptor that refers to exactly what its node names is worth
    /// keeping: an unlinked file's would pin an inode the host has otherwise
    /// finished with, and one whose node is gone could never be matched again.
    pub(super) fn park_descriptor(
        &mut self,
        node: u64,
        flags: u32,
        attrs: HandleAttrs,
        file: File,
    ) {
        if !self.nodes.contains_key(&node) || self.is_orphan(node) {
            return;
        }
        // The caller has already removed the handle the descriptor came from.
        // The count is stored before the descriptor is parked, so the other
        // exports never count it twice.
        self.publish_exclusive();
        let key = Self::parked_flag_key(flags);
        drop(
            self.own
                .with_parked(|cache| cache.insert(node, key, attrs, file)),
        );
    }

    /// Closes any descriptor parked for `node`.
    pub(super) fn drop_parked(&mut self, node: u64) {
        // Only this export parks into its cache, so a count of zero is current
        // and the lock can be skipped. Under `cache=none` nothing is parked,
        // and a FORGET of thousands of nodes then takes no lock.
        if self.own.parked_len.load(Ordering::Relaxed) == 0 {
            return;
        }
        drop(self.own.with_parked(|cache| cache.remove(node)));
    }

    /// Closes every parked descriptor, for the paths that need the host
    /// descriptor table back rather than the speed.
    pub(super) fn drain_parked(&mut self) {
        drop(self.own.with_parked(ParkedCache::clear));
    }

    /// Returns what the parked cache did since the device was made, or `None`
    /// under `cache=none`, where nothing is parked and every open would count
    /// as a miss.
    ///
    /// It takes no lock, so the stop report can call it while another export's
    /// worker holds this export's parked cache.
    #[must_use]
    pub(crate) fn parked_stats(&self) -> Option<ParkedStats> {
        (self.cache_policy != CachePolicy::None).then(|| ParkedStats {
            hits: self.parked_hits,
            misses: self.parked_misses,
            evicted: self.own.parked_evictions.load(Ordering::Relaxed),
            held: self.own.parked_len.load(Ordering::Relaxed),
        })
    }

    pub(super) fn insert_handle(&mut self, handle: file::Handle) -> u64 {
        let fh = self.next_handle();
        let node = handle.node;
        self.handles.insert(fh, handle);
        self.hold_node(node);
        self.record_handle_peak();
        fh
    }
}

/// Returns how many directory descriptors
/// [`DirCache`](super::dir_cache::DirCache) keeps open under a descriptor
/// budget of `budget`.
///
/// A cache that grows with the guest's directory count would take the whole
/// budget for lookups. What the cache holds counts against the budget, so the
/// bound is a quarter of it at most. The floor of 128 is otherwise the whole
/// budget on a 256-descriptor soft limit, which would let the cache meet the
/// budget with no guest handle open at all.
///
/// The bound is at least one, as
/// [`DirCache::new`](super::dir_cache::DirCache::new) keeps it: an export's
/// share of a budget split between many exports can be smaller than four.
pub(super) fn dir_cache_limit(budget: usize) -> usize {
    (budget / 16).clamp(128, 4096).min(budget / 4).max(1)
}

/// Returns how many descriptors an export parks at most under a descriptor
/// budget of `budget`.
///
/// A quarter of the budget is enough for the working set of headers a compiler
/// reopens, and small enough that the guest can still hold the handles it is
/// entitled to.
pub(super) fn parked_limit(budget: usize) -> usize {
    budget / 4
}

#[cfg(test)]
#[allow(clippy::disallowed_methods)]
mod tests {
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Stdio};
    use std::sync::atomic::Ordering;
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use super::super::testing::*;
    use super::super::wire::{get_u32, get_u64, put_u64};
    use super::*;
    use crate::devices::virtio::fs::builtin::device::{VirtioFs, INLINE_BUDGET};
    use crate::devices::virtio::{Device as _, VIRTQ_DESC_F_NEXT, VIRTQ_DESC_F_WRITE};
    use crate::memory::GuestRam;

    /// Returns a writable export that draws on `budget`, one of the VM's
    /// `exports` exports.
    fn fixture_with_budget(budget: &Arc<Budget>, exports: usize) -> (PathBuf, Server) {
        let dir = fixture_dir();
        let root = fs::canonicalize(&dir).unwrap();
        let fs = Server::with_budget(root, true, CachePolicy::Auto, budget, exports).unwrap();
        (dir, fs)
    }

    /// Opens `node` read-only and returns the handle, or the errno.
    fn try_open(dev: &mut Server, node: u64, flags: u32) -> Result<u64, i32> {
        let mut input = vec![0u8; 8];
        input[0..4].copy_from_slice(&flags.to_le_bytes());
        let out = dev.handle_fuse(&request(OPEN, node, &input), 4096);
        match get_u32(&out, 4).map(|e| e as i32) {
            Some(0) => Ok(get_u64(&out, OUT_HEADER_LEN).unwrap()),
            Some(e) => Err(-e),
            None => panic!("no status"),
        }
    }

    fn read_handle(dev: &mut Server, node: u64, fh: u64, len: u32) -> Vec<u8> {
        let mut input = vec![0u8; 40];
        input[0..8].copy_from_slice(&fh.to_le_bytes());
        input[16..20].copy_from_slice(&len.to_le_bytes());
        let out = dev.handle_fuse(&request(READ, node, &input), 4096);
        assert_eq!(get_u32(&out, 4), Some(0), "READ failed");
        out[OUT_HEADER_LEN..].to_vec()
    }

    // The point of parking a descriptor: the second open of the same file
    // does not reach the host for one.
    #[test]
    fn reopened_file_is_served_from_the_parked_descriptor() {
        let (dir, mut dev) = fixture_with_access(true);
        fs::write(dir.join("f"), b"first").unwrap();
        let node = lookup_node(&mut dev, FUSE_ROOT_ID, b"f");

        let fh = try_open(&mut dev, node, 0).unwrap();
        release_handle(&mut dev, node, fh);
        assert_eq!(
            dev.parked_stats().unwrap().held,
            1,
            "the descriptor is parked"
        );

        let hits_before = dev.parked_stats().unwrap().hits;
        let fh = try_open(&mut dev, node, 0).unwrap();
        let hits_after = dev.parked_stats().unwrap().hits;
        assert_eq!(hits_after, hits_before + 1, "the reopen was served from it");
        assert_eq!(read_handle(&mut dev, node, fh, 5), b"first");
        let _ = fs::remove_dir_all(dir);
    }

    // A file replaced on the host between the close and the reopen is not
    // served from the descriptor of the file it replaced.
    #[test]
    fn file_replaced_on_the_host_is_not_served_from_the_parked_descriptor() {
        let (dir, mut dev) = fixture_with_access(true);
        fs::write(dir.join("f"), b"first").unwrap();
        let node = lookup_node(&mut dev, FUSE_ROOT_ID, b"f");
        let fh = try_open(&mut dev, node, 0).unwrap();
        release_handle(&mut dev, node, fh);

        // What a host-side editor does: write a new file and rename it over.
        fs::write(dir.join("new"), b"other").unwrap();
        fs::rename(dir.join("new"), dir.join("f")).unwrap();

        let fh = try_open(&mut dev, node, 0).unwrap();
        assert_eq!(
            read_handle(&mut dev, node, fh, 5),
            b"other",
            "the reopen reached the file that is there now"
        );
        let _ = fs::remove_dir_all(dir);
    }

    // An open the host would now refuse is not answered from a descriptor it
    // granted before the mode changed.
    #[test]
    fn mode_change_on_the_host_retires_the_parked_descriptor() {
        use std::os::unix::fs::PermissionsExt;

        let (dir, mut dev) = fixture_with_access(true);
        fs::write(dir.join("f"), b"first").unwrap();
        let node = lookup_node(&mut dev, FUSE_ROOT_ID, b"f");
        let fh = try_open(&mut dev, node, 0).unwrap();
        release_handle(&mut dev, node, fh);
        assert_eq!(dev.parked_stats().unwrap().held, 1);

        fs::set_permissions(dir.join("f"), fs::Permissions::from_mode(0o000)).unwrap();

        let hits_before = dev.parked_stats().unwrap().hits;
        let result = try_open(&mut dev, node, 0);
        let hits_after = dev.parked_stats().unwrap().hits;
        assert_eq!(
            hits_after, hits_before,
            "the parked descriptor was not reused"
        );
        // Running as root defeats the mode, so the open may still succeed.
        // What this pins is that the descriptor cache did not decide it.
        if let Ok(fh) = result {
            release_handle(&mut dev, node, fh);
        }
        let _ = fs::set_permissions(dir.join("f"), fs::Permissions::from_mode(0o644));
        let _ = fs::remove_dir_all(dir);
    }

    // An unlinked file's descriptor is closed rather than parked, so the
    // host reclaims the inode when the guest is done with it.
    #[test]
    fn unlinking_a_file_closes_its_parked_descriptor() {
        let (dir, mut dev) = fixture_with_access(true);
        fs::write(dir.join("f"), b"first").unwrap();
        let node = lookup_node(&mut dev, FUSE_ROOT_ID, b"f");
        let fh = try_open(&mut dev, node, 0).unwrap();
        release_handle(&mut dev, node, fh);
        assert_eq!(dev.parked_stats().unwrap().held, 1);

        let out = dev.handle_fuse(&request(UNLINK, FUSE_ROOT_ID, b"f\0"), 4096);
        assert_eq!(get_u32(&out, 4), Some(0), "UNLINK failed");
        assert_eq!(
            dev.parked_stats().unwrap().held,
            0,
            "the descriptor went with the name"
        );
        let _ = fs::remove_dir_all(dir);
    }

    // O_TRUNC has to reach the host, or the file the guest asked to empty
    // keeps its contents.
    #[test]
    fn o_trunc_open_is_not_served_from_a_parked_descriptor() {
        let (dir, mut dev) = fixture_with_access(true);
        fs::write(dir.join("f"), b"first").unwrap();
        let node = lookup_node(&mut dev, FUSE_ROOT_ID, b"f");
        let fh = try_open(&mut dev, node, LINUX_O_RDWR).unwrap();
        release_handle(&mut dev, node, fh);

        let fh = try_open(&mut dev, node, LINUX_O_RDWR | LINUX_O_TRUNC).unwrap();
        release_handle(&mut dev, node, fh);
        assert_eq!(
            fs::read(dir.join("f")).unwrap(),
            Vec::<u8>::new(),
            "the truncation happened"
        );
        let _ = fs::remove_dir_all(dir);
    }

    // A descriptor parked for reading does not answer an open for writing.
    #[test]
    fn parked_descriptor_does_not_widen_access() {
        let (dir, mut dev) = fixture_with_access(true);
        fs::write(dir.join("f"), b"first").unwrap();
        let node = lookup_node(&mut dev, FUSE_ROOT_ID, b"f");
        let fh = try_open(&mut dev, node, 0).unwrap();
        release_handle(&mut dev, node, fh);

        let hits_before = dev.parked_stats().unwrap().hits;
        let fh = try_open(&mut dev, node, LINUX_O_RDWR).unwrap();
        let hits_after = dev.parked_stats().unwrap().hits;
        assert_eq!(
            hits_after, hits_before,
            "a read-only descriptor did not serve a read-write open"
        );
        release_handle(&mut dev, node, fh);
        let _ = fs::remove_dir_all(dir);
    }

    // `cache=none` promises the host is consulted for every request, and a
    // descriptor opened earlier is the opposite of that.
    #[test]
    fn nothing_is_parked_under_cache_none() {
        let (dir, mut dev) = fixture_with_cache(true, CachePolicy::None);
        fs::write(dir.join("f"), b"first").unwrap();
        let node = lookup_node(&mut dev, FUSE_ROOT_ID, b"f");
        let fh = try_open(&mut dev, node, 0).unwrap();
        release_handle(&mut dev, node, fh);
        assert_eq!(
            dev.own.lock_parked().len(),
            0,
            "no descriptor was kept behind the guest's back"
        );
        let _ = fs::remove_dir_all(dir);
    }

    // Node ids are never reissued, so a descriptor left parked under a
    // forgotten one could not be matched again and would pin the inode until
    // the cache filled.
    #[test]
    fn forgetting_a_node_closes_its_parked_descriptor() {
        let (dir, mut dev) = fixture_with_access(true);
        fs::write(dir.join("f"), b"x").unwrap();
        let node = lookup_node(&mut dev, FUSE_ROOT_ID, b"f");
        let fh = try_open(&mut dev, node, 0).unwrap();
        release_handle(&mut dev, node, fh);
        assert_eq!(dev.parked_stats().unwrap().held, 1);

        let lookups = dev.nodes.get(&node).map_or(0, |n| n.lookups);
        let mut forget = Vec::new();
        put_u64(&mut forget, lookups);
        dev.handle_fuse(&request(FORGET, node, &forget), 4096);

        assert!(!dev.nodes.contains_key(&node), "the node is forgotten");
        assert_eq!(
            dev.parked_stats().unwrap().held,
            0,
            "its descriptor went with it"
        );
        let _ = fs::remove_dir_all(dir);
    }

    // Node ids restart at a reset, so a descriptor left parked would sit under
    // an id the rebooted guest is handed for a different file.
    #[test]
    fn reset_closes_every_parked_descriptor() {
        let (dir, mut dev) = fixture_with_access(true);
        fs::write(dir.join("f"), b"x").unwrap();
        let node = lookup_node(&mut dev, FUSE_ROOT_ID, b"f");
        let fh = try_open(&mut dev, node, 0).unwrap();
        release_handle(&mut dev, node, fh);
        assert_eq!(dev.parked_stats().unwrap().held, 1);

        dev.end_session();
        assert_eq!(dev.parked_stats().unwrap().held, 0, "the reset closed it");
        let _ = fs::remove_dir_all(dir);
    }

    // A name that no longer resolves will never match the descriptor parked
    // under it, so the check closes it instead of leaving it for an eviction
    // only a full cache performs.
    #[test]
    fn parked_descriptor_closes_when_its_name_is_gone() {
        let (dir, mut dev) = fixture_with_access(true);
        fs::write(dir.join("f"), b"x").unwrap();
        let node = lookup_node(&mut dev, FUSE_ROOT_ID, b"f");
        let fh = try_open(&mut dev, node, 0).unwrap();
        release_handle(&mut dev, node, fh);
        assert_eq!(dev.parked_stats().unwrap().held, 1);

        fs::remove_file(dir.join("f")).unwrap();
        assert_eq!(try_open(&mut dev, node, 0), Err(ENOENT));
        assert_eq!(
            dev.parked_stats().unwrap().held,
            0,
            "the descriptor did not stay parked under a name that is gone"
        );
        let _ = fs::remove_dir_all(dir);
    }

    // The park order is compacted on every push, so reopening one file does
    // not add an entry per cycle for the life of the device.
    #[test]
    fn park_order_does_not_grow_with_reopens() {
        let (dir, mut dev) = fixture_with_access(true);
        fs::write(dir.join("f"), b"x").unwrap();
        let node = lookup_node(&mut dev, FUSE_ROOT_ID, b"f");

        for _ in 0..1000 {
            let fh = try_open(&mut dev, node, 0).unwrap();
            release_handle(&mut dev, node, fh);
        }

        assert_eq!(
            dev.parked_stats().unwrap().held,
            1,
            "one file, one descriptor"
        );
        assert!(
            dev.own.lock_parked().order.len() <= 8,
            "the order holds {} entries for one parked descriptor",
            dev.own.lock_parked().order.len()
        );
        let _ = fs::remove_dir_all(dir);
    }

    // Eviction goes by the stamp, so it closes the oldest descriptor that is
    // still parked rather than the oldest push. `f0` is parked, taken back, and
    // re-parked after the others, so its first appearance is the head of the
    // queue while its live one is the newest. Comparing node ids alone closed
    // the descriptor `f0` had just been re-parked with.
    #[test]
    fn eviction_closes_the_oldest_live_descriptor() {
        let (dir, mut dev) = fixture_with_access(true);
        for i in 0..5 {
            fs::write(dir.join(format!("f{i}")), b"x").unwrap();
        }
        dev.own.lock_parked().limit = 4;
        let nodes: Vec<u64> = (0..5)
            .map(|i| lookup_node(&mut dev, FUSE_ROOT_ID, format!("f{i}").as_bytes()))
            .collect();
        fn park(dev: &mut Server, node: u64) {
            let fh = try_open(dev, node, 0).unwrap();
            release_handle(dev, node, fh);
        }

        park(&mut dev, nodes[0]);
        // Held open, so `f0` stays out of `parked` while the others are parked
        // and its first appearance is left behind in the order.
        let held = try_open(&mut dev, nodes[0], 0).unwrap();
        for node in &nodes[1..4] {
            park(&mut dev, *node);
        }
        release_handle(&mut dev, nodes[0], held);
        assert_eq!(dev.parked_stats().unwrap().held, 4, "the bound is reached");

        // The fifth park has to evict one, and `f0` is the newest of the four.
        park(&mut dev, nodes[4]);
        assert_eq!(dev.parked_stats().unwrap().held, 4, "the bound held");

        let hits_before = dev.parked_stats().unwrap().hits;
        let fh = try_open(&mut dev, nodes[0], 0).unwrap();
        let hits_after = dev.parked_stats().unwrap().hits;
        assert_eq!(
            hits_after,
            hits_before + 1,
            "the descriptor f0 was re-parked with was evicted for a stale entry"
        );
        release_handle(&mut dev, nodes[0], fh);
        let _ = fs::remove_dir_all(dir);
    }

    // A build writes an object and reopens it. The attributes an open decided
    // on describe the file before the guest wrote to it, so parking those would
    // compare a stale change time at the reopen and miss on every object file.
    #[test]
    fn writing_through_a_handle_does_not_cost_its_reuse() {
        let (dir, mut dev) = fixture_with_access(true);
        fs::write(dir.join("obj"), b"first").unwrap();
        let node = lookup_node(&mut dev, FUSE_ROOT_ID, b"obj");

        let fh = open_rw(&mut dev, node);
        let mut write = vec![0u8; 40];
        write[0..8].copy_from_slice(&fh.to_le_bytes());
        write[16..20].copy_from_slice(&5u32.to_le_bytes());
        write.extend_from_slice(b"wrote");
        let out = dev.handle_fuse(&request(WRITE, node, &write), 4096);
        assert_eq!(get_u32(&out, 4), Some(0), "WRITE failed");
        release_handle(&mut dev, node, fh);
        assert_eq!(
            dev.parked_stats().unwrap().held,
            1,
            "the descriptor is parked"
        );

        let hits_before = dev.parked_stats().unwrap().hits;
        let fh = try_open(&mut dev, node, LINUX_O_RDWR).unwrap();
        let hits_after = dev.parked_stats().unwrap().hits;
        assert_eq!(
            hits_after,
            hits_before + 1,
            "the guest's own write retired the descriptor it just parked"
        );
        release_handle(&mut dev, node, fh);
        let _ = fs::remove_dir_all(dir);
    }

    // A metadata change that leaves mode, owner and group alone still decides
    // whether the host would grant the open, and the inode change time is what
    // the host stamps for all of them.
    #[test]
    fn metadata_change_the_mode_does_not_show_retires_the_descriptor() {
        let (dir, mut dev) = fixture_with_access(true);
        fs::write(dir.join("f"), b"first").unwrap();
        let node = lookup_node(&mut dev, FUSE_ROOT_ID, b"f");
        let fh = try_open(&mut dev, node, 0).unwrap();
        release_handle(&mut dev, node, fh);
        assert_eq!(dev.parked_stats().unwrap().held, 1);

        // Any metadata write moves ctime while the mode, uid and gid stay put.
        let stamp = std::time::SystemTime::now() - std::time::Duration::from_secs(3600);
        File::options()
            .write(true)
            .open(dir.join("f"))
            .unwrap()
            .set_times(fs::FileTimes::new().set_modified(stamp))
            .unwrap();

        let hits_before = dev.parked_stats().unwrap().hits;
        let fh = try_open(&mut dev, node, 0).unwrap();
        let hits_after = dev.parked_stats().unwrap().hits;
        assert_eq!(
            hits_after, hits_before,
            "the descriptor was reused across a metadata change"
        );
        release_handle(&mut dev, node, fh);
        let _ = fs::remove_dir_all(dir);
    }

    // A reuse costs the budget nothing, so it is taken before the gate. The
    // gate ran first and emptied both caches whole, which closed every parked
    // descriptor a spent budget was about to serve an open from: the reopen
    // then found nothing and paid the host, round after round.
    //
    // The limits keep production's proportions, where the two caches are a
    // quarter of the budget each and cannot meet it on their own.
    #[test]
    fn reuse_is_taken_before_the_budget_empties_the_caches() {
        const FILES: usize = 4;

        // What the two caches hold together once they are full, so every open
        // below finds the budget spent.
        let budget = Arc::new(Budget::new(FILES + 2));
        let (dir, mut dev) = fixture_with_budget(&budget, 1);
        for d in 0..FILES {
            let sub = dir.join(format!("d{d}"));
            fs::create_dir(&sub).unwrap();
            fs::write(sub.join("f"), b"x").unwrap();
        }
        // Set before the lookups below, so the directory cache is never larger
        // than its bound.
        dev.own.lock_parked().limit = FILES;
        dev.dirs.limit = 2;

        let mut nodes = Vec::new();
        for d in 0..FILES {
            let sub_node = lookup_node(&mut dev, FUSE_ROOT_ID, format!("d{d}").as_bytes());
            nodes.push(lookup_node(&mut dev, sub_node, b"f"));
        }

        // One round to fill them.
        for node in &nodes {
            let fh = try_open(&mut dev, *node, 0).unwrap();
            release_handle(&mut dev, *node, fh);
        }
        assert_eq!(
            dev.parked_stats().unwrap().held,
            FILES,
            "all four are parked"
        );
        assert!(
            budget.held_count() >= dev.descriptor_budget(),
            "the budget is spent, so the gate runs"
        );

        let hits_before = dev.parked_stats().unwrap().hits;
        for _ in 0..2 {
            for node in &nodes {
                let fh = try_open(&mut dev, *node, 0).unwrap();
                release_handle(&mut dev, *node, fh);
            }
        }
        let hits_after = dev.parked_stats().unwrap().hits;
        assert_eq!(
            hits_after - hits_before,
            (2 * FILES) as u64,
            "a spent budget closed the descriptors the reopens were served from"
        );
        assert!(
            dev.dirs.held_count() > 0,
            "the directory cache was emptied instead of yielding one entry"
        );
        let _ = fs::remove_dir_all(dir);
    }

    // Parked descriptors are this device's to give back, so the guest reaches
    // the handle limit no sooner than it did before they existed.
    #[test]
    fn parked_descriptors_are_given_back_before_the_guest_is_refused() {
        let budget = Arc::new(Budget::new(4));
        let (dir, mut dev) = fixture_with_budget(&budget, 1);
        for i in 0..8 {
            fs::write(dir.join(format!("f{i}")), b"x").unwrap();
        }
        dev.own.lock_parked().limit = 4;

        // Fill the parked set: open and release four different files.
        for i in 0..4 {
            let node = lookup_node(&mut dev, FUSE_ROOT_ID, format!("f{i}").as_bytes());
            let fh = try_open(&mut dev, node, 0).unwrap();
            release_handle(&mut dev, node, fh);
        }
        assert_eq!(dev.parked_stats().unwrap().held, 4, "four are parked");

        // The guest is still entitled to its whole budget.
        let mut opened = 0;
        for i in 4..8 {
            let node = lookup_node(&mut dev, FUSE_ROOT_ID, format!("f{i}").as_bytes());
            if try_open(&mut dev, node, 0).is_ok() {
                opened += 1;
            }
        }
        assert_eq!(opened, 4, "the guest got its four handles");
        let _ = fs::remove_dir_all(dir);
    }

    // The exports of one VM draw on one budget; see `Budget` for why. An export
    // that needs room takes it from what another keeps only for speed, and the
    // VM as a whole never holds more than the budget.
    #[test]
    fn exports_draw_on_one_budget() {
        const LIMIT: usize = 8;
        let budget = Arc::new(Budget::new(LIMIT));
        let (dir_a, mut a) = fixture_with_budget(&budget, 2);
        let (dir_b, mut b) = fixture_with_budget(&budget, 2);
        for i in 0..LIMIT + 1 {
            fs::write(dir_a.join(format!("f{i}")), b"x").unwrap();
            fs::write(dir_b.join(format!("f{i}")), b"x").unwrap();
        }
        a.own.lock_parked().limit = LIMIT;

        // A spends the whole budget on parked descriptors.
        for i in 0..LIMIT {
            let node = lookup_node(&mut a, FUSE_ROOT_ID, format!("f{i}").as_bytes());
            let fh = try_open(&mut a, node, 0).unwrap();
            release_handle(&mut a, node, fh);
        }
        assert_eq!(a.parked_stats().unwrap().held, LIMIT);
        assert_eq!(budget.held_count(), LIMIT);

        // B is still entitled to the whole budget, and gets it from A's cache,
        // one descriptor per open rather than half the cache at a time.
        let mut held = Vec::new();
        let node = lookup_node(&mut b, FUSE_ROOT_ID, b"f0");
        held.push((node, try_open(&mut b, node, 0).unwrap()));
        assert_eq!(
            a.parked_stats().unwrap().held,
            LIMIT - 1,
            "exactly one of A's was closed"
        );
        for i in 1..LIMIT {
            let node = lookup_node(&mut b, FUSE_ROOT_ID, format!("f{i}").as_bytes());
            let fh = try_open(&mut b, node, 0)
                .unwrap_or_else(|e| panic!("B's open {i} was refused with {e}"));
            held.push((node, fh));
            assert!(
                budget.held_count() <= LIMIT,
                "the VM holds {} descriptors against a budget of {LIMIT}",
                budget.held_count()
            );
        }
        assert_eq!(
            a.parked_stats().unwrap().held,
            0,
            "A kept parked descriptors"
        );

        // One more is refused by the budget, not by the host.
        let node = lookup_node(&mut b, FUSE_ROOT_ID, format!("f{LIMIT}").as_bytes());
        assert_eq!(try_open(&mut b, node, 0), Err(ENFILE));
        // And A, holding nothing, is refused too: the budget is the VM's.
        let node = lookup_node(&mut a, FUSE_ROOT_ID, b"f0");
        assert_eq!(try_open(&mut a, node, 0), Err(ENFILE));

        for (node, fh) in held {
            release_handle(&mut b, node, fh);
        }
        let _ = fs::remove_dir_all(dir_a);
        let _ = fs::remove_dir_all(dir_b);
    }

    // CREATE holds a descriptor as OPEN does, so it is counted against the
    // budget too. Otherwise a guest could hold any number of files it had
    // created.
    #[test]
    fn creates_stop_at_the_handle_limit() {
        let budget = Arc::new(Budget::new(4));
        let (dir, mut dev) = fixture_with_budget(&budget, 1);
        let mut created = 0;
        for i in 0..8 {
            let mut input = vec![0u8; 16];
            input[0..4].copy_from_slice(&0o1u32.to_le_bytes()); // O_WRONLY
            input[4..8].copy_from_slice(&0o644u32.to_le_bytes());
            input.extend_from_slice(format!("c{i}\0").as_bytes());
            let out = dev.handle_fuse(&request(CREATE, FUSE_ROOT_ID, &input), 4096);
            match get_u32(&out, 4).map(|e| e as i32) {
                Some(0) => created += 1,
                Some(e) => {
                    assert_eq!(-e, ENFILE);
                    break;
                }
                None => panic!("no status"),
            }
        }
        assert_eq!(created, 4, "exactly the limit was served");
        let _ = fs::remove_dir_all(dir);
    }

    // TMPFILE holds a descriptor as CREATE does, and is counted the same way.
    #[test]
    fn tmpfiles_stop_at_the_handle_limit() {
        let budget = Arc::new(Budget::new(4));
        let (dir, mut dev) = fixture_with_budget(&budget, 1);
        let mut made = 0;
        for _ in 0..8 {
            let mut input = vec![0u8; 16];
            input[0..4].copy_from_slice(&LINUX_O_RDWR.to_le_bytes());
            input[4..8].copy_from_slice(&(S_IFREG | 0o600).to_le_bytes());
            let out = dev.handle_fuse(&request(TMPFILE, FUSE_ROOT_ID, &input), 4096);
            match get_u32(&out, 4).map(|e| e as i32) {
                Some(0) => made += 1,
                Some(e) => {
                    assert_eq!(-e, ENFILE);
                    break;
                }
                None => panic!("no status"),
            }
        }
        assert_eq!(made, 4, "exactly the limit was served");
        assert_eq!(dev.peak_handles(), 4, "the peak did not count them");
        let _ = fs::remove_dir_all(dir);
    }

    // The caches are a part of the budget they draw on. Sized from the
    // process's limit instead, they could be larger than a VM budget set lower,
    // with room for more parked descriptors than the whole budget.
    #[test]
    fn budget_sizes_the_caches() {
        let caches = |limit, exports| {
            let (dir, dev) = fixture_with_budget(&Arc::new(Budget::new(limit)), exports);
            let _ = fs::remove_dir_all(dir);
            let parked = dev.own.lock_parked().limit;
            (parked, dev.dirs.limit)
        };
        assert_eq!(caches(16_384, 1), (4096, 1024));
        assert_eq!(caches(16_384, 2), (4096, 512));
        assert_eq!(caches(512, 1), (128, 128));
        // The smallest budget split many ways still leaves a cache of one, as
        // `DirCache::new` keeps it.
        assert_eq!(caches(64, 17).1, 1);
    }

    // Only an export itself can close its cached directories; see `with_budget`
    // for why each cache is bounded by a share of the budget.
    #[test]
    fn other_exports_directory_caches_leave_room_for_an_open() {
        const EXPORTS: usize = 5;
        const DIRS: usize = 32;

        let budget = Arc::new(Budget::new(64));
        let mut exports: Vec<(PathBuf, Server)> = (0..EXPORTS)
            .map(|_| fixture_with_budget(&budget, EXPORTS))
            .collect();
        // Every export but the last walks a tree wide enough to fill its
        // directory cache, and parks nothing.
        for (dir, dev) in &mut exports[..EXPORTS - 1] {
            for d in 0..DIRS {
                let sub = dir.join(format!("d{d}"));
                fs::create_dir(&sub).unwrap();
                fs::write(sub.join("f"), b"x").unwrap();
            }
            for d in 0..DIRS {
                let sub = lookup_node(dev, FUSE_ROOT_ID, format!("d{d}").as_bytes());
                lookup_node(dev, sub, b"f");
            }
            assert_eq!(
                dev.dirs.held_count(),
                dev.dirs.limit,
                "the walk filled the cache"
            );
            assert_eq!(dev.parked_stats().unwrap().held, 0, "nothing is parked");
        }

        let (dir, dev) = &mut exports[EXPORTS - 1];
        fs::write(dir.join("f"), b"x").unwrap();
        let node = lookup_node(dev, FUSE_ROOT_ID, b"f");
        let fh = try_open(dev, node, 0)
            .expect("refused while the other exports held only cached directories");
        release_handle(dev, node, fh);

        for (dir, _) in exports {
            let _ = fs::remove_dir_all(dir);
        }
    }

    // A request that resolves a path caches the directory it walked. With the
    // budget spent the walk is still served, and the cache grows only into room
    // that a parked descriptor gives up.
    #[test]
    fn spent_budget_stops_the_directory_cache_growing() {
        const LIMIT: usize = 4;
        let budget = Arc::new(Budget::new(LIMIT));
        let (dir, mut dev) = fixture_with_budget(&budget, 1);
        for d in 0..3 {
            let sub = dir.join(format!("d{d}"));
            fs::create_dir(&sub).unwrap();
            fs::write(sub.join("f"), b"x").unwrap();
        }
        for i in 0..LIMIT {
            fs::write(dir.join(format!("top{i}")), b"x").unwrap();
        }
        dev.own.lock_parked().limit = LIMIT;
        dev.dirs.limit = 8;

        // The guest holds the whole budget as open handles.
        let mut held: Vec<(u64, u64)> = (0..LIMIT)
            .map(|i| {
                let node = lookup_node(&mut dev, FUSE_ROOT_ID, format!("top{i}").as_bytes());
                (node, try_open(&mut dev, node, 0).unwrap())
            })
            .collect();
        assert_eq!(budget.held_count(), LIMIT);

        // A lookup below each directory resolves the directory.
        for d in 0..3 {
            let sub = lookup_node(&mut dev, FUSE_ROOT_ID, format!("d{d}").as_bytes());
            lookup_node(&mut dev, sub, b"f");
        }
        assert_eq!(dev.dirs.held_count(), 0, "the cache grew at a spent budget");
        assert_eq!(budget.held_count(), LIMIT);

        // The guest closes a file, which parks its descriptor. The next walk
        // closes that descriptor and caches the directory in its place.
        let (node, fh) = held.pop().unwrap();
        release_handle(&mut dev, node, fh);
        assert_eq!(dev.parked_stats().unwrap().held, 1);
        let sub = lookup_node(&mut dev, FUSE_ROOT_ID, b"d0");
        lookup_node(&mut dev, sub, b"f");
        assert_eq!(dev.dirs.held_count(), 1, "the walk was not cached");
        assert_eq!(dev.parked_stats().unwrap().held, 0);
        assert_eq!(budget.held_count(), LIMIT);

        for (node, fh) in held {
            release_handle(&mut dev, node, fh);
        }
        let _ = fs::remove_dir_all(dir);
    }

    // A cached directory saves a walk on every later request under it, and a
    // parked descriptor saves one host open. So an export that needs room
    // closes what the other exports have parked before its own directories, and
    // takes from the export that has the most parked.
    #[test]
    fn other_exports_parked_descriptors_go_before_cached_directories() {
        const LIMIT: usize = 6;
        let budget = Arc::new(Budget::new(LIMIT));
        let mut exports: Vec<(PathBuf, Server)> = (0..3)
            .map(|_| {
                let (dir, mut dev) = fixture_with_budget(&budget, 3);
                dev.own.lock_parked().limit = LIMIT;
                dev.dirs.limit = LIMIT;
                (dir, dev)
            })
            .collect();
        // The first export caches two directories.
        {
            let (dir, dev) = &mut exports[0];
            for d in 0..2 {
                let sub = dir.join(format!("d{d}"));
                fs::create_dir(&sub).unwrap();
                fs::write(sub.join("f"), b"x").unwrap();
                let sub = lookup_node(dev, FUSE_ROOT_ID, format!("d{d}").as_bytes());
                lookup_node(dev, sub, b"f");
            }
            fs::write(dir.join("a"), b"x").unwrap();
            assert_eq!(dev.dirs.held_count(), 2);
        }
        // The second parks one descriptor and the third parks three, which
        // spends the budget.
        for (export, parks) in [(1, 1), (2, 3)] {
            let (dir, dev) = &mut exports[export];
            for i in 0..parks {
                fs::write(dir.join(format!("f{i}")), b"x").unwrap();
                let node = lookup_node(dev, FUSE_ROOT_ID, format!("f{i}").as_bytes());
                let fh = try_open(dev, node, 0).unwrap();
                release_handle(dev, node, fh);
            }
        }
        assert_eq!(budget.held_count(), LIMIT);

        let (_, dev) = &mut exports[0];
        let node = lookup_node(dev, FUSE_ROOT_ID, b"a");
        let fh = try_open(dev, node, 0).unwrap();
        assert_eq!(dev.dirs.held_count(), 2, "a cached directory was closed");
        assert_eq!(exports[1].1.parked_stats().unwrap().held, 1);
        assert_eq!(
            exports[2].1.parked_stats().unwrap().held,
            2,
            "the export with the most parked did not give one up"
        );
        assert_eq!(budget.held_count(), LIMIT);

        release_handle(&mut exports[0].1, node, fh);
        for (dir, _) in exports {
            let _ = fs::remove_dir_all(dir);
        }
    }

    /// Opens the file `name` in `dev`'s root and releases it, `times` times
    /// over.
    fn open_and_release(dev: &mut Server, name: &[u8], times: usize) {
        let node = lookup_node(dev, FUSE_ROOT_ID, name);
        for _ in 0..times {
            let fh = try_open(dev, node, 0).unwrap();
            release_handle(dev, node, fh);
        }
    }

    // The stop report's eviction count is how a workload shows what the bounds
    // cost it, so it counts a descriptor closed for the cache's own bound and
    // one that another export closed for the VM's budget. A descriptor the
    // guest reopens is not an eviction.
    #[test]
    fn parked_stats_count_evictions_for_either_bound() {
        const LIMIT: usize = 4;
        let budget = Arc::new(Budget::new(LIMIT));
        let (dir_a, mut a) = fixture_with_budget(&budget, 2);
        let (dir_b, mut b) = fixture_with_budget(&budget, 2);
        a.own.lock_parked().limit = 2;
        for name in ["f0", "f1", "f2"] {
            fs::write(dir_a.join(name), b"x").unwrap();
            fs::write(dir_b.join(name), b"x").unwrap();
        }

        // A parks three files in a cache of two, then reopens one of them.
        open_and_release(&mut a, b"f0", 1);
        open_and_release(&mut a, b"f1", 1);
        open_and_release(&mut a, b"f2", 2);
        let stats = a.parked_stats().unwrap();
        assert_eq!(
            stats,
            ParkedStats {
                hits: 1,
                misses: 3,
                evicted: 1,
                held: 2
            }
        );

        // B holds the rest of the budget and one more, which closes one of A's.
        b.own.lock_parked().limit = 0;
        let held: Vec<(u64, u64)> = ["f0", "f1", "f2"]
            .iter()
            .map(|name| {
                let node = lookup_node(&mut b, FUSE_ROOT_ID, name.as_bytes());
                (node, try_open(&mut b, node, 0).unwrap())
            })
            .collect();
        let stats = a.parked_stats().unwrap();
        assert_eq!((stats.evicted, stats.held), (2, 1));

        for (node, fh) in held {
            release_handle(&mut b, node, fh);
        }
        let (dir_c, c) = fixture_with_cache(true, CachePolicy::None);
        assert_eq!(c.parked_stats(), None, "cache=none parks nothing");
        for dir in [dir_a, dir_b, dir_c] {
            let _ = fs::remove_dir_all(dir);
        }
    }

    /// Returns an export on a budget of `limit` descriptors with `parked` files
    /// parked, and the node of the directory `sub/inner`.
    ///
    /// An OPEN of `sub/inner` as a file is refused. `sub` is cached while the
    /// budget has room, then dropped from the cache, so the open resolves it
    /// again.
    fn refused_open_fixture(limit: usize, parked: usize) -> (PathBuf, Server, u64) {
        let budget = Arc::new(Budget::new(limit));
        let (dir, mut dev) = fixture_with_budget(&budget, 1);
        fs::create_dir_all(dir.join("sub/inner")).unwrap();
        for i in 0..=limit {
            fs::write(dir.join(format!("f{i}")), b"x").unwrap();
        }
        dev.own.lock_parked().limit = limit;
        let sub = lookup_node(&mut dev, FUSE_ROOT_ID, b"sub");
        let inner = lookup_node(&mut dev, sub, b"inner");
        dev.dirs.evict_half();
        assert_eq!(dev.dirs.held_count(), 0);
        for i in 0..parked {
            let node = lookup_node(&mut dev, FUSE_ROOT_ID, format!("f{i}").as_bytes());
            let fh = try_open(&mut dev, node, 0).unwrap();
            release_handle(&mut dev, node, fh);
        }
        assert_eq!(budget.held_count(), parked);
        (dir, dev, inner)
    }

    // At a spent budget an OPEN closes a descriptor kept for speed to make
    // room. An OPEN refused for its type makes no room, neither for itself nor
    // to cache the directory it is in.
    #[test]
    fn open_refused_for_its_type_closes_nothing() {
        const LIMIT: usize = 4;
        let (dir, mut dev, inner) = refused_open_fixture(LIMIT, LIMIT);
        assert_eq!(try_open(&mut dev, inner, 0), Err(EISDIR));
        assert_eq!(
            dev.parked_stats().unwrap().held,
            LIMIT,
            "the refused open closed a parked descriptor"
        );

        // An open that is served does make room.
        let node = lookup_node(&mut dev, FUSE_ROOT_ID, format!("f{LIMIT}").as_bytes());
        let fh = try_open(&mut dev, node, 0).unwrap();
        assert_eq!(dev.parked_stats().unwrap().held, LIMIT - 1);
        release_handle(&mut dev, node, fh);
        let _ = fs::remove_dir_all(dir);
    }

    // With the budget one short of spent, the open takes the last place, and
    // caching its directory then needs room. An OPEN refused for its type makes
    // no room for that either.
    #[test]
    fn open_refused_for_its_type_below_the_budget_closes_nothing() {
        const LIMIT: usize = 4;
        let (dir, mut dev, inner) = refused_open_fixture(LIMIT, LIMIT - 1);
        assert_eq!(try_open(&mut dev, inner, 0), Err(EISDIR));
        assert_eq!(
            dev.parked_stats().unwrap().held,
            LIMIT - 1,
            "the refused open closed a parked descriptor"
        );
        let _ = fs::remove_dir_all(dir);
    }

    // An OPEN that finds the file's descriptor parked checks that the name
    // still leads to it. When the host has replaced the file, the open is
    // refused, and the check made no room: only the stale descriptor closes.
    #[test]
    fn parked_descriptor_of_a_replaced_file_closes_only_itself() {
        const LIMIT: usize = 4;
        let budget = Arc::new(Budget::new(LIMIT));
        let (dir, mut dev) = fixture_with_budget(&budget, 1);
        dev.own.lock_parked().limit = LIMIT;
        fs::create_dir(dir.join("sub")).unwrap();
        fs::write(dir.join("sub/f"), b"x").unwrap();
        for i in 0..LIMIT - 1 {
            fs::write(dir.join(format!("g{i}")), b"x").unwrap();
        }
        let sub = lookup_node(&mut dev, FUSE_ROOT_ID, b"sub");
        let f = lookup_node(&mut dev, sub, b"f");
        let fh = try_open(&mut dev, f, 0).unwrap();
        release_handle(&mut dev, f, fh);
        // `sub` leaves the cache before the budget is spent, so nothing makes
        // room for it before the open below.
        dev.dirs.evict_half();
        assert_eq!(dev.dirs.held_count(), 0);
        for i in 0..LIMIT - 1 {
            let node = lookup_node(&mut dev, FUSE_ROOT_ID, format!("g{i}").as_bytes());
            let fh = try_open(&mut dev, node, 0).unwrap();
            release_handle(&mut dev, node, fh);
        }
        assert_eq!(budget.held_count(), LIMIT);
        fs::remove_file(dir.join("sub/f")).unwrap();
        fs::create_dir(dir.join("sub/f")).unwrap();

        assert_eq!(try_open(&mut dev, f, 0), Err(EISDIR));
        assert_eq!(
            dev.parked_stats().unwrap().held,
            LIMIT - 1,
            "the refused open closed another parked descriptor"
        );
        assert_eq!(
            dev.dirs.held_count(),
            0,
            "the refused open cached its directory"
        );
        let _ = fs::remove_dir_all(dir);
    }

    // A spent budget leaves no room for a new directory in the cache, so the
    // directory takes the place of the least recently used one. If it were left
    // out, every request under it would walk it again.
    #[test]
    fn directory_without_room_replaces_the_least_recently_used() {
        const LIMIT: usize = 3;
        let budget = Arc::new(Budget::new(LIMIT));
        let (dir, mut dev) = fixture_with_budget(&budget, 1);
        // The cache's bound is the whole budget, so only the budget stops it.
        dev.dirs.limit = LIMIT;
        for name in ["a", "b"] {
            fs::create_dir(dir.join(name)).unwrap();
            fs::write(dir.join(name).join("f"), b"x").unwrap();
        }
        for i in 0..LIMIT - 1 {
            fs::write(dir.join(format!("top{i}")), b"x").unwrap();
        }
        let a = lookup_node(&mut dev, FUSE_ROOT_ID, b"a");
        lookup_node(&mut dev, a, b"f");
        assert_eq!(dev.dirs.held_count(), 1);
        // The guest holds the rest of the budget, so nothing parked can make
        // room.
        let held: Vec<(u64, u64)> = (0..LIMIT - 1)
            .map(|i| {
                let node = lookup_node(&mut dev, FUSE_ROOT_ID, format!("top{i}").as_bytes());
                (node, try_open(&mut dev, node, 0).unwrap())
            })
            .collect();
        assert_eq!(budget.held_count(), LIMIT);

        let b = lookup_node(&mut dev, FUSE_ROOT_ID, b"b");
        lookup_node(&mut dev, b, b"f");
        assert_eq!(dev.dirs.held_count(), 1, "the cache grew past the budget");
        assert!(
            dev.dirs.open.contains_key(Path::new("b")),
            "the directory was not cached"
        );
        for (node, fh) in held {
            release_handle(&mut dev, node, fh);
        }
        let _ = fs::remove_dir_all(dir);
    }

    // Removing a tmpfile is this device's tidying, and resolving its directory
    // takes no room in the budget. A reset at a spent budget caches nothing,
    // and closes nothing another export keeps.
    #[test]
    fn tmpfile_removal_takes_no_room_in_the_budget() {
        const LIMIT: usize = 3;
        let budget = Arc::new(Budget::new(LIMIT));
        let (dir, mut dev) = fixture_with_budget(&budget, 2);
        let (other_dir, mut other) = fixture_with_budget(&budget, 2);
        fs::create_dir(dir.join("d")).unwrap();
        fs::write(dir.join("top"), b"x").unwrap();
        fs::write(other_dir.join("f"), b"x").unwrap();
        other.own.lock_parked().limit = 1;
        let f = lookup_node(&mut other, FUSE_ROOT_ID, b"f");
        let fh = try_open(&mut other, f, 0).unwrap();
        release_handle(&mut other, f, fh);
        let d = lookup_node(&mut dev, FUSE_ROOT_ID, b"d");
        let mut input = vec![0u8; 16];
        input[0..4].copy_from_slice(&LINUX_O_RDWR.to_le_bytes());
        input[4..8].copy_from_slice(&(S_IFREG | 0o600).to_le_bytes());
        let out = dev.handle_fuse(&request(TMPFILE, d, &input), 4096);
        assert_eq!(get_u32(&out, 4), Some(0), "TMPFILE");
        let fh = get_u64(&out, OUT_HEADER_LEN + 128).unwrap();
        let temporary = dev.handles[&fh].temporary_path.clone().unwrap();
        dev.dirs.evict_half();
        let top = lookup_node(&mut dev, FUSE_ROOT_ID, b"top");
        try_open(&mut dev, top, 0).unwrap();
        assert_eq!(budget.held_count(), LIMIT);

        dev.end_session();
        assert!(!temporary.exists(), "the tmpfile was not removed");
        assert_eq!(
            dev.dirs.held_count(),
            0,
            "the reset cached the tmpfile's directory"
        );
        assert_eq!(
            budget.held_count(),
            1,
            "the reset closed another export's parked descriptor"
        );
        let _ = fs::remove_dir_all(dir);
        let _ = fs::remove_dir_all(other_dir);
    }

    // After a host refusal, half of what is parked closes, and the cached
    // directories close only once nothing is parked: a directory saves a walk
    // on every later request under it, where a parked descriptor saves one
    // open.
    #[test]
    fn host_refusal_closes_directories_once_nothing_is_parked() {
        const LIMIT: usize = 16;
        let budget = Arc::new(Budget::new(LIMIT));
        let (dir, mut dev) = fixture_with_budget(&budget, 1);
        dev.dirs.limit = LIMIT;
        dev.own.lock_parked().limit = LIMIT;
        for name in ["a", "b"] {
            fs::create_dir(dir.join(name)).unwrap();
            fs::write(dir.join(name).join("f"), b"x").unwrap();
            let d = lookup_node(&mut dev, FUSE_ROOT_ID, name.as_bytes());
            let f = lookup_node(&mut dev, d, b"f");
            let fh = try_open(&mut dev, f, 0).unwrap();
            release_handle(&mut dev, f, fh);
        }
        assert_eq!(dev.dirs.held_count(), 2);

        for parked in [1, 0] {
            dev.shrink_caches();
            assert_eq!(dev.parked_stats().unwrap().held, parked);
            assert_eq!(
                dev.dirs.held_count(),
                2,
                "a directory closed while a descriptor was parked"
            );
        }
        dev.shrink_caches();
        assert_eq!(dev.dirs.held_count(), 1, "no directory closed");
        let _ = fs::remove_dir_all(dir);
    }

    // At a spent budget a walk is not cached, and the request that made it can
    // take it again rather than walk twice. The next request walks anew: the
    // directory may have been replaced on the host in between.
    #[test]
    fn uncached_walk_is_not_reused_by_a_later_request() {
        const LIMIT: usize = 2;
        let budget = Arc::new(Budget::new(LIMIT));
        let (dir, mut dev) = fixture_with_budget(&budget, 1);
        fs::create_dir(dir.join("d")).unwrap();
        fs::write(dir.join("d/f"), b"x").unwrap();
        for i in 0..LIMIT {
            fs::write(dir.join(format!("top{i}")), b"x").unwrap();
        }
        // The guest holds the whole budget, so nothing parked can make room and
        // `d` is resolved without being cached.
        let held: Vec<(u64, u64)> = (0..LIMIT)
            .map(|i| {
                let node = lookup_node(&mut dev, FUSE_ROOT_ID, format!("top{i}").as_bytes());
                (node, try_open(&mut dev, node, 0).unwrap())
            })
            .collect();
        let d = lookup_node(&mut dev, FUSE_ROOT_ID, b"d");
        lookup_node(&mut dev, d, b"f");
        assert_eq!(dev.dirs.held_count(), 0, "the walk was cached");

        fs::rename(dir.join("d"), dir.join("old")).unwrap();
        fs::create_dir(dir.join("d")).unwrap();
        fs::write(dir.join("d/g"), b"x").unwrap();
        let mut payload = b"g".to_vec();
        payload.push(0);
        let out = dev.handle_fuse(&request(LOOKUP, d, &payload), 4096);
        // A name that is not found comes back as a negative entry, node 0.
        assert_eq!(get_u32(&out, 4), Some(0));
        assert_ne!(
            get_u64(&out, OUT_HEADER_LEN),
            Some(0),
            "the lookup went to the directory the host replaced"
        );

        for (node, fh) in held {
            release_handle(&mut dev, node, fh);
        }
        let _ = fs::remove_dir_all(dir);
    }

    // Resolving the directory of a parked descriptor's file can need room in
    // the budget, which closes the export's oldest parked descriptor. That is
    // not the one being reused.
    #[test]
    fn oldest_parked_descriptor_is_reused_at_a_spent_budget() {
        const LIMIT: usize = 2;
        let budget = Arc::new(Budget::new(LIMIT));
        let (dir, mut dev) = fixture_with_budget(&budget, 1);
        fs::create_dir(dir.join("sub")).unwrap();
        fs::write(dir.join("sub/f"), b"x").unwrap();
        fs::write(dir.join("top"), b"x").unwrap();
        dev.own.lock_parked().limit = LIMIT;
        let sub = lookup_node(&mut dev, FUSE_ROOT_ID, b"sub");
        let oldest = lookup_node(&mut dev, sub, b"f");
        let top = lookup_node(&mut dev, FUSE_ROOT_ID, b"top");
        let fh = try_open(&mut dev, oldest, 0).unwrap();
        release_handle(&mut dev, oldest, fh);
        // `sub` leaves the cache, so reopening `sub/f` resolves it again.
        dev.dirs.evict_half();
        let fh = try_open(&mut dev, top, 0).unwrap();
        release_handle(&mut dev, top, fh);
        assert_eq!(dev.dirs.held_count(), 0);
        assert_eq!(budget.held_count(), LIMIT);

        let hits = dev.parked_stats().unwrap().hits;
        let fh = try_open(&mut dev, oldest, 0).unwrap();
        assert_eq!(
            dev.parked_stats().unwrap().hits,
            hits + 1,
            "the parked descriptor was closed rather than reused"
        );
        release_handle(&mut dev, oldest, fh);
        let _ = fs::remove_dir_all(dir);
    }

    // Another export reads this export's count while RELEASE runs on this
    // export's thread.
    #[test]
    fn released_descriptor_is_counted_once_when_parked() {
        let budget = Arc::new(Budget::new(8));
        let (dir, mut dev) = fixture_with_budget(&budget, 1);
        fs::write(dir.join("f"), b"x").unwrap();
        let node = lookup_node(&mut dev, FUSE_ROOT_ID, b"f");
        let fh = try_open(&mut dev, node, 0).unwrap();
        assert_eq!(budget.held_count(), 1);
        // The end of a request stores the count again, so the handler is called
        // alone.
        let mut input = vec![0u8; 24];
        input[0..8].copy_from_slice(&fh.to_le_bytes());
        dev.release(&input).unwrap();
        assert_eq!(
            dev.parked_stats().unwrap().held,
            1,
            "the descriptor was not parked"
        );
        assert_eq!(
            budget.held_count(),
            1,
            "the parked descriptor is counted twice"
        );
        let _ = fs::remove_dir_all(dir);
    }

    // Three opens of one file are a miss and two hits, so counts that swapped
    // the two would not match.
    #[test]
    fn parked_stats_count_hits_and_misses() {
        let (dir, mut dev) = fixture_with_access(true);
        fs::write(dir.join("f"), b"x").unwrap();
        open_and_release(&mut dev, b"f", 3);
        let expected = ParkedStats {
            hits: 2,
            misses: 1,
            evicted: 0,
            held: 1,
        };
        assert_eq!(dev.parked_stats(), Some(expected));
        assert_eq!(expected.to_string(), "hits=2 misses=1 evicted=0 held=1");
        let _ = fs::remove_dir_all(dir);
    }

    // Each export has its own worker thread, so one export closes another's
    // parked descriptors while that export serves requests of its own. Two
    // threads open, hold and release against one small budget, and nothing
    // deadlocks. An export reads the other's count without a lock, and that
    // count can be one request old, so the VM holds at most the limit plus one
    // descriptor for each export.
    #[test]
    fn exports_share_a_budget_across_their_threads() {
        const LIMIT: usize = 16;
        const FILES: usize = 32;
        const ROUNDS: usize = 3000;
        let budget = Arc::new(Budget::new(LIMIT));
        let mut dirs = Vec::new();
        let mut workers = Vec::new();
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        for export in 0..2 {
            let (dir, mut dev) = fixture_with_budget(&budget, 2);
            for i in 0..FILES {
                fs::write(dir.join(format!("f{i}")), b"x").unwrap();
            }
            // The first export keeps nothing for speed, so the room it needs
            // comes from the other export's parked descriptors, closed from
            // this thread while the other thread is using them.
            if export == 0 {
                dev.own.lock_parked().limit = 0;
            }
            dirs.push(dir);
            let budget = Arc::clone(&budget);
            let done = done_tx.clone();
            workers.push(std::thread::spawn(move || {
                let nodes: Vec<u64> = (0..FILES)
                    .map(|i| lookup_node(&mut dev, FUSE_ROOT_ID, format!("f{i}").as_bytes()))
                    .collect();
                let mut held = VecDeque::new();
                let mut worst = 0;
                for round in 0..ROUNDS {
                    let node = nodes[round % FILES];
                    match try_open(&mut dev, node, 0) {
                        Ok(fh) => held.push_back((node, fh)),
                        Err(e) => assert_eq!(e, ENFILE, "round {round}"),
                    }
                    if held.len() > 4 {
                        let (node, fh) = held.pop_front().unwrap();
                        release_handle(&mut dev, node, fh);
                    }
                    worst = worst.max(budget.held_count());
                }
                for (node, fh) in held {
                    release_handle(&mut dev, node, fh);
                }
                done.send(worst).unwrap();
            }));
        }
        drop(done_tx);
        for _ in 0..2 {
            let worst = done_rx
                .recv_timeout(std::time::Duration::from_secs(60))
                .expect("a worker did not finish: deadlock or panic");
            assert!(
                worst <= LIMIT + 2,
                "the VM held {worst} descriptors against a budget of {LIMIT}"
            );
        }
        for worker in workers {
            worker.join().unwrap();
        }
        for dir in dirs {
            let _ = fs::remove_dir_all(dir);
        }
    }

    /// The environment variable that marks the child process
    /// [`host_refusal_child`] runs in.
    const HOST_REFUSAL_CHILD: &str = "HVI_VIRTIO_FS_HOST_REFUSAL_CHILD";

    // The budget leaves the rest of the VMM a reserve, but another process can
    // fill the system-wide table, and a program that embeds hvi can hold the
    // room. Then the host refuses first, and the device closes half of what the
    // VM's exports keep only for speed, so the guest's next request is served.
    //
    // Run in a process of its own, because it lowers the open-file limit.
    #[test]
    fn host_refusal_closes_parked_descriptors() {
        // The child writes to this test's own stdout and stderr, so what it
        // reports on a failure is in the log, and no pipe can fill.
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "devices::virtio::fs::builtin::server::descriptor::tests::host_refusal_child",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(HOST_REFUSAL_CHILD, "1")
            .stdin(Stdio::null())
            .spawn()
            .unwrap();
        // A child that hangs fails the test rather than holding it up.
        let deadline = Instant::now() + Duration::from_secs(60);
        let status = loop {
            if let Some(status) = child.try_wait().unwrap() {
                break status;
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!("the child did not end");
            }
            std::thread::sleep(Duration::from_millis(10));
        };
        assert_eq!(
            status.code(),
            Some(HOST_REFUSAL_OK),
            "child ended with {status:?}"
        );
    }

    /// The status [`host_refusal_child`] exits with once its checks pass, so a
    /// child that ran no test does not pass.
    const HOST_REFUSAL_OK: i32 = 17;

    #[test]
    fn host_refusal_child() {
        const FILES: usize = 400;
        if std::env::var_os(HOST_REFUSAL_CHILD).is_none() {
            return;
        }
        // A budget far above what the host will give, so the host refuses
        // before the budget does. Two exports of one VM, as a root filesystem
        // and a project share are.
        let budget = Arc::new(Budget::new(1_000_000));
        let (dir, mut dev) = fixture_with_budget(&budget, 2);
        let (other_dir, mut other) = fixture_with_budget(&budget, 2);
        for i in 0..FILES {
            fs::write(dir.join(format!("f{i}")), b"x").unwrap();
            fs::write(other_dir.join(format!("f{i}")), b"x").unwrap();
        }
        dev.own.lock_parked().limit = 1_000_000;
        let nodes: Vec<u64> = (0..FILES)
            .map(|i| lookup_node(&mut dev, FUSE_ROOT_ID, format!("f{i}").as_bytes()))
            .collect();
        let other_nodes: Vec<u64> = (0..FILES)
            .map(|i| lookup_node(&mut other, FUSE_ROOT_ID, format!("f{i}").as_bytes()))
            .collect();
        let limit = crate::limits::OpenFileLimit::current().unwrap();
        crate::limits::OpenFileLimit { soft: 128, ..limit }
            .set()
            .unwrap();

        // The guest gets the host's refusal, as a program would, and tries
        // again once, as one that handles it would.
        let mut refused = 0;
        let mut open_again_once = |dev: &mut Server, node: u64| match try_open(dev, node, 0) {
            Err(e) if e == EMFILE || e == ENFILE => {
                refused += 1;
                try_open(dev, node, 0)
            }
            other => other,
        };

        // Open and release every file once. Each release parks a descriptor, so
        // the host refuses long before the last file. Each refusal closes half
        // the parked descriptors, so the open after it is served.
        for (i, node) in nodes.iter().enumerate() {
            let fh = open_again_once(&mut dev, *node)
                .unwrap_or_else(|e| panic!("open {i} of {FILES} was refused twice, with {e}"));
            release_handle(&mut dev, *node, fh);
        }

        // The first export now holds parked descriptors. Fill what is left of
        // the table, so the other export is refused by the host on its first
        // open, and keep it from parking, so it has nothing of its own to
        // close. The refusal closes half of the first export's cache, so the
        // guest's next open on the other export is served: the guest's root
        // filesystem keeps working while a project share holds the descriptors.
        let mut ballast = Vec::new();
        while let Ok(file) = File::open("/dev/null") {
            ballast.push(file);
        }
        other.own.lock_parked().limit = 0;
        for (i, node) in other_nodes.iter().enumerate() {
            let fh = open_again_once(&mut other, *node).unwrap_or_else(|e| {
                panic!("the other export's open {i} was refused twice, with {e}")
            });
            release_handle(&mut other, *node, fh);
        }
        drop(ballast);

        // Now hold every handle. Once the caches are empty, the host refuses
        // again on the second try, and the guest is told so.
        let mut held = Vec::new();
        let mut refusal = None;
        for node in &nodes {
            match open_again_once(&mut dev, *node) {
                Ok(fh) => held.push((*node, fh)),
                Err(e) => {
                    refusal = Some(e);
                    break;
                }
            }
        }
        assert!(
            matches!(refusal, Some(e) if e == EMFILE || e == ENFILE),
            "the guest got {refusal:?} rather than a descriptor-limit errno"
        );
        assert!(held.len() > 64, "only {} handles were served", held.len());
        // Once the guest lets go, it is served again: nothing it did left the
        // export stuck at the host's limit.
        for (node, fh) in held {
            release_handle(&mut dev, node, fh);
        }
        for node in &nodes {
            let fh = open_again_once(&mut dev, *node)
                .expect("refused twice after the handles were released");
            release_handle(&mut dev, *node, fh);
        }
        assert!(refused > 0, "the host never refused, so nothing was tested");
        let _ = fs::remove_dir_all(dir);
        let _ = fs::remove_dir_all(other_dir);
        std::process::exit(HOST_REFUSAL_OK);
    }

    // A guest cannot spend the host's whole descriptor table on open handles.
    // The cap is the VM's budget, derived from the process limit, so this sets
    // a small one rather than opening thousands of files.
    #[test]
    fn opens_stop_at_the_handle_limit() {
        let budget = Arc::new(Budget::new(4));
        let (dir, mut dev) = fixture_with_budget(&budget, 1);
        for i in 0..8 {
            fs::write(dir.join(format!("f{i}")), b"x").unwrap();
        }

        let mut opened = 0;
        for i in 0..8 {
            let node = lookup_node(&mut dev, FUSE_ROOT_ID, format!("f{i}").as_bytes());
            let mut input = vec![0u8; 8];
            input[0..4].copy_from_slice(&0u32.to_le_bytes()); // O_RDONLY
            let out = dev.handle_fuse(&request(OPEN, node, &input), 4096);
            match get_u32(&out, 4).map(|e| e as i32) {
                Some(0) => opened += 1,
                Some(e) => {
                    assert_eq!(-e, ENFILE, "the refusal is ENFILE, not something opaque");
                    break;
                }
                None => panic!("no status"),
            }
        }
        assert_eq!(opened, 4, "exactly the limit was served");
        assert_eq!(dev.open_handle_count(), 4);
        assert_eq!(dev.peak_handles(), 4, "the high-water mark was recorded");
        assert!(
            dev.budget.refused.load(Ordering::Relaxed),
            "the refusal was not noted for the log"
        );

        // Releasing one lets the next through, so the limit is a ceiling on
        // what is held at once and not on what a guest may ever open.
        let fh = 1u64;
        let mut input = vec![0u8; 24];
        input[0..8].copy_from_slice(&fh.to_le_bytes());
        dev.handle_fuse(&request(RELEASE, FUSE_ROOT_ID, &input), 4096);
        assert!(dev.open_handle_count() < 4, "the release freed a slot");

        let node = lookup_node(&mut dev, FUSE_ROOT_ID, b"f7");
        let mut input = vec![0u8; 8];
        input[0..4].copy_from_slice(&0u32.to_le_bytes()); // O_RDONLY
        let out = dev.handle_fuse(&request(OPEN, node, &input), 4096);
        assert_eq!(
            get_u32(&out, 4),
            Some(0),
            "an open after a release succeeds"
        );
        let _ = fs::remove_dir_all(dir);
    }

    /// Publishes `count` independent READ chains of 5 bytes of `fh` on the ring
    /// at `desc` and `avail`.
    ///
    /// Each chain is a request descriptor followed by a writable reply
    /// descriptor. Chain `i` reads its request from `base + 0x1000 + i * 0x200`
    /// and writes its reply to `base + 0x8000 + i * 0x200`.
    fn publish_reads(
        mem: &GuestRam,
        (desc, avail): (u64, u64),
        base: u64,
        node: u64,
        fh: u64,
        count: u16,
    ) {
        for i in 0..count {
            let in_buf = base + 0x1000 + u64::from(i) * 0x200;
            let out = base + 0x8000 + u64::from(i) * 0x200;
            let mut req = fuse_in_header(80, READ, 0x100 + u64::from(i), node);
            let mut args = vec![0u8; 40];
            args[0..8].copy_from_slice(&fh.to_le_bytes());
            args[16..20].copy_from_slice(&5u32.to_le_bytes());
            req.extend_from_slice(&args);
            mem.write(in_buf, &req).unwrap();
            write_desc(
                mem,
                desc,
                i * 2,
                in_buf,
                req.len() as u32,
                VIRTQ_DESC_F_NEXT,
                i * 2 + 1,
            );
            write_desc(
                mem,
                desc,
                i * 2 + 1,
                out,
                OUT_HEADER_LEN as u32 + 5,
                VIRTQ_DESC_F_WRITE,
                0,
            );
            mem.write_u16(avail + 4 + u64::from(i) * 2, i * 2).unwrap();
        }
        mem.write_u16(avail + 2, count).unwrap();
    }

    // A vCPU serves a shallow queue in its own exit. The guest waits for the
    // replies and sends no second notification, so a vCPU that leaves chains
    // past its budget must wake the worker.
    #[test]
    fn notify_serves_the_budget_and_leaves_the_rest_to_the_worker() {
        let (dir, mut dev) = fixture_with_access(true);
        fs::write(dir.join("f"), b"hello").unwrap();
        let node = lookup_node(&mut dev, FUSE_ROOT_ID, b"f");
        let fh = open_rw(&mut dev, node);
        let mut dev = VirtioFs::new(dev, "rootfs").unwrap();

        let base = 0x4000_0000u64;
        let mem = GuestRam::from_ranges(&[(base, 0x20000)]);
        // Two descriptors a chain, so the ring of 32 holds every chain below.
        let (desc, avail, used) = (base, base + 0x400, base + 0x600);
        set_ready_queue(&mut dev, &mem, 32, desc, avail, used);
        // The activation signaled the wake, so the test clears it first.
        dev.take_wake();
        let chains = INLINE_BUDGET + 2;
        publish_reads(&mem, (desc, avail), base, node, fh, chains);

        dev.notify(&mem, REQ_QUEUE);
        assert_eq!(mem.read_u16(used + 2).unwrap(), INLINE_BUDGET);
        assert!(dev.is_raised());
        assert!(
            dev.take_wake(),
            "a queue deeper than the budget should wake the worker"
        );

        dev.drain_notified(&mem);
        assert_eq!(mem.read_u16(used + 2).unwrap(), chains);

        publish_reads(&mem, (desc, avail), base, node, fh, chains + 1);
        dev.notify(&mem, REQ_QUEUE);
        assert_eq!(mem.read_u16(used + 2).unwrap(), chains + 1);
        assert!(!dev.take_wake(), "a shallow queue wakes no worker");
        let _ = fs::remove_dir_all(dir);
    }
}
