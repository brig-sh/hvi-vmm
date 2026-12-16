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

//! The listings of directories that worker threads prepare before the guest
//! asks for them.

use std::collections::{HashMap, VecDeque};
use std::ffi::CString;

#[cfg(test)]
use std::fs::File;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::io::{AsFd, BorrowedFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use super::attr::{self, GuestAttr};
use super::host::{self, DirEntry, Stat};

/// The most prepared listings a readahead holds untaken.
///
/// Past this, the oldest goes.
const READAHEAD_MAX_DIRS: usize = 256;

/// The most directories queued for the workers at once.
///
/// Past this, the one queued earliest goes, which is the one a walk reaches
/// last. A queued directory holds its parent's descriptor, shared with its
/// siblings, so this also bounds the descriptors the queue holds. They are not
/// in the descriptor budget; see
/// [`UNBUDGETED_DESCRIPTORS`](super::descriptor::UNBUDGETED_DESCRIPTORS).
pub(super) const READAHEAD_MAX_QUEUED: usize = 64;

/// The most subdirectories a worker queues from one directory it prepared, the
/// first in listing order.
///
/// The serving thread queues the rest as the guest pages through the directory.
/// It is half the queue, so a wide directory leaves room for the siblings
/// queued before it.
const READAHEAD_SUBDIRS_PER_DIR: usize = READAHEAD_MAX_QUEUED / 2;

/// How many levels below a served listing the workers walk on their own.
///
/// The serving thread's requests are level 0, and the subdirectories a worker
/// finds while preparing a level-n directory are level n + 1.
const READAHEAD_DEPTH: u8 = 3;

/// The number of worker threads a readahead runs.
///
/// One falls behind a walk, and three take CPU from the vCPUs.
pub(super) const READAHEAD_WORKERS: usize = 2;

/// How long a thread spins before it parks.
///
/// A parked thread on macOS wakes tens of microseconds after it is signaled,
/// which is longer than a small directory takes to prepare.
const READAHEAD_SPIN: std::time::Duration = std::time::Duration::from_micros(150);

/// The longest the serving thread waits for a listing a worker is preparing
/// before it reads the directory itself.
const READAHEAD_WAIT: std::time::Duration = std::time::Duration::from_millis(20);

/// The wait for a listing that a readahead worker is preparing.
pub(super) struct ListingWait {
    /// The readahead's state.
    state: Arc<Shared>,
    /// The directory being listed.
    path: PathBuf,
}

impl ListingWait {
    /// Waits for the listing to be ready, for up to [`READAHEAD_WAIT`].
    pub(super) fn wait(self) {
        let guard = self.state.lock.lock().unwrap();
        drop(self.state.wait_for(guard, &self.path));
    }
}

/// One host entry a readahead worker prepared.
pub(super) struct PreparedEntry {
    pub(super) info: DirEntry,
    pub(super) meta: Stat,
    /// The guest attributes stored on the entry, or `None` when it has none.
    pub(super) guest: Option<GuestAttr>,
}

/// A directory listing a readahead worker prepared, with the change time the
/// directory had when it was read.
pub(super) struct PreparedDir {
    pub(super) ctime: (i64, i64),
    /// When the worker read the listing, on [`host::continuous_time`]. The
    /// directory's change time does not move when a child's contents change, so
    /// the age is what bounds how stale a prepared stat can be.
    pub(super) read_at: std::time::Duration,
    pub(super) entries: Vec<PreparedEntry>,
}

/// What the readahead threads share.
///
/// The two counters let a thread spin on a change without taking the lock.
pub(super) struct Shared {
    lock: Mutex<State>,
    /// Signaled when work may have been queued or the workers are told to exit.
    work: std::sync::Condvar,
    /// Signaled when a worker finishes a directory.
    done: std::sync::Condvar,
    /// The count of times `work` was signaled.
    posted: AtomicU64,
    /// The count of times `done` was signaled.
    completed: AtomicU64,
    /// A copy of `State::stopped` that a worker in the middle of a directory
    /// reads without the lock.
    stopping: AtomicBool,
}

impl Shared {
    /// Waits up to [`READAHEAD_WAIT`] for the workers to finish the listing of
    /// `path`.
    ///
    /// Returns the state locked again. It spins for [`READAHEAD_SPIN`] first,
    /// since a listing is often ready within that.
    fn wait_for<'a>(
        &'a self,
        mut guard: MutexGuard<'a, State>,
        path: &Path,
    ) -> MutexGuard<'a, State> {
        let started = std::time::Instant::now();
        let deadline = started + READAHEAD_WAIT;
        while guard.in_flight.contains(path) {
            let now = std::time::Instant::now();
            if now >= deadline {
                break;
            }
            if now < started + READAHEAD_SPIN {
                let seen = self.completed.load(Ordering::Acquire);
                drop(guard);
                while self.completed.load(Ordering::Acquire) == seen
                    && std::time::Instant::now() < started + READAHEAD_SPIN
                {
                    std::hint::spin_loop();
                }
                guard = self.lock.lock().unwrap();
            } else {
                guard = self.done.wait_timeout(guard, deadline - now).unwrap().0;
            }
        }
        guard
    }

    /// Tells the workers to exit.
    ///
    /// A worker reading a directory leaves it at the next entry. It runs from
    /// [`Readahead`]'s drop too, so it does not panic on a lock a worker's
    /// panic poisoned. Each worker panics in turn when it takes that lock.
    fn stop(&self) {
        self.stopping.store(true, Ordering::Release);
        if let Ok(mut state) = self.lock.lock() {
            state.stopped = true;
        }
        self.posted.fetch_add(1, Ordering::Release);
        self.work.notify_all();
    }
}

/// The handle that stops a device's readahead workers without taking the
/// server's lock.
///
/// The share's worker can still hold the server when the I/O threads stop,
/// stuck in a host call. A stop through the server would wait for that worker
/// and never reach the deadline that reports it.
pub struct Stop(Arc<Shared>);

impl Stop {
    /// Tells the workers to exit, without waiting for them.
    pub fn stop(&self) {
        self.0.stop();
    }
}

/// A directory queued for a worker.
///
/// The worker opens `name` under `parent` when it takes the entry, outside the
/// lock. It never resolves `path`, so a rename of a directory above cannot send
/// it elsewhere.
struct QueuedDir {
    /// The path the prepared listing is kept under.
    path: PathBuf,
    /// The descriptor of the directory whose listing named this one.
    parent: Arc<OwnedFd>,
    name: CString,
    /// The level below a served listing, 0 for the serving thread's own
    /// requests.
    depth: u8,
}

/// The state of a readahead, under the lock in [`Shared`].
pub(super) struct State {
    /// Directories to prepare, most recent last, at most
    /// [`READAHEAD_MAX_QUEUED`].
    ///
    /// Workers take from the end. A walk descends into the directory it listed
    /// last, so the most recent request is the one the guest asks for next.
    queue: VecDeque<QueuedDir>,
    /// Prepared directories in insertion order, for eviction.
    order: VecDeque<PathBuf>,
    /// Directories a worker is preparing.
    in_flight: std::collections::HashSet<PathBuf>,
    /// Queued or in-flight directories already served, read by the serving
    /// thread or taken prepared.
    skip: std::collections::HashSet<PathBuf>,
    /// Prepared listings, by path.
    cache: HashMap<PathBuf, PreparedDir>,
    /// The number of invalidations so far.
    ///
    /// A listing read while the generation changed is not cached.
    generation: u64,
    /// Whether the workers have been told to exit.
    stopped: bool,
}

impl State {
    /// Queues `dir` as the next to prepare.
    ///
    /// A directory already queued moves to the top and keeps the shallower of
    /// its two depths, so it is not prepared twice. A full queue drops the
    /// entry queued earliest, which is the one a walk reaches last.
    fn push(&mut self, mut dir: QueuedDir) {
        if let Some(pos) = self.queue.iter().position(|queued| queued.path == dir.path) {
            if let Some(queued) = self.queue.remove(pos) {
                dir.depth = dir.depth.min(queued.depth);
            }
        }
        if self.queue.len() >= READAHEAD_MAX_QUEUED {
            self.queue.pop_front();
        }
        self.queue.push_back(dir);
    }

    /// Queues the subdirectories among `entries`, the listing of `path` read
    /// through `dir_fd`, at `depth`.
    ///
    /// Only the first [`READAHEAD_SUBDIRS_PER_DIR`] are queued. They go on in
    /// reverse, so the first one is prepared next, as a walk asks.
    fn queue_subdirs(
        &mut self,
        path: &Path,
        entries: &[PreparedEntry],
        dir_fd: &Arc<OwnedFd>,
        depth: u8,
    ) {
        let subdirs: Vec<&PreparedEntry> = entries
            .iter()
            .filter(|entry| entry.meta.is_dir())
            .take(READAHEAD_SUBDIRS_PER_DIR)
            .collect();
        for entry in subdirs.into_iter().rev() {
            let child = path.join(&entry.info.name);
            if self.cache.contains_key(&child) || self.in_flight.contains(&child) {
                continue;
            }
            let Ok(name) = CString::new(entry.info.name.as_bytes()) else {
                continue;
            };
            self.push(QueuedDir {
                path: child,
                parent: Arc::clone(dir_fd),
                name,
                depth,
            });
        }
    }

    /// Removes and returns the prepared listing of `path`, if any, and marks it
    /// served.
    fn take_prepared(&mut self, path: &Path) -> Option<PreparedDir> {
        let prepared = self.cache.remove(path)?;
        if let Some(pos) = self.order.iter().position(|queued| queued == path) {
            self.order.remove(pos);
        }
        self.mark_served(path);
        Some(prepared)
    }

    /// Records that the serving thread has served `path`, so a worker drops a
    /// queued request for it or a result it is still reading.
    ///
    /// Only a path a worker would reach is recorded, so `skip` holds no more
    /// than the queue and the directories in flight.
    fn mark_served(&mut self, path: &Path) {
        if self.in_flight.contains(path) || self.queue.iter().any(|queued| queued.path == path) {
            self.skip.insert(path.to_owned());
        }
    }
}

/// The directory listings that worker threads prepare ahead of the READDIRPLUS
/// that asks for them.
///
/// A tree walk lists a directory, then each subdirectory it found. The serving
/// thread sends those subdirectories here while it answers for the parent. A
/// worker stats every entry of a directory and reads its stored guest
/// attribute, then requests the subdirectories it found, so the workers walk
/// ahead of the guest. At most [`READAHEAD_MAX_QUEUED`] directories wait to be
/// prepared and [`READAHEAD_MAX_DIRS`] prepared listings wait to be taken. A
/// prepared listing is used once, and only when the directory's change time
/// still matches, so a host-side create, unlink or rename in between discards
/// it. Its stats are served only while they are younger than the share's
/// attribute timeout; see
/// [`Server::is_prepared_fresh`](super::Server::is_prepared_fresh). Every
/// request that may change the share clears the cache and bumps the generation,
/// and a worker drops a listing it began under an older generation.
pub(super) struct Readahead {
    state: Arc<Shared>,
    hits: AtomicU64,
    waits: AtomicU64,
    misses: AtomicU64,
}

impl Readahead {
    pub(super) fn new() -> Self {
        let state = Arc::new(Shared {
            lock: Mutex::new(State {
                queue: VecDeque::new(),
                order: VecDeque::new(),
                in_flight: std::collections::HashSet::new(),
                skip: std::collections::HashSet::new(),
                cache: HashMap::new(),
                generation: 0,
                stopped: false,
            }),
            work: std::sync::Condvar::new(),
            done: std::sync::Condvar::new(),
            posted: AtomicU64::new(0),
            completed: AtomicU64::new(0),
            stopping: AtomicBool::new(false),
        });
        Self {
            state,
            hits: AtomicU64::new(0),
            waits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
        }
    }

    /// Returns what each worker thread runs.
    pub(super) fn workers(&self) -> Vec<impl FnOnce() + Send + 'static> {
        (0..READAHEAD_WORKERS)
            .map(|_| {
                let state = Arc::clone(&self.state);
                move || Self::worker(&state)
            })
            .collect()
    }

    /// Returns a handle that stops the workers.
    pub(super) fn stopper(&self) -> Stop {
        Stop(Arc::clone(&self.state))
    }

    /// Prepares queued directories until the workers are told to exit.
    fn worker(state: &Shared) {
        let Shared {
            lock,
            work,
            done,
            posted,
            completed,
            stopping,
        } = state;
        let mut guard = lock.lock().unwrap();
        loop {
            if guard.stopped {
                return;
            }
            let Some(QueuedDir {
                path,
                parent,
                name,
                depth,
            }) = guard.queue.pop_back()
            else {
                // Spin before parking: the next request usually follows within
                // the time a parked wakeup takes. The spin reads the counter
                // only, so it does not contend for the lock.
                let seen = posted.load(Ordering::Acquire);
                drop(guard);
                let spin_until = std::time::Instant::now() + READAHEAD_SPIN;
                while posted.load(Ordering::Acquire) == seen
                    && std::time::Instant::now() < spin_until
                {
                    std::hint::spin_loop();
                }
                guard = lock.lock().unwrap();
                if posted.load(Ordering::Acquire) == seen && !guard.stopped {
                    guard = work.wait(guard).unwrap();
                }
                continue;
            };
            if guard.skip.remove(&path)
                || guard.cache.contains_key(&path)
                || guard.in_flight.contains(&path)
            {
                if guard.queue.is_empty() && guard.in_flight.is_empty() {
                    guard.skip.clear();
                }
                continue;
            }
            let generation = guard.generation;
            guard.in_flight.insert(path.clone());
            drop(guard);
            let dir_fd = host::open_entry_nofollow(parent.as_fd(), &name)
                .ok()
                .map(Arc::new);
            drop(parent);
            let prepared = dir_fd
                .as_ref()
                .and_then(|fd| prepare_dir(fd.as_fd(), stopping));
            guard = lock.lock().unwrap();
            guard.in_flight.remove(&path);
            // The serving thread read the directory itself meanwhile.
            let abandoned = guard.skip.remove(&path);
            if guard.queue.is_empty() && guard.in_flight.is_empty() {
                guard.skip.clear();
            }
            if let (Some(prepared), Some(dir_fd), false) = (prepared, dir_fd, abandoned) {
                if guard.generation == generation {
                    if depth < READAHEAD_DEPTH {
                        guard.queue_subdirs(&path, &prepared.entries, &dir_fd, depth + 1);
                    }
                    while guard.cache.len() >= READAHEAD_MAX_DIRS {
                        match guard.order.pop_front() {
                            Some(oldest) => {
                                guard.cache.remove(&oldest);
                            }
                            None => break,
                        }
                    }
                    guard.order.push_back(path.clone());
                    guard.cache.insert(path, prepared);
                    posted.fetch_add(1, Ordering::Release);
                    work.notify_all();
                }
            }
            completed.fetch_add(1, Ordering::Release);
            done.notify_all();
        }
    }

    /// Asks a worker to prepare the directory `name` names under `parent`, and
    /// to keep its listing under `path`.
    pub(super) fn request(&self, path: PathBuf, parent: Arc<OwnedFd>, name: CString) {
        let mut guard = self.state.lock.lock().unwrap();
        if guard.cache.contains_key(&path) || guard.in_flight.contains(&path) {
            return;
        }
        // A request from the serving thread is for a directory the guest is
        // about to ask for, whether or not it was served before.
        guard.skip.remove(&path);
        guard.push(QueuedDir {
            path,
            parent,
            name,
            depth: 0,
        });
        self.state.posted.fetch_add(1, Ordering::Release);
        self.state.work.notify_one();
    }

    /// Returns the wait for the listing of `path`, or `None` when no worker is
    /// preparing it.
    pub(super) fn listing_wait(&self, path: &Path) -> Option<ListingWait> {
        let guard = self.state.lock.lock().unwrap();
        guard.in_flight.contains(path).then(|| ListingWait {
            state: Arc::clone(&self.state),
            path: path.to_path_buf(),
        })
    }

    /// Counts a request that waited for a listing.
    pub(super) fn count_wait(&self) {
        self.waits.fetch_add(1, Ordering::Relaxed);
    }

    /// Removes and returns the prepared listing of `path`, or `None` when it is
    /// not ready.
    pub(super) fn take(&self, path: &Path) -> Option<PreparedDir> {
        let mut guard = self.state.lock.lock().unwrap();
        if let Some(prepared) = guard.take_prepared(path) {
            return Some(prepared);
        }
        // Not prepared: the serving thread reads it, so a worker drops a queued
        // request for it and a result that arrives late.
        guard.mark_served(path);
        None
    }

    /// Counts a listing the serving thread started, as a hit when it served the
    /// prepared stats and as a miss when it stat'd the entries itself, a
    /// listing whose prepared stats were stale included.
    pub(super) fn count(&self, hit: bool) {
        let counter = if hit { &self.hits } else { &self.misses };
        counter.fetch_add(1, Ordering::Relaxed);
    }

    /// Drops every prepared listing and queued directory, and each listing in
    /// flight once it is read.
    pub(super) fn invalidate(&self) {
        let mut guard = self.state.lock.lock().unwrap();
        guard.generation += 1;
        guard.queue.clear();
        guard.skip.clear();
        guard.cache.clear();
        guard.order.clear();
    }

    /// Returns `(hits, waits, misses)` since the readahead was made.
    ///
    /// They count the listings served prepared, the waits for one in flight
    /// ([`ListingWait`]), and the listings read from the host. See
    /// [`Self::count`].
    pub fn stats(&self) -> (u64, u64, u64) {
        (
            self.hits.load(Ordering::Relaxed),
            self.waits.load(Ordering::Relaxed),
            self.misses.load(Ordering::Relaxed),
        )
    }

    /// Prepares `path` on the calling thread, for tests that need the listing
    /// in place before the next request.
    #[cfg(test)]
    pub(super) fn prepare_now(&self, path: &Path) {
        // The test names a directory it created itself, so there is no
        // guest-supplied name here to resolve through a descriptor.
        #[allow(clippy::disallowed_methods)]
        let Ok(dir) = File::open(path) else {
            return;
        };
        if let Some(prepared) = prepare_dir(dir.as_fd(), &AtomicBool::new(false)) {
            let mut guard = self.state.lock.lock().unwrap();
            guard.order.push_back(path.to_owned());
            guard.cache.insert(path.to_owned(), prepared);
        }
    }
}

impl Drop for Readahead {
    fn drop(&mut self) {
        self.state.stop();
    }
}

/// Returns the listing of the directory `dir_fd`, with each entry stat'd, or
/// `None` when it cannot be read or `stopping` is set.
///
/// Every host call here is against `dir_fd` or a descriptor opened from it.
fn prepare_dir(dir_fd: BorrowedFd<'_>, stopping: &AtomicBool) -> Option<PreparedDir> {
    let dir_meta = Stat::of_fd(dir_fd).ok()?;
    // `read_dir_at` takes its descriptor over, so it gets a dup and the
    // caller's stays open for the stats below and for the descent.
    let listing = host::read_dir_at(host::dup_cloexec(dir_fd).ok()?).ok()?;
    let mut entries = Vec::with_capacity(listing.len());
    for info in listing {
        // Checked per entry, so a worker in a large directory when the guest
        // powers off exits within the I/O threads' stop deadline.
        if stopping.load(Ordering::Acquire) {
            return None;
        }
        let Ok(name) = CString::new(info.name.as_bytes()) else {
            continue;
        };
        let Ok(meta) = Stat::at(dir_fd, &name) else {
            continue;
        };
        let guest = host::open_entry_nofollow(dir_fd, &name)
            .ok()
            .and_then(|fd| attr::stored_guest_attr(fd.as_fd()));
        entries.push(PreparedEntry { info, meta, guest });
    }
    // Listing order, which is the order a walk descends in.
    entries.sort_by(|left, right| left.info.name.as_bytes().cmp(right.info.name.as_bytes()));
    Some(PreparedDir {
        ctime: (dir_meta.ctime(), dir_meta.ctime_nsec()),
        read_at: host::continuous_time(),
        entries,
    })
}

#[cfg(test)]
#[allow(clippy::disallowed_methods)]
mod tests {
    use std::fs::{self, File};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use std::time::Instant;

    use super::super::dispatch::{Outcome, Reply};
    use super::super::fuse::*;
    use super::super::testing::*;
    use super::super::wire::{get_u32, get_u64};
    use super::super::Server;
    use super::*;
    use crate::config::CachePolicy;
    use crate::memory::GuestRam;

    /// Returns the names in the first READDIRPLUS page of `node` through fh 0.
    fn readdirplus_names(dev: &mut Server, node: u64) -> Vec<Vec<u8>> {
        let mut input = vec![0u8; 40];
        input[16..20].copy_from_slice(&4096u32.to_le_bytes());
        let out = dev.handle_fuse(&request(READDIRPLUS, node, &input), 4096 + 16);
        let mut names = Vec::new();
        let mut pos = OUT_HEADER_LEN;
        while pos + 152 <= out.len() {
            let namelen = get_u32(&out, pos + 128 + 16).unwrap() as usize;
            names.push(out[pos + 152..pos + 152 + namelen].to_vec());
            pos += (128 + 24 + namelen).next_multiple_of(8);
        }
        names
    }

    #[test]
    fn prepared_listing_serves_readdirplus_until_the_directory_changes() {
        let (dir, mut dev) = fixture_with_access(true);
        // The device keys its listings by canonical path.
        let sub = fs::canonicalize(&dir).unwrap().join("sub");
        fs::create_dir(&sub).unwrap();
        fs::write(sub.join("a"), b"a").unwrap();
        fs::write(sub.join("b"), b"b").unwrap();
        let sub_node = lookup_node(&mut dev, FUSE_ROOT_ID, b"sub");

        // Served from the prepared listing: the change-time check, the parent
        // stat, `..` and the walk that puts this directory's descriptor in the
        // cache are the only host operations. `.` is an fstat on the descriptor
        // the listing is read through, which costs no resolution, and neither
        // `a` nor `b` is stat'd at all.
        dev.readahead.prepare_now(&sub);
        let spent = || host::HOST_META_OPS.with(std::cell::Cell::get);
        let before = spent();
        let names = readdirplus_names(&mut dev, sub_node);
        assert_eq!(
            names,
            [b".".to_vec(), b"..".to_vec(), b"a".to_vec(), b"b".to_vec()]
        );
        assert_eq!(
            spent() - before,
            4,
            "a prepared listing must not stat its entries again"
        );
        assert_eq!(
            dev.readahead.stats(),
            (1, 0, 0),
            "the page came from the prepared listing"
        );

        // A host-side create after the preparation changes the directory, so
        // the prepared listing is dropped and the new entry is listed.
        dev.readahead.prepare_now(&sub);
        std::thread::sleep(std::time::Duration::from_millis(20));
        fs::write(sub.join("c"), b"c").unwrap();
        let names = readdirplus_names(&mut dev, sub_node);
        assert_eq!(names.len(), 5);
        assert_eq!(names[4], b"c".to_vec());

        // A request that may change the share drops what was prepared.
        dev.readahead.prepare_now(&sub);
        let mut unlink = b"c".to_vec();
        unlink.push(0);
        dev.handle_fuse(&request(UNLINK, sub_node, &unlink), 4096);
        assert!(dev.readahead.take(&sub).is_none());

        let _ = fs::remove_dir_all(dir);
    }

    /// Returns the size READDIRPLUS reports for `name` in the page of `node`
    /// that starts at `offset`, read with fh 0.
    fn readdirplus_size(dev: &mut Server, node: u64, offset: u64, name: &[u8]) -> Option<u64> {
        let mut input = vec![0u8; 40];
        input[8..16].copy_from_slice(&offset.to_le_bytes());
        input[16..20].copy_from_slice(&4096u32.to_le_bytes());
        let out = dev.handle_fuse(&request(READDIRPLUS, node, &input), 4096 + 16);
        let mut pos = OUT_HEADER_LEN;
        while pos + 152 <= out.len() {
            let namelen = get_u32(&out, pos + 128 + 16).unwrap() as usize;
            if &out[pos + 152..pos + 152 + namelen] == name {
                // fuse_entry_out: 40 bytes, then fuse_attr's ino and size.
                return get_u64(&out, pos + 48);
            }
            pos += (128 + 24 + namelen).next_multiple_of(8);
        }
        None
    }

    // A child's contents change without moving the directory's ctime, so the
    // age of a prepared stat is what keeps it from outliving the timeout the
    // guest would have trusted a fresh one for. It is checked when a walk
    // starts the listing and again on every page after that.
    #[test]
    fn prepared_listing_older_than_the_attribute_timeout_is_not_served() {
        let (dir, mut dev) = fixture_with_access(true);
        let sub = fs::canonicalize(&dir).unwrap().join("sub");
        fs::create_dir(&sub).unwrap();
        fs::write(sub.join("a"), b"a").unwrap();
        let sub_node = lookup_node(&mut dev, FUSE_ROOT_ID, b"sub");
        let aged = host::continuous_time().saturating_sub(std::time::Duration::from_secs(
            attr::WRITABLE_CACHE_SECS + 1,
        ));

        dev.readahead.prepare_now(&sub);
        fs::write(sub.join("a"), b"grown").unwrap();
        dev.readahead
            .state
            .lock
            .lock()
            .unwrap()
            .cache
            .get_mut(&sub)
            .unwrap()
            .read_at = aged;
        assert_eq!(readdirplus_size(&mut dev, sub_node, 0, b"a"), Some(5));
        assert_eq!(dev.readahead.stats(), (0, 0, 1), "refused, so a miss");

        dev.readahead.prepare_now(&sub);
        assert_eq!(readdirplus_size(&mut dev, sub_node, 0, b"a"), Some(5));
        assert_eq!(dev.readahead.stats(), (1, 0, 1));
        fs::write(sub.join("a"), b"grown again").unwrap();
        dev.fh0_listings.get_mut(&sub_node).unwrap().prepared_at = Some(aged);
        assert_eq!(readdirplus_size(&mut dev, sub_node, 2, b"a"), Some(11));
        let _ = fs::remove_dir_all(dir);
    }

    // A WRITE on the direct path never reaches `dispatch_buffered`, so it has
    // to drop what was prepared itself, or the next listing reports the size
    // the file had before the write.
    #[test]
    fn direct_write_drops_the_prepared_listing() {
        let (dir, mut dev) = fixture_with_access(true);
        let sub = fs::canonicalize(&dir).unwrap().join("sub");
        fs::create_dir(&sub).unwrap();
        fs::write(sub.join("g"), b"").unwrap();
        let sub_node = lookup_node(&mut dev, FUSE_ROOT_ID, b"sub");
        let g = lookup_node(&mut dev, sub_node, b"g");
        let fh = open_rw(&mut dev, g);
        dev.readahead.prepare_now(&sub);

        let base = 0x4000_0000u64;
        let mem = GuestRam::from_ranges(&[(base, 0x10000)]);
        let (in_buf, out_buf) = (base, base + 0x8000);
        let data = [7u8; 512];
        let mut req = fuse_in_header((IN_HEADER_LEN + 40 + data.len()) as u32, WRITE, 1, g);
        let mut write = [0u8; 40];
        write[0..8].copy_from_slice(&fh.to_le_bytes());
        write[16..20].copy_from_slice(&(data.len() as u32).to_le_bytes());
        req.extend_from_slice(&write);
        req.extend_from_slice(&data);
        mem.write(in_buf, &req).unwrap();
        let reply = dev.dispatch(
            &mem,
            &[(in_buf, req.len() as u32)],
            &[(out_buf, 24)],
            24,
            WRITE,
            None,
        );
        assert!(matches!(reply, Reply::Buffered(_)));
        assert_eq!(
            dev.zero_copy_writes.load(Ordering::Relaxed),
            1,
            "direct path"
        );

        assert_eq!(readdirplus_size(&mut dev, sub_node, 0, b"g"), Some(512));
        let _ = fs::remove_dir_all(dir);
    }

    // A recursive search opens every file it reaches, so an OPEN that asks for
    // no write has to leave the prepared listings in place. One that may write
    // still drops them.
    #[test]
    fn only_an_open_for_writing_drops_the_prepared_listings() {
        let (dir, mut dev) = fixture_with_access(true);
        let sub = fs::canonicalize(&dir).unwrap().join("sub");
        fs::create_dir(&sub).unwrap();
        fs::write(sub.join("f"), b"f").unwrap();
        let sub_node = lookup_node(&mut dev, FUSE_ROOT_ID, b"sub");
        let f = lookup_node(&mut dev, sub_node, b"f");

        dev.readahead.prepare_now(&sub);
        let out = dev.handle_fuse(&request(OPEN, f, &[0u8; 8]), 4096);
        assert_eq!(get_u32(&out, 4), Some(0));
        assert!(dev.readahead.take(&sub).is_some(), "O_RDONLY kept it");

        dev.readahead.prepare_now(&sub);
        open_rw(&mut dev, f);
        assert!(dev.readahead.take(&sub).is_none(), "O_RDWR dropped it");
        let _ = fs::remove_dir_all(dir);
    }

    // A directory of 2,000 packages queues 2,000 subdirectories. The queue
    // keeps the ones a walk reaches first, and they share one descriptor.
    #[test]
    fn readahead_queue_is_capped_and_keeps_the_latest_requests() {
        let (dir, dev) = fixture_with_access(true);
        let root = Arc::new(host::dup_cloexec(dev.dirs.root_fd()).unwrap());
        for i in 0..READAHEAD_MAX_QUEUED * 4 {
            let name = format!("d{i:04}");
            dev.readahead.request(
                dir.join(&name),
                Arc::clone(&root),
                CString::new(name).unwrap(),
            );
        }
        let guard = dev.readahead.state.lock.lock().unwrap();
        assert_eq!(guard.queue.len(), READAHEAD_MAX_QUEUED);
        let last = format!("d{:04}", READAHEAD_MAX_QUEUED * 4 - 1);
        assert_eq!(guard.queue.back().unwrap().path, dir.join(last));
        drop(guard);
        assert_eq!(Arc::strong_count(&root), READAHEAD_MAX_QUEUED + 1);
        let _ = fs::remove_dir_all(dir);
    }

    // A wide directory a worker prepares shares the queue with the siblings the
    // guest lists after it. Its subdirectories take half the queue at most, so
    // the siblings queued before it stay.
    #[test]
    fn wide_directory_leaves_its_siblings_queued() {
        let (dir, dev) = fixture_with_access(true);
        let root = fs::canonicalize(&dir).unwrap();
        let wide = root.join("s00");
        for i in 0..200 {
            fs::create_dir_all(wide.join(format!("k{i:03}"))).unwrap();
        }
        let parent = Arc::new(host::dup_cloexec(dev.dirs.root_fd()).unwrap());
        // The fixture's own directory, so no guest-supplied name is resolved.
        #[allow(clippy::disallowed_methods)]
        let fd = Arc::new(OwnedFd::from(File::open(&wide).unwrap()));
        let prepared = prepare_dir(fd.as_fd(), &AtomicBool::new(false)).unwrap();

        let siblings: Vec<String> = (1..10).map(|i| format!("s{i:02}")).collect();
        let mut guard = dev.readahead.state.lock.lock().unwrap();
        for name in siblings.iter().rev() {
            guard.push(QueuedDir {
                path: root.join(name),
                parent: Arc::clone(&parent),
                name: CString::new(name.as_str()).unwrap(),
                depth: 0,
            });
        }
        guard.queue_subdirs(&wide, &prepared.entries, &fd, 1);
        for name in &siblings {
            assert!(
                guard
                    .queue
                    .iter()
                    .any(|entry| entry.path == root.join(name)),
                "{name} was pushed off the queue"
            );
        }
        drop(guard);
        let _ = fs::remove_dir_all(dir);
    }

    // A wide directory a worker prepares queues only its first subdirectories,
    // so it cannot push the guest's next pages off the queue.
    #[test]
    fn worker_queues_the_first_subdirectories_of_a_wide_directory() {
        let (dir, dev) = fixture_with_access(true);
        let wide = fs::canonicalize(&dir).unwrap().join("wide");
        for i in 0..40 {
            fs::create_dir_all(wide.join(format!("d{i:02}"))).unwrap();
        }
        // The fixture's own directory, so no guest-supplied name is resolved.
        #[allow(clippy::disallowed_methods)]
        let fd = Arc::new(OwnedFd::from(File::open(&wide).unwrap()));
        let prepared = prepare_dir(fd.as_fd(), &AtomicBool::new(false)).unwrap();

        let mut guard = dev.readahead.state.lock.lock().unwrap();
        guard.queue_subdirs(&wide, &prepared.entries, &fd, 1);
        assert_eq!(guard.queue.len(), READAHEAD_SUBDIRS_PER_DIR);
        assert_eq!(guard.queue.back().unwrap().path, wide.join("d00"));
        let last = format!("d{:02}", READAHEAD_SUBDIRS_PER_DIR - 1);
        assert_eq!(guard.queue.front().unwrap().path, wide.join(last));
        drop(guard);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn readahead_queues_a_directory_once() {
        let (dir, dev) = fixture_with_access(true);
        let root = Arc::new(host::dup_cloexec(dev.dirs.root_fd()).unwrap());
        let queued = |name: &str, depth: u8| QueuedDir {
            path: dir.join(name),
            parent: Arc::clone(&root),
            name: CString::new(name).unwrap(),
            depth,
        };
        let mut guard = dev.readahead.state.lock.lock().unwrap();
        guard.push(queued("sub", 0));
        guard.push(queued("other", 1));
        guard.push(queued("sub", 2));
        assert_eq!(guard.queue.len(), 2);
        let top = guard.queue.back().unwrap();
        assert_eq!((top.path.clone(), top.depth), (dir.join("sub"), 0));
        drop(guard);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn worker_opens_and_prepares_a_queued_directory() {
        let (dir, dev) = fixture_with_access(true);
        let root = fs::canonicalize(&dir).unwrap();
        fs::create_dir_all(root.join("sub/inner")).unwrap();
        let (workers, stop) = dev.readahead_workers();
        let workers: Vec<_> = workers.into_iter().map(std::thread::spawn).collect();
        dev.readahead.request(
            root.join("sub"),
            Arc::new(host::dup_cloexec(dev.dirs.root_fd()).unwrap()),
            CString::new("sub").unwrap(),
        );
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        let prepared = |path: &Path| {
            dev.readahead
                .state
                .lock
                .lock()
                .unwrap()
                .cache
                .contains_key(path)
        };
        while !(prepared(&root.join("sub")) && prepared(&root.join("sub/inner"))) {
            assert!(std::time::Instant::now() < deadline, "nothing was prepared");
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        stop.stop();
        for worker in workers {
            worker.join().unwrap();
        }
        let _ = fs::remove_dir_all(dir);
    }

    // A taken listing left in `order` would grow it by one path per directory
    // walked, and an eviction by that stale entry would drop a newer listing of
    // the same directory out of turn.
    #[test]
    fn taking_a_prepared_listing_leaves_nothing_behind() {
        let (dir, dev) = fixture_with_access(true);
        let sub = fs::canonicalize(&dir).unwrap().join("sub");
        fs::create_dir(&sub).unwrap();
        dev.readahead.prepare_now(&sub);
        assert!(dev.readahead.take(&sub).is_some());
        assert!(dev.readahead.take(&sub).is_none());
        let guard = dev.readahead.state.lock.lock().unwrap();
        assert!(guard.order.is_empty());
        assert!(guard.skip.is_empty(), "nothing queued or in flight to skip");
        drop(guard);
        let _ = fs::remove_dir_all(dir);
    }

    // The serving thread reads the directory itself once it stops waiting, so
    // the worker's late result must not stay cached.
    #[test]
    fn wait_that_times_out_marks_the_late_result_for_dropping() {
        let (dir, dev) = fixture_with_access(true);
        let sub = fs::canonicalize(&dir).unwrap().join("sub");
        dev.readahead
            .state
            .lock
            .lock()
            .unwrap()
            .in_flight
            .insert(sub.clone());
        dev.readahead
            .listing_wait(&sub)
            .expect("the listing should be in flight")
            .wait();
        assert!(dev.readahead.take(&sub).is_none());
        assert!(dev.readahead.state.lock.lock().unwrap().skip.contains(&sub));
        let _ = fs::remove_dir_all(dir);
    }

    // The I/O threads' stop joins these threads after the guest stops, so the
    // stop handle alone has to end them, with the device still alive.
    #[test]
    fn readahead_workers_exit_through_the_stop_handle() {
        let (dir, dev) = fixture_with_cache(true, CachePolicy::None);
        assert!(dev.readahead_workers().0.is_empty());
        let _ = fs::remove_dir_all(dir);

        let (dir, dev) = fixture_with_access(true);
        let (workers, stop) = dev.readahead_workers();
        let workers: Vec<_> = workers.into_iter().map(std::thread::spawn).collect();
        assert_eq!(workers.len(), READAHEAD_WORKERS);
        stop.stop();
        for worker in workers {
            worker.join().unwrap();
        }
        drop(dev);
        let _ = fs::remove_dir_all(dir);
    }

    // The I/O threads' stop gives the workers a deadline after the guest powers
    // off, so one in the middle of a large directory has to leave it at the
    // next entry.
    #[test]
    fn prepare_dir_leaves_a_directory_when_told_to_stop() {
        let (dir, _dev) = fixture_with_access(true);
        // The fixture's own directory, so no guest-supplied name is resolved.
        #[allow(clippy::disallowed_methods)]
        let etc = File::open(dir.join("etc")).unwrap();
        assert!(prepare_dir(etc.as_fd(), &AtomicBool::new(false)).is_some());
        assert!(prepare_dir(etc.as_fd(), &AtomicBool::new(true)).is_none());
        let _ = fs::remove_dir_all(dir);
    }

    // The readahead workers can stat a file while a copy grows it, with the
    // server unlocked. What they prepared meanwhile carries a size from the
    // middle of the copy.
    #[test]
    fn listing_prepared_during_a_copy_is_dropped_when_the_copy_ends() {
        let (dir, mut dev) = fixture_with_access(true);
        let sub = fs::canonicalize(&dir).unwrap().join("sub");
        fs::create_dir(&sub).unwrap();
        fs::write(sub.join("source"), vec![7u8; 4096]).unwrap();
        fs::write(sub.join("target"), b"").unwrap();
        let sub_node = lookup_node(&mut dev, FUSE_ROOT_ID, b"sub");
        let source_node = lookup_node(&mut dev, sub_node, b"source");
        let target_node = lookup_node(&mut dev, sub_node, b"target");
        let source_fh = open_rw(&mut dev, source_node);
        let target_fh = open_rw(&mut dev, target_node);
        let base = 0x4000_0000u64;
        let mem = GuestRam::from_ranges(&[(base, 0x4000)]);

        let mut payload = vec![0u8; 56];
        payload[0..8].copy_from_slice(&source_fh.to_le_bytes());
        payload[16..24].copy_from_slice(&target_node.to_le_bytes());
        payload[24..32].copy_from_slice(&target_fh.to_le_bytes());
        payload[40..48].copy_from_slice(&4096u64.to_le_bytes());
        let copy = request(COPY_FILE_RANGE, source_node, &payload);
        let Outcome::Slow(slow) = dev.serve(&mem, 0, 16, 0, request_at(&mem, base, &copy), true)
        else {
            panic!("a COPY_FILE_RANGE should leave its copy to the caller");
        };
        dev.readahead.prepare_now(&sub);
        finish(&mut dev, &mem, slow);
        assert_eq!(reply_errno(&mem, base), 0);
        assert!(
            dev.readahead.take(&sub).is_none(),
            "a listing from the middle of the copy survived it"
        );
        let _ = fs::remove_dir_all(dir);
    }

    // The caller waits for a listing that a readahead worker is preparing, with
    // the server unlocked. The request is then served with what the wait left,
    // here nothing, so it reads the directory itself.
    #[test]
    fn readdirplus_of_a_listing_in_flight_waits_outside_the_server() {
        let (dir, mut dev) = fixture_with_access(true);
        let sub = fs::canonicalize(&dir).unwrap().join("sub");
        fs::create_dir(&sub).unwrap();
        fs::write(sub.join("a"), b"a").unwrap();
        let node = lookup_node(&mut dev, FUSE_ROOT_ID, b"sub");
        dev.readahead
            .state
            .lock
            .lock()
            .unwrap()
            .in_flight
            .insert(sub.clone());
        let base = 0x4000_0000u64;
        let mem = GuestRam::from_ranges(&[(base, 0x4000)]);
        let mut payload = vec![0u8; 40];
        payload[16..20].copy_from_slice(&2048u32.to_le_bytes());

        // A page read through a handle takes no prepared listing, so it has
        // none to wait for.
        let mut through_handle = payload.clone();
        through_handle[0..8].copy_from_slice(&5u64.to_le_bytes());
        let paged = request_at(&mem, base, &request(READDIRPLUS, node, &through_handle));
        assert!(!dev.has_slow_work(&paged));

        let request = request_at(&mem, base, &request(READDIRPLUS, node, &payload));
        assert!(dev.has_slow_work(&request));
        let Outcome::Slow(slow) = dev.serve(&mem, 0, 16, 0, request, true) else {
            panic!("the wait for the listing should be left to the caller");
        };
        let started = Instant::now();
        assert_eq!(finish(&mut dev, &mem, slow), 1);
        assert!(started.elapsed() >= READAHEAD_WAIT);
        assert_eq!(reply_errno(&mem, base), 0);
        assert_eq!(dev.readahead_stats().1, 1, "the wait was not counted");
        let _ = fs::remove_dir_all(dir);
    }

    // A readahead worker marks a directory in flight under its own lock, so it
    // can do so right after a vCPU decided to serve the directory's listing.
    // The vCPU then reads the directory itself and does not wait.
    #[test]
    fn vcpu_serves_a_listing_that_a_readahead_worker_began_meanwhile() {
        let (dir, mut dev) = fixture_with_access(true);
        let sub = fs::canonicalize(&dir).unwrap().join("sub");
        fs::create_dir(&sub).unwrap();
        fs::write(sub.join("a"), b"a").unwrap();
        let node = lookup_node(&mut dev, FUSE_ROOT_ID, b"sub");
        let base = 0x4000_0000u64;
        let mem = GuestRam::from_ranges(&[(base, 0x4000)]);
        let mut payload = vec![0u8; 40];
        payload[16..20].copy_from_slice(&2048u32.to_le_bytes());

        let request = request_at(&mem, base, &request(READDIRPLUS, node, &payload));
        assert!(!dev.has_slow_work(&request));
        dev.readahead
            .state
            .lock
            .lock()
            .unwrap()
            .in_flight
            .insert(sub.clone());
        let started = Instant::now();
        assert!(matches!(
            dev.serve(&mem, 0, 16, 0, request, false),
            Outcome::Reply(_)
        ));
        assert!(started.elapsed() < READAHEAD_WAIT, "the vCPU waited");
        assert_eq!(reply_errno(&mem, base), 0);
        let _ = fs::remove_dir_all(dir);
    }
}
