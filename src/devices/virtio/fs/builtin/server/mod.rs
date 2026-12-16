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

//! The FUSE server of the macOS virtio-fs device.
//!
//! This is the directory-sharing equivalent of the macOS Virtualization
//! framework's `VZVirtioFileSystemDeviceConfiguration`: the guest speaks the
//! normal virtio-fs/FUSE wire protocol and the VMM serves it directly from an
//! unpacked host directory.  There is no host FUSE mount, no macFUSE
//! dependency, and no block-image conversion.
//!
//! Each device is independently read-only or read-write, allowing an immutable
//! OCI cache to remain protected while an instance-owned APFS clone or an
//! explicit volume is exported without a block image.
//!
//! This module holds the server and its sessions. Its types and methods are in
//! the modules beside it, by what they serve:
//!
//! - `dispatch` takes a request from its descriptor chain to its reply.
//! - `node`, `file`, `dir`, `attr` and `lock` serve the requests on the tree of
//!   nodes, open files, directories, attributes and locks.
//! - `slow_work` runs the requests with slow host work in steps.
//! - `descriptor` counts the guest's handles and the host descriptors behind
//!   them, and `readahead` prepares the listings of directories.
//! - `host` makes the calls on the host's file system, `dir_cache` keeps the
//!   directories of the export that are open, `fuse` holds the numbers of the
//!   FUSE protocol, and `wire` reads and writes its fields.

use std::collections::{HashMap, HashSet, VecDeque};
use std::ffi::{CStr, CString, OsStr, OsString};
use std::fmt;
use std::fs::{self, File, Permissions};
use std::io;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::{FileExt, PermissionsExt};
use std::os::unix::io::{AsFd, AsRawFd, BorrowedFd, FromRawFd, IntoRawFd, OwnedFd, RawFd};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use vm_memory::VolatileSlice;

use crate::config::CachePolicy;
use crate::devices::virtio::fs::builtin::budget::Bound;
#[cfg(test)]
use crate::devices::virtio::fs::builtin::budget::{vmm_reserve, VmOpenFiles};
use crate::devices::virtio::fs::builtin::device::NUM_QUEUES;
use crate::devices::virtio::DescriptorChain;
#[cfg(test)]
use crate::limits;
use crate::memory::{read_vectored_at_volatile, write_vectored_at_volatile, GuestRam, IOV_MAX};
use crate::LOG_PREFIX;

mod attr;
mod descriptor;
mod dir;
mod dir_cache;
mod dispatch;
mod file;
mod fuse;
mod host;
mod lock;
mod node;
mod readahead;
mod slow_work;
mod wire;

// The modules of the server import each other through this one.
use attr::GuestAttr;
pub use attr::GuestIds;
use descriptor::ExportDescriptors;
pub(crate) use descriptor::{DescriptorBudget, UNBUDGETED_DESCRIPTORS};
use dir::{DirHandle, Fh0Listing};
use dir_cache::DirCache;
pub(super) use dispatch::{Deferred, Outcome, Request};
use dispatch::{Reply, RequestContext};
use file::{FileHandle, HandleAttrs};
pub use fuse::opcode_name;
use fuse::*;
pub(crate) use host::{sync_volume, FSIOC_SYNC_VOLUME};
use host::{DirEntryInfo, LockCall, Stat};
pub(super) use lock::LockAnswer;
use lock::{LockWaiter, PendingLock};
use node::{Node, SocketNode};
pub use readahead::ReadaheadStop;
use readahead::{ListingWait, Readahead};
pub(super) use slow_work::SlowRequest;
use slow_work::{SlowKind, SlowWork, Truncation};
use wire::{
    align8, error_response, get_u32, get_u64, put_i32, put_i64, put_u16, put_u32, put_u64,
    success_response, write_direct_out_header,
};

const MAX_REQUEST: usize = 2 << 20;
const MAX_WRITE: u32 = 1 << 20;

/// Now, as a `(seconds, nanoseconds)` pair since the epoch.
///
/// A clock that is somehow before the epoch reports zero rather than
/// panicking: a socket with a strange timestamp is not worth failing a
/// `bind` over.
fn now_parts() -> (u64, u32) {
    match std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
        Ok(d) => (d.as_secs(), d.subsec_nanos()),
        Err(_) => (0, 0),
    }
}

/// The FUSE server of a virtio-fs device, which exports exactly one canonical
/// host directory.
///
/// # Truncation during slow work
///
/// While the guest's driver waits for the reply to a slow request that writes a
/// file, it holds the lock of the file's inode, so its own writes and
/// truncations through that inode wait. An OPEN that truncates is sent without
/// that lock unless the writeback cache is on, and so is a CREATE that
/// truncates a file through a name the guest holds a negative entry for. Such
/// an open does not let the host truncate as it opens. An open for reading
/// alone is deferred to the worker unopened. Any other open gets its descriptor
/// first, by name without `O_TRUNC` or from a handle of an unlinked file, and
/// truncates through it. When the descriptor is of the file the slow request
/// writes, the open is deferred to the worker instead.
pub struct Server {
    /// The canonical host directory the export serves.
    root: PathBuf,
    /// Whether the guest may change the export.
    writable: bool,
    /// How long the guest may keep metadata and page-cache contents.
    cache_policy: CachePolicy,
    /// The guest identity the host user's files carry in this export.
    ids: GuestIds,
    /// The activation of the device the session belongs to, or `None` between
    /// two sessions.
    session: Option<u64>,
    /// The size of the smaller of that activation's ready queues, or 0 between
    /// two sessions.
    ring_size: u16,
    /// The nodes the guest looked up, by node id.
    nodes: HashMap<u64, Node>,
    /// The node id of each host inode, by its `(dev, ino)`.
    inode_ids: HashMap<(u64, u64), u64>,
    /// The node id the next new node gets.
    next_node: u64,
    /// Unix sockets the guest has bound inside a share, by path.
    ///
    /// They live here rather than on the host because a socket needs the
    /// filesystem for exactly two things -- an inode reporting `S_IFSOCK`,
    /// and an identity stable enough that a later lookup finds the same one.
    /// The rendezvous and every byte of data belong to the guest kernel's own
    /// unix socket table, and no FUSE request ever carries socket traffic, so
    /// there is nothing the host has to store.
    ///
    /// Keeping them out of the share is the point rather than a limitation.
    /// The host cannot make one anyway -- `mknod(S_IFSOCK)` is EPERM on macOS
    /// without root, and `bind(2)` cannot reach these paths at all, since a
    /// share's host path is routinely longer than `sun_path`'s 104 bytes --
    /// and serving them from here keeps a guest-controlled inode type off the
    /// host filesystem, which is what the device refused them for to begin
    /// with.
    sockets: HashMap<PathBuf, SocketNode>,
    /// The inode number the next bound socket gets.
    next_socket_ino: u64,
    /// The open file handles, by fh.
    handles: HashMap<u64, FileHandle>,
    /// The open directory handles, by fh.
    dir_handles: HashMap<u64, DirHandle>,
    /// Listings guests page through with fh 0, by node. A guest that stopped
    /// opening directories pages through a listing over several requests, and a
    /// walk reads a subdirectory before it finishes its parent, so several are
    /// open at once. Each is read once and kept across the guest's own changes,
    /// as a handle's snapshot is, so the offsets the guest holds stay valid.
    /// There are at most [`dir::FH0_LISTINGS_MAX`]; see
    /// [`Self::make_room_for_fh0_listing`] for which one goes.
    fh0_listings: HashMap<u64, Fh0Listing>,
    /// The nodes in `fh0_listings`, least recently read first.
    fh0_order: VecDeque<u64>,
    /// The nodes in `fh0_listings` whose listing a page has read to the end.
    fh0_finished: HashSet<u64>,
    /// The directory listings prepared ahead of the guest.
    readahead: Readahead,
    /// The fh the next open gets.
    next_handle: u64,
    /// What this export holds, as the VM's other exports see it, with its
    /// parked descriptors.
    own: Arc<ExportDescriptors>,
    /// The budget this export draws on with the VM's other exports.
    ///
    /// Each OPEN, CREATE and TMPFILE holds a host `File` in `handles`, released
    /// only when the guest sends RELEASE, and each OPENDIR one in
    /// `dir_handles`, released by RELEASEDIR. Without a limit the guest alone
    /// would decide how many of the process's descriptors it takes. See
    /// [`VmOpenFiles::budget`](super::budget::VmOpenFiles::budget) for why the
    /// number is derived and not written down, and [`DescriptorBudget`] for why
    /// it is shared.
    budget: Arc<DescriptorBudget>,
    /// Whether the request holds a descriptor that no handle or cache counts.
    ///
    /// The descriptor is one the request made room for, or a parked one it took
    /// out to check. The flag stays set until the request ends, also after the
    /// descriptor has become a handle; a parked one that fails its check clears
    /// it. A directory the same request resolves is not cached into that room.
    claimed: bool,
    /// The most handles this export has held at once, for the report when the
    /// VM stops. The issue asks for this before any limit is tightened: a
    /// number chosen without knowing what a real build needs is a number that
    /// breaks one.
    peak_handles: usize,
    /// Opens served from `parked`.
    parked_hits: u64,
    /// Opens that had to reach the host.
    parked_misses: u64,
    /// The id in the name of the next unlinked tmpfile.
    next_tmpfile: u64,
    /// How many READs and WRITEs took the zero-copy `preadv`/`pwritev` path.
    ///
    /// Both direct paths fall back to the buffered one by returning `None`,
    /// which is correct but indistinguishable from the fast path by result
    /// alone -- so without a counter a regression that disables zero-copy
    /// entirely still passes every behavioural test.
    ///
    /// These are diagnostics rather than a synchronization signal, and nothing
    /// reads them to decide anything, so relaxed ordering is enough.
    zero_copy_reads: AtomicU64,
    /// How many WRITEs took the zero-copy `pwritev` path, counted as
    /// `zero_copy_reads` is.
    zero_copy_writes: AtomicU64,
    /// FUSE requests received, by opcode. Diagnostic only.
    op_counts: [AtomicU64; 64],
    /// Time spent serving FUSE requests, in nanoseconds, by opcode. Diagnostic
    /// only.
    op_nanos: [AtomicU64; 64],
    /// Directory descriptors for resolving without paths (#30). Read
    /// operations resolve through this; the rest of the device still joins
    /// path strings and moves over a stage at a time.
    dirs: DirCache,
    /// Whether this export has accepted a mutation since the last SYNCFS.
    ///
    /// SYNCFS ends in a full sync of the export's volume, whose cost lands on
    /// everything else on that volume. Charging that to a guest that has
    /// written nothing buys nothing, and `while :; do sync; done` in a guest
    /// would otherwise keep the volume flushing for as long as it runs.
    /// Set where the device admits a mutation rather than where one
    /// succeeds: a mutation that then fails costs one extra `sync`, and
    /// missing one would cost durability.
    dirty: bool,
    /// How many volume syncs SYNCFS has attempted.
    ///
    /// The guards above are invisible in the reply -- a SYNCFS that syncs the
    /// host and one that skips it both answer success -- so without a counter
    /// a test cannot tell a working guard from one that never fires.
    host_syncs: AtomicU64,
    /// SETLKW requests waiting for a lock another holder has, oldest first.
    /// See [`LockWaiter`].
    lock_waiters: Vec<LockWaiter>,
    /// The `(dev, ino)` of the file that the slow request in progress writes
    /// with the server unlocked, or `None` when no slow request writes a file.
    ///
    /// See [`truncation`](Self::truncation).
    slow_target: Option<(u64, u64)>,
    /// Whether the handler of the request being served deferred it to the
    /// worker.
    deferring: bool,
    /// The requests deferred to the worker, oldest first, at most as many as a
    /// queue has entries; see [`Server::can_defer`].
    deferred: VecDeque<Deferred>,
    /// The SETLKW `lock` has just declined to answer. `serve_ready` takes it
    /// before it returns, with the chain it belongs to; nothing else runs in
    /// between, since both happen inside one request.
    lock_to_park: Option<PendingLock>,
}

impl Server {
    /// Creates an export with a descriptor budget of its own, sized from what
    /// the process can hold.
    #[cfg(test)]
    pub(crate) fn new(
        root: PathBuf,
        writable: bool,
        cache_policy: CachePolicy,
    ) -> io::Result<Self> {
        let open_files = VmOpenFiles {
            limit: limits::usable_open_files(),
            reserve: vmm_reserve(0, 1, false),
            bound: Bound::Process,
        };
        let budget = Arc::new(DescriptorBudget::with_bound(
            open_files.budget(),
            open_files.bound,
        ));
        Self::with_budget(root, writable, cache_policy, &budget, 1)
    }

    /// Creates one of `exports` exports that draw on `budget` together.
    ///
    /// Its caches are sized from that budget: [`descriptor::parked_limit`] of
    /// it for parked descriptors, and for cached directories
    /// [`descriptor::dir_cache_limit`] of its share among the VM's exports.
    ///
    /// Any export can close another's parked descriptors, but only an export
    /// itself can close its cached directories. If each export's directory
    /// cache were bounded by the whole budget, the caches of a few exports that
    /// had walked their trees could hold all of it, and an export with nothing
    /// cached would be refused every open.
    ///
    /// `root` must already be canonical so the same exact path and access mode
    /// can be granted by Seatbelt.
    pub(crate) fn with_budget(
        root: PathBuf,
        writable: bool,
        cache_policy: CachePolicy,
        budget: &Arc<DescriptorBudget>,
        exports: usize,
    ) -> io::Result<Self> {
        // The export root, asked once before a guest exists and the only
        // path this device resolves whole: there is nothing above it to ask
        // through.
        #[allow(clippy::disallowed_methods)]
        let root_is_dir = root.is_dir();
        if !root.is_absolute() || !root_is_dir {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "virtio-fs root must be an absolute directory",
            ));
        }
        // Every node path is built from this one, so resolve it here rather
        // than trusting the caller to have done it: `..` at the export root is
        // compared against it, and a mix of resolved and unresolved forms
        // would make that comparison depend on how the caller spelled the
        // path.
        // The export root, resolved once when the share is built. Everything
        // below it resolves relative to a descriptor instead; see clippy.toml.
        #[allow(clippy::disallowed_methods)]
        let root = fs::canonicalize(&root)?;
        // Opened once, and every walk starts from this descriptor. The root
        // node's key is taken from the same descriptor below, so a host-side
        // swap of the path cannot leave the key on one inode and the walks on
        // another.
        let dirs = DirCache::new(
            &root,
            descriptor::dir_cache_limit(budget.limit() / exports.max(1)),
            cache_policy != CachePolicy::None,
        )?;
        let mut nodes = HashMap::new();
        let root_meta = Stat::of_fd(dirs.root_fd()).map_err(io::Error::from_raw_os_error)?;
        nodes.insert(
            FUSE_ROOT_ID,
            Node {
                key: (root_meta.dev(), root_meta.ino()),
                paths: vec![root.clone()],
                lookups: u64::MAX,
                open_handles: 0,
                guest_attr: None,
            },
        );
        let mut inode_ids = HashMap::new();
        inode_ids.insert((root_meta.dev(), root_meta.ino()), FUSE_ROOT_ID);
        let own = Arc::new(ExportDescriptors::new(descriptor::parked_limit(
            budget.limit(),
        )));
        budget.register(Arc::clone(&own));
        Ok(Self {
            root,
            writable,
            cache_policy,
            ids: GuestIds::default(),
            session: None,
            ring_size: 0,
            nodes,
            inode_ids,
            next_node: FUSE_ROOT_ID + 1,
            sockets: HashMap::new(),
            next_socket_ino: 1,
            handles: HashMap::new(),
            dir_handles: HashMap::new(),
            fh0_listings: HashMap::new(),
            fh0_order: VecDeque::new(),
            fh0_finished: HashSet::new(),
            readahead: Readahead::new(),
            next_handle: 1,
            own,
            budget: Arc::clone(budget),
            claimed: false,
            parked_hits: 0,
            parked_misses: 0,
            peak_handles: 0,
            next_tmpfile: 1,
            zero_copy_reads: AtomicU64::new(0),
            zero_copy_writes: AtomicU64::new(0),
            op_counts: std::array::from_fn(|_| AtomicU64::new(0)),
            op_nanos: std::array::from_fn(|_| AtomicU64::new(0)),
            dirs,
            dirty: false,
            lock_waiters: Vec::new(),
            slow_target: None,
            deferring: false,
            deferred: VecDeque::new(),
            lock_to_park: None,
            host_syncs: AtomicU64::new(0),
        })
    }

    /// `(reads, writes)` served zero-copy since boot.
    #[cfg(test)]
    fn zero_copy_counts(&self) -> (u64, u64) {
        (
            self.zero_copy_reads.load(Ordering::Relaxed),
            self.zero_copy_writes.load(Ordering::Relaxed),
        )
    }

    /// Volume syncs attempted on behalf of the guest since boot, failed ones
    /// included.
    #[cfg(test)]
    fn host_sync_count(&self) -> u64 {
        self.host_syncs.load(Ordering::Relaxed)
    }

    /// Returns `(opcode, count, total_nanos)` for every opcode seen since boot.
    pub(crate) fn op_stats(&self) -> Vec<(u32, u64, u64)> {
        self.op_counts
            .iter()
            .zip(self.op_nanos.iter())
            .enumerate()
            .map(|(i, (c, n))| {
                (
                    i as u32,
                    c.load(Ordering::Relaxed),
                    n.load(Ordering::Relaxed),
                )
            })
            .filter(|(_, c, _)| *c > 0)
            .collect()
    }

    /// Records that a request with `opcode` arrived.
    fn count_op(&self, opcode: u32) {
        if let Some(slot) = self.op_counts.get(opcode as usize) {
            slot.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Records what a request with `opcode` spent, measured from `start`.
    ///
    /// Separate from `count_op` because a request is counted when it arrives
    /// and timed when it leaves, and the two points are not in the same
    /// function for every opcode.
    fn note_op_time(&self, opcode: u32, start: std::time::Instant) {
        if let Some(slot) = self.op_nanos.get(opcode as usize) {
            slot.fetch_add(start.elapsed().as_nanos() as u64, Ordering::Relaxed);
        }
    }

    /// Returns what each readahead worker thread runs and the handle that stops
    /// them.
    ///
    /// There are no workers under `cache=none`, which never serves a prepared
    /// listing. The workers read the shared tree, so the hypervisor backend
    /// starts them after it confines the process and joins them with its other
    /// helper threads. Until then a READDIRPLUS finds nothing prepared and
    /// reads the host.
    pub(crate) fn readahead_workers(&self) -> (Vec<impl FnOnce() + Send + 'static>, ReadaheadStop) {
        let workers = if self.readahead_enabled() {
            self.readahead.workers()
        } else {
            Vec::new()
        };
        (workers, self.readahead.stopper())
    }

    /// Returns `(hits, waits, misses)` of the READDIRPLUS readahead since boot.
    pub(crate) fn readahead_stats(&self) -> (u64, u64, u64) {
        self.readahead.stats()
    }

    fn note_zero_copy_read(&self) {
        self.zero_copy_reads.fetch_add(1, Ordering::Relaxed);
    }

    fn note_zero_copy_write(&self) {
        self.zero_copy_writes.fetch_add(1, Ordering::Relaxed);
    }

    #[cfg(test)]
    #[must_use]
    fn root(&self) -> &Path {
        &self.root
    }

    /// Returns the activation of the device the session belongs to, or `None`
    /// between two sessions.
    pub(super) fn session(&self) -> Option<u64> {
        self.session
    }

    /// Begins the session of activation `session`, whose smaller ready queue
    /// has `ring_size` entries, after ending the session before it.
    pub(super) fn begin_session(&mut self, session: u64, ring_size: u16) {
        if self.session.is_some() {
            self.end_session();
        }
        self.session = Some(session);
        self.ring_size = ring_size;
    }

    /// Sets the guest identity the host user's files carry in this export.
    /// Call it before the server serves a request.
    pub(crate) fn set_guest_ids(&mut self, ids: GuestIds) {
        self.ids = ids;
    }

    /// Ends the FUSE session.
    ///
    /// Open handles, the nodes the guest looked up and the sockets it bound
    /// exist only for the driver that created them, so they are dropped; the
    /// root node stays, since every session starts from `FUSE_ROOT_ID`. Closing
    /// the handles and removing unlinked tmpfiles touches the host filesystem,
    /// once per session and bounded by the handle limit.
    pub(super) fn end_session(&mut self) {
        self.session = None;
        self.ring_size = 0;
        // The deferred requests' chains belong to the queues of the old
        // session.
        self.deferred.clear();
        self.slow_target = None;
        // The handles are drained first, because removing a tmpfile borrows the
        // whole device to resolve its directory.
        let handles: Vec<FileHandle> = self.handles.drain().map(|(_, handle)| handle).collect();
        for handle in handles {
            let _ = self.remove_temporary(handle);
        }
        self.dir_handles.clear();
        // Keyed by node id, and node ids restart below.
        self.fh0_listings.clear();
        self.fh0_order.clear();
        self.fh0_finished.clear();
        // The queue and the prepared listings belong to the session that
        // walked into them.
        self.readahead.invalidate();
        self.sockets.clear();
        self.nodes.retain(|&node, _| node == FUSE_ROOT_ID);
        self.inode_ids.retain(|_, &mut node| node == FUSE_ROOT_ID);
        self.next_node = FUSE_ROOT_ID + 1;
        // Node ids restart here, so a descriptor left parked would sit under an
        // id the rebooted guest is handed for a different file.
        self.drain_parked();
        self.publish_exclusive();
        // Their chains went with the queues.
        self.lock_waiters.clear();
        self.lock_to_park = None;
        // `dirty` deliberately survives. The handles above are dropped
        // without a flush, so anything written through them is still only in
        // the host's page cache, and the next SYNCFS after the driver rebinds
        // is what reaches it. Clearing the bit here would cost one sync less
        // and lose those writes; leaving it set costs one sync more when the
        // guest resets a device it never wrote to.
    }
}

/// The fixtures and request builders that the tests of the server share.
#[cfg(test)]
#[allow(clippy::disallowed_methods)]
pub(super) mod testing {
    use super::*;
    use crate::devices::virtio::fs::builtin::device::VirtioFs;

    use crate::devices::virtio::mmio::testing::{self, Rings};
    use crate::devices::virtio::{
        Device as _, QUEUE_MAX_SIZE, VIRTQ_DESC_F_NEXT, VIRTQ_DESC_F_WRITE,
    };

    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::Arc;

    static NEXT_FIXTURE: AtomicU64 = AtomicU64::new(1);

    pub(super) fn request(opcode: u32, node: u64, payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        put_u32(&mut out, (IN_HEADER_LEN + payload.len()) as u32);
        put_u32(&mut out, opcode);
        put_u64(&mut out, 0x1234);
        put_u64(&mut out, node);
        out.resize(IN_HEADER_LEN, 0);
        out.extend_from_slice(payload);
        out
    }

    /// Returns a fresh export directory holding `etc/issue`.
    pub(super) fn fixture_dir() -> PathBuf {
        let id = NEXT_FIXTURE.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("hvi-virtiofs-test-{}-{id}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("etc")).unwrap();
        fs::write(dir.join("etc/issue"), b"hello\n").unwrap();
        dir
    }

    pub(super) fn fixture_with_cache(writable: bool, cache: CachePolicy) -> (PathBuf, Server) {
        let dir = fixture_dir();
        let fs = Server::new(fs::canonicalize(&dir).unwrap(), writable, cache).unwrap();
        (dir, fs)
    }

    pub(super) fn fixture_with_access(writable: bool) -> (PathBuf, Server) {
        fixture_with_cache(writable, CachePolicy::Auto)
    }

    pub(super) fn fixture() -> (PathBuf, Server) {
        fixture_with_access(false)
    }

    pub(super) fn lookup_node(dev: &mut Server, parent: u64, name: &[u8]) -> u64 {
        let mut payload = name.to_vec();
        payload.push(0);
        let out = dev.handle_fuse(&request(LOOKUP, parent, &payload), 4096);
        assert_eq!(get_u32(&out, 4), Some(0));
        get_u64(&out, OUT_HEADER_LEN).unwrap()
    }

    pub(super) fn open_rw(dev: &mut Server, node: u64) -> u64 {
        let mut input = vec![0u8; 8];
        input[0..4].copy_from_slice(&LINUX_O_RDWR.to_le_bytes());
        let out = dev.handle_fuse(&request(OPEN, node, &input), 4096);
        assert_eq!(get_u32(&out, 4), Some(0));
        get_u64(&out, OUT_HEADER_LEN).unwrap()
    }

    /// Opens `node` read-only and returns the handle.
    pub(super) fn open_ro(dev: &mut Server, node: u64) -> u64 {
        let out = dev.handle_fuse(&request(OPEN, node, &[0u8; 8]), 4096);
        assert_eq!(get_u32(&out, 4), Some(0));
        get_u64(&out, OUT_HEADER_LEN).unwrap()
    }

    /// What one round of the metadata workload spent, per phase.
    ///
    /// Keep the two numbers apart. They answer different questions, and
    /// their sum answers neither.
    ///
    /// `per_file` is the cost of one LOOKUP and one GETATTR. Only the code
    /// that serves those two requests changes it.
    ///
    /// `listing` also follows the shape of the directory. OPENDIR spends one
    /// listing of it, each READDIRPLUS page spends a stat for every entry on
    /// that page, and the number of pages is the number of entries divided by
    /// the number of dirents that fit in one reply. The entry count, the
    /// length of the names and the reply budget therefore all change this
    /// number.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub(super) struct RoundCost {
        /// Host operations spent on OPENDIR, the READDIRPLUS pages and
        /// RELEASEDIR.
        pub(super) listing: u64,
        /// Host operations spent per file on the LOOKUP/GETATTR pair.
        pub(super) per_file: u64,
    }

    /// Runs one round of the metadata workload: list the tree the way the
    /// guest does, then look up and stat every file. Returns what each phase
    /// spent, so a caller can pin the budget or take the time of the round
    /// without holding a copy of the loop.
    pub(super) fn metadata_round_cost(dev: &mut Server, tree_node: u64, files: usize) -> RoundCost {
        let spent = || host::HOST_META_OPS.with(std::cell::Cell::get);
        let start = spent();
        // A caching share sends no OPENDIR or RELEASEDIR in steady state:
        // the kernel reads with fh 0 after the first ENOSYS. Each page then
        // reads the directory itself, which is what `listing` counts.
        let fh = 0u64;
        let mut offset = 0u64;
        loop {
            let mut input = vec![0u8; 40];
            input[0..8].copy_from_slice(&fh.to_le_bytes());
            input[8..16].copy_from_slice(&offset.to_le_bytes());
            input[16..20].copy_from_slice(&4096u32.to_le_bytes());
            let out = dev.handle_fuse(&request(READDIRPLUS, tree_node, &input), 4096 + 16);
            if out.len() <= OUT_HEADER_LEN {
                break;
            }
            // Last dirent's offset field is the next starting point.
            let mut pos = OUT_HEADER_LEN;
            let mut last = offset;
            while pos + 152 <= out.len() {
                last = get_u64(&out, pos + 128 + 8).unwrap();
                let namelen = get_u32(&out, pos + 128 + 16).unwrap() as usize;
                pos += align8(128 + 24 + namelen);
            }
            if last == offset {
                break;
            }
            offset = last;
        }
        let listing = spent() - start;

        // Then stat every entry, which is what a build actually does.
        let lookups_start = spent();
        for i in 0..files {
            let mut name = format!("file-{i:04}").into_bytes();
            name.push(0);
            let out = dev.handle_fuse(&request(LOOKUP, tree_node, &name), 4096);
            let node = get_u64(&out, OUT_HEADER_LEN).unwrap();
            dev.handle_fuse(&request(GETATTR, node, &[0u8; 16]), 4096);
        }
        let lookups = spent() - lookups_start;
        if files == 0 {
            return RoundCost {
                listing,
                per_file: 0,
            };
        }
        // A phase whose cost is not uniform per file would make `per_file` a
        // lie, so say so rather than rounding it away.
        assert_eq!(
            lookups % files as u64,
            0,
            "the LOOKUP/GETATTR phase spent {lookups} operations over {files} files, \
             which is not a whole number each; per-file cost is no longer uniform"
        );
        RoundCost {
            listing,
            per_file: lookups / files as u64,
        }
    }

    pub(super) fn init_payload_offering_everything() -> Vec<u8> {
        let mut payload = Vec::new();
        put_u32(&mut payload, 7);
        put_u32(&mut payload, 39);
        put_u32(&mut payload, 0);
        put_u32(&mut payload, u32::MAX);
        payload
    }

    /// Looks `etc/issue` up, opens it read-write, and unlinks it: the orphan
    /// every test below asks a different question of.
    ///
    /// The share is writable because the unlink that makes the orphan is
    /// itself a mutation, which a read-only share answers with EROFS.
    pub(super) fn orphan_fixture() -> (PathBuf, Server, u64, u64) {
        orphan_fixture_with_cache(CachePolicy::Auto)
    }

    /// Builds the orphan fixture on a share with `policy`.
    pub(super) fn orphan_fixture_with_cache(policy: CachePolicy) -> (PathBuf, Server, u64, u64) {
        let (dir, mut dev) = fixture_with_cache(true, policy);
        let etc = lookup_node(&mut dev, FUSE_ROOT_ID, b"etc");
        let issue = lookup_node(&mut dev, etc, b"issue");
        let fh = open_rw(&mut dev, issue);
        let out = dev.handle_fuse(&request(UNLINK, etc, b"issue\0"), 4096);
        assert_eq!(get_u32(&out, 4), Some(0));
        assert!(
            dev.is_orphan(issue),
            "the unlink left the node without a path"
        );
        (dir, dev, issue, fh)
    }

    /// A path outside any export, for the escape tests below.
    pub(super) fn outside_path(what: &str) -> PathBuf {
        let id = NEXT_FIXTURE.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "hvi-virtiofs-outside-{what}-{}-{id}",
            std::process::id()
        ))
    }

    /// Lays out `req` as one chain at descriptor triple `slot`, the way Linux
    /// sends a request: the in header, its arguments, and a reply descriptor
    /// for a bare out header at `out`. Publishes it on the avail ring and
    /// returns the head.
    pub(super) fn queue_chain(
        mem: &GuestRam,
        desc: u64,
        avail: u64,
        slot: u16,
        in_buf: u64,
        out: u64,
        req: &[u8],
    ) -> u16 {
        let head = slot * 3;
        let (header, args) = req.split_at(IN_HEADER_LEN);
        mem.write(in_buf, header).unwrap();
        mem.write(in_buf + 0x40, args).unwrap();
        write_desc(
            mem,
            desc,
            head,
            in_buf,
            IN_HEADER_LEN as u32,
            VIRTQ_DESC_F_NEXT,
            head + 1,
        );
        write_desc(
            mem,
            desc,
            head + 1,
            in_buf + 0x40,
            args.len() as u32,
            VIRTQ_DESC_F_NEXT,
            head + 2,
        );
        write_desc(
            mem,
            desc,
            head + 2,
            out,
            OUT_HEADER_LEN as u32,
            VIRTQ_DESC_F_WRITE,
            0,
        );
        let idx = mem.read_u16(avail + 2).unwrap();
        mem.write_u16(avail + 4 + u64::from(idx) * 2, head).unwrap();
        mem.write_u16(avail + 2, idx.wrapping_add(1)).unwrap();
        head
    }

    /// A `fuse_lk_in` for a whole-file lock of `lock_type` through `fh`:
    /// flock when `flock` is set, an OFD lock otherwise.
    pub(super) fn whole_file_lock(fh: u64, lock_type: u32, flock: bool) -> Vec<u8> {
        let mut lock = vec![0u8; 48];
        lock[0..8].copy_from_slice(&fh.to_le_bytes());
        lock[24..32].copy_from_slice(&(i64::MAX as u64).to_le_bytes());
        lock[32..36].copy_from_slice(&lock_type.to_le_bytes());
        if flock {
            lock[40..44].copy_from_slice(&FUSE_LK_FLOCK.to_le_bytes());
        }
        lock
    }

    pub(super) fn whole_file_write_lock(fh: u64, flock: bool) -> Vec<u8> {
        whole_file_lock(fh, LINUX_F_WRLCK, flock)
    }

    /// Runs one unbounded drain on another thread and waits up to five
    /// seconds for it. The drain this guards used to block for as long as
    /// the lock was held, which with a guest holder was forever, so a drain
    /// that does not come back is the defect and not a slow machine.
    pub(super) fn drain_or_hang(dev: VirtioFs, mem: &Arc<GuestRam>) -> (VirtioFs, bool) {
        let mem = Arc::clone(mem);
        let (send, recv) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let remaining = dev.drain_notified(&mem);
            let _ = send.send((dev, remaining));
        });
        recv.recv_timeout(std::time::Duration::from_secs(5))
            .expect("the drain blocked on a held lock instead of parking the request")
    }

    /// A request ring with one SETLKW chain on it, waiting for the lock
    /// `holder` has on `node`. Returns the device after the first drain, the
    /// guest RAM, the ring addresses and the reply address.
    pub(super) fn park_a_setlkw(
        dev: Server,
        waiter: u64,
        node: u64,
        flock: bool,
    ) -> (VirtioFs, Arc<GuestRam>, (u64, u64, u64), u64) {
        let base = 0x4000_0000u64;
        let mem = Arc::new(GuestRam::from_ranges(&[(base, 0x20000)]));
        // A ring of 16: its waiters may hold four entries, one chain of
        // three.
        let (desc, avail, used) = (base, base + 0x100, base + 0x200);
        let mut dev = VirtioFs::new(dev, "rootfs").unwrap();
        set_ready_queue(&mut dev, &mem, 16, desc, avail, used);
        let out = base + 0x8000;
        let mut req = fuse_in_header(88, SETLKW, 0x77, node);
        req.extend_from_slice(&whole_file_write_lock(waiter, flock));
        queue_chain(&mem, desc, avail, 0, base + 0x1000, out, &req);

        let (dev, remaining) = drain_or_hang(dev, &mem);
        assert!(
            remaining,
            "a parked waiter is work the worker has to keep retrying"
        );
        assert_eq!(
            mem.read_u16(used + 2).unwrap(),
            0,
            "the waiter has no reply yet"
        );
        assert!(dev.lock().has_lock_waiters());
        assert!(!dev.is_raised(), "nothing completed, so nothing to raise");
        (dev, mem, (desc, avail, used), out)
    }

    pub(super) const REQ_QUEUE: u16 = 0;

    /// Puts the request queue into `dev`, ready at the given rings and `size`
    /// entries deep.
    ///
    /// Each call activates `dev` again, with an interrupt the tests read
    /// through `VirtioFs::is_raised`, and serves the queues once, so the server
    /// begins the session of that activation.
    pub(super) fn set_ready_queue(
        dev: &mut VirtioFs,
        mem: &GuestRam,
        size: u32,
        desc: u64,
        avail: u64,
        used: u64,
    ) {
        let rings = Rings {
            size,
            desc_table: desc,
            avail_ring: avail,
            used_ring: used,
        };
        let queue = testing::ready_queue(QUEUE_MAX_SIZE, rings, mem);
        dev.activate(
            mem,
            0,
            vec![Some(queue), None],
            testing::enabled_interrupt().0,
        )
        .unwrap();
        // The worker begins the session of the activation.
        dev.drain_notified(mem);
    }

    pub(super) fn write_desc(
        mem: &GuestRam,
        table: u64,
        idx: u16,
        addr: u64,
        len: u32,
        flags: u16,
        next: u16,
    ) {
        let da = table + u64::from(idx) * 16;
        mem.write_u64(da, addr).unwrap();
        mem.write_u32(da + 8, len).unwrap();
        mem.write_u16(da + 12, flags).unwrap();
        mem.write_u16(da + 14, next).unwrap();
    }

    /// Publishes `head` as the one available buffer and serves the queue as the
    /// worker does.
    pub(super) fn notify_head(dev: &mut VirtioFs, mem: &GuestRam, avail: u64, head: u16) {
        mem.write_u16(avail + 2, 1).unwrap(); // avail.idx
        mem.write_u16(avail + 4, head).unwrap(); // avail.ring[0]
        dev.drain_notified(mem);
    }

    /// The `len` the device reported for the one chain `notify_head` submits.
    pub(super) fn used_len(mem: &GuestRam, used: u64) -> u32 {
        mem.read_u32(used + 4 + 4).unwrap()
    }

    pub(super) fn fuse_in_header(len: u32, opcode: u32, unique: u64, nodeid: u64) -> Vec<u8> {
        let mut h = vec![0u8; IN_HEADER_LEN];
        h[0..4].copy_from_slice(&len.to_le_bytes());
        h[4..8].copy_from_slice(&opcode.to_le_bytes());
        h[8..16].copy_from_slice(&unique.to_le_bytes());
        h[16..24].copy_from_slice(&nodeid.to_le_bytes());
        h
    }

    pub(super) fn release_handle(dev: &mut Server, node: u64, fh: u64) {
        let mut input = vec![0u8; 24];
        input[0..8].copy_from_slice(&fh.to_le_bytes());
        let out = dev.handle_fuse(&request(RELEASE, node, &input), 4096);
        assert_eq!(get_u32(&out, 4), Some(0), "RELEASE failed");
    }

    /// Returns `req` as a request laid out in `mem` at `at`, with its reply at
    /// `at + 0x1000`.
    pub(super) fn request_at(mem: &GuestRam, at: u64, req: &[u8]) -> Request {
        mem.write(at, req).unwrap();
        Request {
            input: vec![(at, req.len() as u32)],
            output: vec![(at + 0x1000, 0x1000)],
            opcode: get_u32(req, 4).unwrap(),
            unique: get_u64(req, 8).unwrap(),
            nodeid: get_u64(req, 16).unwrap(),
            listing: (get_u32(req, 4) == Some(READDIRPLUS)).then(|| {
                (
                    get_u64(req, IN_HEADER_LEN).unwrap(),
                    get_u64(req, IN_HEADER_LEN + 8).unwrap(),
                )
            }),
            slow: SlowKind::of(get_u32(req, 4).unwrap(), get_u32(req, IN_HEADER_LEN + 24)),
        }
    }

    /// Returns the errno of the reply at `at + 0x1000`, 0 for none.
    pub(super) fn reply_errno(mem: &GuestRam, at: u64) -> i32 {
        let mut header = [0u8; OUT_HEADER_LEN];
        mem.read(at + 0x1000, &mut header).unwrap();
        -(get_u32(&header, 4).unwrap() as i32)
    }

    /// Runs the host work of `slow` to its reply, as the worker does.
    ///
    /// Returns the number of steps the work took.
    pub(super) fn finish(dev: &mut Server, mem: &GuestRam, mut slow: SlowRequest) -> usize {
        let mut steps = 0;
        loop {
            steps += 1;
            match dev.resume(mem, slow.run()) {
                Outcome::Slow(next) => slow = next,
                Outcome::Reply(_) => return steps,
                Outcome::Parked => panic!("slow work should not park its request"),
                Outcome::Deferred(_) => panic!("slow work should not leave its request"),
            }
        }
    }

    /// Returns a device with `f` open and two chains on its request queue, an
    /// FSYNC of `f` and a FLUSH of it behind the FSYNC.
    ///
    /// The tuple holds the export's directory, the device, guest RAM, the
    /// address of the used ring and the addresses of the two replies.
    pub(super) fn device_with_a_sync_queued() -> (PathBuf, VirtioFs, Arc<GuestRam>, u64, [u64; 2]) {
        let (dir, mut dev) = fixture_with_access(true);
        fs::write(dir.join("f"), b"hello").unwrap();
        let node = lookup_node(&mut dev, FUSE_ROOT_ID, b"f");
        let fh = open_rw(&mut dev, node);
        let base = 0x4000_0000u64;
        let mem = Arc::new(GuestRam::from_ranges(&[(base, 0x20000)]));
        let (desc, avail, used) = (base, base + 0x100, base + 0x200);
        let mut dev = VirtioFs::new(dev, "rootfs").unwrap();
        set_ready_queue(&mut dev, &mem, 16, desc, avail, used);
        dev.take_wake();

        let replies = [base + 0x8000, base + 0x9000];
        let mut sync = fuse_in_header(56, FSYNC, 0x77, node);
        let mut payload = vec![0u8; 16];
        payload[0..8].copy_from_slice(&fh.to_le_bytes());
        sync.extend_from_slice(&payload);
        queue_chain(&mem, desc, avail, 0, base + 0x1000, replies[0], &sync);
        let mut flush = fuse_in_header(64, FLUSH, 0x78, node);
        let mut payload = vec![0u8; 24];
        payload[0..8].copy_from_slice(&fh.to_le_bytes());
        flush.extend_from_slice(&payload);
        queue_chain(&mem, desc, avail, 1, base + 0x2000, replies[1], &flush);
        (dir, dev, mem, used, replies)
    }
}

#[cfg(test)]
// Test fixtures resolve their own temporary directories, which is setup
// rather than the per-request path the ban in clippy.toml is about.
#[allow(clippy::disallowed_methods)]
mod tests {

    use super::testing::*;
    use super::*;
    // The device no longer reads std's Metadata -- Stat replaced it (#30) --
    // but the tests still assert against the host filesystem directly, which
    // is exactly where std's accessors belong.

    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};

    use crate::devices::virtio::fs::builtin::device::{wait_for_last_pass, VirtioFs};
    use crate::devices::virtio::fs::builtin::worker::ServeContext;
    use crate::devices::virtio::mmio::testing::{self, Rings};
    use crate::devices::virtio::{
        Device as _, VIRTQ_DESC_F_INDIRECT, VIRTQ_DESC_F_NEXT, VIRTQ_DESC_F_WRITE,
    };

    /// Takes the time of the metadata path, where a build tree, an `ls -R`
    /// or a source checkout spends most of its requests.
    ///
    /// It drives the device directly, so it measures host-side work alone.
    /// There is no guest kernel, and therefore no help from the attribute
    /// and entry timeouts. Those timeouts lower the number of requests that
    /// arrive; they do not lower the cost of serving one.
    ///
    /// The rounds come from the same helper as the budget test above, so the
    /// test and this benchmark always measure one workload.
    ///
    /// Read the host operations first. That count is exact, while the time
    /// carries the noise of the machine it ran on.
    ///
    /// Run with:
    ///   cargo test --release -- --ignored --nocapture bench_metadata_workload
    #[test]
    #[ignore]
    fn bench_metadata_workload() {
        const FILES: usize = 200;
        const ROUNDS: usize = 20;

        let (dir, mut dev) = fixture_with_access(true);
        let tree = dir.join("tree");
        fs::create_dir_all(&tree).unwrap();
        for i in 0..FILES {
            fs::write(tree.join(format!("file-{i:04}")), b"x").unwrap();
        }
        let tree_node = lookup_node(&mut dev, FUSE_ROOT_ID, b"tree");

        // Warm the caches of the host and of the device, so the rounds below
        // measure steady-state work and not cold I/O.
        metadata_round_cost(&mut dev, tree_node, FILES);

        let start = std::time::Instant::now();
        let mut cost = RoundCost {
            listing: 0,
            per_file: 0,
        };
        for _ in 0..ROUNDS {
            cost = metadata_round_cost(&mut dev, tree_node, FILES);
        }
        let elapsed = start.elapsed();
        // One OPENDIR, one RELEASEDIR and the READDIRPLUS pages, plus one
        // LOOKUP and one GETATTR for each file.
        let requests = (2 * FILES + 2) as u64 * ROUNDS as u64;
        println!(
            "BENCH metadata: {} requests in {:.3} ms => {:.2} us/request",
            requests,
            elapsed.as_secs_f64() * 1e3,
            elapsed.as_secs_f64() * 1e6 / requests as f64
        );
        println!(
            "BENCH metadata: {} host ops per round ({} listing + {} per file x {FILES})",
            cost.listing + cost.per_file * FILES as u64,
            cost.listing,
            cost.per_file,
        );
        let _ = fs::remove_dir_all(dir);
    }

    /// Runs one mutation phase of the build workload. For every
    /// `MUTATE_EVERY`-th file it writes an object the way a compiler does:
    /// create a temporary, fill it, close it, then rename it over the
    /// object from the round before. Returns the host operations it spent.
    ///
    /// The objects already exist when the first round starts. Every round
    /// therefore lists a directory of the same size, and the read phases on
    /// each side of this one stay comparable.
    fn build_mutation_cost(dev: &mut Server, tree_node: u64, files: usize, every: usize) -> u64 {
        let spent = || host::HOST_META_OPS.with(std::cell::Cell::get);
        let start = spent();
        for i in (0..files).step_by(every) {
            let mut create = vec![0u8; 16];
            create[0..4].copy_from_slice(&LINUX_O_RDWR.to_le_bytes());
            create[4..8].copy_from_slice(&(S_IFREG | 0o644).to_le_bytes());
            create.extend_from_slice(format!("obj-{i:04}.tmp\0").as_bytes());
            let out = dev.handle_fuse(&request(CREATE, tree_node, &create), 4096);
            assert_eq!(get_u32(&out, 4), Some(0), "CREATE failed");
            let obj = get_u64(&out, OUT_HEADER_LEN).unwrap();
            let fh = get_u64(&out, OUT_HEADER_LEN + 128).unwrap();

            let mut write = vec![0u8; 40];
            write[0..8].copy_from_slice(&fh.to_le_bytes());
            write[16..20].copy_from_slice(&8u32.to_le_bytes());
            write.extend_from_slice(b"objbytes");
            let out = dev.handle_fuse(&request(WRITE, obj, &write), 4096);
            assert_eq!(get_u32(&out, 4), Some(0), "WRITE failed");

            let mut release = vec![0u8; 24];
            release[0..8].copy_from_slice(&fh.to_le_bytes());
            dev.handle_fuse(&request(RELEASE, obj, &release), 4096);

            let mut rename = Vec::new();
            put_u64(&mut rename, tree_node);
            rename.extend_from_slice(format!("obj-{i:04}.tmp\0obj-{i:04}\0").as_bytes());
            let out = dev.handle_fuse(&request(RENAME, tree_node, &rename), 4096);
            assert_eq!(get_u32(&out, 4), Some(0), "RENAME failed");
        }
        spent() - start
    }

    // Removing files, with the directory cache as full as a build makes it.
    //
    // Every removal invalidates cached directory descriptors, and finding
    // which ones used to mean looking at all of them -- so this benchmark is
    // only honest with a cache that holds what a real tree puts in it.
    //
    // Run with:
    //   cargo test --release -- --ignored --nocapture bench_unlink_workload
    #[test]
    #[ignore]
    fn bench_unlink_workload() {
        const DIRS: usize = 1500;
        const FILES: usize = 300;

        let (dir, mut dev) = fixture_with_access(true);
        let tree = dir.join("tree");
        fs::create_dir_all(&tree).unwrap();
        let tree_node = lookup_node(&mut dev, FUSE_ROOT_ID, b"tree");

        // Fill the directory cache the way a build does.
        for d in 0..DIRS {
            let name = format!("sub-{d:04}");
            fs::create_dir_all(tree.join(&name)).unwrap();
            let sub = lookup_node(&mut dev, tree_node, name.as_bytes());
            fs::write(tree.join(&name).join("f"), b"x").unwrap();
            lookup_node(&mut dev, sub, b"f");
        }
        for i in 0..FILES {
            fs::write(tree.join(format!("gone-{i:04}")), b"x").unwrap();
            lookup_node(&mut dev, tree_node, format!("gone-{i:04}").as_bytes());
        }

        let start = std::time::Instant::now();
        for i in 0..FILES {
            let mut input = format!("gone-{i:04}").into_bytes();
            input.push(0);
            let out = dev.handle_fuse(&request(UNLINK, tree_node, &input), 4096);
            assert_eq!(get_u32(&out, 4), Some(0), "UNLINK failed");
        }
        let elapsed = start.elapsed();
        println!(
            "BENCH unlink: {FILES} removals with {DIRS} directories cached => {:.2} us/unlink",
            elapsed.as_secs_f64() * 1e6 / FILES as f64
        );
        let _ = fs::remove_dir_all(dir);
    }

    // Measures what a directory that keeps changing costs the read path.
    //
    // The metadata benchmark never mutates. A cache that is keyed on the shape
    // of the directory therefore measures at its best case there: every probe
    // hits, and the cache never pays to rebuild. A build does not behave that
    // way. It stats sources continuously and, for each file it compiles,
    // creates an object, writes it, then renames a temporary into place.
    //
    // This benchmark runs the same read rounds twice. The first pass reads a
    // directory that nothing changes. The second pass reads the same directory
    // with mutations between the rounds. It reports the second cost as a ratio
    // of the first.
    //
    // A ratio is necessary because one blended number hides the answer. Write
    // I/O is much more expensive than a read, so a blend mostly reports the
    // write cost. The blend then follows `MUTATE_EVERY` instead of the code
    // under test.
    //
    // Read the two outputs differently:
    //
    // - The host operations are exact. If a cache rebuilds its state on every
    //   rename, a read round under mutation spends more operations than a quiet
    //   one. The two counts are equal today.
    // - The ratio carries the noise of any measurement of time. It moves by
    //   tens of percent between runs on an idle host, and it can fall below 1.
    //   Take it as an order of magnitude, never as a measurement.
    //
    // Read rounds come from the same helper as the budget test, so the test and
    // both benchmarks always measure one workload.
    //
    // Run with:
    //   cargo test --release -- --ignored --nocapture bench_build_workload
    #[test]
    #[ignore]
    fn bench_build_workload() {
        const FILES: usize = 200;
        const ROUNDS: usize = 20;
        const MUTATE_EVERY: usize = 4;

        let (dir, mut dev) = fixture_with_access(true);
        let tree = dir.join("tree");
        fs::create_dir_all(&tree).unwrap();
        for i in 0..FILES {
            fs::write(tree.join(format!("file-{i:04}")), b"x").unwrap();
        }
        // Create the objects before the first round, so every round lists a
        // directory of the same size.
        for i in (0..FILES).step_by(MUTATE_EVERY) {
            fs::write(tree.join(format!("obj-{i:04}")), b"objbytes").unwrap();
        }
        let tree_node = lookup_node(&mut dev, FUSE_ROOT_ID, b"tree");

        metadata_round_cost(&mut dev, tree_node, FILES);
        build_mutation_cost(&mut dev, tree_node, FILES, MUTATE_EVERY);

        // Pass one: read a directory that nothing changes.
        let quiet_start = std::time::Instant::now();
        let mut quiet_cost = RoundCost {
            listing: 0,
            per_file: 0,
        };
        for _ in 0..ROUNDS {
            quiet_cost = metadata_round_cost(&mut dev, tree_node, FILES);
        }
        let quiet = quiet_start.elapsed();

        // Pass two: the same reads, with a mutation after each round.
        let mut busy = std::time::Duration::ZERO;
        let mut mutate = std::time::Duration::ZERO;
        let mut busy_cost = RoundCost {
            listing: 0,
            per_file: 0,
        };
        let mut mutate_ops = 0u64;
        for _ in 0..ROUNDS {
            let t = std::time::Instant::now();
            busy_cost = metadata_round_cost(&mut dev, tree_node, FILES);
            busy += t.elapsed();

            let t = std::time::Instant::now();
            mutate_ops = build_mutation_cost(&mut dev, tree_node, FILES, MUTATE_EVERY);
            mutate += t.elapsed();
        }

        let reads = (2 * FILES + 2) as u64 * ROUNDS as u64;
        let writes = (FILES / MUTATE_EVERY * 4) as u64 * ROUNDS as u64;
        let quiet_us = quiet.as_secs_f64() * 1e6 / reads as f64;
        let busy_us = busy.as_secs_f64() * 1e6 / reads as f64;
        println!("BENCH build: reads on a quiet tree      {quiet_us:.2} us/request");
        println!("BENCH build: reads under mutation       {busy_us:.2} us/request");
        println!(
            "BENCH build: invalidation cost          {:.2}x",
            busy_us / quiet_us
        );
        println!(
            "BENCH build: mutations                  {:.2} us/op",
            mutate.as_secs_f64() * 1e6 / writes as f64
        );
        println!(
            "BENCH build: host ops per read round    {} quiet, {} under mutation",
            quiet_cost.listing + quiet_cost.per_file * FILES as u64,
            busy_cost.listing + busy_cost.per_file * FILES as u64,
        );
        println!("BENCH build: host ops per mutation round {mutate_ops}");
        let _ = fs::remove_dir_all(dir);
    }

    // Renamed from `writable_exports_disable_host_incoherent_caches`: Task 1
    // made `Auto` (the default) hand out non-zero timeouts and
    // FOPEN_KEEP_CACHE on writable shares, which is the whole point of that
    // task. `None` is the policy that keeps the old fully-incoherent
    // behaviour, so that is what this test now exercises.
    #[test]
    fn writable_none_cache_disables_host_incoherent_caches() {
        let (dir, mut dev) = fixture_with_cache(true, CachePolicy::None);
        let etc = lookup_node(&mut dev, FUSE_ROOT_ID, b"etc");
        // fuse_entry_out.entry_valid and attr_valid are both zero.
        let lookup = dev.handle_fuse(&request(LOOKUP, etc, b"issue\0"), 4096);
        assert_eq!(get_u64(&lookup, OUT_HEADER_LEN + 16), Some(0));
        assert_eq!(get_u64(&lookup, OUT_HEADER_LEN + 24), Some(0));
        let issue = get_u64(&lookup, OUT_HEADER_LEN).unwrap();
        let mut open = vec![0u8; 8];
        open[0..4].copy_from_slice(&LINUX_O_RDWR.to_le_bytes());
        let opened = dev.handle_fuse(&request(OPEN, issue, &open), 4096);
        // No FOPEN_KEEP_CACHE on a writable share.
        assert_eq!(get_u32(&opened, OUT_HEADER_LEN + 8), Some(0));
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn common_registers_follow_virtio_1_2() {
        let (dir, dev) = fixture();
        let base = 0x4000_0000u64;
        let mem = Arc::new(GuestRam::from_ranges(&[(base, 0x4000)]));
        let rings = Rings {
            size: 8,
            desc_table: base,
            avail_ring: base + 0x1000,
            used_ring: base + 0x2000,
        };
        let dev = VirtioFs::new(dev, "rootfs").unwrap();
        testing::assert_common_registers(dev, &mem, rings);
        let _ = fs::remove_dir_all(dir);
    }

    // The worker can find the device activated again before it has looked at
    // the reset in between. It still ends the session first, so a request
    // parked in the old one reaches no ring of the new one.
    #[test]
    fn activation_right_after_a_reset_begins_a_new_session() {
        let (dir, mut dev) = fixture_with_access(true);
        fs::write(dir.join("f"), b"").unwrap();
        let node = lookup_node(&mut dev, FUSE_ROOT_ID, b"f");
        let holder = open_rw(&mut dev, node);
        let waiter = open_rw(&mut dev, node);
        let out = dev.handle_fuse(
            &request(SETLK, node, &whole_file_write_lock(holder, true)),
            4096,
        );
        assert_eq!(get_u32(&out, 4), Some(0));

        let (mut dev, mem, (desc, avail, used), _) = park_a_setlkw(dev, waiter, node, true);
        dev.reset();
        mem.write_u16(avail + 2, 0).unwrap();
        set_ready_queue(&mut dev, &mem, 16, desc, avail, used);
        assert!(!dev.lock().has_lock_waiters());
        assert_eq!(dev.lock().open_handle_count(), 0);
        assert_eq!(mem.read_u16(used + 2).unwrap(), 0);
        let _ = fs::remove_dir_all(dir);
    }

    // The direct-path tests below drive a real virtqueue over a `GuestRam`
    // backed by a plain `Vec<u8>`, the same pattern `virtio::net` uses.
    // Everything above this point exercises `handle_fuse` with no guest memory,
    // which is the buffered path. These tests go through the device's `notify`
    // and the worker's serving instead, so the READ/WRITE direct path in
    // `handle_fuse_desc` is what runs.

    #[test]
    fn published_chain_is_served_by_the_worker_and_raises_the_interrupt() {
        let (dir, mut dev) = fixture_with_access(true);
        fs::write(dir.join("f"), b"hello").unwrap();
        let node = lookup_node(&mut dev, FUSE_ROOT_ID, b"f");
        let fh = open_rw(&mut dev, node);

        let base = 0x4000_0000u64;
        let mem = GuestRam::from_ranges(&[(base, 0x10000)]);
        let (desc, avail, used, in_buf, out) = (
            base,
            base + 0x100,
            base + 0x200,
            base + 0x1000,
            base + 0x2000,
        );
        let mut dev = VirtioFs::new(dev, "rootfs").unwrap();
        set_ready_queue(&mut dev, &mem, 8, desc, avail, used);

        let mut req = fuse_in_header(80, READ, 0x1234, node);
        let mut args = vec![0u8; 40];
        args[0..8].copy_from_slice(&fh.to_le_bytes());
        args[16..20].copy_from_slice(&5u32.to_le_bytes());
        req.extend_from_slice(&args);
        mem.write(in_buf, &req).unwrap();
        write_desc(
            &mem,
            desc,
            0,
            in_buf,
            req.len() as u32,
            VIRTQ_DESC_F_NEXT,
            1,
        );
        write_desc(
            &mem,
            desc,
            1,
            out,
            OUT_HEADER_LEN as u32 + 5,
            VIRTQ_DESC_F_WRITE,
            0,
        );
        mem.write_u16(avail + 2, 1).unwrap(); // avail.idx
        mem.write_u16(avail + 4, 0).unwrap(); // avail.ring[0] = head 0

        dev.drain_notified(&mem);
        assert_eq!(mem.read_u16(used + 2).unwrap(), 1);
        let mut got = [0u8; 5];
        mem.read(out + OUT_HEADER_LEN as u64, &mut got).unwrap();
        assert_eq!(&got, b"hello");
        assert!(dev.is_raised());
        let _ = fs::remove_dir_all(dir);
    }

    // Linux lays a request out in an indirect table when the device offers
    // `VIRTIO_RING_F_INDIRECT_DESC`.
    #[test]
    fn request_in_an_indirect_table_is_served() {
        let (dir, mut dev) = fixture_with_access(true);
        fs::write(dir.join("f"), b"hello").unwrap();
        let node = lookup_node(&mut dev, FUSE_ROOT_ID, b"f");
        let fh = open_rw(&mut dev, node);

        let base = 0x4000_0000u64;
        let mem = GuestRam::from_ranges(&[(base, 0x10000)]);
        let (desc, avail, used) = (base, base + 0x100, base + 0x200);
        let (in_buf, out, table) = (base + 0x1000, base + 0x2000, base + 0x3000);
        let mut dev = VirtioFs::new(dev, "rootfs").unwrap();
        assert_ne!(
            dev.features() & (1 << virtio_bindings::virtio_ring::VIRTIO_RING_F_INDIRECT_DESC),
            0
        );
        set_ready_queue(&mut dev, &mem, 8, desc, avail, used);

        let mut req = fuse_in_header(80, READ, 0x1234, node);
        let mut args = vec![0u8; 40];
        args[0..8].copy_from_slice(&fh.to_le_bytes());
        args[16..20].copy_from_slice(&5u32.to_le_bytes());
        req.extend_from_slice(&args);
        mem.write(in_buf, &req).unwrap();
        write_desc(
            &mem,
            table,
            0,
            in_buf,
            req.len() as u32,
            VIRTQ_DESC_F_NEXT,
            1,
        );
        write_desc(
            &mem,
            table,
            1,
            out,
            OUT_HEADER_LEN as u32 + 5,
            VIRTQ_DESC_F_WRITE,
            0,
        );
        write_desc(&mem, desc, 0, table, 2 * 16, VIRTQ_DESC_F_INDIRECT, 0);
        notify_head(&mut dev, &mem, avail, 0);

        assert_eq!(mem.read_u16(used + 2).unwrap(), 1);
        let mut got = [0u8; 5];
        mem.read(out + OUT_HEADER_LEN as u64, &mut got).unwrap();
        assert_eq!(&got, b"hello");
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn concurrent_notifies_during_a_drain_leave_nothing_stranded() {
        const REQS: u16 = 64;
        const QUEUE_SIZE: u32 = 128;
        // Spaced generously so a GETATTR response (well under 0x200 bytes)
        // can never reach into the next request's input buffer.
        const STRIDE: u64 = 0x400;

        let (dir, dev) = fixture();
        let dev = Arc::new(Mutex::new(VirtioFs::new(dev, "rootfs").unwrap()));

        let base = 0x4000_0000u64;
        let mem = Arc::new(GuestRam::from_ranges(&[(base, 0x20000)]));
        let (desc, avail, used) = (base, base + 0x1000, base + 0x2000);
        let bufs = base + 0x4000;

        {
            let mut d = dev.lock().unwrap();
            set_ready_queue(&mut d, &mem, QUEUE_SIZE, desc, avail, used);
        }

        // Lay out REQS independent 2-descriptor chains up front -- guest
        // descriptor tables are static, only avail/used move as requests are
        // published and serviced.
        for i in 0..REQS {
            let head = i * 2;
            let in_buf = bufs + u64::from(i) * STRIDE;
            let out_buf = in_buf + STRIDE / 2;
            let req = request(GETATTR, FUSE_ROOT_ID, &[]);
            mem.write(in_buf, &req).unwrap();
            write_desc(
                &mem,
                desc,
                head,
                in_buf,
                req.len() as u32,
                VIRTQ_DESC_F_NEXT,
                head + 1,
            );
            write_desc(
                &mem,
                desc,
                head + 1,
                out_buf,
                (STRIDE / 2) as u32,
                VIRTQ_DESC_F_WRITE,
                0,
            );
        }

        let stop = Arc::new(AtomicBool::new(false));

        // Stands in for the vCPU thread. It publishes one request at a time and
        // notifies the queue after each, and the notify serves the request when
        // the worker does not have the server.
        let producer = {
            let dev = Arc::clone(&dev);
            let mem = Arc::clone(&mem);
            std::thread::spawn(move || {
                for i in 0..REQS {
                    mem.write_u16(avail + 4 + u64::from(i) * 2, i * 2).unwrap();
                    mem.write_u16(avail + 2, i + 1).unwrap(); // avail.idx
                    dev.lock().unwrap().notify(&mem, REQ_QUEUE);
                    std::thread::yield_now();
                }
            })
        };

        // Stands in for the worker thread, which serves without the device's
        // lock.
        let drainer = {
            let (server, shared) = dev.lock().unwrap().serving_parts();
            let mem = Arc::clone(&mem);
            let stop = Arc::clone(&stop);
            std::thread::spawn(move || {
                let serving = ServeContext {
                    server: &server,
                    shared: &shared,
                    ram: &mem,
                };
                while !stop.load(Ordering::Relaxed) {
                    serving.serve();
                    std::thread::yield_now();
                }
                // Stands in for the pass that the wake of the last notify
                // starts. It sees every notify the producer made, since
                // `producer.join()` happens before `stop.store` below.
                serving.serve();
            })
        };

        producer.join().unwrap();
        stop.store(true, Ordering::Relaxed);
        drainer.join().unwrap();

        assert_eq!(
            mem.read_u16(used + 2).unwrap(),
            REQS,
            "every published request must be serviced exactly once -- none \
             stranded, none double-serviced"
        );
        let _ = fs::remove_dir_all(dir);
    }

    // The requests a vCPU handed to the worker hold chains of the queues the
    // reset takes back. One that outlived the reset would be answered into the
    // ring the driver lays out next.
    #[test]
    fn reset_drops_the_requests_deferred_to_the_worker() {
        let (dir, mut dev, mem, used, _) = device_with_a_sync_queued();
        dev.notify(&mem, REQ_QUEUE);
        assert!(dev.lock().has_deferred(), "the sync waits for the worker");

        dev.reset();
        let base = 0x4000_0000u64;
        let (desc, avail) = (base, base + 0x100);
        mem.write_u16(avail + 2, 0).unwrap();
        mem.write_u16(used + 2, 0).unwrap();
        set_ready_queue(&mut dev, &mem, 16, desc, avail, used);
        assert!(!dev.lock().has_deferred());
        assert_eq!(mem.read_u16(used + 2).unwrap(), 0);
        let _ = fs::remove_dir_all(dir);
    }

    // A driver that makes one chain available again and again gets no request
    // kept for each time. What the server does not keep stays on the queue, and
    // the worker serves it there.
    #[test]
    fn vcpu_leaves_no_more_requests_than_the_queue_has_entries() {
        let (dir, mut dev, mem, used, _) = device_with_a_sync_queued();
        let avail = 0x4000_0000u64 + 0x100;
        // The ring of 16 entries names the sync's chain 16 times, and then 16
        // times more.
        for slot in 0..16u64 {
            mem.write_u16(avail + 4 + slot * 2, 0).unwrap();
        }
        mem.write_u16(avail + 2, 16).unwrap();
        dev.notify(&mem, REQ_QUEUE);
        dev.notify(&mem, REQ_QUEUE);
        assert!(!dev.lock().can_defer(16), "the vCPU kept 16 for the worker");
        mem.write_u16(avail + 2, 32).unwrap();
        dev.notify(&mem, REQ_QUEUE);
        assert!(
            dev.lock().can_defer(17),
            "more were kept than a queue holds"
        );
        assert_eq!(mem.read_u16(used + 2).unwrap(), 0);

        dev.drain_notified(&mem);
        assert_eq!(
            mem.read_u16(used + 2).unwrap(),
            32,
            "each chain made available is answered once"
        );
        let _ = fs::remove_dir_all(dir);
    }

    // The worker sets a slow request aside while it is in another. The last
    // pass before the stop is not over until that one is served too.
    #[test]
    fn last_pass_before_the_stop_serves_a_request_it_set_aside() {
        let (dir, dev, mem, used, _) = device_with_a_sync_queued();
        let base = 0x4000_0000u64;
        let mut syncfs = fuse_in_header(48, SYNCFS, 0x79, FUSE_ROOT_ID);
        syncfs.extend_from_slice(&[0u8; 8]);
        queue_chain(
            &mem,
            base,
            base + 0x100,
            2,
            base + 0x3000,
            base + 0xa000,
            &syncfs,
        );
        let (server, shared) = dev.serving_parts();

        let worker = {
            let (server, shared, mem) =
                (Arc::clone(&server), Arc::clone(&shared), Arc::clone(&mem));
            std::thread::spawn(move || {
                while shared.pending_last_pass().is_none() {
                    std::thread::yield_now();
                }
                ServeContext {
                    server: &server,
                    shared: &shared,
                    ram: &mem,
                }
                .serve();
            })
        };
        wait_for_last_pass(&shared, &server, &mem);
        assert_eq!(
            mem.read_u16(used + 2).unwrap(),
            3,
            "the SYNCFS was left out"
        );
        worker.join().unwrap();
        let _ = fs::remove_dir_all(dir);
    }

    // The vCPUs' stop gives the worker a bounded time to serve what the guest
    // left on the queue, and what the vCPUs handed to it.
    #[test]
    fn last_pass_before_the_stop_serves_the_requests_left() {
        let (dir, mut dev, mem, used, _) = device_with_a_sync_queued();
        // The vCPU serves the flush and hands the sync to the worker.
        dev.notify(&mem, REQ_QUEUE);
        assert_eq!(mem.read_u16(used + 2).unwrap(), 1);
        let (server, shared) = dev.serving_parts();

        let worker = {
            let (server, shared, mem) =
                (Arc::clone(&server), Arc::clone(&shared), Arc::clone(&mem));
            std::thread::spawn(move || {
                while shared.pending_last_pass().is_none() {
                    std::thread::yield_now();
                }
                ServeContext {
                    server: &server,
                    shared: &shared,
                    ram: &mem,
                }
                .serve();
            })
        };
        wait_for_last_pass(&shared, &server, &mem);
        assert_eq!(
            mem.read_u16(used + 2).unwrap(),
            2,
            "the sync was not served"
        );
        worker.join().unwrap();
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn driver_failure_ends_the_session() {
        let (dir, mut dev, mem, used, _) = device_with_a_sync_queued();
        dev.driver_failed();
        assert!(dev.take_wake(), "the worker ends the session");
        dev.notify(&mem, REQ_QUEUE);
        dev.drain_notified(&mem);
        assert_eq!(mem.read_u16(used + 2).unwrap(), 0);
        assert_eq!(dev.lock().open_handle_count(), 0);
        let _ = fs::remove_dir_all(dir);
    }

    // Holds the metadata path to a fixed budget of host operations.
    //
    // This is the gate against a change that makes the device do more host
    // work per request. It counts operations instead of taking the time,
    // because the count is exact. A count cannot fail on a busy runner, and
    // it cannot pass a change that is slower but does the same work.
    //
    // The budget has two parts, and a failure means something different in
    // each:
    //
    // - `per_file` is the cost of one LOOKUP and one GETATTR. Nothing but the
    //   code that serves those requests changes it, so a new value is a
    //   regression until someone shows why the path is cheaper.
    // - `listing` also follows the shape of the fixture. The entry count, the
    //   length of the names and the reply budget all change it. Check those
    //   three first, before you look for a regression.
    //
    // If a change lowers either number, measure again, set the new value
    // here, and say in the commit why the path is cheaper.
    //
    // `devices::virtio::fs` builds on macOS only, so CI runs this test in the
    // `build-and-test-macos` job. It needs no quiet or dedicated runner.
    #[test]
    fn the_metadata_workload_spends_a_pinned_host_budget() {
        const FILES: usize = 25;
        // One entry open and one stat for the LOOKUP, then one stat for the
        // GETATTR, less the descriptor that the lookup leaves in the cache.
        const PER_FILE_BUDGET: u64 = 2;
        // True for this fixture only. See the note above on what moves it.
        // 34 before this branch. OPENDIR no longer opens or lists a
        // directory, READDIR's stat of it goes with the gate, and the parent
        // is stat'd only by the page that carries `..`.
        const LISTING_BUDGET: u64 = 28;

        let (dir, mut dev) = fixture_with_access(true);
        let tree = dir.join("tree");
        fs::create_dir_all(&tree).unwrap();
        for i in 0..FILES {
            fs::write(tree.join(format!("file-{i:04}")), b"x").unwrap();
        }
        let tree_node = lookup_node(&mut dev, FUSE_ROOT_ID, b"tree");
        // The component descriptor for the tree is opened by whichever
        // request first needs it. Opening it here keeps that one-time cost
        // out of both phases, so each phase's count is its own.
        lookup_node(&mut dev, tree_node, b"file-0000");

        // The first round pays the costs that occur once: the entries in
        // the node table. The budget applies to the steady state, and the
        // third round shows that the steady state is real.
        let warm = metadata_round_cost(&mut dev, tree_node, FILES);
        let steady = metadata_round_cost(&mut dev, tree_node, FILES);
        let repeat = metadata_round_cost(&mut dev, tree_node, FILES);
        assert_eq!(
            steady, repeat,
            "two identical warm rounds spent different amounts; the workload \
             is not deterministic and cannot be a gate"
        );
        assert!(
            warm.listing + warm.per_file * FILES as u64
                >= steady.listing + steady.per_file * FILES as u64,
            "the cold round ({warm:?}) spent less than a warm one ({steady:?})"
        );

        assert_eq!(
            steady.per_file, PER_FILE_BUDGET,
            "a LOOKUP/GETATTR pair now spends {} host operations, not the \
             pinned {PER_FILE_BUDGET}. This number does not depend on the \
             fixture, so a change here is a per-request regression unless the \
             commit says why it is cheaper (#38)",
            steady.per_file
        );
        assert_eq!(
            steady.listing, LISTING_BUDGET,
            "listing {FILES} entries now spends {} host operations, not the \
             pinned {LISTING_BUDGET}. This number moves with the fixture too, \
             so check the file count, the name length and the reply budget \
             before concluding the serving path got more expensive (#38)",
            steady.listing
        );

        let _ = fs::remove_dir_all(dir);
    }
}
