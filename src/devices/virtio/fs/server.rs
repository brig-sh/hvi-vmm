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
use crate::devices::virtio::fs::budget::Bound;
#[cfg(test)]
use crate::devices::virtio::fs::budget::{vmm_reserve, VmOpenFiles};
use crate::devices::virtio::fs::device::NUM_QUEUES;
use crate::devices::virtio::DescriptorChain;
#[cfg(test)]
use crate::limits;
use crate::memory::{read_vectored_at_volatile, write_vectored_at_volatile, GuestRam, IOV_MAX};
use crate::LOG_PREFIX;

const MAX_REQUEST: usize = 2 << 20;
const MAX_WRITE: u32 = 1 << 20;

const FUSE_ROOT_ID: u64 = 1;
const IN_HEADER_LEN: usize = 40;
const OUT_HEADER_LEN: usize = 16;

// FUSE opcodes used by the filesystem.
const LOOKUP: u32 = 1;
const FORGET: u32 = 2;
const GETATTR: u32 = 3;
const SETATTR: u32 = 4;
const READLINK: u32 = 5;
const SYMLINK: u32 = 6;
const MKNOD: u32 = 8;
const MKDIR: u32 = 9;
const UNLINK: u32 = 10;
const RMDIR: u32 = 11;
const RENAME: u32 = 12;
const LINK: u32 = 13;
const OPEN: u32 = 14;
const READ: u32 = 15;
const WRITE: u32 = 16;
const STATFS: u32 = 17;
const RELEASE: u32 = 18;
const FSYNC: u32 = 20;
const SETXATTR: u32 = 21;
const GETXATTR: u32 = 22;
const LISTXATTR: u32 = 23;
const REMOVEXATTR: u32 = 24;
const FLUSH: u32 = 25;
const INIT: u32 = 26;
const OPENDIR: u32 = 27;
const READDIR: u32 = 28;
const RELEASEDIR: u32 = 29;
const FSYNCDIR: u32 = 30;
const GETLK: u32 = 31;
const SETLK: u32 = 32;
const SETLKW: u32 = 33;
const ACCESS: u32 = 34;
const CREATE: u32 = 35;
const INTERRUPT: u32 = 36;
const DESTROY: u32 = 38;
const POLL: u32 = 40;
const BATCH_FORGET: u32 = 42;
const FALLOCATE: u32 = 43;
const READDIRPLUS: u32 = 44;
const RENAME2: u32 = 45;
const LSEEK: u32 = 46;
const COPY_FILE_RANGE: u32 = 47;
const SYNCFS: u32 = 50;
const TMPFILE: u32 = 51;
const STATX: u32 = 52;
/// Refused rather than served: a regular file can use the libc fallbacks.
const IOCTL: u32 = 39;
/// The DAX mapping window, which this device does not offer.
const SETUPMAPPING: u32 = 48;
const REMOVEMAPPING: u32 = 49;

/// Returns the name of a FUSE opcode, or `"?"` for one this device never
/// dispatches.
///
/// Beside the constants so that a new opcode is named where it is defined,
/// rather than in whichever caller happens to print a report.
pub fn opcode_name(opcode: u32) -> &'static str {
    match opcode {
        LOOKUP => "LOOKUP",
        FORGET => "FORGET",
        GETATTR => "GETATTR",
        SETATTR => "SETATTR",
        READLINK => "READLINK",
        SYMLINK => "SYMLINK",
        MKNOD => "MKNOD",
        MKDIR => "MKDIR",
        UNLINK => "UNLINK",
        RMDIR => "RMDIR",
        RENAME => "RENAME",
        LINK => "LINK",
        OPEN => "OPEN",
        READ => "READ",
        WRITE => "WRITE",
        STATFS => "STATFS",
        RELEASE => "RELEASE",
        FSYNC => "FSYNC",
        SETXATTR => "SETXATTR",
        GETXATTR => "GETXATTR",
        LISTXATTR => "LISTXATTR",
        REMOVEXATTR => "REMOVEXATTR",
        FLUSH => "FLUSH",
        INIT => "INIT",
        OPENDIR => "OPENDIR",
        READDIR => "READDIR",
        RELEASEDIR => "RELEASEDIR",
        FSYNCDIR => "FSYNCDIR",
        GETLK => "GETLK",
        SETLK => "SETLK",
        SETLKW => "SETLKW",
        ACCESS => "ACCESS",
        CREATE => "CREATE",
        INTERRUPT => "INTERRUPT",
        DESTROY => "DESTROY",
        POLL => "POLL",
        BATCH_FORGET => "BATCH_FORGET",
        FALLOCATE => "FALLOCATE",
        READDIRPLUS => "READDIRPLUS",
        RENAME2 => "RENAME2",
        LSEEK => "LSEEK",
        COPY_FILE_RANGE => "COPY_FILE_RANGE",
        SYNCFS => "SYNCFS",
        TMPFILE => "TMPFILE",
        STATX => "STATX",
        IOCTL => "IOCTL",
        SETUPMAPPING => "SETUPMAPPING",
        REMOVEMAPPING => "REMOVEMAPPING",
        _ => "?",
    }
}

// Linux open flags carried on the wire. They must never be passed directly to
// macOS, whose constants differ.
const LINUX_O_ACCMODE: u32 = 0x3;
const LINUX_O_WRONLY: u32 = 0x1;
const LINUX_O_RDWR: u32 = 0x2;
const LINUX_O_EXCL: u32 = 0x80;
const LINUX_O_TRUNC: u32 = 0x200;
const LINUX_O_APPEND: u32 = 0x400;

const FATTR_MODE: u32 = 1 << 0;
const FATTR_UID: u32 = 1 << 1;
const FATTR_GID: u32 = 1 << 2;
const FATTR_SIZE: u32 = 1 << 3;
const FATTR_ATIME: u32 = 1 << 4;
const FATTR_MTIME: u32 = 1 << 5;
const FATTR_FH: u32 = 1 << 6;
const FATTR_ATIME_NOW: u32 = 1 << 7;
const FATTR_MTIME_NOW: u32 = 1 << 8;
const FATTR_LOCKOWNER: u32 = 1 << 9;
const FATTR_CTIME: u32 = 1 << 10;
const FATTR_KILL_SUIDGID: u32 = 1 << 11;

const FUSE_GETATTR_FH: u32 = 1;
const FUSE_FSYNC_FDATASYNC: u32 = 1;
const FUSE_OPEN_KILL_SUIDGID: u32 = 1;
const FUSE_WRITE_KILL_SUIDGID: u32 = 1 << 2;
const FUSE_LK_FLOCK: u32 = 1;
const FUSE_RELEASE_FLOCK_UNLOCK: u32 = 1 << 1;
const RENAME_NOREPLACE: u32 = 1;
const RENAME_EXCHANGE: u32 = 2;
const RENAME_WHITEOUT: u32 = 4;

const FALLOC_FL_KEEP_SIZE: u32 = 0x01;
const FALLOC_FL_PUNCH_HOLE: u32 = 0x02;
const FALLOC_FL_COLLAPSE_RANGE: u32 = 0x08;
const FALLOC_FL_ZERO_RANGE: u32 = 0x10;
const FALLOC_FL_INSERT_RANGE: u32 = 0x20;
const FALLOC_FL_UNSHARE_RANGE: u32 = 0x40;

const LINUX_XATTR_CREATE: u32 = 1;
const LINUX_XATTR_REPLACE: u32 = 2;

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
#[cfg(target_os = "macos")]
const GUEST_ATTR_LEN: usize = 12;

const LINUX_F_RDLCK: u32 = 0;
const LINUX_F_WRLCK: u32 = 1;
const LINUX_F_UNLCK: u32 = 2;

const S_IFMT: u32 = 0o170000;
const S_IFIFO: u32 = 0o010000;
const S_IFCHR: u32 = 0o020000;
const S_IFBLK: u32 = 0o060000;
const S_IFDIR: u32 = 0o040000;
const S_IFREG: u32 = 0o100000;
const S_IFLNK: u32 = 0o120000;
const S_IFSOCK: u32 = 0o140000;
/// `DT_SOCK`, the readdir type byte for a socket.
const DT_UNKNOWN: u32 = 0;
const DT_FIFO: u32 = 1;
const DT_CHR: u32 = 2;
const DT_DIR: u32 = 4;
const DT_BLK: u32 = 6;
const DT_REG: u32 = 8;
const DT_LNK: u32 = 10;
const DT_SOCK: u32 = 12;

// Linux errno values. Host errno numbers are not portable from macOS to the
// Linux guest, so errors are translated explicitly.
const ENOENT: i32 = 2;
const EPERM: i32 = 1;
const EIO: i32 = 5;
const ENXIO: i32 = 6;
const EBADF: i32 = 9;
const EAGAIN: i32 = 11;
const EACCES: i32 = 13;
const EEXIST: i32 = 17;
const EXDEV: i32 = 18;
const ENOTDIR: i32 = 20;
const EISDIR: i32 = 21;
const EINVAL: i32 = 22;
const ENOTTY: i32 = 25;
const EFBIG: i32 = 27;
const ENOSPC: i32 = 28;
const EROFS: i32 = 30;
const ENOSYS: i32 = 38;
const ENOTEMPTY: i32 = 39;
const ELOOP: i32 = 40;
const ERANGE: i32 = 34;
const EDEADLK: i32 = 35;
const ENODATA: i32 = 61;
const EOPNOTSUPP: i32 = 95;
// Linux generic errno values, like the rest of this block. These were missing,
// and io_errno's catch-all reported every one of them to the guest as EIO.
//
// EMFILE is the one that mattered: hvi pins a host file descriptor for every
// open guest handle, and with the macOS default soft limit of 256 a build
// inside the guest exhausts them. The guest then sees "Input/output error" on
// random unrelated files -- a Go build failing to open package archives, gcc
// unable to execute its own cc1 -- with nothing to suggest the real cause.
// Reproduced by booting the same image twice: at `ulimit -n 256` the guest
// fails all over, at 8192 the identical workload is clean.
const ENOMEM: i32 = 12;
const EBUSY: i32 = 16;
const ENFILE: i32 = 23;
const EMFILE: i32 = 24;
const ETXTBSY: i32 = 26;
const EMLINK: i32 = 31;
const ENAMETOOLONG: i32 = 36;
const ENOLCK: i32 = 37;
const EOVERFLOW: i32 = 75;
const ESTALE: i32 = 116;
const EDQUOT: i32 = 122;

/// The host call that settles a lock request, always non-blocking.
#[derive(Clone, Copy)]
enum LockCall {
    /// `flock(2)` with this operation, `LOCK_NB` included.
    Flock(libc::c_int),
    /// `fcntl(2)` `F_OFD_SETLK` with this range and type.
    Posix(libc::flock),
}

/// A SETLKW `lock` could not answer because another holder has the lock,
/// carried from `lock` to `serve_ready`, which parks it with its chain.
#[derive(Clone, Copy)]
struct PendingLock {
    unique: u64,
    fh: u64,
    call: LockCall,
}

/// A SETLKW parked on the server, still owning the chain it arrived in.
///
/// The server never blocks for a lock. Every lock request runs under the
/// server's lock, on a vCPU or on the worker, and a holder inside the guest
/// releases its lock through a request on this same device. A blocking lock
/// call would wait for an unlock that cannot get past the lock it holds. A
/// waiter keeps its chain instead, and `retry_lock_waiters` repeats the call
/// without blocking until it is answered.
///
/// Each one keeps its descriptor chain until it is answered, and a ring with no
/// room for the holder's own unlock stops the guest the same way. So waiters
/// hold at most [`LockWaiter::cap`] descriptors of a queue, and `serve_ready`
/// answers the next with `ENOLCK`, the error fcntl(2) gives for too many locks,
/// which a program can report where a hang cannot be. `init` sizes the largest
/// request to fit beside them.
struct LockWaiter {
    queue_idx: usize,
    head: u16,
    /// The number of descriptors the chain has, which the cap counts. Linux
    /// sends a SETLKW as three: the header, its arguments and the reply.
    descriptors: usize,
    /// The chain's device-writable descriptors, where the reply goes.
    output: Vec<(u64, u32)>,
    unique: u64,
    fh: u64,
    call: LockCall,
}

/// A request as its chain lays it out in guest RAM.
pub(super) struct Request {
    /// The address and length of each buffer the device reads, in order.
    input: Vec<(u64, u32)>,
    /// The address and length of each buffer the device writes, in order.
    output: Vec<(u64, u32)>,
    /// The request's FUSE opcode.
    opcode: u32,
    /// The request's `unique`, which its reply carries.
    unique: u64,
    /// The node the request names.
    nodeid: u64,
    /// The handle and the offset of a READDIRPLUS.
    listing: Option<(u64, u64)>,
    /// The kind of slow host work the request has, if any.
    slow: Option<SlowKind>,
}

/// A request taken off its queue and deferred to the worker.
pub(super) struct Deferred {
    pub(super) request: Request,
    /// The index of the request's queue.
    pub(super) queue_idx: usize,
    /// The number of entries of the queue.
    pub(super) queue_size: u16,
    /// The head of the request's chain.
    pub(super) head: u16,
}

impl Request {
    /// Returns the request `chain` holds, or `None` for a chain that is
    /// incomplete, longer than the largest request or shorter than a FUSE
    /// header, or that has no writable buffer for a request with a reply.
    pub(super) fn parse(mem: &GuestRam, mut chain: DescriptorChain<'_>) -> Option<Self> {
        // Descriptor-lists, not a concatenated buffer: Linux always lays a
        // request out as header(+small fixed args) in the input descriptors
        // and any bulk payload in its own descriptor(s), which is what lets
        // READ/WRITE go straight to/from guest RAM instead of through an
        // intermediate copy.
        let mut input: Vec<(u64, u32)> = Vec::new();
        let mut output: Vec<(u64, u32)> = Vec::new();
        let mut total_in = 0usize;
        for descriptor in chain.by_ref() {
            let segment = (descriptor.addr().0, descriptor.len());
            if descriptor.is_write_only() {
                output.push(segment);
            } else {
                total_in = total_in.checked_add(descriptor.len() as usize)?;
                if total_in > MAX_REQUEST {
                    return None;
                }
                input.push(segment);
            }
        }
        if !chain.is_complete() || total_in < IN_HEADER_LEN {
            return None;
        }
        let mut header = [0u8; 24];
        gather(mem, &input, 0, &mut header).ok()?;
        let opcode = get_u32(&header, 4)?;
        let unique = get_u64(&header, 8)?;
        let nodeid = get_u64(&header, 16)?;
        let listing = (opcode == READDIRPLUS)
            .then(|| {
                let mut start = [0u8; 16];
                gather(mem, &input, IN_HEADER_LEN, &mut start).ok()?;
                Some((get_u64(&start, 0)?, get_u64(&start, 8)?))
            })
            .flatten();
        let fallocate_mode = (opcode == FALLOCATE)
            .then(|| {
                let mut mode = [0u8; 4];
                gather(mem, &input, IN_HEADER_LEN + 24, &mut mode).ok()?;
                Some(u32::from_le_bytes(mode))
            })
            .flatten();
        let slow = SlowKind::of(opcode, fallocate_mode);
        // A chain with nothing device-writable is not necessarily malformed.
        // FORGET and BATCH_FORGET carry no reply, and Linux sends them with
        // `virtqueue_add_outbuf` -- one out-only descriptor and nothing
        // writable at all -- on the hiprio queue. Refusing every reply-less
        // chain therefore discarded every one of them, and `forget` is what
        // removes entries from `nodes` and `inode_ids` between resets, so
        // those tables only ever grew for the life of a session.
        //
        // Anything that does reply still needs somewhere to put the reply, so
        // it is refused.
        if output.is_empty() && !matches!(opcode, FORGET | BATCH_FORGET) {
            return None;
        }
        Some(Self {
            input,
            output,
            opcode,
            unique,
            nodeid,
            listing,
            slow,
        })
    }
}

/// What became of a request that [`Server::serve`] or [`Server::resume`] took.
pub(super) enum Outcome {
    /// A written reply of this length.
    Reply(u32),
    /// A SETLKW that waits for its lock, completed later.
    Parked,
    /// Slow host work; see [`SlowRequest`].
    Slow(SlowRequest),
    /// A request deferred to the worker, with nothing of it served.
    Deferred(Request),
}

/// A request with slow host work left, which runs with the server unlocked.
///
/// [`Server::serve`] prepares the work under the server's lock and returns it
/// as [`Outcome::Slow`]. [`run`](Self::run) makes the host calls with the
/// server unlocked, on files the work holds itself. [`Server::resume`] takes
/// the result under the lock again and returns the reply or the next step. A
/// request whose activation ended is abandoned between two steps, with
/// [`Server::abandon`] or [`Server::abandon_output`].
pub(super) struct SlowRequest {
    /// The request's `unique`, for its reply.
    unique: u64,
    /// The request's opcode, for the statistics.
    opcode: u32,
    /// When the request began, for the statistics.
    started: std::time::Instant,
    /// The buffers the reply goes to.
    output: Vec<(u64, u32)>,
    /// What is left to do.
    work: SlowWork,
}

/// The host work of a [`SlowRequest`] request.
enum SlowWork {
    /// A sync of one file, for an FSYNC or an FSYNCDIR.
    Sync { file: Arc<File>, flags: u32 },
    /// A sync of one open file of a SYNCFS, with the handles still to sync.
    SyncHandle { file: Arc<File>, syncfs: Syncfs },
    /// A sync of the export's volume, the last step of a SYNCFS.
    SyncVolume { root: OwnedFd, syncfs: Syncfs },
    /// A copy of up to `len` bytes between two files.
    Copy {
        source: Arc<File>,
        target: Arc<File>,
        source_offset: u64,
        target_offset: u64,
        len: u64,
    },
    /// The zeroing of a file from `start` to `end`, [`ZERO_STEP_LEN`] bytes a
    /// step.
    Zero {
        file: Arc<File>,
        start: u64,
        end: u64,
    },
    /// The wait for the listing a readahead worker is preparing, for the
    /// READDIRPLUS in `request` from queue `queue_idx`.
    Listing {
        wait: ListingWait,
        request: Request,
        queue_idx: usize,
        queue_size: u16,
        head: u16,
    },
}

/// A FALLOCATE request, with the file its handle names.
struct Fallocate {
    file: Arc<File>,
    offset: u64,
    length: u64,
    mode: u32,
}

/// How an open truncates its file.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Truncation {
    /// By the host's open, with the flags the guest sent. An open that does not
    /// truncate is of this kind too.
    ByHost,
    /// Through the descriptor, once the open has it; see
    /// [`Server::try_truncate`].
    ByDescriptor,
    /// By the worker, to which the request is deferred unopened.
    Deferred,
}

impl Truncation {
    /// Returns the open `flags` for the host's open.
    fn host_flags(self, flags: u32) -> u32 {
        match self {
            Self::ByDescriptor => flags & !LINUX_O_TRUNC,
            Self::ByHost | Self::Deferred => flags,
        }
    }
}

/// The progress of a SYNCFS.
struct Syncfs {
    /// The handles still to sync, as `(is_dir, fh)` pairs.
    rest: Vec<(bool, u64)>,
    /// The first failure. The reply reports it only after every handle and the
    /// volume are synced, since stopping at it would skip the volume's sync
    /// when a write already failed to reach the disk.
    failed: Option<i32>,
    /// Whether the volume is synced after the handles.
    volume: bool,
}

/// The result of a [`SlowRequest`]'s host work, with what its reply needs.
pub(super) struct SlowOutput {
    /// The request's `unique`.
    unique: u64,
    /// The request's opcode.
    opcode: u32,
    /// When the request began.
    started: std::time::Instant,
    /// The buffers the reply goes to.
    output: Vec<(u64, u32)>,
    /// What the step produced.
    step: WorkOutput,
}

/// What a step of a [`SlowRequest`]'s host work produced.
enum WorkOutput {
    /// The request's reply payload or errno.
    Finished(Result<Vec<u8>, i32>),
    /// A SYNCFS with one more handle synced.
    HandleSynced(Syncfs),
    /// A SYNCFS with its volume synced, or with the volume's sync failed.
    VolumeSynced { synced: bool, syncfs: Syncfs },
    /// A range zeroed up to `start`, with the rest of it to `end` still to
    /// zero.
    Zeroed {
        file: Arc<File>,
        start: u64,
        end: u64,
    },
    /// The end of the wait for a listing, with the READDIRPLUS to serve.
    Listed {
        request: Request,
        queue_idx: usize,
        queue_size: u16,
        head: u16,
    },
}

impl SlowRequest {
    /// Makes the host calls of the next step of the request.
    pub(super) fn run(self) -> SlowOutput {
        let SlowRequest {
            unique,
            opcode,
            started,
            output,
            work,
        } = self;
        let step = match work {
            SlowWork::Sync { file, flags } => {
                WorkOutput::Finished(sync_file(&file, flags).map(|()| Vec::new()))
            }
            SlowWork::SyncHandle { file, mut syncfs } => {
                if let Err(err) = file.sync_all() {
                    syncfs.failed.get_or_insert(io_errno(err));
                }
                WorkOutput::HandleSynced(syncfs)
            }
            SlowWork::SyncVolume { root, mut syncfs } => {
                let synced = match sync_volume(root.as_fd()) {
                    Ok(()) => true,
                    Err(err) => {
                        syncfs.failed.get_or_insert(io_errno(err));
                        false
                    }
                };
                WorkOutput::VolumeSynced { synced, syncfs }
            }
            SlowWork::Copy {
                source,
                target,
                source_offset,
                target_offset,
                len,
            } => WorkOutput::Finished(copy_range(
                &source,
                &target,
                source_offset,
                target_offset,
                len,
            )),
            SlowWork::Zero { file, start, end } => {
                let step_end = end.min(start.saturating_add(ZERO_STEP_LEN));
                match zero_range(&file, start, step_end) {
                    Ok(()) if step_end < end => WorkOutput::Zeroed {
                        file,
                        start: step_end,
                        end,
                    },
                    result => WorkOutput::Finished(result.map(|()| Vec::new())),
                }
            }
            SlowWork::Listing {
                wait,
                request,
                queue_idx,
                queue_size,
                head,
            } => {
                wait.wait();
                WorkOutput::Listed {
                    request,
                    queue_idx,
                    queue_size,
                    head,
                }
            }
        };
        SlowOutput {
            unique,
            opcode,
            started,
            output,
            step,
        }
    }
}

/// The kind of slow host work a request has.
#[derive(Clone, Copy)]
enum SlowKind {
    Fsync,
    FsyncDir,
    Syncfs,
    ZeroRange,
    Copy,
}

impl SlowKind {
    /// Returns the kind of a request with `opcode`, or `None` for a request
    /// that is served whole under the server's lock.
    ///
    /// `fallocate_mode` is the mode of a FALLOCATE. Only one that zeroes a
    /// range writes for long; the other modes are quick.
    fn of(opcode: u32, fallocate_mode: Option<u32>) -> Option<Self> {
        match opcode {
            FSYNC => Some(Self::Fsync),
            FSYNCDIR => Some(Self::FsyncDir),
            SYNCFS => Some(Self::Syncfs),
            FALLOCATE => fallocate_mode
                .is_some_and(|mode| mode & FALLOC_FL_ZERO_RANGE != 0)
                .then_some(Self::ZeroRange),
            COPY_FILE_RANGE => Some(Self::Copy),
            _ => None,
        }
    }
}

/// Copies up to `len` bytes from `source` at `source_offset` to `target` at
/// `target_offset`.
///
/// Returns the reply of a COPY_FILE_RANGE with the count of bytes copied, or
/// the errno of the read or write that failed.
fn copy_range(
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
            .map_err(io_errno)?;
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
                .map_err(io_errno)?;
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

/// The wait for a listing that a readahead worker is preparing.
struct ListingWait {
    /// The readahead's state.
    state: Arc<ReadaheadShared>,
    /// The directory being listed.
    path: PathBuf,
}

impl ListingWait {
    /// Waits for the listing to be ready, for up to [`READAHEAD_WAIT`].
    fn wait(self) {
        let guard = self.state.lock.lock().unwrap();
        drop(self.state.wait_for(guard, &self.path));
    }
}

/// A parked SETLKW that [`Server::retry_lock_waiters`] answered.
pub(super) struct LockAnswer {
    /// The index of the request's queue.
    pub(super) queue_idx: usize,
    /// The head of its chain.
    pub(super) head: u16,
    /// The length of the reply written to the chain.
    pub(super) len: u32,
}

impl LockWaiter {
    /// How many entries of a queue of `size` the waiters may hold between them:
    /// a quarter of the ring. A chain counts as many entries as it has buffers,
    /// in an indirect table too, because the driver uses the descriptor table
    /// whenever it cannot allocate an indirect one. The three quarters left
    /// hold the largest request `init` offers with room to spare.
    fn cap(size: u16) -> usize {
        usize::from(size / 4)
    }
}

/// An open file description on the host that several handles share.
///
/// An open of an unlinked file duplicates a handle's descriptor, and the
/// handles then share the description and its POSIX locks. Each of them holds
/// an [`Arc`] of this, so the last one left knows that it is the last.
struct SharedDescription {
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
    fn record_lock(&self) {
        self.locked.store(true, Ordering::Relaxed);
    }

    /// Returns whether `description` belongs to one handle only.
    fn is_last(description: &Arc<Self>) -> bool {
        Arc::strong_count(description) == 1
    }
}

/// An open file of the guest, made by an OPEN or a CREATE.
struct FileHandle {
    /// The open file, which a slow request in progress can keep open after the
    /// handle is released.
    file: Arc<File>,
    writable: bool,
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
    path: PathBuf,
    temporary_path: Option<PathBuf>,
    /// The FUSE node this handle was opened for. A node the guest unlinks
    /// while holding it open loses its paths but keeps its handles, and every
    /// later request that names the node is answered through one of them.
    node: u64,
    /// Whether a POSIX lock request was made through this handle.
    ///
    /// The Linux client sends no F_UNLCK for a POSIX lock when the file is
    /// closed: `fuse_setlk` skips `FL_CLOSE_POSIX`, and it asks for
    /// `FUSE_RELEASE_FLOCK_UNLOCK` only for flock. The lock therefore belongs
    /// to the host descriptor and goes when it is closed, so a descriptor that
    /// has served a lock request is closed at RELEASE instead of parked.
    locked: bool,
    /// The open file description that the handle shares with other handles, or
    /// `None` for a handle with a description of its own.
    shared_description: Option<Arc<SharedDescription>>,
}

impl FileHandle {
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
struct HandleAttrs {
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
    fn of(meta: &Stat) -> Self {
        Self {
            key: (meta.dev(), meta.ino()),
            mode: meta.mode(),
            uid: meta.uid(),
            gid: meta.gid(),
            ctime: (meta.ctime(), meta.ctime_nsec()),
        }
    }
}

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
struct ParkedFd {
    file: File,
    /// The open flags this descriptor carries, masked to the ones that change
    /// what reads and writes through it do. A descriptor is reused only for an
    /// open that asks for exactly these.
    flags: u32,
    attrs: HandleAttrs,
    /// The stamp of this entry's live appearance in `ParkedCache::order`.
    tick: u64,
}

/// What a handler produced. `Direct` means the handler already placed its
/// payload in the guest's output descriptors, past the reply header, and
/// `serve_ready` has nothing left to copy.
enum Reply {
    Buffered(Vec<u8>),
    Direct(usize),
    /// Slow host work of a prepared request, which runs with the server
    /// unlocked. `started` is when the request began.
    Slow {
        unique: u64,
        started: std::time::Instant,
        work: SlowWork,
    },
    /// No reply, because the handler left the request to the worker.
    Deferred,
}

#[derive(Clone, Copy)]
struct RequestContext {
    uid: u32,
    gid: u32,
}

#[derive(Clone, Copy)]
struct GuestAttr {
    mode: u32,
    uid: u32,
    gid: u32,
}

/// One directory entry captured at OPENDIR time.
#[derive(Clone)]
struct DirEntryInfo {
    name: OsString,
    /// `d_ino` from the same dirent; free on both macOS and Linux, unlike a
    /// stat, so plain (non-plus) READDIR never needs one for the inode number
    /// it reports.
    ino: u64,
    /// The readdir type byte from `d_type` at opendir time, and `0`
    /// (DT_UNKNOWN) when the host had none and a stat is genuinely required.
    dtype: u32,
}

/// An open directory of the guest, with the entries its READDIR pages through.
struct DirHandle {
    /// The descriptor that FSYNCDIR syncs, which a slow request in progress can
    /// keep open after the handle is released.
    file: Arc<File>,
    /// The entries of the directory, read when the handle was opened.
    entries: Vec<DirEntryInfo>,
}

/// The listing a readdir with fh 0 pages through, with whatever a readahead
/// worker prepared for its entries.
struct Fh0Listing {
    entries: Vec<DirEntryInfo>,
    /// Stat and stored guest attribute of `entries[i + 2]`, when the
    /// listing came from [`Readahead`]. Empty otherwise.
    prepared: Vec<(Stat, Option<GuestAttr>)>,
    /// When a worker read `prepared`, on [`clock_with_sleep`]. Past the
    /// share's attribute timeout the entries are stat'd afresh.
    prepared_at: Option<std::time::Duration>,
}

/// One host entry a readahead worker prepared.
struct PreparedEntry {
    info: DirEntryInfo,
    meta: Stat,
    guest: Option<GuestAttr>,
}

/// A directory listing a readahead worker prepared, with the change time
/// the directory had when it was read.
struct PreparedDir {
    ctime: (i64, i64),
    /// When the worker read the listing, on [`clock_with_sleep`]. The
    /// directory's change time does not move when a child's contents change,
    /// so the age is what bounds how stale a prepared stat can be.
    read_at: std::time::Duration,
    entries: Vec<PreparedEntry>,
}

/// Returns the time since an arbitrary point, counting the time the host
/// spent asleep.
///
/// A prepared stat is aged on this clock. `Instant` on macOS stops while the
/// host sleeps, so a listing prepared before a lid close would come back
/// from it no older than it went in.
fn clock_with_sleep() -> std::time::Duration {
    #[cfg(target_os = "macos")]
    const CLOCK: libc::clockid_t = libc::CLOCK_MONOTONIC;
    #[cfg(not(target_os = "macos"))]
    const CLOCK: libc::clockid_t = libc::CLOCK_BOOTTIME;
    let mut now = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `now` is a valid `timespec` for the call to fill, and `CLOCK`
    // is a clock this platform has, so the call cannot fail.
    unsafe { libc::clock_gettime(CLOCK, &mut now) };
    std::time::Duration::new(now.tv_sec as u64, now.tv_nsec as u32)
}

/// Listings paged through with fh 0 that the device keeps at once.
const FH0_LISTINGS_MAX: usize = 64;

/// Prepared listings a readahead holds unconsumed. Past this, the oldest
/// goes.
const READAHEAD_MAX_DIRS: usize = 256;

/// Directories queued for the workers at once. Past this, the one queued
/// earliest goes, which is the one a walk reaches last.
///
/// A queued directory holds its parent's descriptor, shared with its siblings,
/// so this also bounds the descriptors the queue holds. They are not in the
/// descriptor budget; see [`UNBUDGETED_DESCRIPTORS`].
const READAHEAD_MAX_QUEUED: usize = 64;

/// Subdirectories a worker queues from one directory it prepared, the first
/// in listing order. The serving thread queues the rest as the guest pages
/// through the directory. Half the queue, so a wide directory leaves room
/// for the siblings queued before it.
const READAHEAD_SUBDIRS_PER_DIR: usize = READAHEAD_MAX_QUEUED / 2;

/// How many levels below a served listing the workers walk on their own.
/// The serving thread's requests are level 0; the subdirectories a worker
/// finds while preparing a level-n directory are level n + 1.
const READAHEAD_DEPTH: u8 = 3;

/// Worker threads a readahead runs. Two measured better than one or
/// three: one falls behind a walk, three take CPU from the vCPUs.
const READAHEAD_WORKERS: usize = 2;

/// The most descriptors one export holds outside the descriptor budget.
///
/// They are its root, the two ends of the pipe that wakes its worker, a parent
/// for each directory queued for readahead, two for each readahead worker while
/// it opens a directory, four for the request being served, and two for the
/// slow request its worker runs meanwhile. A SETATTR that truncates a file by
/// name holds four: the directory it walked to, a duplicate of it, the file,
/// and the file opened for the truncate. A COPY_FILE_RANGE keeps its two files
/// open while it copies, even after the guest releases their handles.
pub(crate) const UNBUDGETED_DESCRIPTORS: usize = 9 + READAHEAD_MAX_QUEUED + 2 * READAHEAD_WORKERS;

/// The offset of the name in the arguments of a CREATE, after its two flag
/// words, its mode and its umask.
const CREATE_NAME_OFFSET: usize = 16;

/// The most bytes one COPY_FILE_RANGE copies.
///
/// A request that asks for more gets this many bytes copied and their count
/// back, as the call allows, and the guest asks again for the rest. The limit
/// bounds how long one request occupies the worker.
const MAX_COPY_LEN: u64 = 64 << 20;

/// The most bytes one step of the zeroing of a range writes.
///
/// The bound keeps a step short. The worker serves the requests that wait for
/// it, and sees the end of the activation, only between two steps.
const ZERO_STEP_LEN: u64 = 64 << 20;

/// How long a thread spins before it parks. A parked thread on macOS wakes
/// tens of microseconds after it is signaled, which is longer than a small
/// directory takes to prepare.
const READAHEAD_SPIN: std::time::Duration = std::time::Duration::from_micros(150);

/// The longest the serving thread waits for a listing a worker is
/// preparing before it reads the directory itself.
const READAHEAD_WAIT: std::time::Duration = std::time::Duration::from_millis(20);

/// What the readahead threads share. The two counters let a thread spin
/// on a change without taking the lock: `posted` moves when a request is
/// queued or a cache slot frees, `completed` when a worker finishes a
/// directory.
struct ReadaheadShared {
    lock: Mutex<ReadaheadState>,
    work: std::sync::Condvar,
    done: std::sync::Condvar,
    posted: AtomicU64,
    completed: AtomicU64,
    /// Set with `ReadaheadState::stopped`, for a worker in the middle of a
    /// directory to read without the lock.
    stopping: AtomicBool,
}

impl ReadaheadShared {
    /// Waits up to [`READAHEAD_WAIT`] for the workers to finish the listing of
    /// `path`.
    ///
    /// Returns the state locked again. It spins for [`READAHEAD_SPIN`] first,
    /// since a listing is often ready within that.
    fn wait_for<'a>(
        &'a self,
        mut guard: MutexGuard<'a, ReadaheadState>,
        path: &Path,
    ) -> MutexGuard<'a, ReadaheadState> {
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

    /// Tells the workers to exit. A worker reading a directory leaves it at
    /// the next entry.
    ///
    /// It runs from [`Readahead`]'s drop too, so it does not panic on a lock a
    /// worker's panic poisoned. Each worker panics in turn when it takes that
    /// lock.
    fn stop(&self) {
        self.stopping.store(true, Ordering::Release);
        if let Ok(mut state) = self.lock.lock() {
            state.stopped = true;
        }
        self.posted.fetch_add(1, Ordering::Release);
        self.work.notify_all();
    }
}

/// Stops a device's readahead workers without taking the server's lock.
///
/// `boot` stops the workers after the guest has powered off, and the share's
/// worker may still hold the server then, stuck in a host call. Stopping
/// through the server would wait for it and never reach the deadline that
/// reports it.
pub struct ReadaheadStop(Arc<ReadaheadShared>);

impl ReadaheadStop {
    /// Tells the workers to exit. It returns at once; `boot` joins them.
    pub fn stop(&self) {
        self.0.stop();
    }
}

/// A directory queued for a worker.
///
/// The worker opens `name` under `parent`, the descriptor the directory was
/// listed through, so no thread here turns a path into a file. It does so
/// when it takes the entry, outside the lock.
struct QueuedDir {
    path: PathBuf,
    parent: Arc<OwnedFd>,
    name: CString,
    /// The level below a served listing, 0 for the serving thread's own
    /// requests.
    depth: u8,
}

struct ReadaheadState {
    /// Directories to prepare, most recent last, at most
    /// [`READAHEAD_MAX_QUEUED`]. Workers take from the end: a walk descends
    /// into the directory it listed last, so the most recent request is the
    /// one the guest asks for next.
    queue: VecDeque<QueuedDir>,
    /// Prepared directories in insertion order, for eviction.
    order: VecDeque<PathBuf>,
    in_flight: std::collections::HashSet<PathBuf>,
    /// Queued or in-flight directories already served, read by the serving
    /// thread or taken prepared. A worker drops them when it reaches them
    /// or finishes reading them.
    skip: std::collections::HashSet<PathBuf>,
    cache: HashMap<PathBuf, PreparedDir>,
    generation: u64,
    stopped: bool,
}

impl ReadaheadState {
    /// Queues `dir` as the next to prepare.
    ///
    /// A directory already queued moves to the top and keeps the shallower
    /// of its two depths, so it is not prepared twice. A full queue drops the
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
            // Queued with the descriptor this directory was read through. The
            // worker opens the one name there, so it never walks the path from
            // the root.
            self.push(QueuedDir {
                path: child,
                parent: Arc::clone(dir_fd),
                name,
                depth,
            });
        }
    }

    /// Removes and returns the prepared listing of `path`, if any, and marks
    /// it served.
    fn take_prepared(&mut self, path: &Path) -> Option<PreparedDir> {
        let prepared = self.cache.remove(path)?;
        if let Some(pos) = self.order.iter().position(|queued| queued == path) {
            self.order.remove(pos);
        }
        self.mark_served(path);
        Some(prepared)
    }

    /// Records that the serving thread has served `path`, so a worker drops
    /// a queued request for it or a result it is still reading.
    ///
    /// Only a path a worker would reach is recorded, so `skip` holds no more
    /// than the queue and the directories in flight.
    fn mark_served(&mut self, path: &Path) {
        if self.in_flight.contains(path) || self.queue.iter().any(|queued| queued.path == path) {
            self.skip.insert(path.to_owned());
        }
    }
}

/// Prepares directory listings on worker threads ahead of the READDIRPLUS
/// that asks for them.
///
/// A tree walk lists a directory, then each subdirectory it found. The
/// serving thread sends those subdirectories here while it answers for the
/// parent. A worker stats every entry of a directory and reads its stored
/// guest attribute, then requests the subdirectories it found, so the
/// workers walk ahead of the guest. At most [`READAHEAD_MAX_QUEUED`]
/// directories wait to be prepared and [`READAHEAD_MAX_DIRS`] prepared
/// listings wait to be taken. A prepared listing is used once, and only when
/// the directory's change time still matches, so a host-side create, unlink
/// or rename in between discards it. Its stats are served only while they
/// are younger than the share's attribute timeout; see
/// [`Server::prepared_is_fresh`]. Every request that changes the share clears
/// the cache and bumps the generation, and a worker drops a listing it began
/// under an older generation.
struct Readahead {
    state: Arc<ReadaheadShared>,
    hits: AtomicU64,
    waits: AtomicU64,
    misses: AtomicU64,
}

impl Readahead {
    fn new() -> Self {
        let state = Arc::new(ReadaheadShared {
            lock: Mutex::new(ReadaheadState {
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
    fn workers(&self) -> Vec<impl FnOnce() + Send + 'static> {
        (0..READAHEAD_WORKERS)
            .map(|_| {
                let state = Arc::clone(&self.state);
                move || Self::worker(&state)
            })
            .collect()
    }

    /// Returns a handle that stops the workers.
    fn stopper(&self) -> ReadaheadStop {
        ReadaheadStop(Arc::clone(&self.state))
    }

    fn worker(state: &ReadaheadShared) {
        let ReadaheadShared {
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
                // Spin before parking: the next request usually follows
                // within the time a parked wakeup takes. The spin reads
                // the counter only, so it does not contend for the lock.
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
            let dir_fd = open_entry_nofollow(parent.as_fd(), &name)
                .ok()
                .map(Arc::new);
            drop(parent);
            let prepared = dir_fd
                .as_ref()
                .and_then(|fd| prepare_dir(fd.as_fd(), stopping));
            guard = lock.lock().unwrap();
            guard.in_flight.remove(&path);
            // The serving thread stopped waiting for this one and read the
            // directory itself.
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

    /// Asks a worker to prepare the directory `name` names under `parent`.
    ///
    /// `path` names it for the cache. The worker opens it under `parent`,
    /// so it never resolves the path itself.
    fn request(&self, path: PathBuf, parent: Arc<OwnedFd>, name: CString) {
        let mut guard = self.state.lock.lock().unwrap();
        if guard.cache.contains_key(&path) || guard.in_flight.contains(&path) {
            return;
        }
        // A request from the serving thread is for a directory the guest
        // is about to ask for, whether or not it was served before.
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
    fn listing_wait(&self, path: &Path) -> Option<ListingWait> {
        let guard = self.state.lock.lock().unwrap();
        guard.in_flight.contains(path).then(|| ListingWait {
            state: Arc::clone(&self.state),
            path: path.to_path_buf(),
        })
    }

    /// Counts a request that waited for a listing.
    fn count_wait(&self) {
        self.waits.fetch_add(1, Ordering::Relaxed);
    }

    /// Removes and returns the prepared listing of `path`, or `None` when it is
    /// not ready.
    fn take(&self, path: &Path) -> Option<PreparedDir> {
        let mut guard = self.state.lock.lock().unwrap();
        if let Some(prepared) = guard.take_prepared(path) {
            return Some(prepared);
        }
        // Not prepared: the serving thread reads it, so a worker drops a queued
        // request for it and a result that arrives late.
        guard.mark_served(path);
        None
    }

    /// Counts a listing the serving thread started, as a hit when it served
    /// the prepared stats and as a miss when it stat'd the entries itself, a
    /// listing whose prepared stats were stale included.
    fn count(&self, hit: bool) {
        let counter = if hit { &self.hits } else { &self.misses };
        counter.fetch_add(1, Ordering::Relaxed);
    }

    /// Drops every prepared listing and every request in flight.
    fn invalidate(&self) {
        let mut guard = self.state.lock.lock().unwrap();
        guard.generation += 1;
        guard.queue.clear();
        guard.skip.clear();
        guard.cache.clear();
        guard.order.clear();
    }

    /// Returns `(hits, waits, misses)` since boot: listings served prepared,
    /// waits in [`Self::take`] for one in flight, and listings read from the
    /// host. See [`Self::count`].
    pub fn stats(&self) -> (u64, u64, u64) {
        (
            self.hits.load(Ordering::Relaxed),
            self.waits.load(Ordering::Relaxed),
            self.misses.load(Ordering::Relaxed),
        )
    }

    /// Prepares `path` on the calling thread, for tests that need the
    /// listing in place before the next request.
    #[cfg(test)]
    fn prepare_now(&self, path: &Path) {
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

/// Reads and stats a directory through `dir_fd`, for a worker to hold until
/// the guest asks for it, or `None` when it cannot be read or `stopping` is
/// set.
///
/// Every host call here is against `dir_fd` or a descriptor opened from it,
/// so a worker running beside the guest resolves no names of its own.
fn prepare_dir(dir_fd: BorrowedFd<'_>, stopping: &AtomicBool) -> Option<PreparedDir> {
    let dir_meta = Stat::of_fd(dir_fd).ok()?;
    // `read_dir_at` takes its descriptor over, so it gets a dup and the
    // caller's stays open for the stats below and for the descent.
    let listing = read_dir_at(dup_cloexec(dir_fd).ok()?).ok()?;
    let mut entries = Vec::with_capacity(listing.len());
    for info in listing {
        // Checked per entry, so a worker in a large directory when the guest
        // powers off exits within `boot`'s deadline.
        if stopping.load(Ordering::Acquire) {
            return None;
        }
        let Ok(name) = CString::new(info.name.as_bytes()) else {
            continue;
        };
        let Ok(meta) = Stat::at(dir_fd, &name) else {
            continue;
        };
        #[cfg(target_os = "macos")]
        let guest = open_entry_nofollow(dir_fd, &name)
            .ok()
            .and_then(|fd| stored_guest_attr(fd.as_fd()));
        #[cfg(not(target_os = "macos"))]
        let guest = None;
        entries.push(PreparedEntry { info, meta, guest });
    }
    // Listing order, which is the order a walk descends in.
    entries.sort_by(|left, right| left.info.name.as_bytes().cmp(right.info.name.as_bytes()));
    Some(PreparedDir {
        ctime: (dir_meta.ctime(), dir_meta.ctime_nsec()),
        read_at: clock_with_sleep(),
        entries,
    })
}

/// Returns whether an OPEN with these `fuse_open_in` flags may change the
/// file, by writing to it, truncating it or clearing its set-id bits.
fn open_wants_write(flags: u32, open_flags: u32) -> bool {
    flags & LINUX_O_ACCMODE != 0
        || flags & LINUX_O_TRUNC != 0
        || open_flags & FUSE_OPEN_KILL_SUIDGID != 0
}

/// Returns whether a request of `opcode` with `payload` leaves the share
/// unchanged, so a prepared listing stays valid across it.
///
/// An OPEN is read-only when it asks for no write. A payload too short to
/// say is taken as a write.
fn request_is_read_only(opcode: u32, payload: &[u8]) -> bool {
    if opcode == OPEN {
        return match (get_u32(payload, 0), get_u32(payload, 4)) {
            (Some(flags), Some(open_flags)) => !open_wants_write(flags, open_flags),
            _ => false,
        };
    }
    matches!(
        opcode,
        LOOKUP
            | FORGET
            | GETATTR
            | READLINK
            | READ
            | STATFS
            | RELEASE
            | FSYNC
            | GETXATTR
            | LISTXATTR
            | FLUSH
            | INIT
            | OPENDIR
            | READDIR
            | RELEASEDIR
            | FSYNCDIR
            | GETLK
            | SETLK
            | SETLKW
            | IOCTL
            | INTERRUPT
            | ACCESS
            | DESTROY
            | POLL
            | BATCH_FORGET
            | READDIRPLUS
            | LSEEK
            | SYNCFS
            | STATX
    )
}

/// A guest-created Unix socket, held in the device rather than on the host. See
/// `Server::sockets`.
#[derive(Clone, Copy)]
struct SocketNode {
    /// `S_IFSOCK` and the permission bits. Kept here so `chmod` on a socket
    /// works: a caller may well insist on 0700 before it will use one.
    mode: u32,
    uid: u32,
    gid: u32,
    /// Stable for the socket's whole life. A guest that looks the path up
    /// again after its cache is dropped has to arrive at the same inode, or
    /// the socket the server is bound to becomes unreachable.
    ino: u64,
    /// Seconds and nanoseconds since the epoch, reported for all three of
    /// atime, mtime and ctime.
    ///
    /// There is no host file to read a time off, and reporting zero -- which
    /// this did at first -- dates every socket to 1 January 1970. That is
    /// visibly wrong in a listing and worse than cosmetic for anything that
    /// ages or sorts what it finds in a directory, `/tmp` reapers being the
    /// obvious example.
    time: (u64, u32),
}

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

/// The `st_dev` synthetic inodes are numbered under.
///
/// `inode_ids` is keyed by the host's `(dev, ino)`, so a synthetic node needs
/// a device number no `stat` can return. macOS `dev_t` is 32-bit, so the top
/// of the 64-bit space cannot collide.
const SOCKET_DEV: u64 = u64::MAX;

struct Node {
    key: (u64, u64),
    paths: Vec<PathBuf>,
    lookups: u64,
    /// How many open file handles name this node. FORGET is the most frequent
    /// request a build sends, and both it and every unlink ask whether the
    /// node is still held; counting here answers that without walking the
    /// handle table each time.
    open_handles: u64,
    /// Cached `com.nofire.hvi.linux-attr`. `Some(None)` means "checked, not
    /// present" so a miss costs no syscall either. Invalidated whenever this
    /// module writes the xattr or changes ownership/mode. macOS only; on
    /// Linux `guest_attr` has no xattr path, so this is simply never filled.
    guest_attr: Option<Option<GuestAttr>>,
}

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
    map: HashMap<u64, ParkedFd>,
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
            ParkedFd {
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
    fn take_if(
        &mut self,
        node: u64,
        predicate: impl FnOnce(&ParkedFd) -> bool,
    ) -> Option<ParkedFd> {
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
struct ExportDescriptors {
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

impl ExportDescriptors {
    fn new(parked_limit: usize) -> Self {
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
pub(crate) struct DescriptorBudget {
    /// The most descriptors the exports may hold together, fixed when the VM
    /// starts.
    limit: usize,
    /// Every export that draws on this budget.
    ///
    /// It is locked before an export's parked cache and never after one, so the
    /// order is always the same.
    exports: Mutex<Vec<Arc<ExportDescriptors>>>,
    /// Whether the budget has refused a request, so that is logged once.
    refused: AtomicBool,
    /// The limit that bounds the budget.
    bound: Bound,
}

impl DescriptorBudget {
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
    fn exports(&self) -> MutexGuard<'_, Vec<Arc<ExportDescriptors>>> {
        self.exports.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn register(&self, export: Arc<ExportDescriptors>) {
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
    fn reclaim(&self, own: &Arc<ExportDescriptors>, exclusive: usize) -> bool {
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
    fn evict_other(&self, own: &Arc<ExportDescriptors>) -> bool {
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
    /// Listings guests page through with fh 0, by node. A guest that
    /// stopped opening directories pages through a listing over several
    /// requests, and a walk reads a subdirectory before it finishes its
    /// parent, so several are open at once. Each is read once and kept
    /// across the guest's own changes, as a handle's snapshot is, so the
    /// offsets the guest holds stay valid. There are at most
    /// [`FH0_LISTINGS_MAX`]; see [`Self::make_room_for_fh0_listing`] for which
    /// one goes.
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
    /// Its caches are sized from that budget: [`parked_limit`] of it for parked
    /// descriptors, and for cached directories [`dir_cache_limit`] of its share
    /// among the VM's exports.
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
            dir_cache_limit(budget.limit() / exports.max(1)),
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
        let own = Arc::new(ExportDescriptors::new(parked_limit(budget.limit())));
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

    /// Drops every prepared listing and the prepared stats of every fh-0
    /// listing, for a request that may change what they describe.
    ///
    /// A listing being paged through keeps its entries, so the offsets the
    /// guest holds stay valid, as they do for a handle's snapshot. Only its
    /// remaining pages are stat'd afresh.
    fn drop_prepared(&mut self) {
        self.readahead.invalidate();
        for listing in self.fh0_listings.values_mut() {
            listing.prepared.clear();
            listing.prepared_at = None;
        }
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

    /// Whether a SETLKW is parked waiting for its lock.
    pub(crate) fn has_lock_waiters(&self) -> bool {
        !self.lock_waiters.is_empty()
    }

    /// Repeats every parked SETLKW once, without blocking.
    ///
    /// Returns the waiters it answered, with their replies written, and whether
    /// one is still waiting. A waiter whose handle is gone is answered EBADF. A
    /// waiter whose queue is not marked in `ready` is dropped, since its chain
    /// went with the queue.
    pub(super) fn retry_lock_waiters(
        &mut self,
        mem: &GuestRam,
        ready: [bool; NUM_QUEUES],
    ) -> (Vec<LockAnswer>, bool) {
        let mut answers = Vec::new();
        let waiters = std::mem::take(&mut self.lock_waiters);
        for waiter in waiters {
            if !ready[waiter.queue_idx] {
                continue;
            }
            let answer = match self.handles.get(&waiter.fh) {
                None => Err(EBADF),
                Some(handle) => match try_lock(&handle.file, waiter.call) {
                    Ok(()) => Ok(()),
                    Err(Some(errno)) => Err(errno),
                    Err(None) => {
                        self.lock_waiters.push(waiter);
                        continue;
                    }
                },
            };
            if answer.is_ok() {
                self.note_posix_lock(waiter.fh, waiter.call);
            }
            let response = match answer {
                Ok(()) => success_response(waiter.unique, &[]),
                Err(errno) => error_response(waiter.unique, errno),
            };
            answers.push(LockAnswer {
                queue_idx: waiter.queue_idx,
                head: waiter.head,
                len: Self::write_reply(mem, &waiter.output, &response),
            });
        }
        (answers, !self.lock_waiters.is_empty())
    }

    /// Returns whether `request` has host work that can take long.
    ///
    /// That is a sync, a copy, the zeroing of a range, or a READDIRPLUS of a
    /// directory whose listing a readahead worker is still preparing.
    pub(super) fn has_slow_work(&self, request: &Request) -> bool {
        request.slow.is_some()
            || self
                .listing_in_flight(request.nodeid, request.listing)
                .is_some()
    }

    /// Returns whether the server can keep one more request for the worker,
    /// from a queue with `queue_size` entries.
    ///
    /// A driver has at most a queue's worth of requests in flight. Without the
    /// bound, a driver that makes the same chain available again and again
    /// would get a request kept for each time.
    pub(super) fn can_defer(&self, queue_size: u16) -> bool {
        self.deferred.len() < usize::from(queue_size)
    }

    /// Returns how an open with `flags` truncates its file.
    ///
    /// See "Truncation during slow work" in the docs of [`Server`].
    fn truncation(&self, flags: u32) -> Truncation {
        if self.slow_target.is_none() || flags & LINUX_O_TRUNC == 0 {
            Truncation::ByHost
        } else if flags & LINUX_O_ACCMODE == 0 {
            // An open for reading alone has no descriptor to truncate through.
            Truncation::Deferred
        } else {
            Truncation::ByDescriptor
        }
    }

    /// Truncates `file`, and returns whether it did.
    ///
    /// The file the slow request in progress writes is not truncated. Of the
    /// others, only a regular file is, as by the host's own open.
    fn try_truncate(&self, file: &File) -> Result<bool, i32> {
        let meta = Stat::of_file(file)?;
        if self.slow_target == Some((meta.dev(), meta.ino())) {
            return Ok(false);
        }
        if meta.is_file() {
            file.set_len(0).map_err(io_errno)?;
        }
        Ok(true)
    }

    /// Defers the request being served to the worker.
    ///
    /// Returns the errno for the handler to return, which no reply carries. The
    /// handler must not have changed the file or its name.
    fn defer_current(&mut self) -> i32 {
        self.deferring = true;
        EAGAIN
    }

    /// Keeps `request` for the worker.
    pub(super) fn defer(&mut self, request: Deferred) {
        self.deferred.push_back(request);
    }

    /// Returns whether a request is deferred to the worker.
    pub(super) fn has_deferred(&self) -> bool {
        !self.deferred.is_empty()
    }

    /// Removes and returns the oldest request deferred to the worker, or `None`
    /// when there is none.
    pub(super) fn take_deferred(&mut self) -> Option<Deferred> {
        self.deferred.pop_front()
    }

    /// Returns the wait for the listing that a READDIRPLUS of `node` would
    /// take, or `None` when no readahead worker is preparing it.
    ///
    /// `listing` is the request's handle and offset, and `None` for any other
    /// request. Only a request that begins a listing with no handle takes a
    /// wait. A directory the guest bound a socket in has none; see
    /// `fh0_listing_for`.
    fn listing_in_flight(&self, node: u64, listing: Option<(u64, u64)>) -> Option<ListingWait> {
        let (fh, offset) = listing?;
        if fh != 0 || !self.readahead_enabled() {
            return None;
        }
        if offset != 0 && self.fh0_listings.contains_key(&node) {
            return None;
        }
        let dir = self.node_path(node).ok()?;
        if self.has_socket(dir) {
            return None;
        }
        self.readahead.listing_wait(dir)
    }

    /// Returns whether the guest bound a socket in the directory `dir`.
    fn has_socket(&self, dir: &Path) -> bool {
        self.sockets
            .keys()
            .any(|socket_path| socket_path.parent() == Some(dir))
    }

    /// Serves `request`, which came in the chain `head` of queue `queue_idx`.
    ///
    /// The queue has `queue_size` entries. A request with slow host work
    /// returns as [`Outcome::Slow`] once the work is prepared; see
    /// [`SlowRequest`]. With `wait_for_listing`, the wait for a listing that a
    /// readahead worker is preparing is slow work too. Without it, the handler
    /// reads the directory itself when its listing is not ready.
    pub(super) fn serve(
        &mut self,
        mem: &GuestRam,
        queue_idx: usize,
        queue_size: u16,
        head: u16,
        request: Request,
        wait_for_listing: bool,
    ) -> Outcome {
        let wait = wait_for_listing
            .then(|| self.listing_in_flight(request.nodeid, request.listing))
            .flatten();
        if let Some(wait) = wait {
            return Outcome::Slow(SlowRequest {
                unique: request.unique,
                opcode: request.opcode,
                started: std::time::Instant::now(),
                output: Vec::new(),
                work: SlowWork::Listing {
                    wait,
                    request,
                    queue_idx,
                    queue_size,
                    head,
                },
            });
        }
        self.serve_ready(mem, queue_idx, queue_size, head, request)
    }

    /// Serves `request` with what the readahead has ready, without a wait for a
    /// listing.
    fn serve_ready(
        &mut self,
        mem: &GuestRam,
        queue_idx: usize,
        queue_size: u16,
        head: u16,
        request: Request,
    ) -> Outcome {
        let max_out: usize = request.output.iter().map(|(_, len)| *len as usize).sum();
        let reply = self.handle_fuse_desc(
            mem,
            &request.input,
            &request.output,
            max_out,
            request.opcode,
            request.slow,
        );
        let response = match reply {
            Reply::Deferred => return Outcome::Deferred(request),
            Reply::Direct(n) => return Outcome::Reply(n as u32),
            Reply::Slow {
                unique,
                started,
                work,
            } => {
                return Outcome::Slow(SlowRequest {
                    unique,
                    opcode: request.opcode,
                    started,
                    output: request.output,
                    work,
                })
            }
            Reply::Buffered(response) => response,
        };
        let Request { input, output, .. } = request;
        if let Some(pending) = self.lock_to_park.take() {
            let cap = LockWaiter::cap(queue_size);
            let held: usize = self
                .lock_waiters
                .iter()
                .filter(|w| w.queue_idx == queue_idx)
                .map(|w| w.descriptors)
                .sum();
            let descriptors = input.len() + output.len();
            if held + descriptors > cap {
                let response = error_response(pending.unique, ENOLCK);
                return Outcome::Reply(Self::write_reply(mem, &output, &response));
            }
            self.lock_waiters.push(LockWaiter {
                queue_idx,
                head,
                descriptors,
                output,
                unique: pending.unique,
                fh: pending.fh,
                call: pending.call,
            });
            return Outcome::Parked;
        }
        Outcome::Reply(Self::write_reply(mem, &output, &response))
    }

    /// Continues a slow request after a step of its host work.
    ///
    /// Returns the request answered, or with its next step of work.
    pub(super) fn resume(&mut self, mem: &GuestRam, slow: SlowOutput) -> Outcome {
        let SlowOutput {
            unique,
            opcode,
            started,
            output,
            step,
        } = slow;
        let next = match step {
            WorkOutput::Listed {
                request,
                queue_idx,
                queue_size,
                head,
            } => {
                self.readahead.count_wait();
                return self.serve_ready(mem, queue_idx, queue_size, head, request);
            }
            step => self.next_step(step),
        };
        let response = match next {
            Ok(Ok(work)) => {
                return Outcome::Slow(SlowRequest {
                    unique,
                    opcode,
                    started,
                    output,
                    work,
                })
            }
            Ok(Err(payload)) => success_response(unique, &payload),
            Err(errno) => error_response(unique, errno),
        };
        self.finish_slow_work(opcode, started);
        Outcome::Reply(Self::write_reply(mem, &output, &response))
    }

    /// Ends a slow request before a step of its host work, with no reply.
    pub(super) fn abandon(&mut self, slow: SlowRequest) {
        let unsynced = match &slow.work {
            SlowWork::SyncHandle { syncfs, .. } => syncfs.volume,
            SlowWork::SyncVolume { .. } => true,
            _ => false,
        };
        let listing = matches!(slow.work, SlowWork::Listing { .. });
        self.abandon_slow_work(slow.opcode, slow.started, unsynced, listing);
    }

    /// Ends a slow request after a step of its host work, with no reply.
    pub(super) fn abandon_output(&mut self, slow: SlowOutput) {
        let unsynced = match &slow.step {
            WorkOutput::HandleSynced(syncfs) => syncfs.volume,
            WorkOutput::VolumeSynced { synced, .. } => {
                self.host_syncs.fetch_add(1, Ordering::Relaxed);
                !synced
            }
            _ => false,
        };
        let listing = matches!(slow.step, WorkOutput::Listed { .. });
        if listing {
            self.readahead.count_wait();
        }
        self.abandon_slow_work(slow.opcode, slow.started, unsynced, listing);
    }

    /// Updates the server for a slow request that is abandoned.
    ///
    /// `unsynced` says that the request is a SYNCFS that did not sync the
    /// volume, which leaves the export unsynced. With `listing`, the request
    /// only waited for a listing, and nothing of the server changed for it.
    fn abandon_slow_work(
        &mut self,
        opcode: u32,
        started: std::time::Instant,
        unsynced: bool,
        listing: bool,
    ) {
        if unsynced {
            self.dirty = true;
        }
        if !listing {
            self.finish_slow_work(opcode, started);
        }
    }

    /// Updates the server after the last step of a slow request with `opcode`.
    fn finish_slow_work(&mut self, opcode: u32, started: std::time::Instant) {
        // The readahead workers could stat the file while the work changed it.
        if !request_is_read_only(opcode, &[]) {
            self.drop_prepared();
        }
        self.slow_target = None;
        self.note_op_time(opcode, started);
    }

    /// Returns the step of slow work after `step`, the request's reply payload
    /// as the inner error when none is left, or the request's errno.
    fn next_step(&mut self, step: WorkOutput) -> Result<Result<SlowWork, Vec<u8>>, i32> {
        match step {
            // `resume` serves the request that waited for a listing.
            WorkOutput::Listed { .. } => unreachable!("a listing wait has no next step"),
            WorkOutput::Finished(result) => result.map(Err),
            WorkOutput::HandleSynced(syncfs) => self.next_syncfs_step(syncfs),
            WorkOutput::Zeroed { file, start, end } => Ok(Ok(SlowWork::Zero { file, start, end })),
            WorkOutput::VolumeSynced { synced, syncfs } => {
                self.host_syncs.fetch_add(1, Ordering::Relaxed);
                // See `begin_syncfs`.
                if !synced {
                    self.dirty = true;
                }
                syncfs.failed.map_or(Ok(Err(Vec::new())), Err)
            }
        }
    }

    /// Returns the slow work of a request of `kind`, prepared.
    ///
    /// Preparing checks the request and clones the [`Arc`] of each file the
    /// work uses. The work then needs nothing of the server, and a RELEASE that
    /// the guest sends meanwhile does not close its files. The inner error is
    /// the reply payload of a request that has no slow work.
    fn prepare_slow_work(
        &mut self,
        kind: SlowKind,
        node: u64,
        input: &[u8],
    ) -> Result<Result<SlowWork, Vec<u8>>, i32> {
        match kind {
            SlowKind::Fsync => self.begin_fsync(input).map(Ok),
            SlowKind::FsyncDir => self.begin_fsync_dir(node, input).map(Ok),
            SlowKind::ZeroRange => self.begin_fallocate(input),
            SlowKind::Copy => self.begin_copy_file_range(input).map(Ok),
            SlowKind::Syncfs => self.begin_syncfs(),
        }
    }

    /// Copies a reply into a chain's device-writable descriptors and returns
    /// how much of it landed, which is the chain's used length. A reply the
    /// descriptors cannot hold is not written at all.
    fn write_reply(mem: &GuestRam, output: &[(u64, u32)], response: &[u8]) -> u32 {
        let max_out: usize = output.iter().map(|(_, len)| *len as usize).sum();
        if response.len() > max_out {
            return 0;
        }
        let mut copied = 0usize;
        for &(addr, len) in output {
            if copied == response.len() {
                break;
            }
            let n = (len as usize).min(response.len() - copied);
            if mem.write(addr, &response[copied..copied + n]).is_err() {
                return copied as u32;
            }
            copied += n;
        }
        copied as u32
    }

    /// Descriptor-aware dispatch, called from `serve_ready`. Every opcode other
    /// than READ/WRITE, and any READ/WRITE that does not fit the direct path,
    /// ends up here gathered into one request buffer, which is handed to
    /// `handle`. `opcode` is the one [`Request::parse`] read. The header is
    /// read from guest RAM again here, and the guest may have changed it since.
    ///
    /// Only READ and WRITE ever take the direct path below, and only when
    /// the shape is exactly what they need (a real file handle, descriptor
    /// counts under `IOV_MAX`, the declared size matching what the
    /// descriptors actually carry).
    fn handle_fuse_desc(
        &mut self,
        mem: &GuestRam,
        input: &[(u64, u32)],
        output: &[(u64, u32)],
        max_out: usize,
        opcode: u32,
        slow: Option<SlowKind>,
    ) -> Reply {
        let mut header = [0u8; IN_HEADER_LEN];
        if gather(mem, input, 0, &mut header).is_err() {
            return Reply::Buffered(error_response(0, EIO));
        }
        let declared = get_u32(&header, 0).unwrap_or(0) as usize;
        let unique = get_u64(&header, 8).unwrap_or(0);

        let direct_start = std::time::Instant::now();
        let direct = match opcode {
            READ => self.read_direct(mem, unique, declared, input, output, max_out),
            WRITE => {
                let nodeid = get_u64(&header, 16).unwrap_or(0);
                self.write_direct(mem, nodeid, unique, declared, input)
            }
            _ => None,
        };
        if let Some(reply) = direct {
            // READ and WRITE leave through the direct descriptor path, which
            // returns before `handle`, so they are recorded here. They are the
            // two opcodes a data workload is mostly made of.
            self.count_op(opcode);
            self.note_op_time(opcode, direct_start);
            return reply;
        }

        let total: usize = input.iter().map(|(_, len)| *len as usize).sum();
        let mut request = vec![0u8; total];
        if gather(mem, input, 0, &mut request).is_err() {
            // The opcode is known by now, so the failure is attributable and
            // the report accounts for the request. A header that could not be
            // gathered at all, above, has no opcode to attribute it to.
            self.count_op(opcode);
            self.note_op_time(opcode, direct_start);
            return Reply::Buffered(error_response(unique, EIO));
        }
        self.handle(&request, max_out, opcode, slow)
    }

    /// Returns the reply to the request `raw`, served to its end.
    ///
    /// It waits for a listing that a readahead worker is preparing, and runs
    /// slow work to its end with the server held.
    #[cfg(test)]
    fn handle_fuse(&mut self, raw: &[u8], max_out: usize) -> Vec<u8> {
        let opcode = get_u32(raw, 4).unwrap_or(0);
        let node = get_u64(raw, 16).unwrap_or(0);
        let listing = (opcode == READDIRPLUS)
            .then(|| {
                Some((
                    get_u64(raw, IN_HEADER_LEN)?,
                    get_u64(raw, IN_HEADER_LEN + 8)?,
                ))
            })
            .flatten();
        if let Some(wait) = self.listing_in_flight(node, listing) {
            self.readahead.count_wait();
            wait.wait();
        }
        let slow = SlowKind::of(opcode, get_u32(raw, IN_HEADER_LEN + 24));
        match self.handle(raw, max_out, opcode, slow) {
            Reply::Buffered(reply) => reply,
            Reply::Direct(_) => unreachable!("a request in a buffer gets its reply in a buffer"),
            Reply::Deferred => {
                panic!("a request served to its end should not be deferred to the worker")
            }
            Reply::Slow {
                unique,
                started,
                mut work,
            } => {
                let result = loop {
                    let slow = SlowRequest {
                        unique,
                        opcode,
                        started,
                        output: Vec::new(),
                        work,
                    };
                    match self.next_step(slow.run().step) {
                        Ok(Ok(next)) => work = next,
                        Ok(Err(payload)) => break Ok(payload),
                        Err(errno) => break Err(errno),
                    }
                };
                self.finish_slow_work(opcode, started);
                match result {
                    Ok(payload) => success_response(unique, &payload),
                    Err(errno) => error_response(unique, errno),
                }
            }
        }
    }

    /// Serves the request in `raw` and returns its reply.
    ///
    /// `opcode` is the one [`Request::parse`] read, and `kind` is the slow work
    /// it has. A request with slow work is prepared and returns as
    /// [`Reply::Slow`], and one that its handler deferred returns as
    /// [`Reply::Deferred`]. `max_out` is the room the guest left for the reply.
    fn handle(&mut self, raw: &[u8], max_out: usize, opcode: u32, kind: Option<SlowKind>) -> Reply {
        let declared = get_u32(raw, 0).unwrap_or(0) as usize;
        let unique = get_u64(raw, 8).unwrap_or(0);
        let nodeid = get_u64(raw, 16).unwrap_or(0);
        let op_start = std::time::Instant::now();
        if !request_is_read_only(opcode, raw.get(IN_HEADER_LEN..).unwrap_or_default()) {
            self.drop_prepared();
        }
        let request_context = RequestContext {
            uid: get_u32(raw, 24).unwrap_or(0),
            gid: get_u32(raw, 28).unwrap_or(0),
        };
        if declared < IN_HEADER_LEN || declared > raw.len() {
            self.count_op(opcode);
            self.note_op_time(opcode, op_start);
            return Reply::Buffered(error_response(unique, EINVAL));
        }
        let payload = &raw[IN_HEADER_LEN..declared];
        // FORGET, BATCH_FORGET and DESTROY are answered with nothing at all,
        // so they leave before the response encoder below. Timing them here
        // is what keeps them out of the report as a count at 0.0 ms: FORGET
        // is the most frequent request a build sends.
        let no_reply = match opcode {
            FORGET => {
                self.forget(nodeid, payload);
                true
            }
            BATCH_FORGET => {
                self.batch_forget(payload);
                true
            }
            DESTROY => true,
            _ => false,
        };
        if no_reply {
            self.count_op(opcode);
            self.note_op_time(opcode, op_start);
            return Reply::Buffered(Vec::new());
        }
        // The guest can rename a path between two requests, so a walk left in
        // `scratch` is not reused across them.
        self.dirs.clear_scratch();
        let mut slow = None;
        let result = match kind.map(|kind| self.prepare_slow_work(kind, nodeid, payload)) {
            // The slow work runs after this returns, with the server unlocked,
            // so the state below is settled first.
            Some(Ok(Ok(work))) => {
                slow = Some(work);
                Ok(Vec::new())
            }
            Some(Ok(Err(payload))) => Ok(payload),
            Some(Err(errno)) => Err(errno),
            None => self.handle_request(opcode, nodeid, payload, max_out, unique, request_context),
        };
        // The budget's own ENFILE comes from `try_reserve_descriptor`, which
        // has already closed everything `shrink_caches` could, so the shrink
        // below closes nothing.
        if matches!(result, Err(EMFILE | ENFILE)) {
            self.shrink_caches();
        }
        self.claimed = false;
        self.publish_exclusive();
        // A deferred request is counted when the worker serves it.
        if std::mem::take(&mut self.deferring) {
            return Reply::Deferred;
        }
        self.count_op(opcode);
        if let Some(work) = slow {
            return Reply::Slow {
                unique,
                started: op_start,
                work,
            };
        }
        self.note_op_time(opcode, op_start);
        if self.lock_to_park.is_some() {
            // A SETLKW on a held lock: answered from `retry_lock_waiters`
            // once the lock is free, so there is no reply yet.
            return Reply::Buffered(Vec::new());
        }
        Reply::Buffered(match result {
            Ok(payload) => success_response(unique, &payload),
            Err(errno) => error_response(unique, errno),
        })
    }

    /// Returns the reply payload or errno of a request that has no slow work.
    fn handle_request(
        &mut self,
        opcode: u32,
        nodeid: u64,
        payload: &[u8],
        max_out: usize,
        unique: u64,
        request_context: RequestContext,
    ) -> Result<Vec<u8>, i32> {
        match opcode {
            INIT => self.init(payload),
            LOOKUP => self.lookup(nodeid, payload),
            GETATTR => self.getattr(nodeid, payload),
            SETATTR => self.setattr(nodeid, payload),
            READLINK => self.readlink(nodeid),
            SYMLINK => self.symlink(nodeid, payload, request_context),
            MKNOD => self.mknod(nodeid, payload, request_context),
            MKDIR => self.mkdir(nodeid, payload, request_context),
            UNLINK => self.remove(nodeid, payload, false),
            RMDIR => self.remove(nodeid, payload, true),
            RENAME => self.rename(nodeid, payload, false),
            RENAME2 => self.rename(nodeid, payload, true),
            LINK => self.link(nodeid, payload),
            OPEN => self.open(nodeid, payload, false),
            OPENDIR => {
                if self.cache_policy == CachePolicy::None {
                    self.open(nodeid, payload, true)
                } else {
                    // The kernel treats this as "no opendir needed": it stops
                    // sending OPENDIR/RELEASEDIR and reads with fh 0, keeping
                    // the directory cache on. Two round trips per directory
                    // per walk go away. `cache=none` keeps real opens so its
                    // every-request contract holds.
                    Err(ENOSYS)
                }
            }
            READ => self.read(nodeid, payload, max_out.saturating_sub(OUT_HEADER_LEN)),
            WRITE => self.write(nodeid, payload),
            READDIR => self.readdir(
                nodeid,
                payload,
                max_out.saturating_sub(OUT_HEADER_LEN),
                false,
            ),
            STATFS => self.statfs(),
            ACCESS => self.access(nodeid, payload),
            CREATE => self.create(nodeid, payload, request_context),
            SETXATTR => self.setxattr(nodeid, payload),
            GETXATTR => self.getxattr(nodeid, payload),
            LISTXATTR => self.listxattr(nodeid, payload),
            REMOVEXATTR => self.removexattr(nodeid, payload),
            RELEASE => self.release(payload),
            RELEASEDIR => self.release_dir(payload),
            FLUSH => self.flush(payload),
            GETLK => self.lock(payload, GETLK, unique),
            SETLK => self.lock(payload, SETLK, unique),
            SETLKW => self.lock(payload, SETLKW, unique),
            POLL => self.poll(payload),
            READDIRPLUS => self.readdir(
                nodeid,
                payload,
                max_out.saturating_sub(OUT_HEADER_LEN),
                true,
            ),
            FALLOCATE => self.fallocate(payload),
            LSEEK => self.lseek(payload),
            TMPFILE => self.tmpfile(nodeid, payload, request_context),
            STATX => self.statx(nodeid, payload),
            IOCTL => Err(ENOTTY),
            SETUPMAPPING | REMOVEMAPPING => Err(EOPNOTSUPP),
            _ => Err(ENOSYS),
        }
    }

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
    /// [`vmm_reserve`](super::budget::vmm_reserve) does not cover: another
    /// process has filled the system-wide table, or a program that embeds hvi
    /// holds the room. The parked descriptors and cached directories are kept
    /// only for speed, so closing them takes nothing the guest holds, and the
    /// requests after the refusal find room.
    ///
    /// Only half is closed, because the refusal says the table is full now, not
    /// how much room the next requests need. Closing all of both caches would
    /// send every later open back to the host.
    ///
    /// The readahead queue also holds descriptors the guest does not hold, a
    /// parent for each queued directory. They stay open: there are at most
    /// [`READAHEAD_MAX_QUEUED`], few next to what the caches hold, and closing
    /// them would drop directories queued for the guest's walk.
    fn shrink_caches(&mut self) {
        if !self.budget.shrink_parked() {
            self.dirs.evict_half();
        }
    }

    /// Serves FUSE_INIT, which settles the protocol version, the feature flags
    /// and the largest request with the guest.
    fn init(&self, input: &[u8]) -> Result<Vec<u8>, i32> {
        let major = get_u32(input, 0).ok_or(EINVAL)?;
        let minor = get_u32(input, 4).ok_or(EINVAL)?;
        let readahead = get_u32(input, 8).unwrap_or(0);
        let guest_flags = get_u32(input, 12).unwrap_or(0);
        if major != 7 {
            let mut out = Vec::with_capacity(8);
            put_u32(&mut out, 7);
            put_u32(&mut out, 39);
            return Ok(out);
        }
        const ASYNC_READ: u32 = 1 << 0;
        const POSIX_LOCKS: u32 = 1 << 1;
        const ATOMIC_O_TRUNC: u32 = 1 << 3;
        const EXPORT_SUPPORT: u32 = 1 << 4;
        const BIG_WRITES: u32 = 1 << 5;
        const FLOCK_LOCKS: u32 = 1 << 10;
        const AUTO_INVAL_DATA: u32 = 1 << 12;
        const DO_READDIRPLUS: u32 = 1 << 13;
        const READDIRPLUS_AUTO: u32 = 1 << 14;
        const MAX_PAGES: u32 = 1 << 22;
        const CACHE_SYMLINKS: u32 = 1 << 23;
        const HANDLE_KILLPRIV_V2: u32 = 1 << 28;
        const SETXATTR_EXT: u32 = 1 << 29;
        // Every LOOKUP/READDIR the guest issues in parallel is independent of
        // every other -- there is no shared cursor or lock this backend needs
        // to serialise them for.
        const PARALLEL_DIROPS: u32 = 1 << 18;
        // Hands mtime/ctime/size ownership to the guest, which then batches
        // writes into large aligned WRITEs instead of round-tripping through
        // us for every page. Only correct when the guest is the sole writer,
        // which is exactly what CachePolicy::Always asserts.
        const WRITEBACK_CACHE: u32 = 1 << 16;
        let mut supported = ASYNC_READ
            | POSIX_LOCKS
            | ATOMIC_O_TRUNC
            | EXPORT_SUPPORT
            | BIG_WRITES
            | FLOCK_LOCKS
            | AUTO_INVAL_DATA
            | DO_READDIRPLUS
            | READDIRPLUS_AUTO
            | MAX_PAGES
            | HANDLE_KILLPRIV_V2
            | SETXATTR_EXT
            | PARALLEL_DIROPS;
        // Read-only shares always get this (cannot go stale from the guest's
        // side); writable shares only when the operator opted into caching.
        if !self.writable || self.cache_policy != CachePolicy::None {
            supported |= CACHE_SYMLINKS;
        }
        if self.writable && self.cache_policy == CachePolicy::Always {
            supported |= WRITEBACK_CACHE;
        }
        // The largest request, in pages. Linux sizes it to its ring less four
        // entries of headers, so a request may take the whole ring, and then
        // one parked lock waiter leaves it nowhere to go: a holder writing a
        // megabyte under its lock would wait for the waiter, which waits for
        // it. What is offered fits beside the waiters' quarter instead, also
        // for a request the driver lays out in the descriptor table because it
        // could not allocate an indirect one. The queues are ready before the
        // mount sends INIT, both at the size this device advertises; the
        // smaller is the safe one should they differ. With no queue ready, INIT
        // offers the full size.
        const FUSE_HEADER_OVERHEAD: u32 = 4;
        let ring = self.ring_size;
        let max_pages = if ring == 0 {
            MAX_WRITE / 4096
        } else {
            let beside_waiters = u32::from(ring)
                .saturating_sub(LockWaiter::cap(ring) as u32)
                .saturating_sub(FUSE_HEADER_OVERHEAD)
                .max(1);
            (MAX_WRITE / 4096).min(beside_waiters)
        };
        let mut out = Vec::with_capacity(64);
        put_u32(&mut out, 7);
        put_u32(&mut out, minor.min(39));
        put_u32(&mut out, readahead);
        put_u32(&mut out, guest_flags & supported);
        put_u16(&mut out, 64);
        put_u16(&mut out, 48);
        put_u32(&mut out, max_pages * 4096);
        put_u32(&mut out, 1); // nanosecond timestamp granularity
        put_u16(&mut out, max_pages as u16);
        put_u16(&mut out, 0); // no DAX mapping window
        put_u32(&mut out, 0); // flags2
        out.resize(64, 0);
        Ok(out)
    }

    fn lookup(&mut self, parent: u64, input: &[u8]) -> Result<Vec<u8>, i32> {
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
            self.remember_lookup(node);
            return Ok(socket_entry_out(node, socket));
        }
        let meta = match self.stat_in_export(&path) {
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
            // [`NEGATIVE_CACHE_SECS`].
            Err(ENOENT) if self.negative_cache_seconds() > 0 => {
                return Ok(negative_entry_out(self.negative_cache_seconds()))
            }
            Err(err) => return Err(err),
        };
        let node = self.node_for(path.clone(), &meta);
        self.remember_lookup(node);
        Ok(self.entry_out(node, &path, &meta))
    }

    fn getattr(&mut self, node: u64, input: &[u8]) -> Result<Vec<u8>, i32> {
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
            let (_, handle) = self.handle_of_node(node).ok_or(ENOENT)?;
            let meta = Stat::of_file(&handle.file)?;
            (handle.path.clone(), meta)
        } else {
            let path = self.node_path(node)?.to_owned();
            match self.stat_in_export(&path) {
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
                    let (_, handle) = self.handle_of_node(node).ok_or(ENOENT)?;
                    let meta = Stat::of_file(&handle.file)?;
                    (path, meta)
                }
                Err(err) => return Err(err),
            }
        };
        Ok(self.attr_out(node, &path, &meta))
    }

    fn setattr(&mut self, node: u64, input: &[u8]) -> Result<Vec<u8>, i32> {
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
                socket.time = now_parts();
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
            let (found, _) = self.handle_of_node(node).ok_or(ENOENT)?;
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
                let relative = self.relative_of_path(target)?;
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
        #[cfg(target_os = "macos")]
        let metadata_fd: Option<OwnedFd> = match (handle, entry.as_ref()) {
            (Some(_), _) => None,
            (None, Some((dirfd, name))) => Some(open_entry_nofollow(dirfd.as_fd(), name)?),
            (None, None) => None,
        };
        #[cfg(target_os = "macos")]
        let meta_fd: Option<BorrowedFd<'_>> = match handle {
            Some(h) => Some(h.file.as_fd()),
            None => metadata_fd.as_ref().map(|fd| fd.as_fd()),
        };

        if valid & FATTR_SIZE != 0 {
            if let Some(handle) = handle {
                if !handle.writable {
                    return Err(EBADF);
                }
                handle.file.set_len(size).map_err(io_errno)?;
            } else {
                let (dirfd, name) = entry.as_ref().ok_or(EINVAL)?;
                let file = open_host_file_at(dirfd.as_fd(), name, LINUX_O_WRONLY, false, 0)?;
                file.set_len(size).map_err(io_errno)?;
            }
        }

        if valid & (FATTR_UID | FATTR_GID) != 0 {
            #[cfg(target_os = "macos")]
            {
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
            #[cfg(target_os = "linux")]
            {
                let host_uid = if valid & FATTR_UID != 0 {
                    Some(guest_uid_to_host(uid, self.ids))
                } else {
                    None
                };
                let host_gid = if valid & FATTR_GID != 0 {
                    Some(guest_gid_to_host(gid, self.ids))
                } else {
                    None
                };
                if let Some(handle) = handle {
                    host_fchown(&handle.file, host_uid, host_gid)?;
                } else {
                    host_lchown(path.as_deref().ok_or(EINVAL)?, host_uid, host_gid)?;
                }
            }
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
            #[cfg(target_os = "macos")]
            {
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
                    let host_mode = host_creation_mode(new_mode, current_meta.is_dir())
                        | (current_meta.mode() & 0o6000);
                    if let Some(handle) = handle {
                        handle
                            .file
                            .set_permissions(Permissions::from_mode(host_mode))
                            .map_err(io_errno)?;
                    } else {
                        let (dirfd, name) = entry.as_ref().ok_or(EINVAL)?;
                        chmod_at(dirfd.as_fd(), name, host_mode)?;
                    }
                }
                let mut guest = guest_attr(Some(meta_fd.ok_or(EINVAL)?), &current_meta, self.ids);
                guest.mode = (current_meta.mode() & S_IFMT) | new_mode;
                set_guest_attr(meta_fd.ok_or(EINVAL)?, guest)?;
            }
            #[cfg(target_os = "linux")]
            {
                if let Some(handle) = handle {
                    handle
                        .file
                        .set_permissions(Permissions::from_mode(new_mode))
                        .map_err(io_errno)?;
                } else {
                    let (dirfd, name) = entry.as_ref().ok_or(EINVAL)?;
                    chmod_at(dirfd.as_fd(), name, new_mode)?;
                }
            }
        }

        if valid & (FATTR_ATIME | FATTR_MTIME | FATTR_ATIME_NOW | FATTR_MTIME_NOW) != 0 {
            let times = fuse_times(valid, atime, atime_nsec, mtime, mtime_nsec)?;
            if let Some(handle) = handle {
                host_futimens(&handle.file, &times)?;
            } else {
                let (dirfd, name) = entry.as_ref().ok_or(EINVAL)?;
                host_lutimens_at(dirfd.as_fd(), name, &times)?;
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

    /// Admits a mutation, and records that SYNCFS now has something to
    /// flush. Every operation that changes the host filesystem passes
    /// through here, so this is the one place the dirty bit has to be set.
    fn require_writable(&mut self) -> Result<(), i32> {
        if self.writable {
            self.dirty = true;
            Ok(())
        } else {
            Err(EROFS)
        }
    }

    /// Returns the path of a name the guest asked for below `parent`.
    ///
    /// Naming a child is all this does. The walk each caller runs next is
    /// what decides whether the parent is a directory inside the export, and
    /// answering that here as well would be a second walk for the same
    /// question. A directory symlink inside the export is expanded by that
    /// walk, so a mutation below one still lands where the guest means.
    fn child_path(&self, parent: u64, name: &[u8]) -> Result<PathBuf, i32> {
        validate_mutation_name(name)?;
        let parent = self.node_path(parent)?;
        Ok(parent.join(OsStr::from_bytes(name)))
    }

    fn new_entry(&mut self, path: PathBuf) -> Result<Vec<u8>, i32> {
        let meta = self.stat_in_export(&path)?;
        let node = self.node_for(path.clone(), &meta);
        self.remember_lookup(node);
        Ok(self.entry_out(node, &path, &meta))
    }

    /// Serves MKNOD, which makes a regular file, a FIFO or a socket in the
    /// directory `parent`.
    ///
    /// A socket is kept in the server and not made on the host. Any other kind
    /// of node is refused.
    fn mknod(
        &mut self,
        parent: u64,
        input: &[u8],
        context: RequestContext,
    ) -> Result<Vec<u8>, i32> {
        self.require_writable()?;
        let mode = get_u32(input, 0).ok_or(EINVAL)?;
        let name = nul_name(input, 16)?;
        let path = self.child_path(parent, name)?;
        let host_mode = host_creation_mode(mode, false);
        match mode & S_IFMT {
            S_IFREG => {
                let (dirfd, name) = self.at_relative(&self.relative_of_path(&path)?)?;
                open_host_file_at(dirfd, &name, LINUX_O_WRONLY | LINUX_O_EXCL, true, host_mode)?;
            }
            S_IFIFO => {
                let (dirfd, name) = self.at_relative(&self.relative_of_path(&path)?)?;
                mkfifo_at(dirfd, &name, host_mode)?;
            }
            // A socket is served from this device rather than created on the
            // host: see `Server::sockets`. `bind(2)` in the guest is what lands
            // here, and it expects the entry to exist afterwards.
            S_IFSOCK => return self.create_socket(path, mode, context),
            // Never create host device nodes from a guest.
            _ => return Err(EPERM),
        }
        {
            let (dirfd, name) = self.at_relative(&self.relative_of_path(&path)?)?;
            initialize_guest_metadata(dirfd, &name, mode, context)?;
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
            let (dirfd, entry) = self.at_relative(&self.relative_of_path(&path)?)?;
            exists_at(dirfd, &entry).is_ok()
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
            time: now_parts(),
        };
        self.sockets.insert(path.clone(), socket);
        let node = self.socket_node_id(&path, ino);
        self.remember_lookup(node);
        Ok(socket_entry_out(node, socket))
    }

    /// The node id for a socket, allocated once and then remembered, so a
    /// lookup after the guest dropped its cache lands on the same inode.
    fn socket_node_id(&mut self, path: &Path, ino: u64) -> u64 {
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
    fn socket_at(&self, node: u64) -> Option<(PathBuf, SocketNode)> {
        let remembered = self.nodes.get(&node)?;
        if remembered.key.0 != SOCKET_DEV {
            return None;
        }
        let path = remembered.paths.first()?;
        self.sockets.get(path).map(|s| (path.clone(), *s))
    }

    fn mkdir(
        &mut self,
        parent: u64,
        input: &[u8],
        context: RequestContext,
    ) -> Result<Vec<u8>, i32> {
        self.require_writable()?;
        let mode = get_u32(input, 0).ok_or(EINVAL)?;
        let name = nul_name(input, 8)?;
        let path = self.child_path(parent, name)?;
        let host_mode = host_creation_mode(mode, true);
        let (dirfd, entry) = self.at_relative(&self.relative_of_path(&path)?)?;
        mkdir_at(dirfd, &entry, host_mode)?;
        {
            let (dirfd, name) = self.at_relative(&self.relative_of_path(&path)?)?;
            initialize_guest_metadata(dirfd, &name, mode, context)?;
        }
        self.new_entry(path)
    }

    fn symlink(
        &mut self,
        parent: u64,
        input: &[u8],
        context: RequestContext,
    ) -> Result<Vec<u8>, i32> {
        self.require_writable()?;
        let (name, next) = nul_name_with_end(input, 0)?;
        let target = nul_name(input, next)?;
        let path = self.child_path(parent, name)?;
        let (dirfd, entry) = self.at_relative(&self.relative_of_path(&path)?)?;
        symlink_at(target, dirfd, &entry)?;
        {
            let (dirfd, name) = self.at_relative(&self.relative_of_path(&path)?)?;
            initialize_guest_metadata(dirfd, &name, 0o777, context)?;
        }
        self.new_entry(path)
    }

    fn link(&mut self, new_parent: u64, input: &[u8]) -> Result<Vec<u8>, i32> {
        self.require_writable()?;
        let old_node = get_u64(input, 0).ok_or(EINVAL)?;
        let name = nul_name(input, 8)?;
        let old_path = self.node_path(old_node)?.to_owned();
        let new_path = self.child_path(new_parent, name)?;
        let (old_fd, old_name, new_fd, new_name) = self.two_entries_at(&old_path, &new_path)?;
        host_link(old_fd.as_fd(), &old_name, new_fd.as_fd(), &new_name)?;
        self.new_entry(new_path)
    }

    fn remove(&mut self, parent: u64, input: &[u8], directory: bool) -> Result<Vec<u8>, i32> {
        self.require_writable()?;
        let name = nul_name(input, 0)?;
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
        let (dirfd, entry) = self.at_relative(&self.relative_of_path(&path)?)?;
        let meta = Stat::at(dirfd, &entry)?;
        unlink_at(dirfd, &entry, directory)?;
        self.invalidate_dirs_by_type(&path, meta.is_dir());
        self.forget_node_path(&path, &meta);
        Ok(Vec::new())
    }

    fn rename(&mut self, old_parent: u64, input: &[u8], version2: bool) -> Result<Vec<u8>, i32> {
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
        let (old_name, next) = nul_name_with_end(input, names_at)?;
        let new_name = nul_name(input, next)?;
        let old_path = self.child_path(old_parent, old_name)?;
        let new_path = self.child_path(new_parent, new_name)?;
        let (old_fd, old_name, new_fd, new_name) = self.two_entries_at(&old_path, &new_path)?;
        let old_meta = Stat::at(old_fd.as_fd(), &old_name)?;
        let replaced = Stat::at(new_fd.as_fd(), &new_name).ok();
        host_rename(old_fd.as_fd(), &old_name, new_fd.as_fd(), &new_name, flags)?;
        // Both ends now refer to something other than they did, and for a
        // directory that is true of everything beneath them too.
        let moves_directories =
            old_meta.is_dir() || replaced.map(|meta| meta.is_dir()).unwrap_or(false);
        self.invalidate_dirs_by_type(&old_path, moves_directories);
        self.invalidate_dirs_by_type(&new_path, moves_directories);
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

    /// Serves CREATE, which opens a file in the directory `parent` after making
    /// it when it does not exist.
    ///
    /// A request that would truncate the file a slow request writes is deferred
    /// to the worker; see "Truncation during slow work" in the docs of
    /// [`Server`].
    fn create(
        &mut self,
        parent: u64,
        input: &[u8],
        context: RequestContext,
    ) -> Result<Vec<u8>, i32> {
        self.require_writable()?;
        let flags = get_u32(input, 0).ok_or(EINVAL)?;
        let mode = get_u32(input, 4).ok_or(EINVAL)?;
        let open_flags = get_u32(input, 12).ok_or(EINVAL)?;
        let name = nul_name(input, CREATE_NAME_OFFSET)?;
        let path = self.child_path(parent, name)?;
        let truncation = self.truncation(flags);
        if truncation == Truncation::Deferred {
            return Err(self.defer_current());
        }
        // The handle holds a descriptor as an OPEN's does. Checked before the
        // file is made, so a refusal leaves nothing behind.
        self.try_reserve_descriptor()?;
        let host_mode = host_creation_mode(mode, false);
        // A file this open makes is not the one a slow request writes.
        let file = {
            let (dirfd, name) = self.at_relative(&self.relative_of_path(&path)?)?;
            open_host_file_at(dirfd, &name, truncation.host_flags(flags), true, host_mode)?
        };
        if truncation == Truncation::ByDescriptor && !self.try_truncate(&file)? {
            return Err(self.defer_current());
        }
        {
            let (dirfd, name) = self.at_relative(&self.relative_of_path(&path)?)?;
            initialize_guest_metadata(dirfd, &name, mode, context)?;
        }
        if open_flags & FUSE_OPEN_KILL_SUIDGID != 0 {
            clear_suid_sgid(&path, &file, self.ids)?;
        }
        let meta = Stat::of_file(&file)?;
        let node = self.node_for(path.clone(), &meta);
        self.remember_lookup(node);
        let mut out = self.entry_out(node, &path, &meta);
        let attrs = HandleAttrs::of(&meta);
        let writable = flags & LINUX_O_ACCMODE != 0;
        let fh = self.insert_handle(FileHandle::new(file, writable, flags, attrs, path, node));
        put_open_out(&mut out, fh, self.cache_policy != CachePolicy::None);
        Ok(out)
    }
    /// Reads a symlink through the export's descriptors (#30).
    ///
    /// The explicit "is it a symlink" check is gone rather than lost:
    /// `readlinkat` answers EINVAL for anything that is not one, which is the
    /// errno the check was producing by hand, and it answers it without a
    /// second syscall that could disagree with the first.
    fn readlink(&mut self, node: u64) -> Result<Vec<u8>, i32> {
        let (dirfd, name) = self.entry_at(node)?;
        read_link_at(dirfd, &name)
    }

    /// Serves OPEN of `node`, or OPENDIR when `directory`.
    ///
    /// Only a regular file or a directory is opened. A node whose name is gone
    /// is opened through a handle the guest still holds. A request that would
    /// truncate the file a slow request writes is deferred to the worker; see
    /// "Truncation during slow work" in the docs of [`Server`].
    fn open(&mut self, node: u64, input: &[u8], directory: bool) -> Result<Vec<u8>, i32> {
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
            let meta = self.stat_in_export(&path)?;
            if !meta.is_dir() {
                return Err(ENOTDIR);
            }
        }
        // A descriptor this device already holds costs the budget nothing when
        // the guest opens it again: it moves from `parked` to a handle. Taking
        // it before the gate below is what keeps a working set larger than the
        // budget from spending the caches on every open.
        let reused = if !directory && self.may_reuse_descriptor(flags, open_flags) {
            self.take_parked(node, flags)
        } else {
            None
        };
        let fh = if directory {
            // Marked as used, so making room does not close the directory about
            // to be opened.
            let relative = self.relative_of_path(&path)?;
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
            // `host_open_flags` also passes O_NONBLOCK, so a FIFO that does get
            // here comes back at once rather than stalling the share.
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
                    let relative = self.relative_of(node)?;
                    let (parent, name) = split_entry(&relative)?;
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
                        match open_host_file_at(dirfd, &name, host_flags, false, 0) {
                            Ok(file) => file,
                            // O_NOFOLLOW turns a symlink into ELOOP, and a
                            // special file fails its own way, so the errno the
                            // guest saw when the type was checked ahead of the
                            // open is restored here. Only a failed open pays
                            // for it.
                            Err(err) => return Err(open_failure_errno_at(dirfd, &name, err)),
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
                clear_suid_sgid(&path, &file, self.ids)?;
                self.invalidate_guest_attr(node);
            }
            // The access mode, like CREATE above and the orphan path below.
            // O_TRUNC and KILL_SUIDGID need write access to do their work but
            // are not a request for it, and `handle_of_node` prefers a handle
            // flagged writable -- so a read-only handle marked this way is
            // chosen over a genuinely writable one and then fails at the host
            // descriptor.
            self.insert_handle(FileHandle::new(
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
        let (fh, handle) = self.handle_of_node(node).ok_or(ENOENT)?;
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
        let file = File::from(dup_cloexec(handle.file.as_fd())?);
        if self.truncation(flags) == Truncation::ByDescriptor {
            if !self.try_truncate(&file)? {
                return Err(self.defer_current());
            }
        } else if flags & LINUX_O_TRUNC != 0 {
            file.set_len(0).map_err(io_errno)?;
        }
        if open_flags & FUSE_OPEN_KILL_SUIDGID != 0 {
            clear_suid_sgid(&path, &file, self.ids)?;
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
        let mut duplicate = FileHandle::new(file, writable, flags, attrs, path, node);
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

    fn read(&mut self, node: u64, input: &[u8], capacity: usize) -> Result<Vec<u8>, i32> {
        let fh = get_u64(input, 0).ok_or(EINVAL)?;
        let offset = get_u64(input, 8).ok_or(EINVAL)?;
        let requested = get_u32(input, 16).ok_or(EINVAL)? as usize;
        let mut out = vec![0u8; requested.min(capacity).min(MAX_WRITE as usize)];
        let n = if let Some(handle) = self.handles.get(&fh) {
            handle.file.read_at(&mut out, offset).map_err(io_errno)?
        } else if fh == 0 {
            // A zero handle preserves compatibility with the earliest
            // stateless backend and is useful for pre-open protocol tests.
            //
            // It opens through the export's descriptors, like every other
            // opener here (#30). The kernel resolves a cached path string, so
            // a guest that replaces a parent directory with a symlink steers
            // that resolution wherever the symlink points. A descriptor walk
            // chooses every hop itself.
            // `entry_at` has no final component to give for the root, and a
            // READ of it is a READ of a directory either way.
            if node == FUSE_ROOT_ID {
                return Err(EISDIR);
            }
            let (dirfd, name) = self.entry_at(node)?;
            let meta = Stat::at(dirfd, &name)?;
            if !meta.is_file() {
                return Err(if meta.is_dir() { EISDIR } else { EINVAL });
            }
            let file = open_host_file_at(dirfd, &name, 0, false, 0)?;
            file.read_at(&mut out, offset).map_err(io_errno)?
        } else {
            return Err(EBADF);
        };
        out.truncate(n);
        Ok(out)
    }

    fn write(&mut self, node: u64, input: &[u8]) -> Result<Vec<u8>, i32> {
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
            .map_err(io_errno)?;
        if write_flags & FUSE_WRITE_KILL_SUIDGID != 0 {
            let handle = self.handles.get(&fh).ok_or(EBADF)?;
            clear_suid_sgid(&handle.path, &handle.file, self.ids)?;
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
    fn read_direct(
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
        gather(mem, input, IN_HEADER_LEN, &mut args).ok()?;
        let fh = get_u64(&args, 0)?;
        if fh == 0 {
            return None;
        }
        let offset = get_u64(&args, 8)?;
        let requested = get_u32(&args, 16)? as usize;
        let handle = self.handles.get(&fh)?;

        let capacity = max_out.saturating_sub(OUT_HEADER_LEN);
        let want = requested.min(capacity).min(MAX_WRITE as usize);
        let (buffers, _covered) = direct_buffers(mem, output, OUT_HEADER_LEN, want).ok()?;

        let n = match read_vectored_at_volatile(&handle.file, &buffers, offset) {
            Ok(n) => n,
            Err(e) => return Some(Reply::Buffered(error_response(unique, io_errno(e)))),
        };
        self.note_zero_copy_read();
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
    fn write_direct(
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
        gather(mem, input, IN_HEADER_LEN, &mut args).ok()?;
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
        let (buffers, covered) = direct_buffers(mem, input, IN_HEADER_LEN + 40, size).ok()?;
        if covered < size {
            return None;
        }
        let n = match write_vectored_at_volatile(&handle.file, &buffers, offset) {
            Ok(n) => n,
            Err(e) => return Some(Reply::Buffered(error_response(unique, io_errno(e)))),
        };
        self.note_zero_copy_write();
        if write_flags & FUSE_WRITE_KILL_SUIDGID != 0 {
            if let Some(handle) = self.handles.get(&fh) {
                if let Err(errno) = clear_suid_sgid(&handle.path, &handle.file, self.ids) {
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

    fn next_handle(&mut self) -> u64 {
        let fh = self.next_handle;
        self.next_handle = self.next_handle.saturating_add(1).max(1);
        fh
    }

    /// Host descriptors this export currently pins for guest handles.
    fn open_handle_count(&self) -> usize {
        self.handles.len() + self.dir_handles.len()
    }

    /// Returns the number of descriptors only this export can close; see
    /// [`ExportDescriptors::exclusive`].
    fn exclusive_count(&self) -> usize {
        self.open_handle_count() + self.dirs.held_count() + usize::from(self.claimed)
    }

    /// Stores the number of descriptors only this export can close, for the
    /// VM's other exports to count.
    fn publish_exclusive(&self) {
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
    fn try_reserve_descriptor(&mut self) -> Result<(), i32> {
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

    /// Returns the descriptor of the directory at `relative`, a path below the
    /// export root.
    ///
    /// The cache grows by a directory only while the VM's budget has room for
    /// it, after closing a parked descriptor if the budget is spent. A request
    /// that resolves a path must not take more than the budget allows, and a
    /// walk needs no cache to work. Without room the directory replaces the
    /// least recently used one. With none cached, it is resolved for this
    /// request alone.
    fn dir_fd(&mut self, relative: &Path) -> Result<BorrowedFd<'_>, i32> {
        let held = self.exclusive_count();
        let (budget, own) = (&self.budget, &self.own);
        self.dirs.dir_fd(relative, || budget.reclaim(own, held))
    }

    /// Returns a descriptor of the directory at `relative` that the caller
    /// owns.
    ///
    /// Unlike [`dir_fd`](Self::dir_fd), the result does not borrow `self`, so a
    /// request can hold two at once or hand one to a call that takes it over.
    fn dir_fd_owned(&mut self, relative: &Path) -> Result<OwnedFd, i32> {
        dup_cloexec(self.dir_fd(relative)?)
    }

    /// Records the high-water mark, so the stop report can name it. The issue
    /// asks for the measurement before the limit is tightened, and this is
    /// where the number comes from.
    fn note_handle_peak(&mut self) {
        self.peak_handles = self.peak_handles.max(self.open_handle_count());
    }

    /// The most handles this export has held at once.
    #[must_use]
    pub(crate) fn peak_handles(&self) -> usize {
        self.peak_handles
    }

    /// Returns the most descriptors the VM's exports may hold together; see
    /// `DescriptorBudget`.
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
    fn may_reuse_descriptor(&self, flags: u32, open_flags: u32) -> bool {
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
    fn take_parked(&mut self, node: u64, flags: u32) -> Option<(File, HandleAttrs)> {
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
        let matched = self.relative_of(node).and_then(|relative| {
            let (parent, name) = split_entry(&relative)?;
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
    fn park_descriptor(&mut self, node: u64, flags: u32, attrs: HandleAttrs, file: File) {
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
    fn drop_parked(&mut self, node: u64) {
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
    fn drain_parked(&mut self) {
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

    fn insert_handle(&mut self, handle: FileHandle) -> u64 {
        let fh = self.next_handle();
        let node = handle.node;
        self.handles.insert(fh, handle);
        self.hold_node(node);
        self.note_handle_peak();
        fh
    }

    /// Returns the listing a directory handle holds, the host entries and
    /// this device's sockets under `path`, sorted, with `.` and `..` in front.
    ///
    /// A readdir with fh 0 uses it too. The guest sends one once OPENDIR has
    /// answered ENOSYS and it has stopped opening directories.
    ///
    /// The walk resolves the directory, so the listing is taken through a
    /// descriptor the cache holds and not through the path. That also leaves
    /// the descriptor cached for the lookups the guest makes against the
    /// entries afterwards.
    fn dir_entries(&mut self, path: &Path) -> Result<Vec<DirEntryInfo>, i32> {
        let relative = self.relative_of_path(path)?;
        let entries = read_dir_at(self.dir_fd_owned(&relative)?)?;
        Ok(self.assemble_entries(path, entries))
    }

    /// Completes a directory's host entries into the listing a handle
    /// holds: this device's sockets under it, sorted, `.` and `..` in front.
    ///
    /// Separate from the read so that a readahead worker, which reads the
    /// directory on its own thread, produces the same listing this does.
    fn assemble_entries(&self, path: &Path, mut entries: Vec<DirEntryInfo>) -> Vec<DirEntryInfo> {
        // Sockets this device holds are in no host directory, so they are
        // added here rather than found by `read_dir`. Doing it while the
        // handle is built means the listing is a snapshot like every other
        // entry's, and the pagination below needs to know nothing about them.
        for (socket_path, socket) in &self.sockets {
            if socket_path.parent() != Some(path) {
                continue;
            }
            if let Some(name) = socket_path.file_name() {
                entries.push(DirEntryInfo {
                    name: name.to_owned(),
                    ino: socket.ino,
                    dtype: 0,
                });
            }
        }
        entries.sort_by(|left, right| left.name.as_bytes().cmp(right.name.as_bytes()));
        entries.insert(
            0,
            DirEntryInfo {
                name: OsString::from_vec(b"..".to_vec()),
                ino: 0,
                dtype: 0,
            },
        );
        entries.insert(
            0,
            DirEntryInfo {
                name: OsString::from_vec(b".".to_vec()),
                ino: 0,
                dtype: 0,
            },
        );
        entries
    }

    /// Returns whether READDIRPLUS may serve a prepared listing. A share
    /// with no caching answers every request from the host as it is.
    fn readahead_enabled(&self) -> bool {
        self.cache_policy != CachePolicy::None
    }

    /// Returns whether a stat read at `at`, on [`clock_with_sleep`], is
    /// still one this share may reply with.
    ///
    /// The reply lets the guest cache it for the share's attribute timeout,
    /// which is as long as a fresh stat would be trusted. A prepared stat
    /// older than that would keep the guest on a size the host moved past,
    /// and the guest takes the attributes of a READDIRPLUS over the ones it
    /// already holds.
    ///
    /// A stat sent just inside the timeout is then cached for another one,
    /// so the guest can hold a prepared stat up to about twice the timeout
    /// old: 10 s on a writable share and 120 s on a read-only one.
    fn prepared_is_fresh(&self, at: std::time::Duration) -> bool {
        clock_with_sleep().saturating_sub(at) < std::time::Duration::from_secs(self.cache_seconds())
    }

    /// Returns the listing for a readdir with fh 0 that starts a directory.
    ///
    /// A prepared listing is used when the directory has not changed since it
    /// was read. Its stats go with it only while they are fresh; see
    /// [`Self::prepared_is_fresh`].
    fn fh0_listing_for(&mut self, dir: &Path, plus: bool) -> Result<Fh0Listing, i32> {
        // A directory this device holds a socket under is listed the plain
        // way: the prepared entries are host entries in name order, and
        // the socket would have to be merged in.
        if plus && self.readahead_enabled() && !self.has_socket(dir) {
            if let Some(prepared) = self.readahead.take(dir) {
                // `readdir` left the directory's descriptor cached, so this is
                // an fstat and no walk from the root.
                let relative = self.relative_of_path(dir)?;
                let dir_meta = Stat::of_fd(self.dir_fd(&relative)?)?;
                if (dir_meta.ctime(), dir_meta.ctime_nsec()) == prepared.ctime {
                    // The names hold for as long as the change time does. A
                    // stale listing keeps them, which saves reading the
                    // directory again, and its pages stat the entries afresh.
                    let fresh = self.prepared_is_fresh(prepared.read_at);
                    self.readahead.count(fresh);
                    let mut entries = Vec::with_capacity(prepared.entries.len() + 2);
                    let mut attrs = Vec::with_capacity(prepared.entries.len());
                    for name in [b".".as_slice(), b"..".as_slice()] {
                        entries.push(DirEntryInfo {
                            name: OsString::from_vec(name.to_vec()),
                            ino: 0,
                            dtype: 0,
                        });
                    }
                    for entry in prepared.entries {
                        entries.push(entry.info);
                        if fresh {
                            attrs.push((entry.meta, entry.guest));
                        }
                    }
                    return Ok(Fh0Listing {
                        entries,
                        prepared: attrs,
                        prepared_at: fresh.then_some(prepared.read_at),
                    });
                }
            }
            self.readahead.count(false);
        }
        Ok(Fh0Listing {
            entries: self.dir_entries(dir)?,
            prepared: Vec::new(),
            prepared_at: None,
        })
    }

    /// Opens the directory at `path` and returns its handle.
    fn insert_dir_handle(&mut self, path: &Path) -> Result<u64, i32> {
        let relative = self.relative_of_path(path)?;
        // A second descriptor, because `fdopendir` takes the one it lists
        // over and this handle keeps its own for FSYNCDIR.
        let file = File::from(self.dir_fd_owned(&relative)?);
        let entries = self.dir_entries(path)?;
        let fh = self.next_handle();
        self.dir_handles.insert(
            fh,
            DirHandle {
                file: Arc::new(file),
                entries,
            },
        );
        self.note_handle_peak();
        Ok(fh)
    }

    /// Serves RELEASE, which closes a handle.
    ///
    /// The handle's locks are given up. A temporary file is removed, and the
    /// descriptor of any other file is parked for the next open of it when it
    /// can be used again.
    fn release(&mut self, input: &[u8]) -> Result<Vec<u8>, i32> {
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
            unlock_posix(&handle.file);
        }
        if flags & FUSE_RELEASE_FLOCK_UNLOCK != 0 {
            let result = unsafe { libc::flock(handle.file.as_raw_fd(), libc::LOCK_UN) };
            if result != 0 {
                return Err(io_errno(io::Error::last_os_error()));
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
    fn remove_temporary(&mut self, handle: FileHandle) -> Result<(), i32> {
        let Some(path) = handle.temporary() else {
            return Ok(());
        };
        let relative = self.relative_of_path(&path)?;
        // The name can have moved out from under the handle, which is the
        // guest's own doing and not something it can act on: RELEASE answers
        // for the descriptor, and the removal is this device's tidying.
        let (dirfd, name) = match self.at_relative_uncached(&relative) {
            Ok(entry) => entry,
            Err(ENOENT) | Err(ENOTDIR) => return Ok(()),
            Err(err) => return Err(err),
        };
        match unlink_at(dirfd, &name, false) {
            Err(err) if err != ENOENT => Err(err),
            _ => Ok(()),
        }
    }

    fn release_dir(&mut self, input: &[u8]) -> Result<Vec<u8>, i32> {
        let fh = get_u64(input, 0).ok_or(EINVAL)?;
        if fh == 0 {
            return Ok(Vec::new());
        }
        self.dir_handles.remove(&fh).ok_or(EBADF)?;
        Ok(Vec::new())
    }

    fn flush(&self, input: &[u8]) -> Result<Vec<u8>, i32> {
        let fh = get_u64(input, 0).ok_or(EINVAL)?;
        if !self.handles.contains_key(&fh) {
            return Err(EBADF);
        }
        // FUSE_FLUSH is close(2) error propagation, not durability. Individual
        // writes are already reported synchronously; FSYNC does the host sync.
        Ok(Vec::new())
    }

    /// Returns the sync of the file an FSYNC names.
    fn begin_fsync(&self, input: &[u8]) -> Result<SlowWork, i32> {
        let fh = get_u64(input, 0).ok_or(EINVAL)?;
        let flags = get_u32(input, 8).ok_or(EINVAL)?;
        let handle = self.handles.get(&fh).ok_or(EBADF)?;
        Ok(SlowWork::Sync {
            file: Arc::clone(&handle.file),
            flags,
        })
    }

    /// Returns the sync of the directory `node` that an FSYNCDIR asks for.
    ///
    /// The directory is synced through its handle, or through a descriptor of
    /// its own when the request has none.
    fn begin_fsync_dir(&mut self, node: u64, input: &[u8]) -> Result<SlowWork, i32> {
        let fh = get_u64(input, 0).ok_or(EINVAL)?;
        let flags = get_u32(input, 8).ok_or(EINVAL)?;
        if fh != 0 {
            let handle = self.dir_handles.get(&fh).ok_or(EBADF)?;
            return Ok(SlowWork::Sync {
                file: Arc::clone(&handle.file),
                flags,
            });
        }
        // A guest that stopped sending OPENDIR holds no handle, so a duplicate
        // of the directory's cached descriptor is what gets synced.
        let dir = self.node_path(node)?.to_owned();
        let relative = self.relative_of_path(&dir)?;
        let file = Arc::new(File::from(self.dir_fd_owned(&relative)?));
        Ok(SlowWork::Sync { file, flags })
    }

    /// Serves GETLK, SETLK and SETLKW, for POSIX locks and for flock.
    ///
    /// No host call blocks. A SETLKW on a held lock is parked; see
    /// [`LockWaiter`].
    fn lock(&mut self, input: &[u8], opcode: u32, unique: u64) -> Result<Vec<u8>, i32> {
        let fh = get_u64(input, 0).ok_or(EINVAL)?;
        let start = get_u64(input, 16).ok_or(EINVAL)?;
        let end = get_u64(input, 24).ok_or(EINVAL)?;
        let lock_type = get_u32(input, 32).ok_or(EINVAL)?;
        let _pid = get_u32(input, 36).ok_or(EINVAL)?;
        let flags = get_u32(input, 40).ok_or(EINVAL)?;
        let handle = self.handles.get(&fh).ok_or(EBADF)?;

        if flags & FUSE_LK_FLOCK != 0 {
            if opcode == GETLK {
                let mut out = Vec::with_capacity(24);
                put_u64(&mut out, start);
                put_u64(&mut out, end);
                put_u32(&mut out, LINUX_F_UNLCK);
                put_u32(&mut out, 0);
                return Ok(out);
            }
            let operation = match lock_type {
                LINUX_F_RDLCK => libc::LOCK_SH,
                LINUX_F_WRLCK => libc::LOCK_EX,
                LINUX_F_UNLCK => libc::LOCK_UN,
                _ => return Err(EINVAL),
            };
            // Non-blocking for SETLKW too: a held lock parks the request
            // rather than the thread. See `LockWaiter`.
            let call = LockCall::Flock(operation | libc::LOCK_NB);
            return self.settle_lock(fh, unique, call, opcode == SETLKW);
        }

        let mut host_lock: libc::flock = unsafe { std::mem::zeroed() };
        host_lock.l_start = i64::try_from(start).map_err(|_| EFBIG)? as libc::off_t;
        // Linux FUSE encodes a lock through EOF with OFFSET_MAX (i64::MAX),
        // while host fcntl represents the same range with l_len=0. Adding one
        // to the inclusive Linux end would otherwise overflow and surface as
        // EFBIG to applications such as apt.
        host_lock.l_len = if end >= i64::MAX as u64 {
            0
        } else {
            i64::try_from(end.checked_sub(start).ok_or(EINVAL)?.saturating_add(1))
                .map_err(|_| EFBIG)? as libc::off_t
        };
        // OFD locking scopes the lock to this FUSE open handle. Both Linux and
        // macOS require l_pid=0 for F_OFD_* commands; the guest pid is not a
        // meaningful host pid and must not be forwarded.
        host_lock.l_pid = 0;
        host_lock.l_whence = libc::SEEK_SET as i16;
        host_lock.l_type = linux_lock_to_host(lock_type)?;
        match opcode {
            GETLK => {}
            // Both non-blocking, as the flock branch: SETLKW parks on a held
            // lock instead of waiting under the server's lock.
            SETLK | SETLKW => {
                let call = LockCall::Posix(host_lock);
                return self.settle_lock(fh, unique, call, opcode == SETLKW);
            }
            _ => return Err(EINVAL),
        }
        // SAFETY: fcntl on a file this handle owns, with a lock struct that
        // outlives the call.
        let result = retry_on_interrupt(|| unsafe {
            libc::fcntl(handle.file.as_raw_fd(), libc::F_OFD_GETLK, &mut host_lock)
        });
        if result != 0 {
            return Err(io_errno(io::Error::last_os_error()));
        }
        let returned_start = host_lock.l_start.max(0) as u64;
        let returned_end = if host_lock.l_len == 0 {
            u64::MAX
        } else {
            returned_start
                .saturating_add(host_lock.l_len as u64)
                .saturating_sub(1)
        };
        let mut out = Vec::with_capacity(24);
        put_u64(&mut out, returned_start);
        put_u64(&mut out, returned_end);
        put_u32(&mut out, host_lock_to_linux(host_lock.l_type)?);
        put_u32(&mut out, host_lock.l_pid.max(0) as u32);
        Ok(out)
    }

    /// Makes one non-blocking lock call for a SETLK or SETLKW. A lock another
    /// holder has fails a SETLK with EAGAIN and parks a SETLKW: the request is
    /// left in `lock_to_park` for `serve_ready`, and the empty reply here is
    /// not sent.
    fn settle_lock(
        &mut self,
        fh: u64,
        unique: u64,
        call: LockCall,
        wait: bool,
    ) -> Result<Vec<u8>, i32> {
        let handle = self.handles.get(&fh).ok_or(EBADF)?;
        match try_lock(&handle.file, call) {
            Ok(()) => {}
            Err(Some(errno)) => return Err(errno),
            Err(None) if wait => {
                if let LockCall::Flock(_) = call {
                    // flock(2) drops the lock a descriptor holds before a
                    // blocking conversion waits. macOS keeps it after a
                    // failed LOCK_NB, so two shared holders each asking for
                    // exclusive would park on each other for good. Give it
                    // up here, as the wait on Linux does.
                    // SAFETY: flock on a file the handle owns.
                    unsafe { libc::flock(handle.file.as_raw_fd(), libc::LOCK_UN) };
                }
                self.lock_to_park = Some(PendingLock { unique, fh, call });
                return Ok(Vec::new());
            }
            Err(None) => return Err(EAGAIN),
        }
        self.note_posix_lock(fh, call);
        Ok(Vec::new())
    }

    /// Records that a POSIX lock request went through `fh`.
    ///
    /// The lock lives on the host descriptor, so RELEASE gives the lock up and
    /// closes that descriptor rather than parking it for the next open. A flock
    /// is given up by an unlock of its own at RELEASE, so it leaves no mark.
    fn note_posix_lock(&mut self, fh: u64, call: LockCall) {
        if let LockCall::Posix(_) = call {
            if let Some(handle) = self.handles.get_mut(&fh) {
                handle.locked = true;
                if let Some(shared) = &handle.shared_description {
                    shared.record_lock();
                }
            }
        }
    }

    fn poll(&self, input: &[u8]) -> Result<Vec<u8>, i32> {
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

    /// Returns the FALLOCATE in `input`, checked against the export and the
    /// handle.
    fn parse_fallocate(&mut self, input: &[u8]) -> Result<Fallocate, i32> {
        self.require_writable()?;
        let fh = get_u64(input, 0).ok_or(EINVAL)?;
        let offset = get_u64(input, 8).ok_or(EINVAL)?;
        let length = get_u64(input, 16).ok_or(EINVAL)?;
        let mode = get_u32(input, 24).ok_or(EINVAL)?;
        let handle = self.handles.get(&fh).ok_or(EBADF)?;
        if !handle.writable {
            return Err(EBADF);
        }
        Ok(Fallocate {
            file: Arc::clone(&handle.file),
            offset,
            length,
            mode,
        })
    }

    /// Serves a FALLOCATE that zeroes no range.
    ///
    /// The request is read from guest RAM again here. A mode that zeroes a
    /// range means the guest rewrote the request after [`Request::parse`] read
    /// it, and such a request is refused, since only slow work zeroes a range.
    fn fallocate(&mut self, input: &[u8]) -> Result<Vec<u8>, i32> {
        let request = self.parse_fallocate(input)?;
        if request.mode & FALLOC_FL_ZERO_RANGE != 0 {
            return Err(EINVAL);
        }
        host_fallocate(&request.file, request.offset, request.length, request.mode)?;
        Ok(Vec::new())
    }

    /// Returns the zeroing that a FALLOCATE asks for, with the file grown for
    /// it.
    ///
    /// The inner error is the reply of a request that zeroes no range at this
    /// read.
    fn begin_fallocate(&mut self, input: &[u8]) -> Result<Result<SlowWork, Vec<u8>>, i32> {
        let Fallocate {
            file,
            offset,
            length,
            mode,
        } = self.parse_fallocate(input)?;
        // The request was read from guest RAM again. A mode that zeroes no
        // range at this read has no slow work, and is served here like any
        // other.
        if mode & FALLOC_FL_ZERO_RANGE == 0 {
            return host_fallocate(&file, offset, length, mode).map(|()| Err(Vec::new()));
        }
        // The file is grown here, with the server locked, so no write that a
        // vCPU serves comes between the read of its size and its growth. Only
        // the zeroing runs unlocked.
        let (_, _, end) = fallocate_range(offset, length, mode)?;
        let (end, key) = prepare_zero_range(&file, end, mode)?;
        self.slow_target = Some(key);
        Ok(Ok(SlowWork::Zero {
            file,
            start: offset,
            end,
        }))
    }

    fn lseek(&self, input: &[u8]) -> Result<Vec<u8>, i32> {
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
            return Err(io_errno(io::Error::last_os_error()));
        }
        let mut out = Vec::with_capacity(8);
        put_u64(&mut out, result as u64);
        Ok(out)
    }

    /// Returns the copy that a COPY_FILE_RANGE asks for, of at most
    /// [`MAX_COPY_LEN`] bytes.
    fn begin_copy_file_range(&mut self, input: &[u8]) -> Result<SlowWork, i32> {
        self.require_writable()?;
        let source_fh = get_u64(input, 0).ok_or(EINVAL)?;
        let source_offset = get_u64(input, 8).ok_or(EINVAL)?;
        let target_fh = get_u64(input, 24).ok_or(EINVAL)?;
        let target_offset = get_u64(input, 32).ok_or(EINVAL)?;
        let requested = get_u64(input, 40).ok_or(EINVAL)?.min(MAX_COPY_LEN);
        let flags = get_u64(input, 48).ok_or(EINVAL)?;
        if flags != 0 {
            return Err(EINVAL);
        }
        let source = self.handles.get(&source_fh).ok_or(EBADF)?;
        let target = self.handles.get(&target_fh).ok_or(EBADF)?;
        if !target.writable {
            return Err(EBADF);
        }
        let source_meta = Stat::of_file(&source.file)?;
        let target_meta = Stat::of_file(&target.file)?;
        if source_meta.dev() == target_meta.dev()
            && source_meta.ino() == target_meta.ino()
            && ranges_overlap(source_offset, target_offset, requested)
        {
            return Err(EINVAL);
        }
        let work = SlowWork::Copy {
            source: Arc::clone(&source.file),
            target: Arc::clone(&target.file),
            source_offset,
            target_offset,
            len: requested,
        };
        self.slow_target = Some((target_meta.dev(), target_meta.ino()));
        Ok(work)
    }

    /// Returns the first step of a SYNCFS, or its reply when there is nothing
    /// to sync.
    ///
    /// The steps sync the guest's open files one at a time, and then the volume
    /// when the export was written since the last sync.
    fn begin_syncfs(&mut self) -> Result<Result<SlowWork, Vec<u8>>, i32> {
        let rest = self
            .handles
            .keys()
            .map(|&fh| (false, fh))
            .chain(self.dir_handles.keys().map(|&fh| (true, fh)))
            .collect();
        // The handles reach only the files the guest still holds open, and they
        // flush the drive cache: `File::sync_all` is `fcntl(F_FULLFSYNC)` on
        // macOS. A guest that writes a file, closes it and then calls `sync`
        // expects those bytes on the host too, and this server has closed the
        // descriptor they would have gone through.
        //
        // A sync of the export's volume is what reaches them; see
        // `sync_volume`. A second volume mounted inside the export is not
        // covered, and the device does not stop at mount points, so the guest
        // can write through one. The guest waits for this reply -- one
        // shutting down cannot power off until it has it -- so the sync covers
        // one volume and not every mount the host has.
        //
        // XNU drops the writeback's own errors. A failure here comes from the
        // sandbox check (`EPERM`), from a descriptor that is not a vnode
        // (`EINVAL`), from the volume's mount being gone (an ejected volume),
        // or from the cache flush.
        //
        // The cost is still the volume's, so it is only spent for a guest
        // that can write, and only once per batch of writes. A sync that
        // fails leaves the batch pending, so the next SYNCFS tries again --
        // and one that keeps failing is attempted on every SYNCFS. That opens
        // nothing new: a guest that writes one byte between syncs already
        // gets a volume sync per SYNCFS, which is all the dirty bit is there
        // to stop a guest that has written nothing from getting.
        let volume = self.writable && self.dirty;
        if volume {
            // Cleared before the sync and not after it, so a write that the
            // guest makes while the sync runs leaves the next batch pending.
            self.dirty = false;
        }
        self.next_syncfs_step(Syncfs {
            rest,
            failed: None,
            volume,
        })
    }

    /// Returns the next step of a SYNCFS: the next handle the guest still holds
    /// open, then the volume, then the reply.
    fn next_syncfs_step(&mut self, mut syncfs: Syncfs) -> Result<Result<SlowWork, Vec<u8>>, i32> {
        while let Some((is_dir, fh)) = syncfs.rest.pop() {
            let file = if is_dir {
                self.dir_handles.get(&fh).map(|handle| &handle.file)
            } else {
                self.handles.get(&fh).map(|handle| &handle.file)
            };
            // A handle the guest released meanwhile has nothing left to sync
            // through it.
            if let Some(file) = file {
                let file = Arc::clone(file);
                return Ok(Ok(SlowWork::SyncHandle { file, syncfs }));
            }
        }
        if syncfs.volume {
            syncfs.volume = false;
            match self.dirs.root_fd().try_clone_to_owned() {
                Ok(root) => return Ok(Ok(SlowWork::SyncVolume { root, syncfs })),
                // With no descriptor left for the duplicate, the volume is
                // synced here, with the server locked.
                Err(_) => {
                    self.host_syncs.fetch_add(1, Ordering::Relaxed);
                    if let Err(err) = sync_volume(self.dirs.root_fd()) {
                        self.dirty = true;
                        syncfs.failed.get_or_insert(io_errno(err));
                    }
                }
            }
        }
        syncfs.failed.map_or(Ok(Err(Vec::new())), Err)
    }

    fn tmpfile(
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
            let (dirfd, name) = self.at_relative(&self.relative_of_path(&path)?)?;
            open_host_file_at(
                dirfd,
                &name,
                flags | LINUX_O_EXCL,
                true,
                host_creation_mode(mode, false),
            )?
        };
        {
            let (dirfd, name) = self.at_relative(&self.relative_of_path(&path)?)?;
            initialize_guest_metadata(dirfd, &name, mode, context)?;
        }
        let meta = Stat::of_file(&file)?;
        let node = self.node_for(path.clone(), &meta);
        self.remember_lookup(node);
        let mut out = self.entry_out(node, &path, &meta);
        let attrs = HandleAttrs::of(&meta);
        let handle = FileHandle {
            temporary_path: Some(path.clone()),
            ..FileHandle::new(file, true, flags, attrs, path, node)
        };
        let fh = self.insert_handle(handle);
        put_open_out(&mut out, fh, false);
        Ok(out)
    }

    fn statx(&mut self, node: u64, input: &[u8]) -> Result<Vec<u8>, i32> {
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
            let (_, handle) = self.handle_of_node(node).ok_or(ENOENT)?;
            let meta = Stat::of_file(&handle.file)?;
            (Some(handle.path.clone()), meta)
        } else {
            let path = self.node_path(node)?.to_owned();
            let meta = self.stat_in_export(&path)?;
            (Some(path), meta)
        };
        let cache_seconds = self.cache_seconds();
        let guest = self.guest_attr(node, path.as_deref(), &meta);
        Ok(statx_out(node, &meta, cache_seconds, guest))
    }

    fn readdir(
        &mut self,
        node: u64,
        input: &[u8],
        capacity: usize,
        plus: bool,
    ) -> Result<Vec<u8>, i32> {
        let fh = get_u64(input, 0).ok_or(EINVAL)?;
        let offset = get_u64(input, 8).ok_or(EINVAL)? as usize;
        let requested = get_u32(input, 16).ok_or(EINVAL)? as usize;
        let limit = requested.min(capacity);
        let dir = self.node_path(node)?.to_owned();
        if fh != 0 && !self.dir_handles.contains_key(&fh) {
            return Err(EBADF);
        }
        let parent_path = if dir == self.root {
            self.root.clone()
        } else {
            dir.parent().unwrap_or(&self.root).to_owned()
        };
        // Only the `..` record (index 1) needs the parent, so its stat is
        // taken only by the request whose page starts at or before it. That
        // is also the only index `stat_listed` reads it for, so the pages
        // that skip the stat never ask for what they did not take.
        let parent_meta = if offset <= 1 {
            Some(self.stat_in_export(&parent_path)?)
        } else {
            None
        };
        // A caching share answers OPENDIR with ENOSYS, so the guest stops
        // sending it, and everything the guest does with the entries
        // afterwards, such as a lookup, an open or a create, resolves through
        // the directory's descriptor. Resolving it here caches it where a
        // listing already is, so the first of those requests does not walk the
        // path. Once the directory is cached, this is a hash lookup.
        //
        // It comes after the parent's stat, which resolves another directory:
        // without room in the cache, only the directory resolved last is kept
        // for the rest of the request, and an fh 0 listing below reads this
        // one.
        if let Ok(relative) = dir.strip_prefix(&self.root) {
            let relative = relative.to_owned();
            let _ = self.dir_fd(&relative);
        }
        let parent_node = match &parent_meta {
            Some(meta) if plus => self.node_for(parent_path.clone(), meta),
            Some(meta) => meta.ino(),
            None => 0,
        };

        // No reply can hold more than `limit / min_record_len` entries, so
        // that -- not the whole remaining tail of the directory -- bounds how
        // much of `entries` needs copying out from under the dir handle's
        // borrow. Cloning the full vector (or even the full tail) on every
        // call is what made a paginated listing of a large directory
        // quadratic: this makes each call's copy independent of directory
        // size.
        let min_record = align8((if plus { 128 } else { 0 }) + 24 + 1);
        let max_entries = limit / min_record + 1;
        // fh 0 is never a real handle (they start at 1): the guest has
        // stopped sending OPENDIR, so the listing is read here.
        let mut fh0_len = None;
        let batch: Vec<(usize, DirEntryInfo)> = if fh == 0 {
            let reuse = offset != 0 && self.fh0_listings.contains_key(&node);
            if !reuse {
                let listing = self.fh0_listing_for(&dir, plus)?;
                self.fh0_listings.insert(node, listing);
                self.fh0_finished.remove(&node);
            }
            if let Some(pos) = self.fh0_order.iter().position(|&n| n == node) {
                self.fh0_order.remove(pos);
            }
            self.make_room_for_fh0_listing();
            self.fh0_order.push_back(node);
            fh0_len = self
                .fh0_listings
                .get(&node)
                .map(|listing| listing.entries.len());
            // A prepared stat is served only while it is fresh, whether the
            // page starts the listing or the guest has paged through it for
            // longer than the attribute timeout.
            let stale = self
                .fh0_listings
                .get(&node)
                .and_then(|listing| listing.prepared_at)
                .is_some_and(|at| !self.prepared_is_fresh(at));
            if stale {
                if let Some(listing) = self.fh0_listings.get_mut(&node) {
                    listing.prepared.clear();
                    listing.prepared_at = None;
                }
            }
            self.fh0_listings
                .get(&node)
                .map(|listing| &listing.entries)
                .into_iter()
                .flatten()
                .enumerate()
                .skip(offset)
                .take(max_entries)
                .map(|(idx, entry)| (idx, entry.clone()))
                .collect()
        } else {
            self.dir_handles
                .get(&fh)
                .ok_or(EBADF)?
                .entries
                .iter()
                .enumerate()
                .skip(offset)
                .take(max_entries)
                .map(|(idx, entry)| (idx, entry.clone()))
                .collect()
        };

        // Whatever is stat'd below is stat'd through this, so no name in the
        // listing is resolved as a string. A handle holds the descriptor it
        // opened at OPENDIR, so that one is duplicated; with fh 0 there is no
        // handle and the directory cache holds it instead. Either way this is
        // a dup rather than a second walk to the same place.
        let listing = if plus
            || batch
                .iter()
                .any(|(idx, entry)| *idx <= 1 || entry.dtype == DT_UNKNOWN)
        {
            if fh == 0 {
                let relative = self.relative_of_path(&dir)?;
                Some(self.dir_fd_owned(&relative)?)
            } else {
                let handle = self.dir_handles.get(&fh).ok_or(EBADF)?;
                Some(OwnedFd::from(handle.file.try_clone().map_err(io_errno)?))
            }
        } else {
            None
        };

        // A walk lists each subdirectory it finds next, in listing order, so
        // their listings are prepared while the guest reads this reply.
        // Workers take the most recent request first, so the first
        // subdirectory is requested last. The worker that prepared this
        // listing requested them too; requesting them again from here puts
        // the guest's position back on top of the workers' stack.
        //
        // Each one is queued with the descriptor this listing came from, and
        // the worker opens the one name there. A worker never resolves a path,
        // so a rename of a directory above cannot send it elsewhere.
        let names_a_subdirectory = batch
            .iter()
            .any(|(idx, entry)| *idx > 1 && entry.dtype == DT_DIR);
        if plus && names_a_subdirectory && self.readahead_enabled() {
            let parent = listing
                .as_ref()
                .and_then(|listing| dup_cloexec(listing.as_fd()).ok())
                .map(Arc::new);
            if let Some(parent) = parent {
                for (idx, entry) in batch.iter().rev() {
                    if *idx <= 1 || entry.dtype != DT_DIR {
                        continue;
                    }
                    let Ok(name) = CString::new(entry.name.as_bytes()) else {
                        continue;
                    };
                    self.readahead
                        .request(dir.join(&entry.name), Arc::clone(&parent), name);
                }
            }
        }

        let batch_end = batch.last().map_or(offset, |(idx, _)| idx + 1);
        let mut full = false;
        let mut out = Vec::new();
        for (idx, entry) in batch {
            let path = if idx == 0 {
                dir.clone()
            } else if idx == 1 {
                parent_path.clone()
            } else {
                dir.join(&entry.name)
            };
            let name = entry.name.as_bytes();
            let record_len = align8((if plus { 128 } else { 0 }) + 24 + name.len());
            if out.len() + record_len > limit {
                full = true;
                break;
            }

            if plus {
                // A socket has no host entry behind it, so its attributes
                // come from this device rather than from a stat.
                let socket = if self.sockets.is_empty() {
                    None
                } else {
                    self.sockets.get(&path).copied()
                };
                if let Some(socket) = socket {
                    let entry_node = self.socket_node_id(&path, socket.ino);
                    self.remember_lookup(entry_node);
                    out.extend_from_slice(&socket_entry_out(entry_node, socket));
                    put_u64(&mut out, entry_node);
                    put_u64(&mut out, (idx + 1) as u64);
                    put_u32(&mut out, name.len() as u32);
                    put_u32(&mut out, DT_SOCK);
                    out.extend_from_slice(name);
                    out.resize(align8(out.len()), 0);
                    continue;
                }
                // READDIRPLUS always needs full attributes, so the d_type
                // fast path below does not apply here.
                let prepared = if fh == 0 && idx > 1 {
                    self.fh0_listings
                        .get(&node)
                        .and_then(|listing| listing.prepared.get(idx - 2).copied())
                } else {
                    None
                };
                let meta = match prepared {
                    Some((meta, _)) => meta,
                    None => {
                        match stat_listed(listing.as_ref(), idx, &entry.name, parent_meta.as_ref())
                        {
                            Ok(meta) => meta,
                            Err(_) => continue,
                        }
                    }
                };
                let entry_node = if idx == 0 {
                    node
                } else if idx == 1 {
                    parent_node
                } else {
                    self.node_for(path.clone(), &meta)
                };
                if let Some((_, guest)) = prepared {
                    // A value this device wrote since is already cached on
                    // the node and stays.
                    if let Some(n) = self.nodes.get_mut(&entry_node) {
                        if n.guest_attr.is_none() {
                            n.guest_attr = Some(guest);
                        }
                    }
                }
                // Everything but `.` and `..`. The guest kernel returns from
                // `fuse_direntplus_link` before `fuse_iget` for those two
                // names, so it takes no reference and sends no FORGET for
                // them; counting one here is a reference nothing ever gives
                // back, and the node would sit in the table for the life of
                // the device. libfuse's `fill_dir_plus` skips them for the
                // same reason. An explicit LOOKUP of `.` or `..` does go
                // through `fuse_iget` and is still counted, in `lookup`.
                if idx > 1 {
                    self.remember_lookup(entry_node);
                }
                out.extend_from_slice(&self.entry_out(entry_node, &path, &meta));
                put_u64(&mut out, entry_node);
                put_u64(&mut out, (idx + 1) as u64);
                put_u32(&mut out, name.len() as u32);
                put_u32(&mut out, dirent_type(&meta));
            } else {
                // `.`/`..` are this device's own records, so they carry no
                // cached type; every other entry's d_type/ino came for free
                // off the directory at OPENDIR time and needs no stat here.
                let (entry_ino, dtype) = match entry.dtype {
                    cached if cached != 0 && idx > 1 => (entry.ino, cached),
                    // A socket carries no cached `d_type` -- it came from
                    // this device, not from a dirent -- and there is nothing
                    // to stat, so it is answered from the record.
                    _ => match self.sockets.get(&path) {
                        Some(socket) => (socket.ino, DT_SOCK),
                        None => {
                            match stat_listed(
                                listing.as_ref(),
                                idx,
                                &entry.name,
                                parent_meta.as_ref(),
                            ) {
                                Ok(meta) => (meta.ino(), dirent_type(&meta)),
                                Err(_) => continue,
                            }
                        }
                    },
                };
                let entry_node = if idx == 0 {
                    node
                } else if idx == 1 {
                    parent_node
                } else {
                    entry_ino
                };
                put_u64(&mut out, entry_node);
                put_u64(&mut out, (idx + 1) as u64);
                put_u32(&mut out, name.len() as u32);
                put_u32(&mut out, dtype);
            }
            out.extend_from_slice(name);
            out.resize(align8(out.len()), 0);
        }
        if fh0_len.is_some_and(|len| !full && batch_end >= len) {
            self.fh0_finished.insert(node);
        }
        Ok(out)
    }

    /// Evicts fh-0 listings until one more fits under [`FH0_LISTINGS_MAX`].
    ///
    /// A listing a page has read to the end goes first, least recently read
    /// first. A listing the guest is still paging through goes only when all
    /// of them are, because the next page would re-read the directory under
    /// offsets that index the evicted listing. A reader that descends into
    /// the subdirectories of one page reads a listing for each before it asks
    /// for the next page, and one page can name more than the cap.
    fn make_room_for_fh0_listing(&mut self) {
        while self.fh0_order.len() >= FH0_LISTINGS_MAX {
            let pos = self
                .fh0_order
                .iter()
                .position(|node| self.fh0_finished.contains(node))
                .unwrap_or(0);
            if let Some(node) = self.fh0_order.remove(pos) {
                self.fh0_listings.remove(&node);
                self.fh0_finished.remove(&node);
            }
        }
    }

    /// Drops the fh-0 listing of `node`, a directory the guest can no longer
    /// read because it is gone or forgotten.
    fn drop_fh0_listing(&mut self, node: u64) {
        if self.fh0_listings.remove(&node).is_some() {
            if let Some(pos) = self.fh0_order.iter().position(|&n| n == node) {
                self.fh0_order.remove(pos);
            }
            self.fh0_finished.remove(&node);
        }
    }

    fn statfs(&self) -> Result<Vec<u8>, i32> {
        let mut stats: libc::statvfs = unsafe { std::mem::zeroed() };
        // The root descriptor rather than the root path: the answer is about
        // the filesystem the export is on, and the descriptor names it without
        // a resolution that could land elsewhere.
        // SAFETY: the descriptor is owned by the cache and open for the call.
        let result = unsafe { libc::fstatvfs(self.dirs.root_fd().as_raw_fd(), &mut stats) };
        if result != 0 {
            return Err(io_errno(io::Error::last_os_error()));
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

    fn access(&mut self, node: u64, input: &[u8]) -> Result<Vec<u8>, i32> {
        let mask = get_u32(input, 0).ok_or(EINVAL)?;
        // Existence only, as before: the guest's own permission model is
        // carried in the private xattr, not in the host's bits.
        //
        // The export root has no final component to name, and it exists by
        // construction -- the constructor opened it. Everything else is asked
        // through its parent's descriptor.
        if !self.relative_of(node)?.as_os_str().is_empty() {
            let (dirfd, name) = self.entry_at(node)?;
            exists_at(dirfd, &name)?;
        }
        if mask & 2 != 0 && !self.writable {
            Err(EROFS)
        } else {
            Ok(Vec::new())
        }
    }

    fn setxattr(&mut self, node: u64, input: &[u8]) -> Result<Vec<u8>, i32> {
        self.require_writable()?;
        let size = get_u32(input, 0).ok_or(EINVAL)? as usize;
        let flags = get_u32(input, 4).ok_or(EINVAL)?;
        if flags & !(LINUX_XATTR_CREATE | LINUX_XATTR_REPLACE) != 0
            || flags == (LINUX_XATTR_CREATE | LINUX_XATTR_REPLACE)
        {
            return Err(EINVAL);
        }
        let (name, value_at) = nul_name_with_end(input, 16)?;
        if is_private_xattr(name) {
            return Err(EPERM);
        }
        if is_host_xattr(name) {
            return Err(EOPNOTSUPP);
        }
        let value = input
            .get(value_at..value_at.checked_add(size).ok_or(EINVAL)?)
            .ok_or(EINVAL)?;
        let fd = self.open_entry_at(node)?;
        fd_setxattr(fd.as_fd(), name, value, flags)?;
        Ok(Vec::new())
    }

    fn getxattr(&mut self, node: u64, input: &[u8]) -> Result<Vec<u8>, i32> {
        let size = get_u32(input, 0).ok_or(EINVAL)? as usize;
        let name = nul_name(input, 8)?;
        if is_private_xattr(name) {
            return Err(ENODATA);
        }
        if is_host_xattr(name) {
            return Err(EOPNOTSUPP);
        }
        let fd = self.open_entry_at(node)?;
        let value = fd_getxattr(fd.as_fd(), name)?;
        xattr_response(size, value)
    }

    fn listxattr(&mut self, node: u64, input: &[u8]) -> Result<Vec<u8>, i32> {
        let size = get_u32(input, 0).ok_or(EINVAL)?;
        let fd = self.open_entry_at(node)?;
        let value = filter_hidden_xattrs(fd_listxattr(fd.as_fd())?);
        xattr_response(size as usize, value)
    }

    fn removexattr(&mut self, node: u64, input: &[u8]) -> Result<Vec<u8>, i32> {
        self.require_writable()?;
        let name = nul_name(input, 0)?;
        if is_private_xattr(name) {
            return Err(EPERM);
        }
        if is_host_xattr(name) {
            return Err(EOPNOTSUPP);
        }
        let fd = self.open_entry_at(node)?;
        fd_removexattr(fd.as_fd(), name)?;
        Ok(Vec::new())
    }

    /// A node's path relative to the export root.
    ///
    /// The node map still stores absolute paths, so this is the bridge between
    /// it and the descriptor cache while the call sites move over (#30). The
    /// root itself yields an empty path, which the cache reads as "the root".
    fn relative_of(&self, node: u64) -> Result<PathBuf, i32> {
        let path = self.node_path(node)?;
        // A node path that is not below the root is a bug in the node
        // bookkeeping rather than something to resolve around, and answering
        // EINVAL is better than walking from somewhere unintended.
        Ok(path
            .strip_prefix(&self.root)
            .map_err(|_| EINVAL)?
            .to_owned())
    }

    /// The path form of [`Self::relative_of`], for the mutations that have
    /// built a child path but have no node for it yet.
    fn relative_of_path(&self, path: &Path) -> Result<PathBuf, i32> {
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
    fn entry_at(&mut self, node: u64) -> Result<(BorrowedFd<'_>, CString), i32> {
        let relative = self.relative_of(node)?;
        self.at_relative(&relative)
    }

    /// The same pair for a path already known relative to the export root.
    ///
    /// LOOKUP needs this rather than the node form: the entry it is asked
    /// about has no node yet, which is the whole point of the request.
    fn at_relative(&mut self, relative: &Path) -> Result<(BorrowedFd<'_>, CString), i32> {
        let (parent, name) = split_entry(relative)?;
        let dirfd = self.dir_fd(parent)?;
        Ok((dirfd, name))
    }

    /// Returns the same pair as [`at_relative`](Self::at_relative), with the
    /// parent resolved without changing the directory cache.
    ///
    /// Nothing is closed to make room for the parent.
    fn at_relative_uncached(&mut self, relative: &Path) -> Result<(BorrowedFd<'_>, CString), i32> {
        let (parent, name) = split_entry(relative)?;
        let dirfd = self.dirs.dir_fd_uncached(parent)?;
        Ok((dirfd, name))
    }

    /// Drops any cached descriptor for an absolute path inside the export,
    /// and for everything beneath it.
    ///
    /// Called wherever a mutation makes a path refer to something else, which
    /// is every removal and every rename. Creating is not one of those: a name
    /// that did not exist cannot have been cached.
    fn invalidate_dirs(&mut self, path: &Path) {
        if let Ok(relative) = path.strip_prefix(&self.root) {
            let relative = relative.to_owned();
            self.dirs.forget_subtree(&relative);
        }
    }

    /// Drops any cached descriptor for a path known not to be a directory.
    ///
    /// Only a directory can have cached descriptors beneath it, so only a
    /// directory needs the subtree scan -- and that scan looks at every entry
    /// in the cache, which is the size of a build's directory working set.
    /// Anything else can only be cached under its own name, which a hash
    /// lookup settles. Dropping that name rather than skipping the call keeps
    /// an entry left over from when the path was a directory from outliving
    /// the mutation.
    fn invalidate_dir_entry(&mut self, path: &Path) {
        if let Ok(relative) = path.strip_prefix(&self.root) {
            let relative = relative.to_owned();
            self.dirs.forget(&relative);
        }
    }

    /// Drops what a mutation of `path` invalidates, by what it is.
    fn invalidate_dirs_by_type(&mut self, path: &Path, is_dir: bool) {
        if is_dir {
            self.invalidate_dirs(path);
        } else {
            self.invalidate_dir_entry(path);
        }
    }

    /// Both ends of a two-path operation, resolved together.
    ///
    /// Returns each parent's descriptor owned rather than borrowed, because
    /// the borrowed form can only hand out one at a time.
    fn two_entries_at(
        &mut self,
        old: &Path,
        new: &Path,
    ) -> Result<(OwnedFd, CString, OwnedFd, CString), i32> {
        let old_rel = self.relative_of_path(old)?;
        let new_rel = self.relative_of_path(new)?;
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
    #[cfg(target_os = "macos")]
    fn open_entry_at(&mut self, node: u64) -> Result<OwnedFd, i32> {
        if self.is_orphan(node) {
            let (_, handle) = self.handle_of_node(node).ok_or(ENOENT)?;
            return dup_cloexec(handle.file.as_fd());
        }
        if self.relative_of(node)?.as_os_str().is_empty() {
            return dup_cloexec(self.dirs.root_fd());
        }
        let (dirfd, name) = self.entry_at(node)?;
        open_entry_nofollow(dirfd, &name)
    }

    /// Stats an absolute path inside the export by descriptor.
    ///
    /// The export root is the case that has no parent to be asked through, so
    /// it is stated from the root descriptor itself. Everything below it is a
    /// `fstatat` on its parent.
    fn stat_in_export(&mut self, path: &Path) -> Result<Stat, i32> {
        let relative = path
            .strip_prefix(&self.root)
            .map_err(|_| EINVAL)?
            .to_owned();
        if relative.as_os_str().is_empty() {
            return Stat::of_fd(self.dirs.root_fd());
        }
        let (dirfd, name) = self.at_relative(&relative)?;
        Stat::at(dirfd, &name)
    }

    /// Stats a path inside the export without the descriptor cache, for the
    /// resolutions that happen behind `&self`.
    fn stat_uncached(&self, path: &Path) -> Result<Stat, i32> {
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

    fn node_path(&self, node: u64) -> Result<&Path, i32> {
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
                self.stat_uncached(path)
                    .map(|meta| (meta.dev(), meta.ino()) == remembered.key)
                    .unwrap_or(false)
            })
            .map(PathBuf::as_path)
            .ok_or(ENOENT)
    }

    fn node_for(&mut self, path: PathBuf, meta: &Stat) -> u64 {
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
                        self.stat_uncached(candidate)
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

    fn remember_lookup(&mut self, node: u64) {
        if let Some(remembered) = self.nodes.get_mut(&node) {
            remembered.lookups = remembered.lookups.saturating_add(1);
        }
    }

    fn forget(&mut self, node: u64, input: &[u8]) {
        let count = get_u64(input, 0).unwrap_or(0);
        self.forget_count(node, count);
    }

    fn batch_forget(&mut self, input: &[u8]) {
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
    fn hold_node(&mut self, node: u64) {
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
    fn release_node(&mut self, node: u64) {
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
    fn is_orphan(&self, node: u64) -> bool {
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
    fn handle_of_node(&self, node: u64) -> Option<(u64, &FileHandle)> {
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

    fn cache_seconds(&self) -> u64 {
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
    fn negative_cache_seconds(&self) -> u64 {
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

    fn entry_out(&mut self, node: u64, path: &Path, meta: &Stat) -> Vec<u8> {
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
        #[cfg(target_os = "macos")]
        if path.is_some() {
            let stored = match self.nodes.get(&node).map(|n| n.guest_attr) {
                Some(Some(cached)) => cached,
                _ => {
                    // A miss opens the entry. The cache is what keeps this off
                    // the hot path: one open per node the first time it is
                    // seen, in place of the getxattr this replaces.
                    let stored = self
                        .open_entry_at(node)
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
        #[cfg(target_os = "linux")]
        let _ = (node, path);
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
    fn invalidate_guest_attr(&mut self, node: u64) {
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
fn negative_entry_out(cache_seconds: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(128);
    put_entry_head(&mut out, 0, 0, cache_seconds, 0);
    out.resize(out.len() + FUSE_ATTR_LEN, 0);
    out
}

fn socket_entry_out(node: u64, socket: SocketNode) -> Vec<u8> {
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

fn attr_out(node: u64, meta: &Stat, cache_seconds: u64, guest: GuestAttr) -> Vec<u8> {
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

/// Syncs `file` to the host's disk, its data alone when the guest's FSYNC
/// `flags` ask for FUSE_FSYNC_FDATASYNC.
fn sync_file(file: &File, flags: u32) -> Result<(), i32> {
    if flags & FUSE_FSYNC_FDATASYNC != 0 {
        file.sync_data().map_err(io_errno)
    } else {
        file.sync_all().map_err(io_errno)
    }
}

/// Returns how many directory descriptors [`DirCache`] keeps open under a
/// descriptor budget of `budget`.
///
/// A cache that grows with the guest's directory count would take the whole
/// budget for lookups. What the cache holds counts against the budget, so the
/// bound is a quarter of it at most. The floor of 128 is otherwise the whole
/// budget on a 256-descriptor soft limit, which would let the cache meet the
/// budget with no guest handle open at all.
///
/// The bound is at least one, as [`DirCache::new`] keeps it: an export's share
/// of a budget split between many exports can be smaller than four.
fn dir_cache_limit(budget: usize) -> usize {
    (budget / 16).clamp(128, 4096).min(budget / 4).max(1)
}

/// Returns how many descriptors an export parks at most under a descriptor
/// budget of `budget`.
///
/// A quarter of the budget is enough for the working set of headers a compiler
/// reopens, and small enough that the guest can still hold the handles it is
/// entitled to.
fn parked_limit(budget: usize) -> usize {
    budget / 4
}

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
const WRITABLE_CACHE_SECS: u64 = 5;

/// The same for a read-only share. The guest cannot change what it sees, so
/// the only thing that can make an entry stale is the host, and a minute is
/// the window that buys. This covers entries and attributes, both of which
/// name a file that exists; a name that does not is
/// [`NEGATIVE_CACHE_SECS`].
const READ_ONLY_CACHE_SECS: u64 = 60;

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
const NEGATIVE_CACHE_SECS: u64 = WRITABLE_CACHE_SECS;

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
struct DirCache {
    /// The export root. Pinned: never evicted, and the origin of every walk.
    root: OwnedFd,
    /// The descriptor for each cached path, with the order stamp that says
    /// which of its entries in `lru` is the live one.
    open: HashMap<PathBuf, (OwnedFd, u64)>,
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
    limit: usize,
}

impl DirCache {
    fn new(root: &Path, limit: usize, caching: bool) -> io::Result<Self> {
        let root = open_dir_nofollow_at(None, root.as_os_str().as_bytes())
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
    fn dir_fd(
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
    fn dir_fd_uncached(&mut self, relative: &Path) -> Result<BorrowedFd<'_>, i32> {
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
    fn walk(&self, relative: &Path) -> Result<OwnedFd, i32> {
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
            match open_dir_nofollow_at(Some(parent_fd), name.as_bytes()) {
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
                    let target = read_link_at(borrowed, &c_name).map_err(|_| err)?;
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
            current = Some(open_dir_nofollow_at(Some(parent), name.as_bytes())?);
        }
        Ok(current)
    }

    fn touch(&mut self, relative: &Path) {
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
    fn evict_one(&mut self) -> bool {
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
    fn evict_half(&mut self) {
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
    fn forget_subtree(&mut self, relative: &Path) {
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
    fn clear_scratch(&mut self) {
        self.scratch = None;
    }

    /// Drops the descriptor cached for `relative`, for a rename, unlink or
    /// rmdir that invalidates the path.
    fn forget(&mut self, relative: &Path) {
        // Whatever it has left in `lru` no longer matches an entry, so it is
        // skipped at eviction and dropped at the next compaction.
        self.open.remove(relative);
    }

    fn root_fd(&self) -> BorrowedFd<'_> {
        self.root.as_fd()
    }

    #[cfg(test)]
    fn resident(&self) -> usize {
        self.open.len()
    }

    /// Returns how many host descriptors this cache is holding.
    fn held_count(&self) -> usize {
        self.open.len()
    }
}

/// Splits `relative`, a path below the export root, into its parent and its
/// final component.
///
/// # Errors
///
/// Returns EINVAL for the export root, which has no final component, and for a
/// name with a NUL byte.
fn split_entry(relative: &Path) -> Result<(&Path, CString), i32> {
    let name = relative.file_name().ok_or(EINVAL)?;
    let name = CString::new(name.as_bytes()).map_err(|_| EINVAL)?;
    Ok((relative.parent().unwrap_or(Path::new("")), name))
}

/// Creates a directory relative to a directory descriptor.
fn mkdir_at(dirfd: BorrowedFd<'_>, name: &CStr, mode: u32) -> Result<(), i32> {
    // SAFETY: `dirfd` is open for the call and `name` is NUL-terminated.
    let result = unsafe { libc::mkdirat(dirfd.as_raw_fd(), name.as_ptr(), mode as libc::mode_t) };
    if result != 0 {
        return Err(io_errno(io::Error::last_os_error()));
    }
    Ok(())
}

/// Creates a symlink relative to a directory descriptor.
///
/// The target is stored exactly as the guest gave it. It names something in
/// the guest's namespace, not ours, so it is not ours to interpret -- which is
/// the same reason the walk refuses to follow one.
fn symlink_at(target: &[u8], dirfd: BorrowedFd<'_>, name: &CStr) -> Result<(), i32> {
    let target = CString::new(target).map_err(|_| EINVAL)?;
    // SAFETY: both strings are NUL-terminated and outlive the call, and
    // `dirfd` is open for it.
    let result = unsafe { libc::symlinkat(target.as_ptr(), dirfd.as_raw_fd(), name.as_ptr()) };
    if result != 0 {
        return Err(io_errno(io::Error::last_os_error()));
    }
    Ok(())
}

/// Removes an entry relative to a directory descriptor.
fn unlink_at(dirfd: BorrowedFd<'_>, name: &CStr, directory: bool) -> Result<(), i32> {
    let flags = if directory { libc::AT_REMOVEDIR } else { 0 };
    // SAFETY: `dirfd` is open for the call and `name` is NUL-terminated.
    let result = unsafe { libc::unlinkat(dirfd.as_raw_fd(), name.as_ptr(), flags) };
    if result != 0 {
        return Err(io_errno(io::Error::last_os_error()));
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
#[cfg(target_os = "macos")]
fn open_entry_nofollow(dirfd: BorrowedFd<'_>, name: &CStr) -> Result<OwnedFd, i32> {
    note_host_op();
    let base = libc::O_RDONLY | libc::O_NONBLOCK | libc::O_CLOEXEC;
    // SAFETY: `dirfd` is open for the call and `name` is NUL-terminated.
    let fd = unsafe { libc::openat(dirfd.as_raw_fd(), name.as_ptr(), base | libc::O_NOFOLLOW) };
    if fd >= 0 {
        // SAFETY: a fresh descriptor this call owns.
        return Ok(unsafe { OwnedFd::from_raw_fd(fd) });
    }
    let err = io::Error::last_os_error();
    if err.raw_os_error() != Some(libc::ELOOP) {
        return Err(io_errno(err));
    }
    // ELOOP from O_NOFOLLOW means the entry is a symlink, which is the case
    // O_SYMLINK exists for.
    note_host_op();
    // SAFETY: as above.
    let fd = unsafe { libc::openat(dirfd.as_raw_fd(), name.as_ptr(), base | libc::O_SYMLINK) };
    if fd < 0 {
        return Err(io_errno(io::Error::last_os_error()));
    }
    // SAFETY: a fresh descriptor this call owns.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Duplicates a descriptor this device owns, close-on-exec.
///
/// `read_dir_at` takes its descriptor over, so a caller that still needs its
/// own hands that one a dup.
fn dup_cloexec(fd: BorrowedFd<'_>) -> Result<OwnedFd, i32> {
    // SAFETY: `fd` is borrowed for the call and open for its whole duration.
    let duplicated = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) };
    if duplicated < 0 {
        return Err(io_errno(io::Error::last_os_error()));
    }
    // SAFETY: a fresh descriptor this call owns.
    Ok(unsafe { OwnedFd::from_raw_fd(duplicated) })
}

/// Reads an extended attribute from an open descriptor.
#[cfg(target_os = "macos")]
fn fd_getxattr(fd: BorrowedFd<'_>, name: &[u8]) -> Result<Vec<u8>, i32> {
    let name = xattr_name(name)?;
    // SAFETY: `fd` is open for the call and `name` is NUL-terminated. A null
    // buffer with zero length is how the size is asked for.
    let needed =
        unsafe { libc::fgetxattr(fd.as_raw_fd(), name.as_ptr(), std::ptr::null_mut(), 0, 0, 0) };
    if needed < 0 {
        return Err(io_errno(io::Error::last_os_error()));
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
        return Err(io_errno(io::Error::last_os_error()));
    }
    value.truncate(got as usize);
    Ok(value)
}

/// Writes an extended attribute to an open descriptor.
///
/// A read-only descriptor is enough, which was also measured: the guest's
/// request may name a file this device has no reason to open for writing.
#[cfg(target_os = "macos")]
fn fd_setxattr(fd: BorrowedFd<'_>, name: &[u8], value: &[u8], flags: u32) -> Result<(), i32> {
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
        return Err(io_errno(io::Error::last_os_error()));
    }
    Ok(())
}

/// Lists the extended attributes on an open descriptor.
#[cfg(target_os = "macos")]
fn fd_listxattr(fd: BorrowedFd<'_>) -> Result<Vec<u8>, i32> {
    // SAFETY: `fd` is open for the call; a null buffer asks for the size.
    let needed = unsafe { libc::flistxattr(fd.as_raw_fd(), std::ptr::null_mut(), 0, 0) };
    if needed < 0 {
        return Err(io_errno(io::Error::last_os_error()));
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
        return Err(io_errno(io::Error::last_os_error()));
    }
    names.truncate(got as usize);
    Ok(names)
}

/// Removes an extended attribute from an open descriptor.
#[cfg(target_os = "macos")]
fn fd_removexattr(fd: BorrowedFd<'_>, name: &[u8]) -> Result<(), i32> {
    let name = xattr_name(name)?;
    // SAFETY: `fd` is open for the call and `name` is NUL-terminated.
    let result = unsafe { libc::fremovexattr(fd.as_raw_fd(), name.as_ptr(), 0) };
    if result != 0 {
        return Err(io_errno(io::Error::last_os_error()));
    }
    Ok(())
}

/// Changes a mode relative to a directory descriptor, without following a
/// symlink in the final component.
fn chmod_at(dirfd: BorrowedFd<'_>, name: &CStr, mode: u32) -> Result<(), i32> {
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
        return Err(io_errno(io::Error::last_os_error()));
    }
    Ok(())
}

/// Creates a FIFO relative to a directory descriptor.
///
/// `mkfifoat` is what this wants and macOS does not have it, so it is
/// `mknodat` with `S_IFIFO`, which is the same call underneath. The guest
/// never reaches a device node here: `mknod` refuses everything but a regular
/// file, a FIFO and a socket before it gets this far.
fn mkfifo_at(dirfd: BorrowedFd<'_>, name: &CStr, mode: u32) -> Result<(), i32> {
    let kind = libc::S_IFIFO | (mode & 0o7777) as libc::mode_t;
    // SAFETY: `dirfd` is open for the call and `name` is NUL-terminated. The
    // device number is unused for a FIFO and passed as zero.
    let result = unsafe { libc::mknodat(dirfd.as_raw_fd(), name.as_ptr(), kind, 0) };
    if result != 0 {
        return Err(io_errno(io::Error::last_os_error()));
    }
    Ok(())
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
    static HOST_META_OPS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
#[inline]
fn note_host_op() {
    HOST_META_OPS.with(|count| count.set(count.get() + 1));
}

#[cfg(not(test))]
#[inline(always)]
fn note_host_op() {}

/// Reads a symlink relative to a directory descriptor.
///
/// The buffer grows rather than trusting one `PATH_MAX`: `readlinkat`
/// truncates silently when the target does not fit, and a truncated symlink
/// target handed to a guest is a wrong answer rather than an error.
/// A `stat` this device can obtain from a path *or* a descriptor.
///
/// `std::fs::Metadata` is the obvious type for this and cannot be used:
/// there is no way to build one from `fstatat`, and moving the device onto
/// descriptors (#30) is exactly that call. So the fields it needs are carried
/// here instead. Same values, same meanings, same accessor names and return
/// types as `MetadataExt` -- the difference is only where it can come from.
#[derive(Clone, Copy)]
struct Stat {
    raw: libc::stat,
}

impl Stat {
    /// Stats a path without following it if it is a symlink.
    ///
    /// The path form, which only tests use: the export root is stat'ed
    /// through its descriptor, and everything below it through its parent.
    #[cfg(test)]
    fn lstat(path: &Path) -> Result<Self, i32> {
        let path = path_cstring(path)?;
        note_host_op();
        let mut raw: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: `path` is NUL-terminated and outlives the call; `raw` is a
        // valid, fully owned `stat` for the kernel to fill.
        let result = unsafe { libc::lstat(path.as_ptr(), &mut raw) };
        if result != 0 {
            return Err(io_errno(io::Error::last_os_error()));
        }
        Ok(Self { raw })
    }

    /// Stats an entry relative to a directory descriptor, following nothing.
    fn at(dirfd: BorrowedFd<'_>, name: &CStr) -> Result<Self, i32> {
        note_host_op();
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
            return Err(io_errno(io::Error::last_os_error()));
        }
        Ok(Self { raw })
    }

    /// Stats an already-open file, for the GETATTR that carries a handle.
    fn of_file(file: &File) -> Result<Self, i32> {
        Self::of_fd(file.as_fd())
    }

    /// Stats whatever a descriptor refers to, which for the export root is the
    /// only form available: it has no parent to be asked through.
    fn of_fd(fd: BorrowedFd<'_>) -> Result<Self, i32> {
        note_host_op();
        let mut raw: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: the descriptor is open for the call and `raw` is a valid
        // `stat` for the kernel to fill.
        let result = unsafe { libc::fstat(fd.as_raw_fd(), &mut raw) };
        if result != 0 {
            return Err(io_errno(io::Error::last_os_error()));
        }
        Ok(Self { raw })
    }

    fn dev(&self) -> u64 {
        self.raw.st_dev as u64
    }
    fn ino(&self) -> u64 {
        self.raw.st_ino
    }
    fn mode(&self) -> u32 {
        u32::from(self.raw.st_mode)
    }
    fn nlink(&self) -> u64 {
        u64::from(self.raw.st_nlink)
    }
    fn uid(&self) -> u32 {
        self.raw.st_uid
    }
    fn gid(&self) -> u32 {
        self.raw.st_gid
    }
    fn size(&self) -> u64 {
        nonnegative(self.raw.st_size)
    }
    fn blocks(&self) -> u64 {
        nonnegative(self.raw.st_blocks)
    }
    fn blksize(&self) -> u64 {
        nonnegative(i64::from(self.raw.st_blksize))
    }
    /// Unused until device nodes need it; kept so the type covers a `stat`
    /// rather than only the fields today's callers happen to read.
    #[allow(dead_code)]
    fn rdev(&self) -> u64 {
        self.raw.st_rdev as u64
    }
    fn atime(&self) -> i64 {
        self.raw.st_atime
    }
    fn atime_nsec(&self) -> i64 {
        self.raw.st_atime_nsec
    }
    fn mtime(&self) -> i64 {
        self.raw.st_mtime
    }
    fn mtime_nsec(&self) -> i64 {
        self.raw.st_mtime_nsec
    }
    fn ctime(&self) -> i64 {
        self.raw.st_ctime
    }
    fn ctime_nsec(&self) -> i64 {
        self.raw.st_ctime_nsec
    }
    fn birthtime(&self) -> i64 {
        self.raw.st_birthtime
    }
    fn birthtime_nsec(&self) -> i64 {
        self.raw.st_birthtime_nsec
    }

    fn file_kind(&self) -> u32 {
        self.mode() & S_IFMT
    }
    fn is_dir(&self) -> bool {
        self.file_kind() == S_IFDIR
    }
    fn is_file(&self) -> bool {
        self.file_kind() == S_IFREG
    }
    fn is_symlink(&self) -> bool {
        self.file_kind() == S_IFLNK
    }

    /// Checks that this describes a regular file.
    ///
    /// # Errors
    ///
    /// Returns EISDIR for a directory and EPERM for any other kind.
    fn check_regular_file(&self) -> Result<(), i32> {
        if self.is_dir() {
            Err(EISDIR)
        } else if self.is_file() {
            Ok(())
        } else {
            Err(EPERM)
        }
    }
}

fn read_link_at(dirfd: BorrowedFd<'_>, name: &CStr) -> Result<Vec<u8>, i32> {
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
            return Err(io_errno(io::Error::last_os_error()));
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
fn exists_at(dirfd: BorrowedFd<'_>, name: &CStr) -> Result<(), i32> {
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
        return Err(io_errno(io::Error::last_os_error()));
    }
    Ok(())
}

/// Returns the metadata of one entry in a directory listing.
///
/// `.` is the directory the handle lists, `..` the parent it was opened
/// through, and everything else a name inside it.
fn stat_listed(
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
fn read_dir_at(fd: OwnedFd) -> Result<Vec<DirEntryInfo>, i32> {
    note_host_op();
    // SAFETY: `fd` is an open directory descriptor this call owns.
    let stream = unsafe { libc::fdopendir(fd.as_raw_fd()) };
    if stream.is_null() {
        return Err(io_errno(io::Error::last_os_error()));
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
                return Err(io_errno(failed));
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
        entries.push(DirEntryInfo {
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
fn open_dir_nofollow_at(parent: Option<RawFd>, name: &[u8]) -> Result<OwnedFd, i32> {
    let name = CString::new(name).map_err(|_| EINVAL)?;
    note_host_op();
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
        return Err(io_errno(io::Error::last_os_error()));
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
fn host_open_flags(flags: u32, create: bool) -> io::Result<i32> {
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
fn open_failure_errno_at(dirfd: BorrowedFd<'_>, name: &CStr, err: i32) -> i32 {
    Stat::at(dirfd, name)
        .ok()
        .and_then(|meta| meta.check_regular_file().err())
        .unwrap_or(err)
}

/// Opens a file relative to a directory descriptor.
///
/// `name` is the single component the guest asked for, so nothing here can
/// resolve anywhere but inside the directory the descriptor already names.
fn open_host_file_at(
    dirfd: BorrowedFd<'_>,
    name: &CStr,
    flags: u32,
    create: bool,
    mode: u32,
) -> Result<File, i32> {
    let host_flags = host_open_flags(flags, create).map_err(io_errno)?;
    note_host_op();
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
        return Err(io_errno(io::Error::last_os_error()));
    }
    // SAFETY: a fresh descriptor this call owns and has not shared.
    Ok(unsafe { File::from_raw_fd(fd) })
}

#[cfg(target_os = "macos")]
fn host_creation_mode(mode: u32, directory: bool) -> u32 {
    (mode & 0o777) | if directory { 0o700 } else { 0o600 }
}

#[cfg(target_os = "linux")]
fn host_creation_mode(mode: u32, _directory: bool) -> u32 {
    mode & 0o7777
}

#[cfg(target_os = "macos")]
fn initialize_guest_metadata(
    dirfd: BorrowedFd<'_>,
    name: &CStr,
    mode: u32,
    context: RequestContext,
) -> Result<(), i32> {
    let meta = Stat::at(dirfd, name)?;
    let fd = open_entry_nofollow(dirfd, name)?;
    if !meta.is_symlink() {
        let host_mode = host_creation_mode(mode, meta.is_dir());
        chmod_at(dirfd, name, host_mode)?;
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

#[cfg(target_os = "linux")]
fn initialize_guest_metadata(
    dirfd: BorrowedFd<'_>,
    name: &CStr,
    mode: u32,
    _context: RequestContext,
) -> Result<(), i32> {
    let meta = Stat::at(dirfd, name)?;
    if !meta.is_symlink() {
        chmod_at(dirfd, name, mode & 0o7777)?;
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn clear_suid_sgid(_path: &Path, file: &File, ids: GuestIds) -> Result<(), i32> {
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

#[cfg(target_os = "linux")]
fn clear_suid_sgid(_path: &Path, file: &File, _ids: GuestIds) -> Result<(), i32> {
    let mode = Stat::of_file(file)?.mode() & 0o7777;
    if mode & 0o6000 != 0 {
        file.set_permissions(Permissions::from_mode(mode & !0o6000))
            .map_err(io_errno)?;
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

#[cfg(target_os = "macos")]
fn set_guest_attr(fd: BorrowedFd<'_>, guest: GuestAttr) -> Result<(), i32> {
    let mut value = [0u8; GUEST_ATTR_LEN];
    value[0..4].copy_from_slice(&(guest.mode & 0o177777).to_le_bytes());
    value[4..8].copy_from_slice(&guest.uid.to_le_bytes());
    value[8..12].copy_from_slice(&guest.gid.to_le_bytes());
    fd_setxattr(fd, HVI_XATTR_LINUX_ATTR, &value, 0)
}

#[cfg(target_os = "macos")]
fn stored_guest_attr(fd: BorrowedFd<'_>) -> Option<GuestAttr> {
    let name = xattr_name(HVI_XATTR_LINUX_ATTR).ok()?;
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

#[cfg(target_os = "macos")]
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

fn guest_attr(fd: Option<BorrowedFd<'_>>, meta: &Stat, ids: GuestIds) -> GuestAttr {
    #[cfg(target_os = "macos")]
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

#[cfg(test)]
fn path_cstring(path: &Path) -> Result<CString, i32> {
    CString::new(path.as_os_str().as_bytes()).map_err(|_| EINVAL)
}

#[cfg(target_os = "linux")]
fn guest_uid_to_host(uid: u32, ids: GuestIds) -> libc::uid_t {
    if uid == ids.uid {
        unsafe { libc::geteuid() }
    } else {
        uid
    }
}

#[cfg(target_os = "linux")]
fn guest_gid_to_host(gid: u32, ids: GuestIds) -> libc::gid_t {
    if gid == ids.gid {
        unsafe { libc::getegid() }
    } else {
        gid
    }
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

#[cfg(target_os = "linux")]
fn host_fchown(file: &File, uid: Option<libc::uid_t>, gid: Option<libc::gid_t>) -> Result<(), i32> {
    let result = unsafe {
        libc::fchown(
            file.as_raw_fd(),
            uid.unwrap_or(!0 as libc::uid_t),
            gid.unwrap_or(!0 as libc::gid_t),
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err(io_errno(io::Error::last_os_error()))
    }
}

#[cfg(target_os = "linux")]
fn host_lchown(path: &Path, uid: Option<libc::uid_t>, gid: Option<libc::gid_t>) -> Result<(), i32> {
    let path = path_cstring(path)?;
    let result = unsafe {
        libc::lchown(
            path.as_ptr(),
            uid.unwrap_or(!0 as libc::uid_t),
            gid.unwrap_or(!0 as libc::gid_t),
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err(io_errno(io::Error::last_os_error()))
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

fn host_futimens(file: &File, times: &[libc::timespec; 2]) -> Result<(), i32> {
    let result = unsafe { libc::futimens(file.as_raw_fd(), times.as_ptr()) };
    if result == 0 {
        Ok(())
    } else {
        Err(io_errno(io::Error::last_os_error()))
    }
}

fn host_lutimens_at(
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
        Err(io_errno(io::Error::last_os_error()))
    }
}

fn xattr_name(name: &[u8]) -> Result<CString, i32> {
    if name.is_empty() || name.contains(&b'/') {
        return Err(EINVAL);
    }
    CString::new(name).map_err(|_| EINVAL)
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

#[cfg(target_os = "linux")]
fn host_getxattr(path: &Path, name: &[u8]) -> Result<Vec<u8>, i32> {
    let path = path_cstring(path)?;
    let name = xattr_name(name)?;
    let needed = unsafe { libc::lgetxattr(path.as_ptr(), name.as_ptr(), std::ptr::null_mut(), 0) };
    if needed < 0 {
        return Err(io_errno(io::Error::last_os_error()));
    }
    let mut value = vec![0u8; needed as usize];
    let got = unsafe {
        libc::lgetxattr(
            path.as_ptr(),
            name.as_ptr(),
            value.as_mut_ptr().cast(),
            value.len(),
        )
    };
    if got < 0 {
        return Err(io_errno(io::Error::last_os_error()));
    }
    value.truncate(got as usize);
    Ok(value)
}

#[cfg(target_os = "linux")]
fn host_setxattr(path: &Path, name: &[u8], value: &[u8], flags: u32) -> Result<(), i32> {
    let path = path_cstring(path)?;
    let name = xattr_name(name)?;
    let result = unsafe {
        libc::lsetxattr(
            path.as_ptr(),
            name.as_ptr(),
            value.as_ptr().cast(),
            value.len(),
            flags as i32,
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err(io_errno(io::Error::last_os_error()))
    }
}

#[cfg(target_os = "linux")]
fn host_listxattr(path: &Path) -> Result<Vec<u8>, i32> {
    let path = path_cstring(path)?;
    let needed = unsafe { libc::llistxattr(path.as_ptr(), std::ptr::null_mut(), 0) };
    if needed < 0 {
        return Err(io_errno(io::Error::last_os_error()));
    }
    let mut value = vec![0u8; needed as usize];
    let got = unsafe { libc::llistxattr(path.as_ptr(), value.as_mut_ptr().cast(), value.len()) };
    if got < 0 {
        return Err(io_errno(io::Error::last_os_error()));
    }
    value.truncate(got as usize);
    Ok(value)
}

fn linux_lock_to_host(lock_type: u32) -> Result<i16, i32> {
    match lock_type {
        LINUX_F_RDLCK => Ok(libc::F_RDLCK),
        LINUX_F_WRLCK => Ok(libc::F_WRLCK),
        LINUX_F_UNLCK => Ok(libc::F_UNLCK),
        _ => Err(EINVAL),
    }
}

fn host_lock_to_linux(lock_type: i16) -> Result<u32, i32> {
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

fn ranges_overlap(left: u64, right: u64, length: u64) -> bool {
    if length == 0 {
        return false;
    }
    left < right.saturating_add(length) && right < left.saturating_add(length)
}

/// Hard links `old` to `new` without resolving `old` when it is a symlink.
///
/// `link(2)` on macOS follows the symlink and links whatever it names, so a
/// guest that pointed a symlink at a host file outside the export and then
/// hard linked it got a real directory entry inside the export sharing that
/// file's inode -- with no symlink left for anything downstream to notice.
/// `linkat` with no flags is defined not to follow, which is the behaviour
/// this device has always wanted.
fn host_link(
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
        Err(io_errno(io::Error::last_os_error()))
    }
}

#[cfg(target_os = "macos")]
fn host_rename(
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
            Err(io_errno(io::Error::last_os_error()))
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
        Err(io_errno(io::Error::last_os_error()))
    }
}

#[cfg(target_os = "linux")]
fn host_rename(old: &Path, new: &Path, flags: u32) -> Result<(), i32> {
    if flags == 0 {
        return fs::rename(old, new).map_err(io_errno);
    }
    let old = path_cstring(old)?;
    let new = path_cstring(new)?;
    let result = unsafe {
        libc::renameat2(
            libc::AT_FDCWD,
            old.as_ptr(),
            libc::AT_FDCWD,
            new.as_ptr(),
            flags,
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err(io_errno(io::Error::last_os_error()))
    }
}

/// Returns the offset, the length and the end of the range of a FALLOCATE with
/// `mode`, or the errno of a request the host cannot serve.
fn fallocate_range(offset: u64, length: u64, mode: u32) -> Result<(i64, i64, u64), i32> {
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
fn prepare_zero_range(file: &File, end: u64, mode: u32) -> Result<(u64, (u64, u64)), i32> {
    if mode & !(FALLOC_FL_ZERO_RANGE | FALLOC_FL_KEEP_SIZE) != 0 {
        return Err(EOPNOTSUPP);
    }
    let meta = Stat::of_file(file)?;
    let key = (meta.dev(), meta.ino());
    if mode & FALLOC_FL_KEEP_SIZE != 0 {
        return Ok((end.min(meta.size()), key));
    }
    if end > meta.size() {
        file.set_len(end).map_err(io_errno)?;
    }
    Ok((end, key))
}

/// Writes zeros to `file` from `start` to `end`.
fn zero_range(file: &File, start: u64, end: u64) -> Result<(), i32> {
    let zeros = vec![0u8; MAX_WRITE as usize];
    let mut cursor = start;
    while cursor < end {
        let count = (end - cursor).min(zeros.len() as u64) as usize;
        let mut written = 0;
        while written < count {
            let n = file
                .write_at(&zeros[written..count], cursor + written as u64)
                .map_err(io_errno)?;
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
#[cfg(target_os = "macos")]
fn host_fallocate(file: &File, offset: u64, length: u64, mode: u32) -> Result<(), i32> {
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
            Err(io_errno(io::Error::last_os_error()))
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
        return Err(io_errno(io::Error::last_os_error()));
    }
    if mode & FALLOC_FL_KEEP_SIZE == 0 && end > Stat::of_file(file)?.size() {
        file.set_len(end).map_err(io_errno)?;
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn host_fallocate(file: &File, offset: u64, length: u64, mode: u32) -> Result<(), i32> {
    let offset = i64::try_from(offset).map_err(|_| EFBIG)?;
    let length = i64::try_from(length).map_err(|_| EFBIG)?;
    let result = unsafe { libc::fallocate(file.as_raw_fd(), mode as i32, offset, length) };
    if result == 0 {
        Ok(())
    } else {
        Err(io_errno(io::Error::last_os_error()))
    }
}

const STATX_BASIC_STATS: u32 = 0x07ff;
const STATX_BTIME: u32 = 0x0800;

#[cfg(target_os = "macos")]
fn metadata_btime(meta: &Stat) -> Option<(i64, u32)> {
    Some((meta.birthtime(), meta.birthtime_nsec().max(0) as u32))
}

#[cfg(target_os = "linux")]
fn metadata_btime(_meta: &Stat) -> Option<(i64, u32)> {
    None
}

fn statx_out(node: u64, meta: &Stat, cache_seconds: u64, guest: GuestAttr) -> Vec<u8> {
    let btime = metadata_btime(meta);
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

#[cfg(target_os = "linux")]
fn host_removexattr(path: &Path, name: &[u8]) -> Result<(), i32> {
    let path = path_cstring(path)?;
    let name = xattr_name(name)?;
    let result = unsafe { libc::lremovexattr(path.as_ptr(), name.as_ptr()) };
    if result == 0 {
        Ok(())
    } else {
        Err(io_errno(io::Error::last_os_error()))
    }
}

fn nul_name(input: &[u8], offset: usize) -> Result<&[u8], i32> {
    nul_name_with_end(input, offset).map(|(name, _)| name)
}

fn nul_name_with_end(input: &[u8], offset: usize) -> Result<(&[u8], usize), i32> {
    let rest = input.get(offset..).ok_or(EINVAL)?;
    let len = rest.iter().position(|byte| *byte == 0).ok_or(EINVAL)?;
    let name = &rest[..len];
    if name.is_empty() {
        return Err(EINVAL);
    }
    Ok((name, offset + len + 1))
}

fn validate_mutation_name(name: &[u8]) -> Result<(), i32> {
    if name.is_empty() || name == b"." || name == b".." || name.contains(&b'/') {
        Err(EINVAL)
    } else {
        Ok(())
    }
}

/// Wire size of `struct fuse_attr`: six 64-bit fields and ten 32-bit ones.
///
/// Only a reply with no inode to describe needs this, to pad out a block it
/// has nothing to fill. `fuse_attr_len_matches_put_attr` holds it to what
/// [`put_attr`] writes.
const FUSE_ATTR_LEN: usize = 6 * 8 + 10 * 4;

fn put_attr(out: &mut Vec<u8>, node: u64, meta: &Stat, guest: GuestAttr) {
    put_u64(out, node);
    put_u64(out, meta.size());
    put_u64(out, meta.blocks());
    put_u64(out, nonnegative(meta.atime()));
    put_u64(out, nonnegative(meta.mtime()));
    put_u64(out, nonnegative(meta.ctime()));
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

fn nonnegative(value: i64) -> u64 {
    value.max(0) as u64
}

fn dirent_type(meta: &Stat) -> u32 {
    dirent_type_ft_from_mode(meta.file_kind())
}

/// Returns the readdir type byte for a mode's file-kind bits.
///
/// A [`Stat`] carries the mode rather than a type byte, and a listing has to
/// report the same answer whichever of the two it has.
fn dirent_type_ft_from_mode(kind: u32) -> u32 {
    match kind {
        S_IFIFO => DT_FIFO,
        S_IFCHR => DT_CHR,
        S_IFDIR => DT_DIR,
        S_IFBLK => DT_BLK,
        S_IFREG => DT_REG,
        S_IFLNK => DT_LNK,
        S_IFSOCK => DT_SOCK,
        _ => DT_UNKNOWN,
    }
}

fn io_errno(err: io::Error) -> i32 {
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
        Some(code) if is_no_xattr(code) => return ENODATA,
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

#[cfg(target_os = "macos")]
fn is_no_xattr(code: i32) -> bool {
    code == libc::ENOATTR
}

#[cfg(target_os = "linux")]
fn is_no_xattr(code: i32) -> bool {
    code == libc::ENODATA
}

/// Reads `out.len()` bytes from the logical concatenation of `descs`,
/// starting `skip` bytes in. Errors if the descriptors do not carry that
/// many bytes past the skip -- the same "descriptors do not actually carry
/// what they claim" case a full reconstruction would also reject.
fn gather(mem: &GuestRam, descs: &[(u64, u32)], skip: usize, out: &mut [u8]) -> Result<(), ()> {
    let mut pos = 0usize; // position in the logical concatenation
    let mut filled = 0usize;
    for &(addr, len) in descs {
        if filled == out.len() {
            break;
        }
        let len = len as usize;
        let desc_end = pos + len;
        if desc_end > skip {
            let start_in_desc = skip.saturating_sub(pos);
            let avail = (len - start_in_desc).min(out.len() - filled);
            let base = addr.checked_add(start_in_desc as u64).ok_or(())?;
            mem.read(base, &mut out[filled..filled + avail])
                .map_err(|_| ())?;
            filled += avail;
        }
        pos = desc_end;
    }
    if filled < out.len() {
        Err(())
    } else {
        Ok(())
    }
}

/// Returns the guest RAM of `descs` as buffers for a direct read or write,
/// skipping `skip` bytes of the logical concatenation and capping the total at
/// `cap` bytes, and how many bytes the buffers cover.
///
/// The count can be less than `cap` if the descriptors run out first.
///
/// Errors (falling back to the buffered path) if there are more descriptors
/// than `IOV_MAX`, or if a descriptor's range is not in mapped guest RAM.
fn direct_buffers<'a>(
    mem: &'a GuestRam,
    descs: &[(u64, u32)],
    skip: usize,
    cap: usize,
) -> Result<(Vec<VolatileSlice<'a>>, usize), ()> {
    if descs.len() > IOV_MAX {
        return Err(());
    }
    let mut buffers = Vec::with_capacity(descs.len());
    let mut pos = 0usize;
    let mut total = 0usize;
    for &(addr, len) in descs {
        if total == cap {
            break;
        }
        let len = len as usize;
        let desc_end = pos + len;
        if desc_end > skip {
            let start_in_desc = skip.saturating_sub(pos);
            let avail = (len - start_in_desc).min(cap - total);
            if avail > 0 {
                let base = addr.checked_add(start_in_desc as u64).ok_or(())?;
                buffers.push(mem.slice(base, avail).map_err(|_| ())?);
                total += avail;
            }
        }
        pos = desc_end;
    }
    Ok((buffers, total))
}

/// Writes a success `fuse_out_header` (`total_len`, error 0, `unique`)
/// scattered across `output`'s leading `OUT_HEADER_LEN` bytes.
///
/// `direct_buffers(..., OUT_HEADER_LEN, ...)` excludes those bytes, so this
/// never overlaps the direct-path payload it is called after.
fn write_direct_out_header(
    mem: &GuestRam,
    output: &[(u64, u32)],
    unique: u64,
    total_len: u32,
) -> io::Result<()> {
    let mut header = [0u8; OUT_HEADER_LEN];
    header[0..4].copy_from_slice(&total_len.to_le_bytes());
    header[8..16].copy_from_slice(&unique.to_le_bytes());
    let mut copied = 0usize;
    for &(addr, len) in output {
        if copied == header.len() {
            break;
        }
        let n = (len as usize).min(header.len() - copied);
        mem.write(addr, &header[copied..copied + n])?;
        copied += n;
    }
    Ok(())
}

/// Gives up every POSIX lock made through `file`.
fn unlock_posix(file: &File) {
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
/// `fcntl`, which are one value on macOS and Linux alike. Linux also answers
/// an `F_SETLK` conflict with `EACCES`. This server is built for macOS only,
/// which never returns that, so the arm is kept for a Linux build of it and
/// read by none today.
fn try_lock(file: &File, call: LockCall) -> Result<(), Option<i32>> {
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
    let posix = matches!(call, LockCall::Posix(_));
    match err.raw_os_error() {
        Some(code) if code == libc::EWOULDBLOCK || code == libc::EAGAIN => Err(None),
        Some(code) if posix && code == libc::EACCES => Err(None),
        _ => Err(Some(io_errno(err))),
    }
}

/// Repeats a lock call that a signal interrupted.
///
/// The kick signal that ends the console reader's read at stop has a handler,
/// so a lock call on the worker thread can return `EINTR` too.
fn retry_on_interrupt(mut call: impl FnMut() -> libc::c_int) -> libc::c_int {
    loop {
        let result = call();
        if result != 0 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
            continue;
        }
        return result;
    }
}

fn success_response(unique: u64, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(OUT_HEADER_LEN + payload.len());
    put_u32(&mut out, (OUT_HEADER_LEN + payload.len()) as u32);
    put_i32(&mut out, 0);
    put_u64(&mut out, unique);
    out.extend_from_slice(payload);
    out
}

fn error_response(unique: u64, errno: i32) -> Vec<u8> {
    let mut out = Vec::with_capacity(OUT_HEADER_LEN);
    put_u32(&mut out, OUT_HEADER_LEN as u32);
    put_i32(&mut out, -errno.abs());
    put_u64(&mut out, unique);
    out
}

fn align8(value: usize) -> usize {
    (value + 7) & !7
}

fn get_u32(input: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        input.get(offset..offset + 4)?.try_into().ok()?,
    ))
}

fn get_u64(input: &[u8], offset: usize) -> Option<u64> {
    Some(u64::from_le_bytes(
        input.get(offset..offset + 8)?.try_into().ok()?,
    ))
}

fn put_u16(out: &mut Vec<u8>, value: u16) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn put_u32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn put_i32(out: &mut Vec<u8>, value: i32) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn put_i64(out: &mut Vec<u8>, value: i64) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn put_u64(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&value.to_le_bytes());
}

#[cfg(test)]
// Test fixtures resolve their own temporary directories, which is setup
// rather than the per-request path the ban in clippy.toml is about.
#[allow(clippy::disallowed_methods)]
mod tests {

    /// Descriptor exhaustion must reach the guest as EMFILE, not EIO.
    ///
    /// This is the bug that cost a session of guessing. hvi pins one host fd
    /// per open guest handle; with the macOS default soft limit of 256, a
    /// build inside the guest exhausts them and every affected open failed
    /// with "Input/output error" on a random unrelated file. Confirmed by
    /// booting the same image at `ulimit -n 256` (guest fails all over, hvi
    /// peaks at 258 fds) and at 8192 (identical workload clean, peak 2134).
    ///
    /// The catch-all in io_errno is what turned a precise, actionable errno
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
            let got = io_errno(io::Error::from_raw_os_error(code));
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
            assert_eq!(io_errno(io::Error::from_raw_os_error(code)), want);
        }
    }

    /// An errno with no mapping still becomes EIO -- that fallback is correct,
    /// it was only ever the coverage that was wrong.
    #[test]
    fn an_unknown_errno_still_becomes_eio() {
        assert_eq!(io_errno(io::Error::from_raw_os_error(libc::EPROTO)), EIO);
    }

    use super::*;
    // The device no longer reads std's Metadata -- Stat replaced it (#30) --
    // but the tests still assert against the host filesystem directly, which
    // is exactly where std's accessors belong.
    use std::os::unix::fs::MetadataExt as _;
    use std::process::{Command, Stdio};
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::sync::{Arc, Mutex};

    use std::time::{Duration, Instant};

    use crate::devices::virtio::fs::device::{
        run_slow_request, serve_next, wait_for_last_pass, Step, VirtioFs, INLINE_BUDGET,
    };
    use crate::devices::virtio::fs::worker::ServeContext;
    use crate::devices::virtio::mmio::testing::{self, Rings};
    use crate::devices::virtio::{
        Device as _, QUEUE_MAX_SIZE, VIRTQ_DESC_F_INDIRECT, VIRTQ_DESC_F_NEXT, VIRTQ_DESC_F_WRITE,
    };

    static NEXT_FIXTURE: AtomicU64 = AtomicU64::new(1);

    fn request(opcode: u32, node: u64, payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        put_u32(&mut out, (IN_HEADER_LEN + payload.len()) as u32);
        put_u32(&mut out, opcode);
        put_u64(&mut out, 0x1234);
        put_u64(&mut out, node);
        out.resize(IN_HEADER_LEN, 0);
        out.extend_from_slice(payload);
        out
    }

    fn request_as(opcode: u32, node: u64, payload: &[u8], uid: u32, gid: u32) -> Vec<u8> {
        let mut out = request(opcode, node, payload);
        out[24..28].copy_from_slice(&uid.to_le_bytes());
        out[28..32].copy_from_slice(&gid.to_le_bytes());
        out
    }

    /// Returns a fresh export directory holding `etc/issue`.
    fn fixture_dir() -> PathBuf {
        let id = NEXT_FIXTURE.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("hvi-virtiofs-test-{}-{id}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("etc")).unwrap();
        fs::write(dir.join("etc/issue"), b"hello\n").unwrap();
        dir
    }

    fn fixture_with_cache(writable: bool, cache: CachePolicy) -> (PathBuf, Server) {
        let dir = fixture_dir();
        let fs = Server::new(fs::canonicalize(&dir).unwrap(), writable, cache).unwrap();
        (dir, fs)
    }

    /// Returns a writable export that draws on `budget`, one of the VM's
    /// `exports` exports.
    fn fixture_with_budget(budget: &Arc<DescriptorBudget>, exports: usize) -> (PathBuf, Server) {
        let dir = fixture_dir();
        let root = fs::canonicalize(&dir).unwrap();
        let fs = Server::with_budget(root, true, CachePolicy::Auto, budget, exports).unwrap();
        (dir, fs)
    }

    fn fixture_with_access(writable: bool) -> (PathBuf, Server) {
        fixture_with_cache(writable, CachePolicy::Auto)
    }

    fn fixture() -> (PathBuf, Server) {
        fixture_with_access(false)
    }

    /// Creates `name` under the root and writes `bytes` into it, leaving the
    /// handle closed -- the case SYNCFS exists to cover.
    fn write_and_close(dev: &mut Server, name: &str, bytes: &[u8]) {
        let mut create = vec![0u8; 16];
        create[0..4].copy_from_slice(&LINUX_O_WRONLY.to_le_bytes());
        create[4..8].copy_from_slice(&(S_IFREG | 0o640).to_le_bytes());
        create.extend_from_slice(name.as_bytes());
        create.push(0);
        let out = dev.handle_fuse(&request(CREATE, FUSE_ROOT_ID, &create), 4096);
        assert_eq!(get_u32(&out, 4), Some(0));
        let node = get_u64(&out, OUT_HEADER_LEN).unwrap();
        let fh = get_u64(&out, OUT_HEADER_LEN + 128).unwrap();

        let mut write = vec![0u8; 40];
        write[0..8].copy_from_slice(&fh.to_le_bytes());
        write[16..20].copy_from_slice(&(bytes.len() as u32).to_le_bytes());
        write.extend_from_slice(bytes);
        let out = dev.handle_fuse(&request(WRITE, node, &write), 4096);
        assert_eq!(get_u32(&out, 4), Some(0));

        let mut release = vec![0u8; 24];
        release[0..8].copy_from_slice(&fh.to_le_bytes());
        let out = dev.handle_fuse(&request(RELEASE, node, &release), 4096);
        assert_eq!(get_u32(&out, 4), Some(0));
    }

    /// SYNCFS on a writable export ends in a full sync of the export's
    /// volume, drive cache included, whose cost lands on everything else on
    /// that volume. A guest holding only read-only exports has written
    /// nothing to flush, and it reaches SYNCFS on every `sync` it runs and
    /// once more when it powers off. It must not be able to spend the host's
    /// disk that way.
    #[test]
    fn read_only_export_does_not_sync_the_host() {
        let (_dir, mut dev) = fixture_with_access(false);
        let out = dev.handle_fuse(&request(SYNCFS, FUSE_ROOT_ID, &[0u8; 8]), 4096);
        assert_eq!(get_u32(&out, 4), Some(0));
        assert_eq!(dev.host_sync_count(), 0);
    }

    /// The same for a writable export the guest has not written to: the cost
    /// is owed to writes, not to holding the share.
    #[test]
    fn writable_export_with_no_writes_does_not_sync_the_host() {
        let (_dir, mut dev) = fixture_with_access(true);
        let out = dev.handle_fuse(&request(SYNCFS, FUSE_ROOT_ID, &[0u8; 8]), 4096);
        assert_eq!(get_u32(&out, 4), Some(0));
        assert_eq!(dev.host_sync_count(), 0);
    }

    /// And once a write has landed the sync does happen -- once. A guest
    /// running `sync` in a loop pays for the first one and nothing after it,
    /// until it writes again.
    #[test]
    fn syncfs_syncs_the_host_once_per_batch_of_writes() {
        let (_dir, mut dev) = fixture_with_access(true);
        write_and_close(&mut dev, "first", b"hello");

        let out = dev.handle_fuse(&request(SYNCFS, FUSE_ROOT_ID, &[0u8; 8]), 4096);
        assert_eq!(get_u32(&out, 4), Some(0));
        assert_eq!(dev.host_sync_count(), 1);

        let out = dev.handle_fuse(&request(SYNCFS, FUSE_ROOT_ID, &[0u8; 8]), 4096);
        assert_eq!(get_u32(&out, 4), Some(0));
        assert_eq!(dev.host_sync_count(), 1);

        write_and_close(&mut dev, "second", b"world");
        let out = dev.handle_fuse(&request(SYNCFS, FUSE_ROOT_ID, &[0u8; 8]), 4096);
        assert_eq!(get_u32(&out, 4), Some(0));
        assert_eq!(dev.host_sync_count(), 2);
    }

    /// The root node's key comes from the descriptor the walks start from,
    /// not from a second look at the path.
    #[test]
    fn root_node_key_is_the_root_descriptor() {
        let (_dir, dev) = fixture();
        let stat = Stat::of_fd(dev.dirs.root_fd()).unwrap();
        assert_eq!(dev.nodes[&FUSE_ROOT_ID].key, (stat.dev(), stat.ino()));
        assert_eq!(dev.inode_ids[&(stat.dev(), stat.ino())], FUSE_ROOT_ID);
    }

    /// A volume sync that fails is reported to the guest, and the writes it
    /// was for stay pending: the next SYNCFS syncs again rather than treating
    /// the batch as done.
    #[test]
    fn a_failed_volume_sync_is_reported_and_retried() {
        let (_dir, mut dev) = fixture_with_access(true);
        write_and_close(&mut dev, "file", b"hello");

        // The root descriptor stays on the export's volume whatever happens to
        // the root's path, so a pipe takes its place to make the sync fail.
        // The EINVAL comes from XNU's handling of the injected pipe, which the
        // device cannot meet; the test is about the retry and the dirty bit.
        let (reader, _writer) = std::io::pipe().unwrap();
        let root = std::mem::replace(&mut dev.dirs.root, reader.into());
        // A stale ENOSYS passed through would turn SYNCFS off in the guest
        // for the rest of the mount.
        // Safety: `__error` returns this thread's errno slot.
        unsafe { *libc::__error() = libc::ENOSYS };
        let out = dev.handle_fuse(&request(SYNCFS, FUSE_ROOT_ID, &[0u8; 8]), 4096);
        dev.dirs.root = root;
        assert_eq!(get_u32(&out, 4).map(|e| e as i32), Some(-EINVAL));
        assert_eq!(dev.host_sync_count(), 1);

        let out = dev.handle_fuse(&request(SYNCFS, FUSE_ROOT_ID, &[0u8; 8]), 4096);
        assert_eq!(get_u32(&out, 4), Some(0));
        assert_eq!(
            dev.host_sync_count(),
            2,
            "the pending batch was not retried"
        );
    }

    // devfs refuses the drive-cache flush, so a sync that followed the symlink
    // to /dev would fail, and one that stays on the export succeeds.
    #[test]
    fn symlink_in_place_of_the_root_leaves_the_sync_on_the_export() {
        let (root, mut dev) = fixture_with_access(true);
        write_and_close(&mut dev, "file", b"hello");

        let root = fs::canonicalize(root).unwrap();
        let mut moved = root.clone().into_os_string();
        moved.push("-moved-away");
        let moved = PathBuf::from(moved);
        fs::rename(&root, &moved).unwrap();
        std::os::unix::fs::symlink("/dev", &root).unwrap();
        let out = dev.handle_fuse(&request(SYNCFS, FUSE_ROOT_ID, &[0u8; 8]), 4096);
        fs::remove_file(&root).unwrap();
        fs::rename(&moved, &root).unwrap();
        assert_eq!(
            get_u32(&out, 4).map(|e| e as i32),
            Some(0),
            "the sync left the export's volume"
        );
        assert_eq!(dev.host_sync_count(), 1);
        let _ = fs::remove_dir_all(root);
    }

    /// A reset drops every handle without flushing it, so writes made before
    /// it are still only in the host's page cache. The bit that says so has
    /// to outlive the reset, or the SYNCFS that follows the driver rebinding
    /// skips them.
    #[test]
    fn reset_keeps_a_pending_host_sync() {
        let (_dir, mut dev) = fixture_with_access(true);
        write_and_close(&mut dev, "before-reset", b"hello");
        dev.end_session();
        assert_eq!(dev.host_sync_count(), 0);

        let out = dev.handle_fuse(&request(SYNCFS, FUSE_ROOT_ID, &[0u8; 8]), 4096);
        assert_eq!(get_u32(&out, 4), Some(0));
        assert_eq!(dev.host_sync_count(), 1);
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

    fn lookup_node(dev: &mut Server, parent: u64, name: &[u8]) -> u64 {
        let mut payload = name.to_vec();
        payload.push(0);
        let out = dev.handle_fuse(&request(LOOKUP, parent, &payload), 4096);
        assert_eq!(get_u32(&out, 4), Some(0));
        get_u64(&out, OUT_HEADER_LEN).unwrap()
    }

    fn open_rw(dev: &mut Server, node: u64) -> u64 {
        let mut input = vec![0u8; 8];
        input[0..4].copy_from_slice(&LINUX_O_RDWR.to_le_bytes());
        let out = dev.handle_fuse(&request(OPEN, node, &input), 4096);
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
    struct RoundCost {
        /// Host operations spent on OPENDIR, the READDIRPLUS pages and
        /// RELEASEDIR.
        listing: u64,
        /// Host operations spent per file on the LOOKUP/GETATTR pair.
        per_file: u64,
    }

    /// Runs one round of the metadata workload: list the tree the way the
    /// guest does, then look up and stat every file. Returns what each phase
    /// spent, so a caller can pin the budget or take the time of the round
    /// without holding a copy of the loop.
    fn metadata_round_cost(dev: &mut Server, tree_node: u64, files: usize) -> RoundCost {
        let spent = || HOST_META_OPS.with(std::cell::Cell::get);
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

    /// Returns the names in the first READDIRPLUS page of `node`, read with
    /// fh 0.
    fn readdirplus_names(dev: &mut Server, node: u64) -> Vec<Vec<u8>> {
        let mut input = vec![0u8; 40];
        input[16..20].copy_from_slice(&4096u32.to_le_bytes());
        let out = dev.handle_fuse(&request(READDIRPLUS, node, &input), 4096 + 16);
        let mut names = Vec::new();
        let mut pos = OUT_HEADER_LEN;
        while pos + 152 <= out.len() {
            let namelen = get_u32(&out, pos + 128 + 16).unwrap() as usize;
            names.push(out[pos + 152..pos + 152 + namelen].to_vec());
            pos += align8(128 + 24 + namelen);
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

        // Served from the prepared listing: the change-time check, the
        // parent stat, `..` and the walk that puts this directory's
        // descriptor in the cache are the only host operations. `.` is an
        // fstat on the descriptor the listing is read through, which costs
        // no resolution, and neither `a` nor `b` is stat'd at all.
        dev.readahead.prepare_now(&sub);
        let spent = || HOST_META_OPS.with(std::cell::Cell::get);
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

        // A host-side create after the preparation changes the directory,
        // so the prepared listing is dropped and the new entry is listed.
        dev.readahead.prepare_now(&sub);
        std::thread::sleep(std::time::Duration::from_millis(20));
        fs::write(sub.join("c"), b"c").unwrap();
        let names = readdirplus_names(&mut dev, sub_node);
        assert_eq!(names.len(), 5);
        assert_eq!(names[4], b"c".to_vec());

        // A request that changes the share drops what was prepared.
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
            pos += align8(128 + 24 + namelen);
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
        let aged = clock_with_sleep()
            .saturating_sub(std::time::Duration::from_secs(WRITABLE_CACHE_SECS + 1));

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

    // A WRITE on the direct path never reaches `handle`, so it has to drop what
    // was prepared itself, or the next listing reports the size the file had
    // before the write.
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
        let reply = dev.handle_fuse_desc(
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

    // `grep -r` opens every file it reaches, so an OPEN that asks for no
    // write has to leave the prepared listings in place. One that may write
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
        let root = Arc::new(dup_cloexec(dev.dirs.root_fd()).unwrap());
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

    // A wide directory a worker prepares shares the queue with the siblings
    // the guest lists after it. Its subdirectories take half the queue at
    // most, so the siblings queued before it stay.
    #[test]
    fn wide_directory_leaves_its_siblings_queued() {
        let (dir, dev) = fixture_with_access(true);
        let root = fs::canonicalize(&dir).unwrap();
        let wide = root.join("s00");
        for i in 0..200 {
            fs::create_dir_all(wide.join(format!("k{i:03}"))).unwrap();
        }
        let parent = Arc::new(dup_cloexec(dev.dirs.root_fd()).unwrap());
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

    // A wide directory a worker prepares queues only its first
    // subdirectories, so it cannot push the guest's next pages off the queue.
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
        let root = Arc::new(dup_cloexec(dev.dirs.root_fd()).unwrap());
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
            Arc::new(dup_cloexec(dev.dirs.root_fd()).unwrap()),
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

    // A taken listing left in `order` grew it by one path per directory
    // walked, and a later eviction by that stale entry dropped a newer
    // listing of the same directory out of turn.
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

    // The serving thread reads the directory itself once it stops waiting,
    // so the worker's late result must not stay cached.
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

    // `boot` joins these threads after the guest stops, so the stop handle
    // alone has to end them, with the device still alive. That `boot` stops
    // them without taking the device lock is its ordering, which a unit test
    // cannot see.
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

    // `boot` gives the workers a deadline after the guest powers off, so one
    // in the middle of a large directory has to leave it at the next entry.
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
        let spent = || HOST_META_OPS.with(std::cell::Cell::get);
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

    /// Runs one mutation phase of the build workload. For every
    /// `MUTATE_EVERY`-th file it writes an object the way a compiler does:
    /// create a temporary, fill it, close it, then rename it over the
    /// object from the round before. Returns the host operations it spent.
    ///
    /// The objects already exist when the first round starts. Every round
    /// therefore lists a directory of the same size, and the read phases on
    /// each side of this one stay comparable.
    fn build_mutation_cost(dev: &mut Server, tree_node: u64, files: usize, every: usize) -> u64 {
        let spent = || HOST_META_OPS.with(std::cell::Cell::get);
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

        let spent = || HOST_META_OPS.with(std::cell::Cell::get);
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

    #[test]
    fn init_negotiates_without_dax() {
        let (dir, mut dev) = fixture();
        let mut payload = Vec::new();
        put_u32(&mut payload, 7);
        put_u32(&mut payload, 39);
        put_u32(&mut payload, 128 << 10);
        put_u32(&mut payload, u32::MAX);
        let out = dev.handle_fuse(&request(INIT, 0, &payload), 4096);
        assert_eq!(get_u32(&out, 4), Some(0));
        assert_eq!(get_u32(&out, 16), Some(7));
        assert_eq!(get_u32(&out, 20), Some(39));
        assert_eq!(get_u32(&out, 40), Some(1)); // time_gran
        let _ = fs::remove_dir_all(dir);
    }

    fn init_payload_offering_everything() -> Vec<u8> {
        let mut payload = Vec::new();
        put_u32(&mut payload, 7);
        put_u32(&mut payload, 39);
        put_u32(&mut payload, 0);
        put_u32(&mut payload, u32::MAX);
        payload
    }

    #[test]
    fn init_writable_always_negotiates_writeback_cache() {
        const WRITEBACK_CACHE: u32 = 1 << 16;
        let (dir, mut dev) = fixture_with_cache(true, CachePolicy::Always);
        let out = dev.handle_fuse(&request(INIT, 0, &init_payload_offering_everything()), 4096);
        let flags = get_u32(&out, OUT_HEADER_LEN + 12).unwrap();
        assert_ne!(
            flags & WRITEBACK_CACHE,
            0,
            "Always + writable negotiates it"
        );
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn init_writable_auto_does_not_negotiate_writeback_cache() {
        const WRITEBACK_CACHE: u32 = 1 << 16;
        let (dir, mut dev) = fixture_with_cache(true, CachePolicy::Auto);
        let out = dev.handle_fuse(&request(INIT, 0, &init_payload_offering_everything()), 4096);
        let flags = get_u32(&out, OUT_HEADER_LEN + 12).unwrap();
        assert_eq!(
            flags & WRITEBACK_CACHE,
            0,
            "handing over mtime/size ownership needs an explicit Always"
        );
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn init_always_negotiates_parallel_diroops() {
        const PARALLEL_DIROPS: u32 = 1 << 18;
        for (writable, cache) in [
            (false, CachePolicy::Auto),
            (true, CachePolicy::None),
            (true, CachePolicy::Always),
        ] {
            let (dir, mut dev) = fixture_with_cache(writable, cache);
            let out = dev.handle_fuse(&request(INIT, 0, &init_payload_offering_everything()), 4096);
            let flags = get_u32(&out, OUT_HEADER_LEN + 12).unwrap();
            assert_ne!(flags & PARALLEL_DIROPS, 0, "{writable:?}/{cache:?}");
            let _ = fs::remove_dir_all(dir);
        }
    }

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
                Some(NEGATIVE_CACHE_SECS),
                "writable={writable}: a miss is valid for {NEGATIVE_CACHE_SECS}s"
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
                OUT_HEADER_LEN + 40 + FUSE_ATTR_LEN,
                "writable={writable}: a negative entry is a full fuse_entry_out"
            );

            // A name that is there still gets the share's own validity.
            let out = dev.handle_fuse(&request(LOOKUP, FUSE_ROOT_ID, b"etc\0"), 4096);
            assert_eq!(get_u32(&out, 4), Some(0));
            let expected = if writable {
                WRITABLE_CACHE_SECS
            } else {
                READ_ONLY_CACHE_SECS
            };
            assert_eq!(get_u64(&out, OUT_HEADER_LEN + 16), Some(expected));
            let _ = fs::remove_dir_all(dir);
        }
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

    #[test]
    fn mutation_is_read_only() {
        let (dir, mut dev) = fixture();
        let out = dev.handle_fuse(&request(9, FUSE_ROOT_ID, b"bad\0"), 4096);
        assert_eq!(i32::from_le_bytes(out[4..8].try_into().unwrap()), -EROFS);
        assert!(!dir.join("bad").exists());

        let lookup = dev.handle_fuse(&request(LOOKUP, FUSE_ROOT_ID, b"etc\0"), 4096);
        let etc_node = get_u64(&lookup, OUT_HEADER_LEN).unwrap();
        let lookup = dev.handle_fuse(&request(LOOKUP, etc_node, b"issue\0"), 4096);
        let issue_node = get_u64(&lookup, OUT_HEADER_LEN).unwrap();
        let mut open = vec![0u8; 8];
        open[0..4].copy_from_slice(&LINUX_O_RDWR.to_le_bytes());
        let out = dev.handle_fuse(&request(OPEN, issue_node, &open), 4096);
        assert_eq!(i32::from_le_bytes(out[4..8].try_into().unwrap()), -EROFS);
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
            fd_getxattr(target.as_fd(), b"user.mark").is_err(),
            "the attribute landed on the file the link names"
        );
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
                fd_getxattr(host.as_fd(), name).is_err(),
                "the attribute reached the host file"
            );
        }

        fd_setxattr(host.as_fd(), QUARANTINE, VALUE, 0).unwrap();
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
            assert_eq!(fd_getxattr(host.as_fd(), QUARANTINE).unwrap(), VALUE);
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
        assert_eq!(fd_getxattr(host.as_fd(), b"user.origin").unwrap(), VALUE);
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
        #[cfg(unix)]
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

    // The identity used to be one per process, so two exports could not give
    // the host user's files two different owners.
    #[cfg(target_os = "macos")]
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
    #[cfg(target_os = "macos")]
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

    // FORGET, BATCH_FORGET and DESTROY are answered with nothing and leave
    // before the response encoder, which is where the timing used to sit.
    // They appeared in the report with a count and 0.0 ms, and FORGET is the
    // most frequent request a build sends.
    #[test]
    fn every_counted_opcode_is_also_timed() {
        let (dir, mut dev) = fixture_with_access(true);
        let etc = lookup_node(&mut dev, FUSE_ROOT_ID, b"etc");
        let issue = lookup_node(&mut dev, etc, b"issue");

        let mut forget = Vec::new();
        put_u64(&mut forget, 0);
        for _ in 0..200 {
            dev.handle_fuse(&request(FORGET, issue, &forget), 4096);
        }
        let mut batch = Vec::new();
        put_u32(&mut batch, 1);
        put_u32(&mut batch, 0);
        put_u64(&mut batch, issue);
        put_u64(&mut batch, 0);

        // A request that is short enough to be refused before dispatch is
        // still a request the device spent time on.
        let mut truncated = request(GETATTR, issue, &[0u8; 16]);
        truncated[0..4].copy_from_slice(&4u32.to_le_bytes());

        // Each of these is repeated because the assertion below is that the
        // total is nonzero, and one pass through a handler that does almost
        // nothing can fall inside a single tick of the timebase -- 24 MHz on
        // Apple silicon, so about 42 ns.
        for _ in 0..200 {
            dev.handle_fuse(&request(BATCH_FORGET, 0, &batch), 4096);
            dev.handle_fuse(&request(DESTROY, 0, &[]), 4096);
            dev.handle_fuse(&truncated, 4096);
        }

        let stats = dev.op_stats();
        for (opcode, count, nanos) in &stats {
            assert!(
                *nanos > 0,
                "{} counted {count} times and timed at 0 ns",
                opcode_name(*opcode)
            );
        }
        let seen: Vec<u32> = stats.iter().map(|(o, _, _)| *o).collect();
        for opcode in [FORGET, BATCH_FORGET, DESTROY, GETATTR] {
            assert!(
                seen.contains(&opcode),
                "{} missing from the report",
                opcode_name(opcode)
            );
        }
        let _ = fs::remove_dir_all(dir);
    }

    // The report used to name 18 of the 44 opcodes this device dispatches,
    // and printed `?` for the rest.
    #[test]
    fn every_dispatched_opcode_has_a_name() {
        for opcode in [
            LOOKUP,
            FORGET,
            GETATTR,
            SETATTR,
            READLINK,
            SYMLINK,
            MKNOD,
            MKDIR,
            UNLINK,
            RMDIR,
            RENAME,
            LINK,
            OPEN,
            READ,
            WRITE,
            STATFS,
            RELEASE,
            FSYNC,
            SETXATTR,
            GETXATTR,
            LISTXATTR,
            REMOVEXATTR,
            FLUSH,
            INIT,
            OPENDIR,
            READDIR,
            RELEASEDIR,
            FSYNCDIR,
            GETLK,
            SETLK,
            SETLKW,
            ACCESS,
            CREATE,
            DESTROY,
            POLL,
            BATCH_FORGET,
            FALLOCATE,
            READDIRPLUS,
            RENAME2,
            LSEEK,
            COPY_FILE_RANGE,
            SYNCFS,
            TMPFILE,
            STATX,
            IOCTL,
            SETUPMAPPING,
            REMOVEMAPPING,
        ] {
            assert_ne!(opcode_name(opcode), "?", "opcode {opcode} prints as `?`");
        }
        assert_eq!(opcode_name(9999), "?");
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

    /// Opens `node` read-only and returns the handle.
    fn open_ro(dev: &mut Server, node: u64) -> u64 {
        let out = dev.handle_fuse(&request(OPEN, node, &[0u8; 8]), 4096);
        assert_eq!(get_u32(&out, 4), Some(0));
        get_u64(&out, OUT_HEADER_LEN).unwrap()
    }

    /// Looks `etc/issue` up, opens it read-write, and unlinks it: the orphan
    /// every test below asks a different question of.
    ///
    /// The share is writable because the unlink that makes the orphan is
    /// itself a mutation, which a read-only share answers with EROFS.
    fn orphan_fixture() -> (PathBuf, Server, u64, u64) {
        orphan_fixture_with_cache(CachePolicy::Auto)
    }

    /// Builds the orphan fixture on a share with `policy`.
    fn orphan_fixture_with_cache(policy: CachePolicy) -> (PathBuf, Server, u64, u64) {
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

    // READDIRPLUS reports `.` and `..` but takes no reference to them.
    //
    // The guest kernel returns from `fuse_direntplus_link` before
    // `fuse_iget` for those two names, so no FORGET ever comes back for
    // them. A count taken here is one the guest can never give back, and
    // since an unlink now leaves a still-referenced node in place, the
    // directory would stay in the table for the life of the device.
    #[test]
    fn readdirplus_does_not_count_dot_and_dotdot() {
        let (dir, mut dev) = fixture_with_access(true);
        fs::create_dir(dir.join("etc/sub")).unwrap();
        let etc = lookup_node(&mut dev, FUSE_ROOT_ID, b"etc");
        let sub = lookup_node(&mut dev, etc, b"sub");
        let etc_lookups = dev.nodes.get(&etc).unwrap().lookups;

        // A caching share answers OPENDIR with ENOSYS, so the kernel reads
        // with fh 0 and this reads the way it now does.
        let mut input = vec![0u8; 24];
        input[16..20].copy_from_slice(&4096u32.to_le_bytes());
        let out = dev.handle_fuse(&request(READDIRPLUS, sub, &input), 4096 + 16);
        assert_eq!(get_u32(&out, 4), Some(0));

        assert_eq!(
            dev.nodes.get(&sub).unwrap().lookups,
            1,
            "`.` must not add a lookup the guest will never forget"
        );
        assert_eq!(
            dev.nodes.get(&etc).unwrap().lookups,
            etc_lookups,
            "`..` must not add one either"
        );

        // The directory goes, then the one LOOKUP the guest really made is
        // given back: nothing is left behind. With `.` counted, the FORGET
        // below cancels that phantom reference instead and the node stays.
        // No RELEASEDIR: the kernel stops sending it along with OPENDIR.
        let out = dev.handle_fuse(&request(RMDIR, etc, b"sub\0"), 4096);
        assert_eq!(get_u32(&out, 4), Some(0));
        let mut forget = Vec::new();
        put_u64(&mut forget, 1);
        dev.handle_fuse(&request(FORGET, sub, &forget), 4096);
        assert!(
            !dev.nodes.contains_key(&sub),
            "a listed-then-removed directory must not outlive the guest's reference to it"
        );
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

    // The xattr handlers resolve through `open_entry_at`, so the orphan
    // fallback in the resolver is what makes all four of them work; one
    // stands for the group.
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

    // A handle from OPENDIR lives in `dir_handles` and RELEASEDIR only looks
    // there, so a dup put in the file table by an OPENDIR would be
    // unreleasable and the count would climb to the limit. A guest kernel
    // refuses O_DIRECTORY on a file before sending the request; this is the
    // guard against one that does not.
    //
    // Under `cache=none`, because that is the policy that still answers
    // OPENDIR: a caching share answers ENOSYS and the kernel stops sending it,
    // so there is no handle to hand out in the first place.
    #[test]
    fn opendir_on_an_orphan_hands_out_nothing() {
        let (dir, mut dev, issue, _fh) = orphan_fixture_with_cache(CachePolicy::None);
        let before = dev.open_handle_count();
        assert_eq!(
            i32::from_le_bytes(
                dev.handle_fuse(&request(OPENDIR, issue, &[0u8; 8]), 4096)[4..8]
                    .try_into()
                    .unwrap()
            ),
            -ENOENT
        );
        assert_eq!(
            dev.open_handle_count(),
            before,
            "a refused OPENDIR must not leave a handle behind"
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
    // mode -- until `handle_of_node` began preferring a writable handle, which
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

    /// A path outside any export, for the escape tests below.
    fn outside_path(what: &str) -> PathBuf {
        let id = NEXT_FIXTURE.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "hvi-virtiofs-outside-{what}-{}-{id}",
            std::process::id()
        ))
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
        #[cfg(target_os = "macos")]
        {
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
        #[cfg(not(target_os = "macos"))]
        {
            fs::read_link(format!("/proc/self/fd/{fd}")).ok()
        }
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

    /// A tree to walk, returned with its own resolved root so the assertions
    /// compare like with like on a macOS `/var` -> `/private/var` temp dir.
    fn dircache_fixture() -> (PathBuf, DirCache) {
        let dir = outside_path("dircache");
        fs::create_dir_all(dir.join("usr/lib/ssl")).unwrap();
        fs::create_dir_all(dir.join("etc")).unwrap();
        let dir = fs::canonicalize(&dir).unwrap();
        let cache = DirCache::new(&dir, dir_cache_limit(16_384), true).unwrap();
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
        let spent = || HOST_META_OPS.with(std::cell::Cell::get);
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

    #[cfg(target_os = "macos")]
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

    #[cfg(target_os = "macos")]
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
    fn allocation_seek_and_copy_work_on_host_files() {
        let (dir, mut dev) = fixture_with_access(true);
        fs::write(dir.join("source"), b"abcdefgh").unwrap();
        fs::write(dir.join("target"), b"--------").unwrap();
        let source = lookup_node(&mut dev, FUSE_ROOT_ID, b"source");
        let target = lookup_node(&mut dev, FUSE_ROOT_ID, b"target");
        let source_fh = open_rw(&mut dev, source);
        let target_fh = open_rw(&mut dev, target);

        let mut zero = vec![0u8; 32];
        zero[0..8].copy_from_slice(&source_fh.to_le_bytes());
        zero[8..16].copy_from_slice(&2u64.to_le_bytes());
        zero[16..24].copy_from_slice(&3u64.to_le_bytes());
        zero[24..28].copy_from_slice(&(FALLOC_FL_ZERO_RANGE | FALLOC_FL_KEEP_SIZE).to_le_bytes());
        let out = dev.handle_fuse(&request(FALLOCATE, source, &zero), 4096);
        assert_eq!(get_u32(&out, 4), Some(0));
        assert_eq!(fs::read(dir.join("source")).unwrap(), b"ab\0\0\0fgh");

        let mut copy = vec![0u8; 56];
        copy[0..8].copy_from_slice(&source_fh.to_le_bytes());
        copy[8..16].copy_from_slice(&5u64.to_le_bytes());
        copy[16..24].copy_from_slice(&target.to_le_bytes());
        copy[24..32].copy_from_slice(&target_fh.to_le_bytes());
        copy[32..40].copy_from_slice(&1u64.to_le_bytes());
        copy[40..48].copy_from_slice(&3u64.to_le_bytes());
        let out = dev.handle_fuse(&request(COPY_FILE_RANGE, source, &copy), 4096);
        assert_eq!(get_u32(&out, OUT_HEADER_LEN), Some(3));
        assert_eq!(fs::read(dir.join("target")).unwrap(), b"-fgh----");

        let mut seek = vec![0u8; 24];
        seek[0..8].copy_from_slice(&target_fh.to_le_bytes());
        seek[16..20].copy_from_slice(&2u32.to_le_bytes());
        let out = dev.handle_fuse(&request(LSEEK, target, &seek), 4096);
        assert_eq!(get_u64(&out, OUT_HEADER_LEN), Some(8));
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn readdirplus_uses_a_real_directory_handle() {
        // Real handles remain the contract under `cache=none`; a caching
        // share answers OPENDIR with ENOSYS instead.
        let (dir, mut dev) = fixture_with_cache(true, CachePolicy::None);
        let etc = lookup_node(&mut dev, FUSE_ROOT_ID, b"etc");
        let opened = dev.handle_fuse(&request(OPENDIR, etc, &[0; 8]), 4096);
        let fh = get_u64(&opened, OUT_HEADER_LEN).unwrap();
        let mut read = vec![0u8; 40];
        read[0..8].copy_from_slice(&fh.to_le_bytes());
        read[16..20].copy_from_slice(&4096u32.to_le_bytes());
        let out = dev.handle_fuse(&request(READDIRPLUS, etc, &read), 8192);
        assert_eq!(get_u32(&out, 4), Some(0));
        assert!(out.len() > OUT_HEADER_LEN + 128 + 24);
        assert_eq!(get_u64(&out, OUT_HEADER_LEN), Some(etc));
        let mut release = vec![0u8; 24];
        release[0..8].copy_from_slice(&fh.to_le_bytes());
        let out = dev.handle_fuse(&request(RELEASEDIR, etc, &release), 4096);
        assert_eq!(get_u32(&out, 4), Some(0));
        let _ = fs::remove_dir_all(dir);
    }

    /// Parses a READDIR(PLUS) payload (the reply past `OUT_HEADER_LEN`) into
    /// (reported ino/node, next offset, d_type, name, plus-mode mode bits).
    fn parse_readdir_entries(payload: &[u8], plus: bool) -> Vec<(u64, u64, u32, String, u32)> {
        let mut entries = Vec::new();
        let mut pos = 0;
        while pos < payload.len() {
            let (node, mode) = if plus {
                let node = get_u64(payload, pos).unwrap();
                let mode = get_u32(payload, pos + 100).unwrap();
                pos += 128;
                (node, mode)
            } else {
                (0, 0)
            };
            let ino = get_u64(payload, pos).unwrap();
            let off = get_u64(payload, pos + 8).unwrap();
            let namelen = get_u32(payload, pos + 16).unwrap() as usize;
            let dtype = get_u32(payload, pos + 20).unwrap();
            let name = String::from_utf8(payload[pos + 24..pos + 24 + namelen].to_vec()).unwrap();
            pos += align8(24 + namelen);
            entries.push((if plus { node } else { ino }, off, dtype, name, mode));
        }
        entries
    }

    fn host_listing(dir: &Path) -> Vec<String> {
        let mut names = vec![".".to_string(), "..".to_string()];
        let mut host: Vec<String> = fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        host.sort();
        names.extend(host);
        names
    }

    #[test]
    fn readdir_matches_host_directory_names_types_and_order() {
        let (dir, mut dev) = fixture_with_access(true);
        fs::create_dir(dir.join("etc/sub")).unwrap();
        std::os::unix::fs::symlink("issue", dir.join("etc/issue-link")).unwrap();
        let etc = lookup_node(&mut dev, FUSE_ROOT_ID, b"etc");
        // A caching share answers OPENDIR with ENOSYS; the kernel then reads
        // with fh 0 and never opens or releases directories again.
        let opened = dev.handle_fuse(&request(OPENDIR, etc, &[0; 8]), 4096);
        assert_eq!(get_u32(&opened, 4), Some((-ENOSYS) as u32));
        let fh = 0u64;
        let mut read = vec![0u8; 40];
        read[0..8].copy_from_slice(&fh.to_le_bytes());
        read[16..20].copy_from_slice(&65536u32.to_le_bytes());
        let out = dev.handle_fuse(&request(READDIR, etc, &read), 65536 + OUT_HEADER_LEN);
        let entries = parse_readdir_entries(&out[OUT_HEADER_LEN..], false);
        let names: Vec<String> = entries.iter().map(|(_, _, _, n, _)| n.clone()).collect();
        assert_eq!(names, host_listing(&dir.join("etc")));
        let type_of = |n: &str| entries.iter().find(|e| e.3 == n).unwrap().2;
        assert_eq!(type_of("sub"), 4, "directory");
        assert_eq!(type_of("issue"), 8, "regular file");
        assert_eq!(type_of("issue-link"), 10, "symlink");
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn paginated_readdir_yields_each_entry_exactly_once() {
        let (dir, mut dev) = fixture_with_access(true);
        for i in 0..40 {
            fs::write(dir.join("etc").join(format!("f{i:02}")), b"x").unwrap();
        }
        let etc = lookup_node(&mut dev, FUSE_ROOT_ID, b"etc");
        // A caching share answers OPENDIR with ENOSYS; the kernel then reads
        // with fh 0 and never opens or releases directories again.
        let opened = dev.handle_fuse(&request(OPENDIR, etc, &[0; 8]), 4096);
        assert_eq!(get_u32(&opened, 4), Some((-ENOSYS) as u32));
        let fh = 0u64;

        let mut seen: Vec<String> = Vec::new();
        let mut offset = 0u64;
        let mut rounds = 0;
        loop {
            let mut read = vec![0u8; 40];
            read[0..8].copy_from_slice(&fh.to_le_bytes());
            read[8..16].copy_from_slice(&offset.to_le_bytes());
            // Small enough to force several rounds over 40+2 entries.
            read[16..20].copy_from_slice(&256u32.to_le_bytes());
            let out = dev.handle_fuse(&request(READDIR, etc, &read), 256 + OUT_HEADER_LEN);
            let entries = parse_readdir_entries(&out[OUT_HEADER_LEN..], false);
            if entries.is_empty() {
                break;
            }
            for (_, off, _, name, _) in &entries {
                seen.push(name.clone());
                offset = *off;
            }
            rounds += 1;
            assert!(rounds < 100, "runaway pagination");
        }
        assert!(rounds > 1, "the small max_out should force multiple rounds");
        assert_eq!(seen, host_listing(&dir.join("etc")));
        let _ = fs::remove_dir_all(dir);
    }

    /// Sends a READDIR with fh 0 for one small page of `node` from `offset`.
    fn read_fh0_page(dev: &mut Server, node: u64, offset: u64) {
        let mut read = vec![0u8; 40];
        read[8..16].copy_from_slice(&offset.to_le_bytes());
        read[16..20].copy_from_slice(&256u32.to_le_bytes());
        let out = dev.handle_fuse(&request(READDIR, node, &read), 256 + OUT_HEADER_LEN);
        assert_eq!(get_u32(&out, 4), Some(0));
    }

    /// Removes `name` under `parent` and everything below it the way busybox
    /// `rm -rf` does, and returns the errno of the final RMDIR, 0 on success.
    ///
    /// Each directory is read a 4 KiB page at a time with fh 0. The
    /// directories a page names are emptied and removed before the next page
    /// is asked for, at the offset the last page ended on.
    fn rm_rf(dev: &mut Server, parent: u64, name: &[u8], plus: bool) -> i32 {
        let node = lookup_node(dev, parent, name);
        let opcode = if plus { READDIRPLUS } else { READDIR };
        let mut offset = 0u64;
        loop {
            let mut read = vec![0u8; 40];
            read[8..16].copy_from_slice(&offset.to_le_bytes());
            read[16..20].copy_from_slice(&4096u32.to_le_bytes());
            let out = dev.handle_fuse(&request(opcode, node, &read), 4096 + OUT_HEADER_LEN);
            assert_eq!(get_u32(&out, 4), Some(0));
            let entries = parse_readdir_entries(&out[OUT_HEADER_LEN..], plus);
            let Some(last) = entries.last() else {
                break;
            };
            offset = last.1;
            for (_, _, dtype, entry, _) in &entries {
                if entry == "." || entry == ".." {
                    continue;
                }
                if *dtype == DT_DIR {
                    assert_eq!(rm_rf(dev, node, entry.as_bytes(), plus), 0, "{entry}");
                } else {
                    let mut unlink = entry.as_bytes().to_vec();
                    unlink.push(0);
                    let out = dev.handle_fuse(&request(UNLINK, node, &unlink), 4096);
                    assert_eq!(get_u32(&out, 4), Some(0), "{entry}");
                }
            }
        }
        let mut rmdir = name.to_vec();
        rmdir.push(0);
        let out = dev.handle_fuse(&request(RMDIR, parent, &rmdir), 4096);
        -(get_u32(&out, 4).unwrap() as i32)
    }

    // One 4 KiB READDIR page names about 128 entries, so emptying the
    // subdirectories on the first page reads far more than
    // `FH0_LISTINGS_MAX` listings before the parent's second page. Evicting
    // the parent in between re-reads it without the removed entries, and the
    // offset the guest holds then skips the ones it has not seen yet.
    #[test]
    fn rm_rf_empties_a_directory_wider_than_the_listing_cap() {
        let (dir, mut dev) = fixture_with_access(true);
        for i in 0..200 {
            fs::create_dir_all(dir.join(format!("wide/d{i:03}"))).unwrap();
        }
        assert_eq!(rm_rf(&mut dev, FUSE_ROOT_ID, b"wide", false), 0);
        assert!(!dir.join("wide").exists());
        let _ = fs::remove_dir_all(dir);
    }

    // A walk that deletes nothing frees no listings, so what keeps the
    // parent's is that its reader has not reached the end. The host removes
    // an entry the first page named while the walk is below, as a concurrent
    // writer would; a re-read would then skip the first entry of page two.
    #[test]
    fn walk_keeps_the_listing_it_has_not_finished() {
        let (dir, mut dev) = fixture_with_access(true);
        for i in 0..200 {
            fs::create_dir_all(dir.join(format!("wide/d{i:03}"))).unwrap();
        }
        let wide = lookup_node(&mut dev, FUSE_ROOT_ID, b"wide");
        let page = |dev: &mut Server, node: u64, offset: u64| {
            let mut read = vec![0u8; 40];
            read[8..16].copy_from_slice(&offset.to_le_bytes());
            read[16..20].copy_from_slice(&4096u32.to_le_bytes());
            let out = dev.handle_fuse(&request(READDIR, node, &read), 4096 + OUT_HEADER_LEN);
            parse_readdir_entries(&out[OUT_HEADER_LEN..], false)
        };

        let first = page(&mut dev, wide, 0);
        for (_, _, _, name, _) in first.iter().skip(2) {
            let child = lookup_node(&mut dev, wide, name.as_bytes());
            let mut offset = 0;
            while let Some(last) = page(&mut dev, child, offset).last() {
                offset = last.1;
            }
        }
        fs::remove_dir(dir.join("wide/d000")).unwrap();
        let second = page(&mut dev, wide, first.last().unwrap().1);
        let expected = format!("d{:03}", first.len() - 2);
        assert_eq!(
            second.first().map(|e| e.3.as_str()),
            Some(expected.as_str())
        );
        let _ = fs::remove_dir_all(dir);
    }

    // A directory the guest removed or forgot cannot be read again, so its
    // listing would only take a slot until the cap evicted it.
    #[test]
    fn rmdir_and_forget_drop_the_fh0_listing() {
        let (dir, mut dev) = fixture_with_access(true);
        fs::create_dir(dir.join("gone")).unwrap();
        let etc = lookup_node(&mut dev, FUSE_ROOT_ID, b"etc");
        let gone = lookup_node(&mut dev, FUSE_ROOT_ID, b"gone");
        read_fh0_page(&mut dev, etc, 0);
        read_fh0_page(&mut dev, gone, 0);

        let out = dev.handle_fuse(&request(RMDIR, FUSE_ROOT_ID, b"gone\0"), 4096);
        assert_eq!(get_u32(&out, 4), Some(0));
        assert!(!dev.fh0_listings.contains_key(&gone));
        assert!(!dev.fh0_order.contains(&gone));

        dev.handle_fuse(&request(FORGET, etc, &1u64.to_le_bytes()), 4096);
        assert!(!dev.fh0_listings.contains_key(&etc));
        assert!(dev.fh0_order.is_empty());
        let _ = fs::remove_dir_all(dir);
    }

    // The shape that reproduced it live: 40 children, the first 30 holding
    // three subdirectories each, read with READDIRPLUS. A page names about 25
    // entries, and their subtrees alone take more than `FH0_LISTINGS_MAX`
    // listings.
    #[test]
    fn rm_rf_empties_nested_subtrees_bigger_than_the_listing_cap() {
        let (dir, mut dev) = fixture_with_access(true);
        for i in 0..40 {
            let child = dir.join(format!("nest/c{i:02}"));
            fs::create_dir_all(&child).unwrap();
            fs::write(child.join("f"), b"f").unwrap();
            if i < 30 {
                for j in 0..3 {
                    fs::create_dir(child.join(format!("s{j}"))).unwrap();
                }
            }
        }
        assert_eq!(rm_rf(&mut dev, FUSE_ROOT_ID, b"nest", true), 0);
        assert!(!dir.join("nest").exists());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn fsyncdir_with_fh0_syncs_the_directory() {
        let (dir, mut dev) = fixture_with_access(true);
        let etc = lookup_node(&mut dev, FUSE_ROOT_ID, b"etc");
        for flags in [0, FUSE_FSYNC_FDATASYNC] {
            let mut fsync = vec![0u8; 16];
            fsync[8..12].copy_from_slice(&flags.to_le_bytes());
            let out = dev.handle_fuse(&request(FSYNCDIR, etc, &fsync), 4096);
            assert_eq!(get_u32(&out, 4), Some(0), "flags {flags:#x}");
        }
        let mut fsync = vec![0u8; 16];
        fsync[0..8].copy_from_slice(&7u64.to_le_bytes());
        let out = dev.handle_fuse(&request(FSYNCDIR, etc, &fsync), 4096);
        assert_eq!(
            get_u32(&out, 4),
            Some((-EBADF) as u32),
            "a handle never opened"
        );
        let _ = fs::remove_dir_all(dir);
    }

    // The listings are keyed by node, and a reset restarts node ids. What the
    // readahead queued and prepared was for the session that walked into it.
    #[test]
    fn reset_drops_the_fh0_listings() {
        let (dir, mut dev) = fixture_with_access(true);
        let etc = lookup_node(&mut dev, FUSE_ROOT_ID, b"etc");
        read_fh0_page(&mut dev, etc, 0);
        assert!(dev.fh0_listings.contains_key(&etc));
        let etc_path = fs::canonicalize(&dir).unwrap().join("etc");
        dev.readahead.prepare_now(&etc_path);

        dev.end_session();
        assert!(dev.fh0_listings.is_empty());
        assert!(dev.fh0_order.is_empty());
        assert!(dev.readahead.take(&etc_path).is_none(), "prepared survived");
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

    #[test]
    fn readdirplus_reports_correct_attributes_for_each_type() {
        let (dir, mut dev) = fixture_with_access(true);
        fs::create_dir(dir.join("etc/sub")).unwrap();
        std::os::unix::fs::symlink("issue", dir.join("etc/issue-link")).unwrap();
        let etc = lookup_node(&mut dev, FUSE_ROOT_ID, b"etc");
        // A caching share answers OPENDIR with ENOSYS; the kernel then reads
        // with fh 0 and never opens or releases directories again.
        let opened = dev.handle_fuse(&request(OPENDIR, etc, &[0; 8]), 4096);
        assert_eq!(get_u32(&opened, 4), Some((-ENOSYS) as u32));
        let fh = 0u64;
        let mut read = vec![0u8; 40];
        read[0..8].copy_from_slice(&fh.to_le_bytes());
        read[16..20].copy_from_slice(&65536u32.to_le_bytes());
        let out = dev.handle_fuse(&request(READDIRPLUS, etc, &read), 65536 + OUT_HEADER_LEN);
        let entries = parse_readdir_entries(&out[OUT_HEADER_LEN..], true);
        let find = |n: &str| entries.iter().find(|e| e.3 == n).unwrap().clone();

        let (_, _, dtype, _, mode) = find("sub");
        assert_eq!(dtype, 4);
        assert_eq!(mode & S_IFMT, libc::S_IFDIR as u32);

        let (_, _, dtype, _, mode) = find("issue");
        assert_eq!(dtype, 8);
        assert_eq!(mode & S_IFMT, S_IFREG);

        let (_, _, dtype, _, mode) = find("issue-link");
        assert_eq!(dtype, 10);
        assert_eq!(mode & S_IFMT, libc::S_IFLNK as u32);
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

    #[test]
    fn locks_conflict_between_open_file_descriptions() {
        let (dir, mut dev) = fixture_with_access(true);
        let etc = lookup_node(&mut dev, FUSE_ROOT_ID, b"etc");
        let issue = lookup_node(&mut dev, etc, b"issue");
        let first = open_rw(&mut dev, issue);
        let second = open_rw(&mut dev, issue);
        let mut lock = vec![0u8; 48];
        lock[0..8].copy_from_slice(&first.to_le_bytes());
        lock[24..32].copy_from_slice(&(i64::MAX as u64).to_le_bytes());
        lock[32..36].copy_from_slice(&LINUX_F_WRLCK.to_le_bytes());

        let mut probe = lock.clone();
        probe[0..8].copy_from_slice(&second.to_le_bytes());
        let out = dev.handle_fuse(&request(GETLK, issue, &probe), 4096);
        assert_eq!(get_u32(&out, 4), Some(0));
        assert_eq!(get_u32(&out, OUT_HEADER_LEN + 16), Some(LINUX_F_UNLCK));

        let out = dev.handle_fuse(&request(SETLK, issue, &lock), 4096);
        assert_eq!(get_u32(&out, 4), Some(0));

        let out = dev.handle_fuse(&request(GETLK, issue, &probe), 4096);
        assert_eq!(get_u32(&out, 4), Some(0));
        assert_eq!(get_u32(&out, OUT_HEADER_LEN + 16), Some(LINUX_F_WRLCK));

        lock[0..8].copy_from_slice(&second.to_le_bytes());
        let out = dev.handle_fuse(&request(SETLK, issue, &lock), 4096);
        let errno = i32::from_le_bytes(out[4..8].try_into().unwrap());
        assert!(errno == -EAGAIN || errno == -EACCES);

        lock[0..8].copy_from_slice(&first.to_le_bytes());
        lock[32..36].copy_from_slice(&LINUX_F_UNLCK.to_le_bytes());
        let out = dev.handle_fuse(&request(SETLK, issue, &lock), 4096);
        assert_eq!(get_u32(&out, 4), Some(0));
        let _ = fs::remove_dir_all(dir);
    }

    /// Lays out `req` as one chain at descriptor triple `slot`, the way Linux
    /// sends a request: the in header, its arguments, and a reply descriptor
    /// for a bare out header at `out`. Publishes it on the avail ring and
    /// returns the head.
    fn queue_chain(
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
    fn whole_file_lock(fh: u64, lock_type: u32, flock: bool) -> Vec<u8> {
        let mut lock = vec![0u8; 48];
        lock[0..8].copy_from_slice(&fh.to_le_bytes());
        lock[24..32].copy_from_slice(&(i64::MAX as u64).to_le_bytes());
        lock[32..36].copy_from_slice(&lock_type.to_le_bytes());
        if flock {
            lock[40..44].copy_from_slice(&FUSE_LK_FLOCK.to_le_bytes());
        }
        lock
    }

    fn whole_file_write_lock(fh: u64, flock: bool) -> Vec<u8> {
        whole_file_lock(fh, LINUX_F_WRLCK, flock)
    }

    /// Runs one unbounded drain on another thread and waits up to five
    /// seconds for it. The drain this guards used to block for as long as
    /// the lock was held, which with a guest holder was forever, so a drain
    /// that does not come back is the defect and not a slow machine.
    fn drain_or_hang(dev: VirtioFs, mem: &Arc<GuestRam>) -> (VirtioFs, bool) {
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
    fn park_a_setlkw(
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

    fn get_u16(input: &[u8], offset: usize) -> Option<u16> {
        let bytes = input.get(offset..offset + 2)?;
        Some(u16::from_le_bytes(bytes.try_into().unwrap()))
    }

    fn reply_at(mem: &GuestRam, out: u64) -> (i32, u64) {
        let mut header = [0u8; OUT_HEADER_LEN];
        mem.read(out, &mut header).unwrap();
        (
            i32::from_le_bytes(header[4..8].try_into().unwrap()),
            u64::from_le_bytes(header[8..16].try_into().unwrap()),
        )
    }

    /// Two guest processes contend a flock, as `go` does on its module cache.
    /// The waiter's SETLKW must not hold the device: the holder's RELEASE has
    /// to get through, and the waiter is then answered in that same drain.
    #[test]
    fn a_setlkw_on_a_lock_the_guest_holds_parks_and_is_answered_at_the_release() {
        let (dir, mut dev) = fixture_with_access(true);
        fs::write(dir.join("f"), b"").unwrap();
        let node = lookup_node(&mut dev, FUSE_ROOT_ID, b"f");
        let holder = open_rw(&mut dev, node);
        let waiter = open_rw(&mut dev, node);
        let out = dev.handle_fuse(
            &request(SETLK, node, &whole_file_write_lock(holder, true)),
            4096,
        );
        assert_eq!(get_u32(&out, 4), Some(0), "the holder takes the flock");

        let (dev, mem, (desc, avail, used), out) = park_a_setlkw(dev, waiter, node, true);

        // The holder closes the file, which is how a flock is given up.
        let mut release = vec![0u8; 24];
        release[0..8].copy_from_slice(&holder.to_le_bytes());
        release[12..16].copy_from_slice(&FUSE_RELEASE_FLOCK_UNLOCK.to_le_bytes());
        let mut req = fuse_in_header(64, RELEASE, 0x78, node);
        req.extend_from_slice(&release);
        let base = 0x4000_0000u64;
        queue_chain(&mem, desc, avail, 1, base + 0x1400, base + 0x8400, &req);

        let remaining = dev.drain_notified(&mem);
        assert!(!remaining, "no waiter is left once the lock is taken");
        assert_eq!(
            mem.read_u16(used + 2).unwrap(),
            2,
            "the RELEASE and the waiter both completed"
        );
        assert_eq!(
            reply_at(&mem, out),
            (0, 0x77),
            "the waiter got its lock, under its own unique"
        );
        assert!(!dev.lock().has_lock_waiters());
        assert!(dev.is_raised());
        let _ = fs::remove_dir_all(dir);
    }

    /// The OFD path parks the same way. The holder's unlock here comes
    /// through `handle_fuse` directly, so the drain that answers the waiter
    /// has no new chain: it is the retry on its own, which is what the
    /// worker's timed park runs.
    #[test]
    fn a_setlkw_on_a_posix_lock_parks_and_a_bare_drain_answers_it() {
        let (dir, mut dev) = fixture_with_access(true);
        fs::write(dir.join("f"), b"").unwrap();
        let node = lookup_node(&mut dev, FUSE_ROOT_ID, b"f");
        let holder = open_rw(&mut dev, node);
        let waiter = open_rw(&mut dev, node);
        let out = dev.handle_fuse(
            &request(SETLK, node, &whole_file_write_lock(holder, false)),
            4096,
        );
        assert_eq!(get_u32(&out, 4), Some(0));

        let (dev, mem, (_, _, used), out) = park_a_setlkw(dev, waiter, node, false);

        // Still held: a tick changes nothing.
        dev.drain_notified(&mem);
        assert_eq!(mem.read_u16(used + 2).unwrap(), 0);
        assert!(dev.lock().has_lock_waiters());

        let mut unlock = whole_file_write_lock(holder, false);
        unlock[32..36].copy_from_slice(&LINUX_F_UNLCK.to_le_bytes());
        let out_unlock = dev.lock().handle_fuse(&request(SETLK, node, &unlock), 4096);
        assert_eq!(get_u32(&out_unlock, 4), Some(0));

        dev.drain_notified(&mem);
        assert_eq!(mem.read_u16(used + 2).unwrap(), 1);
        assert_eq!(reply_at(&mem, out), (0, 0x77));
        assert!(!dev.lock().has_lock_waiters());
        assert!(
            dev.lock().handles[&waiter].locked,
            "a lock taken on retry marks the handle like one taken at once"
        );
        let _ = fs::remove_dir_all(dir);
    }

    /// A host process holds the lock. Nothing on the device moves when it
    /// lets go, so the waiter is answered by whichever drain comes next.
    #[test]
    fn a_setlkw_on_a_lock_a_host_process_holds_parks_until_it_is_given_up() {
        let (dir, mut dev) = fixture_with_access(true);
        fs::write(dir.join("f"), b"").unwrap();
        let node = lookup_node(&mut dev, FUSE_ROOT_ID, b"f");
        let waiter = open_rw(&mut dev, node);
        let host = File::open(dir.join("f")).unwrap();
        // SAFETY: flock on a file this test owns.
        assert_eq!(
            unsafe { libc::flock(host.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
            0
        );

        let (dev, mem, (_, _, used), out) = park_a_setlkw(dev, waiter, node, true);

        dev.drain_notified(&mem);
        assert!(dev.lock().has_lock_waiters(), "still held on the host");
        drop(host);
        dev.drain_notified(&mem);
        assert_eq!(mem.read_u16(used + 2).unwrap(), 1);
        assert_eq!(reply_at(&mem, out), (0, 0x77));
        assert!(!dev.lock().has_lock_waiters());
        let _ = fs::remove_dir_all(dir);
    }

    /// Waiters keep their chains, so a ring could fill with them and have no
    /// room for the holder's unlock: the freeze this change removes, with
    /// more waiters. Waiters may hold a quarter of the ring's entries; the
    /// SETLKW that would take more is answered ENOLCK, and the ones already
    /// parked still get their lock.
    #[test]
    fn a_ring_a_quarter_full_of_waiters_refuses_the_next_with_enolck() {
        let (dir, mut dev) = fixture_with_access(true);
        fs::write(dir.join("f"), b"").unwrap();
        let node = lookup_node(&mut dev, FUSE_ROOT_ID, b"f");
        let holder = open_rw(&mut dev, node);
        let waiters: Vec<u64> = (0..3).map(|_| open_rw(&mut dev, node)).collect();
        let out = dev.handle_fuse(
            &request(SETLK, node, &whole_file_write_lock(holder, true)),
            4096,
        );
        assert_eq!(get_u32(&out, 4), Some(0));

        // A ring of 32 entries: waiters may hold eight, which is two chains
        // of three, as Linux lays a SETLKW out. The third would make nine.
        let base = 0x4000_0000u64;
        let mem = Arc::new(GuestRam::from_ranges(&[(base, 0x20000)]));
        let (desc, avail, used) = (base, base + 0x400, base + 0x800);
        let mut dev = VirtioFs::new(dev, "rootfs").unwrap();
        set_ready_queue(&mut dev, &mem, 32, desc, avail, used);
        assert_eq!(LockWaiter::cap(32), 8);
        let outs: Vec<u64> = (0..3).map(|i| base + 0x8000 + i * 0x200).collect();
        for (i, (waiter, out)) in waiters.iter().zip(&outs).enumerate() {
            let mut req = fuse_in_header(88, SETLKW, 0x70 + i as u64, node);
            req.extend_from_slice(&whole_file_write_lock(*waiter, true));
            queue_chain(
                &mem,
                desc,
                avail,
                i as u16,
                base + 0x1000 + i as u64 * 0x200,
                *out,
                &req,
            );
        }

        let (dev, _) = drain_or_hang(dev, &mem);
        assert_eq!(
            mem.read_u16(used + 2).unwrap(),
            1,
            "only the refused one completed"
        );
        assert_eq!(
            reply_at(&mem, outs[2]),
            (-ENOLCK, 0x72),
            "the third is refused, not parked"
        );
        assert!(dev.lock().has_lock_waiters());

        let mut release = vec![0u8; 24];
        release[0..8].copy_from_slice(&holder.to_le_bytes());
        release[12..16].copy_from_slice(&FUSE_RELEASE_FLOCK_UNLOCK.to_le_bytes());
        let out = dev
            .lock()
            .handle_fuse(&request(RELEASE, node, &release), 4096);
        assert_eq!(get_u32(&out, 4), Some(0));
        dev.drain_notified(&mem);
        assert_eq!(
            mem.read_u16(used + 2).unwrap(),
            2,
            "the first waiter has the lock"
        );
        assert_eq!(reply_at(&mem, outs[0]), (0, 0x70));
        assert!(
            dev.lock().has_lock_waiters(),
            "the second still waits on the first"
        );
        let _ = fs::remove_dir_all(dir);
    }

    /// Two guest processes hold a shared flock and both ask for exclusive,
    /// blocking. flock(2) drops the shared lock before such a wait, so one of
    /// them gets exclusive at once. macOS keeps it after a failed `LOCK_NB`,
    /// so without the unlock before parking they would wait on each other
    /// for good.
    #[test]
    fn two_shared_holders_asking_for_exclusive_do_not_park_each_other() {
        let (dir, mut dev) = fixture_with_access(true);
        fs::write(dir.join("f"), b"").unwrap();
        let node = lookup_node(&mut dev, FUSE_ROOT_ID, b"f");
        let a = open_rw(&mut dev, node);
        let b = open_rw(&mut dev, node);
        for fh in [a, b] {
            let out = dev.handle_fuse(
                &request(SETLK, node, &whole_file_lock(fh, LINUX_F_RDLCK, true)),
                4096,
            );
            assert_eq!(get_u32(&out, 4), Some(0), "both take the shared lock");
        }

        let base = 0x4000_0000u64;
        let mem = Arc::new(GuestRam::from_ranges(&[(base, 0x20000)]));
        let (desc, avail, used) = (base, base + 0x400, base + 0x800);
        let mut dev = VirtioFs::new(dev, "rootfs").unwrap();
        set_ready_queue(&mut dev, &mem, 32, desc, avail, used);
        let outs = [base + 0x8000, base + 0x8200];
        for (i, fh) in [a, b].into_iter().enumerate() {
            let mut req = fuse_in_header(88, SETLKW, 0x80 + i as u64, node);
            req.extend_from_slice(&whole_file_write_lock(fh, true));
            queue_chain(
                &mem,
                desc,
                avail,
                i as u16,
                base + 0x1000 + i as u64 * 0x200,
                outs[i],
                &req,
            );
        }

        let (dev, _) = drain_or_hang(dev, &mem);
        assert_eq!(
            mem.read_u16(used + 2).unwrap(),
            1,
            "one of the two has exclusive now"
        );
        assert_eq!(
            reply_at(&mem, outs[1]),
            (0, 0x81),
            "the second asked once the first let go"
        );
        assert!(
            dev.lock().has_lock_waiters(),
            "the first waits for the second"
        );

        let mut release = vec![0u8; 24];
        release[0..8].copy_from_slice(&b.to_le_bytes());
        release[12..16].copy_from_slice(&FUSE_RELEASE_FLOCK_UNLOCK.to_le_bytes());
        let out = dev
            .lock()
            .handle_fuse(&request(RELEASE, node, &release), 4096);
        assert_eq!(get_u32(&out, 4), Some(0));
        dev.drain_notified(&mem);
        assert_eq!(mem.read_u16(used + 2).unwrap(), 2);
        assert_eq!(reply_at(&mem, outs[0]), (0, 0x80));
        assert!(!dev.lock().has_lock_waiters());
        let _ = fs::remove_dir_all(dir);
    }

    /// Linux sizes its largest request to the ring less four header entries,
    /// which is the whole ring. One parked waiter then leaves a holder's
    /// megabyte write nowhere to go, and the holder waits for the waiter
    /// that waits for it. INIT offers what fits beside the waiters' quarter.
    #[test]
    fn init_offers_a_largest_request_that_fits_beside_the_lock_waiters() {
        let (dir, dev) = fixture();
        let base = 0x4000_0000u64;
        let mem = GuestRam::from_ranges(&[(base, 0x20000)]);
        let mut dev = VirtioFs::new(dev, "rootfs").unwrap();
        set_ready_queue(&mut dev, &mem, 256, base, base + 0x1000, base + 0x2000);
        let out = dev
            .lock()
            .handle_fuse(&request(INIT, 0, &init_payload_offering_everything()), 4096);
        assert_eq!(get_u32(&out, 4), Some(0));
        assert_eq!(
            get_u16(&out, OUT_HEADER_LEN + 28),
            Some(188),
            "max_pages: 256 entries, less 64 for waiters, less 4 of headers"
        );
        assert_eq!(
            get_u32(&out, OUT_HEADER_LEN + 20),
            Some(188 * 4096),
            "max_write agrees"
        );

        // No queue programmed yet: the full size, as before.
        let (dir2, mut bare) = fixture();
        let out = bare.handle_fuse(&request(INIT, 0, &init_payload_offering_everything()), 4096);
        assert_eq!(get_u16(&out, OUT_HEADER_LEN + 28), Some(256));
        assert_eq!(get_u32(&out, OUT_HEADER_LEN + 20), Some(MAX_WRITE));
        let _ = fs::remove_dir_all(dir);
        let _ = fs::remove_dir_all(dir2);
    }

    // A reset takes the queues back, and the worker drops the parked chains
    // with the session. One left behind would complete into a ring the rebooted
    // guest laid out anew.
    #[test]
    fn a_reset_drops_the_parked_lock_waiters() {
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

        let (mut dev, mem, (_, _, used), _) = park_a_setlkw(dev, waiter, node, true);
        dev.take_wake();
        dev.reset();
        assert!(dev.take_wake(), "the reset wakes the worker");
        dev.drain_notified(&mem);
        assert!(!dev.lock().has_lock_waiters());
        assert_eq!(
            mem.read_u16(used + 2).unwrap(),
            0,
            "nothing completes after a reset"
        );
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

    /// The guest never releases a handle with a lock request in flight on it,
    /// but a waiter whose handle is gone has nothing to lock, and an answer
    /// beats a chain that is never completed.
    #[test]
    fn a_waiter_whose_handle_is_released_is_answered_ebadf() {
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

        let (dev, mem, (_, _, used), out) = park_a_setlkw(dev, waiter, node, true);
        let mut release = vec![0u8; 24];
        release[0..8].copy_from_slice(&waiter.to_le_bytes());
        let out_release = dev
            .lock()
            .handle_fuse(&request(RELEASE, node, &release), 4096);
        assert_eq!(get_u32(&out_release, 4), Some(0));

        dev.drain_notified(&mem);
        assert_eq!(mem.read_u16(used + 2).unwrap(), 1);
        assert_eq!(reply_at(&mem, out), (-EBADF, 0x77));
        assert!(!dev.lock().has_lock_waiters());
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
        let file = open_host_file_at(dev.dirs.root_fd(), &name, 0, true, 0o600).unwrap();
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

    /// O_NOFOLLOW was explicit before this change and stays explicit after it.
    #[test]
    fn the_final_component_is_never_a_followed_symlink() {
        let (dir, dev) = fixture_with_access(true);
        fs::write(dir.join("target"), b"host-side").unwrap();
        std::os::unix::fs::symlink("target", dir.join("link")).unwrap();
        let name = CString::new("link").unwrap();
        let err = open_host_file_at(dev.dirs.root_fd(), &name, 0, false, 0).unwrap_err();
        assert_eq!(err, ELOOP);
        let _ = fs::remove_dir_all(dir);
    }

    /// Linux reserves the fourth O_ACCMODE value; it was refused before the
    /// hand translation and is refused by it.
    #[test]
    fn a_reserved_access_mode_is_refused() {
        let (dir, dev) = fixture_with_access(true);
        let name = CString::new("bad").unwrap();
        let err =
            open_host_file_at(dev.dirs.root_fd(), &name, LINUX_O_ACCMODE, true, 0o600).unwrap_err();
        assert_eq!(err, EINVAL);
        assert!(!dir.join("bad").exists());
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

    // The direct-path tests below drive a real virtqueue over a `GuestRam`
    // backed by a plain `Vec<u8>`, the same pattern `virtio::net` uses.
    // Everything above this point exercises `handle_fuse` with no guest memory,
    // which is the buffered path. These tests go through the device's `notify`
    // and the worker's serving instead, so the READ/WRITE direct path in
    // `handle_fuse_desc` is what runs.

    const REQ_QUEUE: u16 = 0;

    /// Puts the request queue into `dev`, ready at the given rings and `size`
    /// entries deep.
    ///
    /// Each call activates `dev` again, with an interrupt the tests read
    /// through `VirtioFs::is_raised`, and serves the queues once, so the server
    /// begins the session of that activation.
    fn set_ready_queue(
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

    fn write_desc(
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
    fn notify_head(dev: &mut VirtioFs, mem: &GuestRam, avail: u64, head: u16) {
        mem.write_u16(avail + 2, 1).unwrap(); // avail.idx
        mem.write_u16(avail + 4, head).unwrap(); // avail.ring[0]
        dev.drain_notified(mem);
    }

    /// The `len` the device reported for the one chain `notify_head` submits.
    fn used_len(mem: &GuestRam, used: u64) -> u32 {
        mem.read_u32(used + 4 + 4).unwrap()
    }

    fn fuse_in_header(len: u32, opcode: u32, unique: u64, nodeid: u64) -> Vec<u8> {
        let mut h = vec![0u8; IN_HEADER_LEN];
        h[0..4].copy_from_slice(&len.to_le_bytes());
        h[4..8].copy_from_slice(&opcode.to_le_bytes());
        h[8..16].copy_from_slice(&unique.to_le_bytes());
        h[16..24].copy_from_slice(&nodeid.to_le_bytes());
        h
    }

    // The test above this one calls `handle_fuse` directly, so it never reaches
    // the check in `Request::parse` that refuses a chain with nowhere to put a
    // reply. This one goes through the queue. The device serves every queue
    // through `serve`, so this is the same path a FORGET takes on the hiprio
    // queue Linux sends it on.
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

    fn release_handle(dev: &mut Server, node: u64, fh: u64) {
        let mut input = vec![0u8; 24];
        input[0..8].copy_from_slice(&fh.to_le_bytes());
        let out = dev.handle_fuse(&request(RELEASE, node, &input), 4096);
        assert_eq!(get_u32(&out, 4), Some(0), "RELEASE failed");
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

    // A POSIX lock lives on the host descriptor and the Linux client sends no
    // F_UNLCK for one at close: `fuse_setlk` skips `FL_CLOSE_POSIX` and asks
    // for `FUSE_RELEASE_FLOCK_UNLOCK` only for flock. Parking the descriptor
    // would keep the lock alive with it, and the next opener would be refused.
    #[test]
    fn posix_lock_stops_the_descriptor_from_parking() {
        let (dir, mut dev) = fixture_with_access(true);
        fs::write(dir.join("lock"), b"x").unwrap();
        let node = lookup_node(&mut dev, FUSE_ROOT_ID, b"lock");
        let fh = open_rw(&mut dev, node);

        let mut lock = vec![0u8; 48];
        lock[0..8].copy_from_slice(&fh.to_le_bytes());
        lock[24..32].copy_from_slice(&(i64::MAX as u64).to_le_bytes());
        lock[32..36].copy_from_slice(&LINUX_F_RDLCK.to_le_bytes());
        let out = dev.handle_fuse(&request(SETLK, node, &lock), 4096);
        assert_eq!(get_u32(&out, 4), Some(0), "SETLK failed");

        release_handle(&mut dev, node, fh);
        assert_eq!(
            dev.parked_stats().unwrap().held,
            0,
            "the descriptor that held the lock was closed"
        );

        // The lock is gone with it, so a fresh handle can take a write lock.
        let second = open_rw(&mut dev, node);
        let mut write_lock = lock.clone();
        write_lock[0..8].copy_from_slice(&second.to_le_bytes());
        write_lock[32..36].copy_from_slice(&LINUX_F_WRLCK.to_le_bytes());
        let out = dev.handle_fuse(&request(SETLK, node, &write_lock), 4096);
        assert_eq!(get_u32(&out, 4), Some(0), "the old lock outlived its close");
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
        let budget = Arc::new(DescriptorBudget::new(FILES + 2));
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
        let budget = Arc::new(DescriptorBudget::new(4));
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

    // The exports of one VM draw on one budget; see `DescriptorBudget` for why.
    // An export that needs room takes it from what another keeps only for
    // speed, and the VM as a whole never holds more than the budget.
    #[test]
    fn exports_draw_on_one_budget() {
        const LIMIT: usize = 8;
        let budget = Arc::new(DescriptorBudget::new(LIMIT));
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
        let budget = Arc::new(DescriptorBudget::new(4));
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
        let budget = Arc::new(DescriptorBudget::new(4));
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
            let (dir, dev) = fixture_with_budget(&Arc::new(DescriptorBudget::new(limit)), exports);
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

        let budget = Arc::new(DescriptorBudget::new(64));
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
        let budget = Arc::new(DescriptorBudget::new(LIMIT));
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
        let budget = Arc::new(DescriptorBudget::new(LIMIT));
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
        let budget = Arc::new(DescriptorBudget::new(LIMIT));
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
        let budget = Arc::new(DescriptorBudget::new(limit));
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
        let budget = Arc::new(DescriptorBudget::new(LIMIT));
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
        let budget = Arc::new(DescriptorBudget::new(LIMIT));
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
        let budget = Arc::new(DescriptorBudget::new(LIMIT));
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
        let budget = Arc::new(DescriptorBudget::new(LIMIT));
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
        let budget = Arc::new(DescriptorBudget::new(LIMIT));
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
        let budget = Arc::new(DescriptorBudget::new(LIMIT));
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
        let budget = Arc::new(DescriptorBudget::new(8));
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
        let budget = Arc::new(DescriptorBudget::new(LIMIT));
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
                "devices::virtio::fs::server::tests::host_refusal_child",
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
        let budget = Arc::new(DescriptorBudget::new(1_000_000));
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
        let budget = Arc::new(DescriptorBudget::new(4));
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

    #[test]
    fn direct_read_spans_two_output_descriptors() {
        let (dir, mut dev) = fixture_with_access(true);
        let content: Vec<u8> = (0..1000u32).map(|i| (i % 256) as u8).collect();
        fs::write(dir.join("big"), &content).unwrap();
        let node = lookup_node(&mut dev, FUSE_ROOT_ID, b"big");
        let fh = open_rw(&mut dev, node);

        let base = 0x4000_0000u64;
        let mem = GuestRam::from_ranges(&[(base, 0x10000)]);
        let (desc, avail, used, in_buf, out1, out2) = (
            base,
            base + 0x100,
            base + 0x200,
            base + 0x1000,
            base + 0x2000,
            base + 0x3000,
        );
        let mut dev = VirtioFs::new(dev, "rootfs").unwrap();
        set_ready_queue(&mut dev, &mem, 8, desc, avail, used);

        let mut req = fuse_in_header(80, READ, 0xabcd, node);
        let mut args = vec![0u8; 40];
        args[0..8].copy_from_slice(&fh.to_le_bytes());
        args[16..20].copy_from_slice(&1000u32.to_le_bytes());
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
        // Header (16) + the first 400 payload bytes in one descriptor, the
        // remaining 600 payload bytes in a second -- the payload spans both.
        write_desc(
            &mem,
            desc,
            1,
            out1,
            416,
            VIRTQ_DESC_F_WRITE | VIRTQ_DESC_F_NEXT,
            2,
        );
        write_desc(&mem, desc, 2, out2, 600, VIRTQ_DESC_F_WRITE, 0);
        notify_head(&mut dev, &mem, avail, 0);

        let mut got = vec![0u8; 1000];
        mem.read(out1 + OUT_HEADER_LEN as u64, &mut got[0..400])
            .unwrap();
        mem.read(out2, &mut got[400..1000]).unwrap();
        assert_eq!(got, content);
        assert_eq!(mem.read_u32(out1).unwrap(), (OUT_HEADER_LEN + 1000) as u32);
        assert_eq!(mem.read_u64(out1 + 8).unwrap(), 0xabcd);
        assert_eq!(used_len(&mem, used), (OUT_HEADER_LEN + 1000) as u32);
        // The buffered fallback would produce byte-identical output, so assert
        // the fast path was the one that ran.
        assert_eq!(
            dev.lock().zero_copy_counts().0,
            1,
            "READ did not take the zero-copy path"
        );
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn direct_read_reports_true_length_on_short_read_at_eof() {
        let (dir, mut dev) = fixture_with_access(true);
        fs::write(dir.join("short"), b"0123456789").unwrap();
        let node = lookup_node(&mut dev, FUSE_ROOT_ID, b"short");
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

        let mut req = fuse_in_header(80, READ, 0x55, node);
        let mut args = vec![0u8; 40];
        args[0..8].copy_from_slice(&fh.to_le_bytes());
        // more than the file has
        args[16..20].copy_from_slice(&100u32.to_le_bytes());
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
            OUT_HEADER_LEN as u32 + 100,
            VIRTQ_DESC_F_WRITE,
            0,
        );
        notify_head(&mut dev, &mem, avail, 0);

        let mut got = [0u8; 10];
        mem.read(out + OUT_HEADER_LEN as u64, &mut got).unwrap();
        assert_eq!(&got, b"0123456789");
        assert_eq!(mem.read_u32(out).unwrap(), (OUT_HEADER_LEN + 10) as u32);
        assert_eq!(used_len(&mem, used), (OUT_HEADER_LEN + 10) as u32);
        assert_eq!(
            dev.lock().zero_copy_counts().0,
            1,
            "READ did not take the zero-copy path"
        );
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn direct_write_spans_two_input_descriptors() {
        let (dir, mut dev) = fixture_with_access(true);
        fs::write(dir.join("target"), vec![0u8; 1000]).unwrap();
        let node = lookup_node(&mut dev, FUSE_ROOT_ID, b"target");
        let fh = open_rw(&mut dev, node);

        let base = 0x4000_0000u64;
        let mem = GuestRam::from_ranges(&[(base, 0x10000)]);
        let (desc, avail, used, hdr_buf, payload1, payload2, out) = (
            base,
            base + 0x100,
            base + 0x200,
            base + 0x1000,
            base + 0x2000,
            base + 0x3000,
            base + 0x4000,
        );
        let mut dev = VirtioFs::new(dev, "rootfs").unwrap();
        set_ready_queue(&mut dev, &mem, 8, desc, avail, used);

        let size = 1000u32;
        let mut hdr = fuse_in_header(40 + 40 + size, WRITE, 0x99, node);
        let mut args = vec![0u8; 40];
        args[0..8].copy_from_slice(&fh.to_le_bytes());
        args[16..20].copy_from_slice(&size.to_le_bytes());
        hdr.extend_from_slice(&args);
        mem.write(hdr_buf, &hdr).unwrap();

        let part1: Vec<u8> = (0..400u32).map(|i| (i % 251) as u8).collect();
        let part2: Vec<u8> = (0..600u32).map(|i| ((i + 7) % 251) as u8).collect();
        mem.write(payload1, &part1).unwrap();
        mem.write(payload2, &part2).unwrap();

        write_desc(
            &mem,
            desc,
            0,
            hdr_buf,
            hdr.len() as u32,
            VIRTQ_DESC_F_NEXT,
            1,
        );
        write_desc(
            &mem,
            desc,
            1,
            payload1,
            part1.len() as u32,
            VIRTQ_DESC_F_NEXT,
            2,
        );
        write_desc(
            &mem,
            desc,
            2,
            payload2,
            part2.len() as u32,
            VIRTQ_DESC_F_NEXT,
            3,
        );
        write_desc(&mem, desc, 3, out, 64, VIRTQ_DESC_F_WRITE, 0);
        notify_head(&mut dev, &mem, avail, 0);

        let mut expected = part1;
        expected.extend_from_slice(&part2);
        assert_eq!(fs::read(dir.join("target")).unwrap(), expected);
        assert_eq!(
            mem.read_u32(out + OUT_HEADER_LEN as u64).unwrap(),
            size,
            "fuse_write_out.size"
        );
        assert_eq!(mem.read_u32(out).unwrap(), (OUT_HEADER_LEN + 8) as u32);
        assert_eq!(
            dev.lock().zero_copy_counts().1,
            1,
            "WRITE did not take the zero-copy path"
        );
        let _ = fs::remove_dir_all(dir);
    }

    /// A guest must not be able to make the daemon write from outside the
    /// descriptors it actually offered: `fuse_write_in.size` claims 1000
    /// bytes, but only 100 payload bytes (and a `declared` consistent with
    /// only those 100) are actually in the chain.
    #[test]
    fn direct_write_with_declared_size_exceeding_descriptors_is_rejected() {
        let (dir, mut dev) = fixture_with_access(true);
        fs::write(dir.join("target"), b"before").unwrap();
        let node = lookup_node(&mut dev, FUSE_ROOT_ID, b"target");
        let fh = open_rw(&mut dev, node);

        let base = 0x4000_0000u64;
        let mem = GuestRam::from_ranges(&[(base, 0x10000)]);
        let (desc, avail, used, hdr_buf, payload, out) = (
            base,
            base + 0x100,
            base + 0x200,
            base + 0x1000,
            base + 0x2000,
            base + 0x3000,
        );
        let mut dev = VirtioFs::new(dev, "rootfs").unwrap();
        set_ready_queue(&mut dev, &mem, 8, desc, avail, used);

        let claimed_size = 1000u32;
        let actual_payload = 100u32;
        let mut hdr = fuse_in_header(40 + 40 + actual_payload, WRITE, 0x77, node);
        let mut args = vec![0u8; 40];
        args[0..8].copy_from_slice(&fh.to_le_bytes());
        args[16..20].copy_from_slice(&claimed_size.to_le_bytes());
        hdr.extend_from_slice(&args);
        mem.write(hdr_buf, &hdr).unwrap();
        mem.write(payload, &vec![0xaau8; actual_payload as usize])
            .unwrap();

        write_desc(
            &mem,
            desc,
            0,
            hdr_buf,
            hdr.len() as u32,
            VIRTQ_DESC_F_NEXT,
            1,
        );
        write_desc(&mem, desc, 1, payload, actual_payload, VIRTQ_DESC_F_NEXT, 2);
        write_desc(&mem, desc, 2, out, 64, VIRTQ_DESC_F_WRITE, 0);
        notify_head(&mut dev, &mem, avail, 0);

        assert_eq!(mem.read_u32(out).unwrap(), OUT_HEADER_LEN as u32);
        assert_eq!(mem.read_u32(out + 4).unwrap() as i32, -EINVAL);
        assert_eq!(fs::read(dir.join("target")).unwrap(), b"before");
        // The oversized claim must be refused before any `pwritev`, not merely
        // produce an error after one: no zero-copy write may have happened.
        assert_eq!(
            dev.lock().zero_copy_counts().1,
            0,
            "an over-declared WRITE reached the zero-copy path"
        );
        let _ = fs::remove_dir_all(dir);
    }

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

    // With fh 0 there is no handle to gate on and READDIR takes no stat of
    // the node, so the ENOTDIR for a file comes from opening the listing.
    #[test]
    fn readdir_on_a_file_is_refused() {
        let (dir, mut dev) = fixture_with_access(true);
        let etc = lookup_node(&mut dev, FUSE_ROOT_ID, b"etc");
        let issue = lookup_node(&mut dev, etc, b"issue");
        let mut readdir = vec![0u8; 40];
        readdir[16..20].copy_from_slice(&4096u32.to_le_bytes());
        let out = dev.handle_fuse(&request(READDIR, issue, &readdir), 8192);
        assert_eq!(get_u32(&out, 4), Some((-ENOTDIR) as u32));
        let _ = fs::remove_dir_all(dir);
    }

    // A plain READDIR reports the type the host already told us, for every
    // kind it has a byte for. A guest that lists /dev otherwise pays a stat
    // for each device node in it.
    #[test]
    fn readdir_reports_the_types_a_dirent_already_carries() {
        let (dir, mut dev) = fixture_with_access(true);
        let path = dir.join("etc/fifo");
        let c_path = CString::new(path.as_os_str().as_bytes()).unwrap();
        // SAFETY: a NUL-terminated path this test owns.
        assert_eq!(unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) }, 0);

        let etc = lookup_node(&mut dev, FUSE_ROOT_ID, b"etc");
        // A caching share answers OPENDIR with ENOSYS; the kernel then reads
        // with fh 0 and never opens or releases directories again.
        let out = dev.handle_fuse(&request(OPENDIR, etc, &[0u8; 8]), 4096);
        assert_eq!(get_u32(&out, 4), Some((-ENOSYS) as u32));
        let fh = 0u64;

        let mut readdir = vec![0u8; 40];
        readdir[0..8].copy_from_slice(&fh.to_le_bytes());
        readdir[16..20].copy_from_slice(&4096u32.to_le_bytes());
        let out = dev.handle_fuse(&request(READDIR, etc, &readdir), 8192);
        assert_eq!(get_u32(&out, 4), Some(0));

        // fuse_dirent: ino(8) off(8) namelen(4) type(4) name.
        let mut pos = OUT_HEADER_LEN;
        let mut fifo_type = None;
        while pos + 24 <= out.len() {
            let namelen = get_u32(&out, pos + 16).unwrap() as usize;
            let dtype = get_u32(&out, pos + 20).unwrap();
            let name = &out[pos + 24..pos + 24 + namelen];
            if name == b"fifo" {
                fifo_type = Some(dtype);
            }
            pos += align8(24 + namelen);
        }
        assert_eq!(fifo_type, Some(DT_FIFO), "the FIFO's type byte");

        let _ = fs::remove_dir_all(dir);
    }

    // STATX and GETATTR answer for the same node, so the root has to reach
    // both. It has no final component, which is the form `entry_at` cannot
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

    #[test]
    fn opendir_below_a_swapped_directory_lists_nothing_outside() {
        let (dir, mut dev) = fixture_with_access(true);
        let outside = outside_path("listing");
        fs::create_dir_all(outside.join("sub")).unwrap();
        fs::write(outside.join("sub/witness"), b"x").unwrap();

        fs::create_dir_all(dir.join("d/sub")).unwrap();
        let d = lookup_node(&mut dev, FUSE_ROOT_ID, b"d");
        let sub = lookup_node(&mut dev, d, b"sub");

        fs::remove_dir_all(dir.join("d")).unwrap();
        std::os::unix::fs::symlink(&outside, dir.join("d")).unwrap();
        assert!(
            dir.join("d/sub/witness").exists(),
            "the host path this test aims at does not resolve, so a refusal \
             below would prove nothing"
        );

        let out = dev.handle_fuse(&request(OPENDIR, sub, &[0u8; 8]), 4096);
        let status = i32::from_le_bytes(out[4..8].try_into().unwrap());
        assert_ne!(status, 0, "OPENDIR opened a directory outside the export");
        if status == 0 {
            let fh = get_u64(&out, OUT_HEADER_LEN).unwrap();
            let mut readdir = vec![0u8; 40];
            readdir[0..8].copy_from_slice(&fh.to_le_bytes());
            readdir[16..20].copy_from_slice(&4096u32.to_le_bytes());
            let out = dev.handle_fuse(&request(READDIR, sub, &readdir), 8192);
            assert!(
                !out.windows(7).any(|w| w == b"witness"),
                "READDIR listed a host directory outside the export"
            );
        }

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

    /// Returns `req` as a request laid out in `mem` at `at`, with its reply at
    /// `at + 0x1000`.
    fn request_at(mem: &GuestRam, at: u64, req: &[u8]) -> Request {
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
    fn reply_errno(mem: &GuestRam, at: u64) -> i32 {
        let mut header = [0u8; OUT_HEADER_LEN];
        mem.read(at + 0x1000, &mut header).unwrap();
        -(get_u32(&header, 4).unwrap() as i32)
    }

    /// Runs the host work of `slow` to its reply, as the worker does.
    ///
    /// Returns the number of steps the work took.
    fn finish(dev: &mut Server, mem: &GuestRam, mut slow: SlowRequest) -> usize {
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

    // The sync keeps the handle's file open itself, so the guest can release
    // the handle before the sync runs.
    #[test]
    fn fsync_outlives_a_release_of_its_handle() {
        let (dir, mut dev) = fixture_with_access(true);
        fs::write(dir.join("f"), b"hello").unwrap();
        let node = lookup_node(&mut dev, FUSE_ROOT_ID, b"f");
        let fh = open_rw(&mut dev, node);
        let base = 0x4000_0000u64;
        let mem = GuestRam::from_ranges(&[(base, 0x4000)]);
        let mut payload = vec![0u8; 16];
        payload[0..8].copy_from_slice(&fh.to_le_bytes());

        let request = request_at(&mem, base, &request(FSYNC, node, &payload));
        let Outcome::Slow(slow) = dev.serve(&mem, 0, 16, 0, request, true) else {
            panic!("an FSYNC should leave its sync to the caller");
        };
        release_handle(&mut dev, node, fh);
        assert_eq!(dev.open_handle_count(), 0);
        assert_eq!(finish(&mut dev, &mem, slow), 1);
        assert_eq!(reply_errno(&mem, base), 0);
        let _ = fs::remove_dir_all(dir);
    }

    // A SYNCFS syncs one handle at a time between two locks of the server. A
    // handle the guest releases in between is skipped, and a write made while
    // the volume syncs leaves the next SYNCFS a sync to make.
    #[test]
    fn syncfs_in_steps_skips_a_released_handle_and_keeps_a_later_write() {
        let (dir, mut dev) = fixture_with_access(true);
        for name in ["a", "b"] {
            fs::write(dir.join(name), b"x").unwrap();
        }
        write_and_close(&mut dev, "c", b"hello");
        let a = lookup_node(&mut dev, FUSE_ROOT_ID, b"a");
        let b = lookup_node(&mut dev, FUSE_ROOT_ID, b"b");
        let (fh_a, fh_b) = (open_rw(&mut dev, a), open_rw(&mut dev, b));
        let base = 0x4000_0000u64;
        let mem = GuestRam::from_ranges(&[(base, 0x4000)]);

        let request_bytes = request(SYNCFS, FUSE_ROOT_ID, &[0u8; 8]);
        let Outcome::Slow(slow) =
            dev.serve(&mem, 0, 16, 0, request_at(&mem, base, &request_bytes), true)
        else {
            panic!("a SYNCFS with open handles should leave its syncs to the caller");
        };
        // The first handle's file is in the slow work already, and the guest
        // releases the other before its turn.
        let done = slow.run();
        release_handle(&mut dev, a, fh_a);
        release_handle(&mut dev, b, fh_b);
        let Outcome::Slow(volume) = dev.resume(&mem, done) else {
            panic!("the volume's sync should follow the handles");
        };
        write_and_close(&mut dev, "d", b"later");
        assert_eq!(finish(&mut dev, &mem, volume), 1);
        assert_eq!(reply_errno(&mem, base), 0);
        assert_eq!(dev.host_sync_count(), 1);

        let out = dev.handle_fuse(&request_bytes, 4096);
        assert_eq!(get_u32(&out, 4), Some(0));
        assert_eq!(dev.host_sync_count(), 2, "the later write was not synced");
        let _ = fs::remove_dir_all(dir);
    }

    // A SYNCFS keeps a file open while it syncs it. A lock that the guest made
    // through a handle it releases meanwhile must not last as long as that
    // sync.
    #[test]
    fn release_during_a_syncfs_gives_up_the_handles_lock() {
        let (dir, mut dev) = fixture_with_access(true);
        fs::write(dir.join("f"), b"").unwrap();
        let node = lookup_node(&mut dev, FUSE_ROOT_ID, b"f");
        let holder = open_rw(&mut dev, node);
        let out = dev.handle_fuse(
            &request(SETLK, node, &whole_file_write_lock(holder, false)),
            4096,
        );
        assert_eq!(get_u32(&out, 4), Some(0));
        let base = 0x4000_0000u64;
        let mem = GuestRam::from_ranges(&[(base, 0x4000)]);

        let sync = request(SYNCFS, FUSE_ROOT_ID, &[0u8; 8]);
        let Outcome::Slow(slow) = dev.serve(&mem, 0, 16, 0, request_at(&mem, base, &sync), true)
        else {
            panic!("a SYNCFS with an open handle should leave its sync to the caller");
        };
        release_handle(&mut dev, node, holder);
        let other = open_rw(&mut dev, node);
        let out = dev.handle_fuse(
            &request(SETLK, node, &whole_file_write_lock(other, false)),
            4096,
        );
        assert_eq!(
            get_u32(&out, 4),
            Some(0),
            "the released handle's lock outlived the release"
        );
        finish(&mut dev, &mem, slow);
        assert_eq!(reply_errno(&mem, base), 0);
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

    // The request is read from guest RAM a second time when it is served, and
    // the guest can have rewritten it since the device decided who serves it.
    // The opcode the device read decides what runs.
    #[test]
    fn opcode_rewritten_after_the_parse_starts_no_slow_work() {
        let (dir, mut dev) = fixture_with_access(true);
        write_and_close(&mut dev, "file", b"hello");
        let base = 0x4000_0000u64;
        let mem = GuestRam::from_ranges(&[(base, 0x4000)]);

        let getattr = request(GETATTR, FUSE_ROOT_ID, &[0u8; 16]);
        let parsed = request_at(&mem, base, &getattr);
        assert!(!dev.has_slow_work(&parsed));
        mem.write(base + 4, &SYNCFS.to_le_bytes()).unwrap();
        assert!(matches!(
            dev.serve(&mem, 0, 16, 0, parsed, false),
            Outcome::Reply(_)
        ));
        assert_eq!(reply_errno(&mem, base), 0, "the request is a GETATTR");
        assert_eq!(dev.host_sync_count(), 0);
        let _ = fs::remove_dir_all(dir);
    }

    // A lock request makes host calls that do not block, so a vCPU serves it,
    // and it does not wait for a sync or a copy the worker is in.
    #[test]
    fn vcpu_serves_a_lock_request_that_may_wait() {
        let (dir, mut dev) = fixture_with_access(true);
        fs::write(dir.join("f"), b"").unwrap();
        let node = lookup_node(&mut dev, FUSE_ROOT_ID, b"f");
        let fh = open_rw(&mut dev, node);
        let base = 0x4000_0000u64;
        let mem = GuestRam::from_ranges(&[(base, 0x4000)]);
        let lock = request(SETLKW, node, &whole_file_write_lock(fh, false));
        assert!(!dev.has_slow_work(&request_at(&mem, base, &lock)));
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn copy_file_range_copies_at_most_its_cap() {
        let (dir, mut dev) = fixture_with_access(true);
        let source = File::create(dir.join("source")).unwrap();
        source.set_len(MAX_COPY_LEN + (1 << 20)).unwrap();
        fs::write(dir.join("target"), b"").unwrap();
        let source_node = lookup_node(&mut dev, FUSE_ROOT_ID, b"source");
        let target_node = lookup_node(&mut dev, FUSE_ROOT_ID, b"target");
        let source_fh = open_rw(&mut dev, source_node);
        let target_fh = open_rw(&mut dev, target_node);

        let mut payload = vec![0u8; 56];
        payload[0..8].copy_from_slice(&source_fh.to_le_bytes());
        payload[16..24].copy_from_slice(&target_node.to_le_bytes());
        payload[24..32].copy_from_slice(&target_fh.to_le_bytes());
        payload[40..48].copy_from_slice(&(MAX_COPY_LEN + (1 << 20)).to_le_bytes());
        let out = dev.handle_fuse(&request(COPY_FILE_RANGE, source_node, &payload), 4096);
        assert_eq!(get_u32(&out, 4), Some(0));
        assert_eq!(
            get_u32(&out, OUT_HEADER_LEN).map(u64::from),
            Some(MAX_COPY_LEN)
        );
        assert_eq!(
            fs::metadata(dir.join("target")).unwrap().len(),
            MAX_COPY_LEN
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

    /// Returns a device with `f` open and two chains on its request queue, an
    /// FSYNC of `f` and a FLUSH of it behind the FSYNC.
    ///
    /// The tuple holds the export's directory, the device, guest RAM, the
    /// address of the used ring and the addresses of the two replies.
    fn device_with_a_sync_queued() -> (PathBuf, VirtioFs, Arc<GuestRam>, u64, [u64; 2]) {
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

    // A vCPU that finds the server locked leaves its chain on the queue and
    // only wakes the worker, so no vCPU serves that chain while the sync runs.
    #[test]
    fn worker_serves_a_waiting_quick_request_before_a_slow_step() {
        let (dir, dev, mem, used, _) = device_with_a_sync_queued();
        let (server, shared) = dev.serving_parts();
        let step = serve_next(&shared, &mut server.lock().unwrap(), &mem, 0, false);
        let Step::Slow(pending) = step else {
            panic!("the worker should get the sync's work back");
        };
        run_slow_request(&shared, &server, &mem, *pending);
        assert_eq!(mem.read_u16(used + 2).unwrap(), 2);
        assert_eq!(mem.read_u16(used + 4).unwrap(), 3, "the flush is first");
        assert_eq!(mem.read_u16(used + 12).unwrap(), 0, "the sync follows");
        drop(dev);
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

    // Between two slow steps the worker serves as a vCPU does, and a vCPU runs
    // no slow work.
    #[test]
    fn worker_keeps_a_waiting_slow_request_for_its_next_pass() {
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
        let step = serve_next(&shared, &mut server.lock().unwrap(), &mem, 0, false);
        let Step::Slow(pending) = step else {
            panic!("the worker should get the sync's work back");
        };

        run_slow_request(&shared, &server, &mem, *pending);
        assert_eq!(mem.read_u16(used + 2).unwrap(), 2, "the flush and the sync");
        assert!(dev.lock().has_deferred(), "the SYNCFS is kept");
        dev.drain_notified(&mem);
        assert_eq!(mem.read_u16(used + 2).unwrap(), 3);
        assert_eq!(
            mem.read_u16(used + 4 + 16).unwrap(),
            6,
            "the SYNCFS is last"
        );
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

    /// Returns a FALLOCATE of `length` bytes from offset 0 of `fh` in `mode`.
    fn fallocate_request(node: u64, fh: u64, length: u64, mode: u32) -> Vec<u8> {
        let mut payload = vec![0u8; 32];
        payload[0..8].copy_from_slice(&fh.to_le_bytes());
        payload[16..24].copy_from_slice(&length.to_le_bytes());
        payload[24..28].copy_from_slice(&mode.to_le_bytes());
        request(FALLOCATE, node, &payload)
    }

    // A FALLOCATE that zeroes no range reads the file's size and then sets its
    // length, and no write may come between the two.
    #[test]
    fn fallocate_without_a_zero_range_is_served_whole() {
        let (dir, mut dev) = fixture_with_access(true);
        fs::write(dir.join("f"), b"hello").unwrap();
        let node = lookup_node(&mut dev, FUSE_ROOT_ID, b"f");
        let fh = open_rw(&mut dev, node);
        let base = 0x4000_0000u64;
        let mem = GuestRam::from_ranges(&[(base, 0x4000)]);

        let request = request_at(&mem, base, &fallocate_request(node, fh, 8192, 0));
        assert!(!dev.has_slow_work(&request));
        assert!(matches!(
            dev.serve(&mem, 0, 16, 0, request, false),
            Outcome::Reply(_)
        ));
        assert_eq!(reply_errno(&mem, base), 0);
        assert_eq!(fs::metadata(dir.join("f")).unwrap().len(), 8192);
        let _ = fs::remove_dir_all(dir);
    }

    // The zeroing of a range is the worker's, and runs unlocked. The file is
    // grown before that, with the server locked.
    #[test]
    fn fallocate_zero_range_grows_the_file_before_its_slow_work() {
        let (dir, mut dev) = fixture_with_access(true);
        fs::write(dir.join("f"), b"hello").unwrap();
        let node = lookup_node(&mut dev, FUSE_ROOT_ID, b"f");
        let fh = open_rw(&mut dev, node);
        let base = 0x4000_0000u64;
        let mem = GuestRam::from_ranges(&[(base, 0x4000)]);

        let zero = fallocate_request(node, fh, 8192, FALLOC_FL_ZERO_RANGE);
        let request = request_at(&mem, base, &zero);
        assert!(dev.has_slow_work(&request));
        let Outcome::Slow(slow) = dev.serve(&mem, 0, 16, 0, request, true) else {
            panic!("the zeroing should be left to the caller");
        };
        assert_eq!(fs::metadata(dir.join("f")).unwrap().len(), 8192);
        assert_eq!(&fs::read(dir.join("f")).unwrap()[..5], b"hello");
        finish(&mut dev, &mem, slow);
        assert_eq!(reply_errno(&mem, base), 0);
        assert_eq!(fs::read(dir.join("f")).unwrap(), vec![0u8; 8192]);
        let _ = fs::remove_dir_all(dir);
    }

    // The mode of a FALLOCATE decides who serves it, and the device reads it
    // where the driver put it: in the descriptor after the header.
    #[test]
    fn fallocate_from_the_queue_is_served_by_its_mode() {
        let (dir, mut dev) = fixture_with_access(true);
        fs::write(dir.join("f"), b"hello").unwrap();
        let node = lookup_node(&mut dev, FUSE_ROOT_ID, b"f");
        let fh = open_rw(&mut dev, node);
        let base = 0x4000_0000u64;
        let mem = Arc::new(GuestRam::from_ranges(&[(base, 0x20000)]));
        let (desc, avail, used) = (base, base + 0x100, base + 0x200);
        let mut dev = VirtioFs::new(dev, "rootfs").unwrap();
        set_ready_queue(&mut dev, &mem, 16, desc, avail, used);

        let grow = fallocate_request(node, fh, 4096, 0);
        queue_chain(&mem, desc, avail, 0, base + 0x1000, base + 0x8000, &grow);
        dev.notify(&mem, REQ_QUEUE);
        assert_eq!(mem.read_u16(used + 2).unwrap(), 1, "the vCPU serves mode 0");
        assert!(!dev.lock().has_deferred());

        let zero = fallocate_request(node, fh, 8192, FALLOC_FL_ZERO_RANGE);
        queue_chain(&mem, desc, avail, 1, base + 0x2000, base + 0x9000, &zero);
        dev.notify(&mem, REQ_QUEUE);
        assert_eq!(
            mem.read_u16(used + 2).unwrap(),
            1,
            "the vCPU zeroed a range"
        );
        assert!(dev.lock().has_deferred());
        dev.drain_notified(&mem);
        assert_eq!(mem.read_u16(used + 2).unwrap(), 2);
        assert_eq!(fs::read(dir.join("f")).unwrap(), vec![0u8; 8192]);
        let _ = fs::remove_dir_all(dir);
    }

    // The request is read from guest RAM again when it is served. A guest that
    // gives a FALLOCATE a zero range after the device read its mode would have
    // a vCPU zero it, however long that takes, so the request is refused.
    #[test]
    fn fallocate_mode_rewritten_to_a_zero_range_is_refused() {
        let (dir, mut dev) = fixture_with_access(true);
        fs::write(dir.join("f"), b"hello").unwrap();
        let node = lookup_node(&mut dev, FUSE_ROOT_ID, b"f");
        let fh = open_rw(&mut dev, node);
        let base = 0x4000_0000u64;
        let mem = GuestRam::from_ranges(&[(base, 0x4000)]);

        let parsed = request_at(&mem, base, &fallocate_request(node, fh, 8192, 0));
        assert!(!dev.has_slow_work(&parsed));
        mem.write(
            base + IN_HEADER_LEN as u64 + 24,
            &FALLOC_FL_ZERO_RANGE.to_le_bytes(),
        )
        .unwrap();
        assert!(matches!(
            dev.serve(&mem, 0, 16, 0, parsed, false),
            Outcome::Reply(_)
        ));
        assert_eq!(reply_errno(&mem, base), EINVAL);
        assert_eq!(fs::read(dir.join("f")).unwrap(), b"hello");
        let _ = fs::remove_dir_all(dir);
    }

    /// Returns an OPEN of `node` for writing that truncates the file.
    fn truncating_open(node: u64) -> Vec<u8> {
        let mut payload = vec![0u8; 8];
        payload[0..4].copy_from_slice(&(LINUX_O_WRONLY | LINUX_O_TRUNC).to_le_bytes());
        request(OPEN, node, &payload)
    }

    #[test]
    fn truncating_open_from_the_queue_is_served_after_the_zeroing() {
        let (dir, mut dev) = fixture_with_access(true);
        fs::write(dir.join("f"), b"hello").unwrap();
        let node = lookup_node(&mut dev, FUSE_ROOT_ID, b"f");
        let fh = open_rw(&mut dev, node);
        let base = 0x4000_0000u64;
        let mem = Arc::new(GuestRam::from_ranges(&[(base, 0x20000)]));
        let (desc, avail, used) = (base, base + 0x100, base + 0x200);
        let mut dev = VirtioFs::new(dev, "rootfs").unwrap();
        set_ready_queue(&mut dev, &mem, 16, desc, avail, used);

        let zero = fallocate_request(node, fh, 8192, FALLOC_FL_ZERO_RANGE);
        queue_chain(&mem, desc, avail, 0, base + 0x1000, base + 0x8000, &zero);
        let (server, shared) = dev.serving_parts();
        let step = serve_next(&shared, &mut server.lock().unwrap(), &mem, 0, false);
        let Step::Slow(pending) = step else {
            panic!("the worker should get the zeroing back");
        };

        // An OPEN that keeps the file is not held up.
        let keep = request(OPEN, node, &[0u8; 8]);
        queue_chain(&mem, desc, avail, 1, base + 0x2000, base + 0x9000, &keep);
        dev.notify(&mem, REQ_QUEUE);
        assert_eq!(mem.read_u16(used + 2).unwrap(), 1);
        assert!(!dev.lock().has_deferred());

        let open = truncating_open(node);
        queue_chain(&mem, desc, avail, 2, base + 0x3000, base + 0xa000, &open);
        dev.notify(&mem, REQ_QUEUE);
        assert_eq!(
            mem.read_u16(used + 2).unwrap(),
            1,
            "the vCPU served the OPEN"
        );
        assert!(dev.lock().has_deferred());
        assert_eq!(
            shared.lock().in_flight(),
            1,
            "only the zeroing should be in flight"
        );

        run_slow_request(&shared, &server, &mem, *pending);
        assert_eq!(mem.read_u16(used + 2).unwrap(), 2);
        assert_eq!(fs::read(dir.join("f")).unwrap(), vec![0u8; 8192]);
        dev.drain_notified(&mem);
        assert_eq!(mem.read_u16(used + 2).unwrap(), 3);
        assert_eq!(fs::metadata(dir.join("f")).unwrap().len(), 0);
        let _ = fs::remove_dir_all(dir);
    }

    /// Returns a CREATE of `name` in the directory `parent` for writing that
    /// truncates the file when it exists.
    fn truncating_create(parent: u64, name: &[u8]) -> Vec<u8> {
        let mut payload = vec![0u8; CREATE_NAME_OFFSET];
        payload[0..4].copy_from_slice(&(LINUX_O_WRONLY | LINUX_O_TRUNC).to_le_bytes());
        payload[4..8].copy_from_slice(&(S_IFREG | 0o640).to_le_bytes());
        payload.extend_from_slice(name);
        payload.push(0);
        request(CREATE, parent, &payload)
    }

    #[test]
    fn truncating_create_from_the_queue_is_served_after_the_zeroing() {
        let (dir, mut dev) = fixture_with_access(true);
        fs::write(dir.join("a"), b"hello").unwrap();
        fs::hard_link(dir.join("a"), dir.join("b")).unwrap();
        let node = lookup_node(&mut dev, FUSE_ROOT_ID, b"a");
        let fh = open_rw(&mut dev, node);
        let base = 0x4000_0000u64;
        let mem = Arc::new(GuestRam::from_ranges(&[(base, 0x20000)]));
        let (desc, avail, used) = (base, base + 0x100, base + 0x200);
        let mut dev = VirtioFs::new(dev, "rootfs").unwrap();
        set_ready_queue(&mut dev, &mem, 16, desc, avail, used);

        let zero = fallocate_request(node, fh, 8192, FALLOC_FL_ZERO_RANGE);
        queue_chain(&mem, desc, avail, 0, base + 0x1000, base + 0x8000, &zero);
        let (server, shared) = dev.serving_parts();
        let step = serve_next(&shared, &mut server.lock().unwrap(), &mem, 0, false);
        let Step::Slow(pending) = step else {
            panic!("the worker should get the zeroing back");
        };

        // A file that is made is not held up.
        let new = truncating_create(FUSE_ROOT_ID, b"new");
        queue_chain(&mem, desc, avail, 1, base + 0x2000, base + 0x9000, &new);
        dev.notify(&mem, REQ_QUEUE);
        assert_eq!(mem.read_u16(used + 2).unwrap(), 1);
        assert!(!dev.lock().has_deferred());

        let link = truncating_create(FUSE_ROOT_ID, b"b");
        queue_chain(&mem, desc, avail, 2, base + 0x3000, base + 0xa000, &link);
        dev.notify(&mem, REQ_QUEUE);
        assert_eq!(mem.read_u16(used + 2).unwrap(), 1, "the vCPU served it");
        assert!(dev.lock().has_deferred());
        assert_eq!(
            shared.lock().in_flight(),
            1,
            "only the zeroing should be in flight"
        );

        run_slow_request(&shared, &server, &mem, *pending);
        assert_eq!(mem.read_u16(used + 2).unwrap(), 2);
        assert_eq!(fs::read(dir.join("a")).unwrap(), vec![0u8; 8192]);
        dev.drain_notified(&mem);
        assert_eq!(mem.read_u16(used + 2).unwrap(), 3);
        assert_eq!(fs::metadata(dir.join("a")).unwrap().len(), 0);
        let _ = fs::remove_dir_all(dir);
    }

    /// Returns a zeroing of 8192 bytes through `fh`, prepared and not yet run.
    ///
    /// The file has its new length already, which a truncation would undo.
    fn begin_zeroing(dev: &mut Server, mem: &GuestRam, at: u64, node: u64, fh: u64) -> SlowRequest {
        let zero = fallocate_request(node, fh, 8192, FALLOC_FL_ZERO_RANGE);
        match dev.serve(mem, 0, 16, 0, request_at(mem, at, &zero), true) {
            Outcome::Slow(slow) => slow,
            _ => panic!("the zeroing should be left to the caller"),
        }
    }

    /// Returns whether `req`, served as a vCPU serves it, is deferred to the
    /// worker by its handler.
    ///
    /// A request that is served must succeed.
    fn deferred_by_its_handler(dev: &mut Server, mem: &GuestRam, at: u64, req: &[u8]) -> bool {
        match dev.serve(mem, 0, 16, 1, request_at(mem, at, req), false) {
            Outcome::Deferred(_) => true,
            Outcome::Reply(_) => {
                assert_eq!(reply_errno(mem, at), 0);
                false
            }
            _ => panic!("an OPEN or a CREATE has no slow work and does not park"),
        }
    }

    // The guest's driver sends an OPEN that truncates without the lock of the
    // inode, unless the writeback cache is on. One that a vCPU served in the
    // middle of an unlocked zeroing would empty the file, and the rest of the
    // zeroing would grow it back.
    #[test]
    fn truncating_open_of_a_file_being_zeroed_waits_for_the_worker() {
        let (dir, mut dev) = fixture_with_access(true);
        fs::write(dir.join("f"), b"hello").unwrap();
        fs::write(dir.join("other"), b"hello").unwrap();
        let node = lookup_node(&mut dev, FUSE_ROOT_ID, b"f");
        let other = lookup_node(&mut dev, FUSE_ROOT_ID, b"other");
        let fh = open_rw(&mut dev, node);
        let base = 0x4000_0000u64;
        let mem = GuestRam::from_ranges(&[(base, 0x8000)]);
        let at = base + 0x4000;
        let slow = begin_zeroing(&mut dev, &mem, base, node, fh);

        let opens = dev.op_counts[OPEN as usize].load(Ordering::Relaxed);
        let handles = dev.handles.len();
        let misses = dev.parked_misses;
        assert!(deferred_by_its_handler(
            &mut dev,
            &mem,
            at,
            &truncating_open(node)
        ));
        assert_eq!(fs::metadata(dir.join("f")).unwrap().len(), 8192);
        assert_eq!(dev.op_counts[OPEN as usize].load(Ordering::Relaxed), opens);
        assert_eq!(dev.handles.len(), handles);
        assert_eq!(dev.parked_misses, misses);

        // Another file is truncated at once.
        assert!(!deferred_by_its_handler(
            &mut dev,
            &mem,
            at,
            &truncating_open(other)
        ));
        assert_eq!(fs::metadata(dir.join("other")).unwrap().len(), 0);
        // An OPEN that keeps the file is not held up.
        let keep = request(OPEN, node, &[0u8; 8]);
        assert!(!deferred_by_its_handler(&mut dev, &mem, at, &keep));

        finish(&mut dev, &mem, slow);
        assert_eq!(fs::read(dir.join("f")).unwrap(), vec![0u8; 8192]);
        assert!(!deferred_by_its_handler(
            &mut dev,
            &mem,
            at,
            &truncating_open(node)
        ));
        assert_eq!(fs::metadata(dir.join("f")).unwrap().len(), 0);
        let _ = fs::remove_dir_all(dir);
    }

    // A file whose first name is unlinked while it is open gets a second node
    // when the guest looks it up through another name. Either node can be the
    // one the zeroing runs through, and either the one the OPEN names.
    #[test]
    fn truncating_open_through_another_node_of_the_file_waits_too() {
        for through_the_unlinked in [true, false] {
            let (dir, mut dev) = fixture_with_access(true);
            fs::write(dir.join("a"), b"hello").unwrap();
            fs::hard_link(dir.join("a"), dir.join("b")).unwrap();
            let first = lookup_node(&mut dev, FUSE_ROOT_ID, b"a");
            let first_fh = open_rw(&mut dev, first);
            let out = dev.handle_fuse(&request(UNLINK, FUSE_ROOT_ID, b"a\0"), 4096);
            assert_eq!(get_u32(&out, 4), Some(0));
            let second = lookup_node(&mut dev, FUSE_ROOT_ID, b"b");
            assert_ne!(
                first, second,
                "the file has one node, so this tests nothing"
            );
            let second_fh = open_rw(&mut dev, second);
            let base = 0x4000_0000u64;
            let mem = GuestRam::from_ranges(&[(base, 0x8000)]);

            let (zeroed, fh, opened) = if through_the_unlinked {
                (first, first_fh, second)
            } else {
                (second, second_fh, first)
            };
            let slow = begin_zeroing(&mut dev, &mem, base, zeroed, fh);
            assert!(deferred_by_its_handler(
                &mut dev,
                &mem,
                base + 0x4000,
                &truncating_open(opened)
            ));
            assert_eq!(fs::metadata(dir.join("b")).unwrap().len(), 8192);
            finish(&mut dev, &mem, slow);
            let _ = fs::remove_dir_all(dir);
        }
    }

    // A file whose name is gone is opened again through the descriptor the
    // guest holds.
    #[test]
    fn truncating_open_of_an_unlinked_file_being_zeroed_waits_too() {
        let (dir, mut dev) = fixture_with_access(true);
        fs::write(dir.join("f"), b"hello").unwrap();
        fs::write(dir.join("other"), b"hello").unwrap();
        let node = lookup_node(&mut dev, FUSE_ROOT_ID, b"f");
        let fh = open_rw(&mut dev, node);
        let other = lookup_node(&mut dev, FUSE_ROOT_ID, b"other");
        let other_fh = open_rw(&mut dev, other);
        for name in [&b"f\0"[..], b"other\0"] {
            let out = dev.handle_fuse(&request(UNLINK, FUSE_ROOT_ID, name), 4096);
            assert_eq!(get_u32(&out, 4), Some(0));
        }
        let base = 0x4000_0000u64;
        let mem = GuestRam::from_ranges(&[(base, 0x8000)]);
        let at = base + 0x4000;
        let slow = begin_zeroing(&mut dev, &mem, base, node, fh);

        assert!(deferred_by_its_handler(
            &mut dev,
            &mem,
            at,
            &truncating_open(node)
        ));
        let file = &dev.handles.get(&fh).unwrap().file;
        assert_eq!(file.metadata().unwrap().len(), 8192);
        // Another unlinked file is truncated at once.
        assert!(!deferred_by_its_handler(
            &mut dev,
            &mem,
            at,
            &truncating_open(other)
        ));
        let other_file = &dev.handles.get(&other_fh).unwrap().file;
        assert_eq!(other_file.metadata().unwrap().len(), 0);
        finish(&mut dev, &mem, slow);
        let _ = fs::remove_dir_all(dir);
    }

    // The host can rename the file being zeroed onto a name the guest already
    // looked up, over the file that name led to. An OPEN of that name's node
    // then opens the file being zeroed.
    #[test]
    fn truncating_open_of_a_name_the_host_moved_the_file_to_waits_too() {
        let (dir, mut dev) = fixture_with_access(true);
        fs::write(dir.join("a"), b"other").unwrap();
        fs::write(dir.join("x"), b"hello").unwrap();
        let other = lookup_node(&mut dev, FUSE_ROOT_ID, b"a");
        let node = lookup_node(&mut dev, FUSE_ROOT_ID, b"x");
        let fh = open_rw(&mut dev, node);
        let base = 0x4000_0000u64;
        let mem = GuestRam::from_ranges(&[(base, 0x8000)]);
        let slow = begin_zeroing(&mut dev, &mem, base, node, fh);

        fs::rename(dir.join("x"), dir.join("a")).unwrap();
        assert!(deferred_by_its_handler(
            &mut dev,
            &mem,
            base + 0x4000,
            &truncating_open(other)
        ));
        assert_eq!(fs::metadata(dir.join("a")).unwrap().len(), 8192);
        finish(&mut dev, &mem, slow);
        let _ = fs::remove_dir_all(dir);
    }

    // The host can replace a file under its name after the guest looked it up.
    // The node then still carries the old file's identity, and a handle opened
    // through it has the new file's.
    #[test]
    fn truncating_open_of_a_node_whose_file_the_host_replaced_waits_too() {
        let (dir, mut dev) = fixture_with_access(true);
        fs::write(dir.join("f"), b"old").unwrap();
        let node = lookup_node(&mut dev, FUSE_ROOT_ID, b"f");
        fs::write(dir.join("g"), b"hello").unwrap();
        fs::rename(dir.join("g"), dir.join("f")).unwrap();
        let fh = open_rw(&mut dev, node);
        let base = 0x4000_0000u64;
        let mem = GuestRam::from_ranges(&[(base, 0x8000)]);
        let slow = begin_zeroing(&mut dev, &mem, base, node, fh);

        assert!(deferred_by_its_handler(
            &mut dev,
            &mem,
            base + 0x4000,
            &truncating_open(node)
        ));
        assert_eq!(fs::metadata(dir.join("f")).unwrap().len(), 8192);
        finish(&mut dev, &mem, slow);
        let _ = fs::remove_dir_all(dir);
    }

    // The host can move a directory away and put another in its place, and give
    // the file being zeroed another name inside the old one.
    #[test]
    fn truncating_open_through_a_directory_the_host_replaced_waits_too() {
        let (dir, mut dev) = fixture_with_access(true);
        fs::create_dir(dir.join("d")).unwrap();
        fs::write(dir.join("d/t"), b"hello").unwrap();
        fs::write(dir.join("d/x"), b"other").unwrap();
        let parent = lookup_node(&mut dev, FUSE_ROOT_ID, b"d");
        let node = lookup_node(&mut dev, parent, b"t");
        let other = lookup_node(&mut dev, parent, b"x");
        let fh = open_rw(&mut dev, node);
        let base = 0x4000_0000u64;
        let mem = GuestRam::from_ranges(&[(base, 0x8000)]);
        let at = base + 0x4000;
        let slow = begin_zeroing(&mut dev, &mem, base, node, fh);

        fs::rename(dir.join("d"), dir.join("e")).unwrap();
        fs::create_dir(dir.join("d")).unwrap();
        fs::rename(dir.join("e/t"), dir.join("e/x")).unwrap();
        // The lookups cached a descriptor of the old directory, and the open
        // goes through it.
        assert!(deferred_by_its_handler(
            &mut dev,
            &mem,
            at,
            &truncating_open(other)
        ));
        assert_eq!(fs::metadata(dir.join("e/x")).unwrap().len(), 8192);
        finish(&mut dev, &mem, slow);
        let _ = fs::remove_dir_all(dir);
    }

    // A copy writes its destination alone, so only a truncating OPEN or CREATE
    // of the destination waits. The guest's driver lets writes to the source
    // run during a copy as well.
    #[test]
    fn truncating_open_of_the_destination_of_a_copy_waits_for_the_worker() {
        let (dir, mut dev) = fixture_with_access(true);
        fs::write(dir.join("source"), vec![7u8; 4096]).unwrap();
        fs::write(dir.join("target"), b"old").unwrap();
        fs::hard_link(dir.join("target"), dir.join("link")).unwrap();
        let source_node = lookup_node(&mut dev, FUSE_ROOT_ID, b"source");
        let target_node = lookup_node(&mut dev, FUSE_ROOT_ID, b"target");
        let source_fh = open_rw(&mut dev, source_node);
        let target_fh = open_rw(&mut dev, target_node);
        let base = 0x4000_0000u64;
        let mem = GuestRam::from_ranges(&[(base, 0x8000)]);
        let at = base + 0x4000;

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
        assert!(deferred_by_its_handler(
            &mut dev,
            &mem,
            at,
            &truncating_open(target_node)
        ));
        assert!(deferred_by_its_handler(
            &mut dev,
            &mem,
            at,
            &truncating_create(FUSE_ROOT_ID, b"link")
        ));
        assert_eq!(fs::read(dir.join("target")).unwrap(), b"old");
        assert!(!deferred_by_its_handler(
            &mut dev,
            &mem,
            at,
            &truncating_open(source_node)
        ));
        finish(&mut dev, &mem, slow);
        assert!(!deferred_by_its_handler(
            &mut dev,
            &mem,
            at,
            &truncating_open(target_node)
        ));
        assert_eq!(fs::metadata(dir.join("target")).unwrap().len(), 0);
        let _ = fs::remove_dir_all(dir);
    }

    // The guest creates a file with O_TRUNC under a name it holds a negative
    // entry for, and the host has made the name another link to the file being
    // zeroed. Its driver holds no lock of that file for the CREATE.
    #[test]
    fn truncating_create_of_a_link_to_a_file_being_zeroed_waits_for_the_worker() {
        let (dir, mut dev) = fixture_with_access(true);
        fs::write(dir.join("a"), b"hello").unwrap();
        fs::hard_link(dir.join("a"), dir.join("b")).unwrap();
        fs::write(dir.join("other"), b"hello").unwrap();
        let node = lookup_node(&mut dev, FUSE_ROOT_ID, b"a");
        let fh = open_rw(&mut dev, node);
        let base = 0x4000_0000u64;
        let mem = GuestRam::from_ranges(&[(base, 0x8000)]);
        let at = base + 0x4000;
        let slow = begin_zeroing(&mut dev, &mem, base, node, fh);

        let creates = dev.op_counts[CREATE as usize].load(Ordering::Relaxed);
        let handles = dev.handles.len();
        let link = truncating_create(FUSE_ROOT_ID, b"b");
        assert!(deferred_by_its_handler(&mut dev, &mem, at, &link));
        assert_eq!(fs::metadata(dir.join("a")).unwrap().len(), 8192);
        assert_eq!(
            dev.op_counts[CREATE as usize].load(Ordering::Relaxed),
            creates
        );
        assert_eq!(dev.handles.len(), handles);

        // Another file is truncated at once, and a new one is made.
        let other = truncating_create(FUSE_ROOT_ID, b"other");
        assert!(!deferred_by_its_handler(&mut dev, &mem, at, &other));
        assert_eq!(fs::metadata(dir.join("other")).unwrap().len(), 0);
        let new = truncating_create(FUSE_ROOT_ID, b"new");
        assert!(!deferred_by_its_handler(&mut dev, &mem, at, &new));
        assert!(dir.join("new").exists());

        finish(&mut dev, &mem, slow);
        assert_eq!(fs::read(dir.join("a")).unwrap(), vec![0u8; 8192]);
        assert!(!deferred_by_its_handler(&mut dev, &mem, at, &link));
        assert_eq!(fs::metadata(dir.join("a")).unwrap().len(), 0);
        let _ = fs::remove_dir_all(dir);
    }

    // An open for reading alone gets no descriptor to truncate through, so an
    // OPEN or a CREATE of that kind waits for the slow request whatever its
    // file. The worker serves it then, and the host truncates as it opens.
    #[test]
    fn truncating_open_for_reading_waits_for_a_slow_request_that_writes_a_file() {
        let (dir, mut dev) = fixture_with_access(true);
        fs::write(dir.join("f"), b"hello").unwrap();
        fs::write(dir.join("other"), b"hello").unwrap();
        let node = lookup_node(&mut dev, FUSE_ROOT_ID, b"f");
        let other = lookup_node(&mut dev, FUSE_ROOT_ID, b"other");
        let fh = open_rw(&mut dev, node);
        let base = 0x4000_0000u64;
        let mem = GuestRam::from_ranges(&[(base, 0x8000)]);
        let at = base + 0x4000;
        let mut payload = vec![0u8; 8];
        payload[0..4].copy_from_slice(&LINUX_O_TRUNC.to_le_bytes());
        let open = request(OPEN, other, &payload);

        let mut payload = vec![0u8; CREATE_NAME_OFFSET];
        payload[0..4].copy_from_slice(&LINUX_O_TRUNC.to_le_bytes());
        payload[4..8].copy_from_slice(&(S_IFREG | 0o640).to_le_bytes());
        payload.extend_from_slice(b"new\0");
        let create = request(CREATE, FUSE_ROOT_ID, &payload);

        let slow = begin_zeroing(&mut dev, &mem, base, node, fh);
        assert!(deferred_by_its_handler(&mut dev, &mem, at, &open));
        assert_eq!(fs::read(dir.join("other")).unwrap(), b"hello");
        assert!(deferred_by_its_handler(&mut dev, &mem, at, &create));
        assert!(!dir.join("new").exists());
        finish(&mut dev, &mem, slow);
        assert!(!deferred_by_its_handler(&mut dev, &mem, at, &open));
        assert_eq!(fs::metadata(dir.join("other")).unwrap().len(), 0);
        assert!(!deferred_by_its_handler(&mut dev, &mem, at, &create));
        assert!(dir.join("new").exists());
        let _ = fs::remove_dir_all(dir);
    }

    // The worker serves the chains that wait when a slow step begins, as a vCPU
    // would. A truncating OPEN among them is deferred to the worker as well.
    #[test]
    fn truncating_open_that_the_worker_meets_before_a_slow_step_waits_too() {
        let (dir, mut dev) = fixture_with_access(true);
        fs::write(dir.join("f"), b"hello").unwrap();
        let node = lookup_node(&mut dev, FUSE_ROOT_ID, b"f");
        let fh = open_rw(&mut dev, node);
        let base = 0x4000_0000u64;
        let mem = Arc::new(GuestRam::from_ranges(&[(base, 0x20000)]));
        let (desc, avail, used) = (base, base + 0x100, base + 0x200);
        let mut dev = VirtioFs::new(dev, "rootfs").unwrap();
        set_ready_queue(&mut dev, &mem, 16, desc, avail, used);

        let zero = fallocate_request(node, fh, 8192, FALLOC_FL_ZERO_RANGE);
        queue_chain(&mem, desc, avail, 0, base + 0x1000, base + 0x8000, &zero);
        let (server, shared) = dev.serving_parts();
        let step = serve_next(&shared, &mut server.lock().unwrap(), &mem, 0, false);
        let Step::Slow(pending) = step else {
            panic!("the worker should get the zeroing back");
        };

        // No vCPU notifies: the chain waits on the queue.
        let open = truncating_open(node);
        queue_chain(&mem, desc, avail, 1, base + 0x2000, base + 0x9000, &open);
        run_slow_request(&shared, &server, &mem, *pending);
        assert_eq!(
            mem.read_u16(used + 2).unwrap(),
            1,
            "only the zeroing should be answered"
        );
        assert!(dev.lock().has_deferred());
        assert_eq!(shared.lock().in_flight(), 0);
        assert_eq!(fs::read(dir.join("f")).unwrap(), vec![0u8; 8192]);
        dev.drain_notified(&mem);
        assert_eq!(mem.read_u16(used + 2).unwrap(), 2);
        assert_eq!(fs::metadata(dir.join("f")).unwrap().len(), 0);
        let _ = fs::remove_dir_all(dir);
    }

    /// Makes `path` a file of `length` bytes that holds 0xff at each offset of
    /// `marks` and a hole everywhere else.
    fn write_marked(path: &Path, length: u64, marks: &[u64]) {
        let file = File::create(path).unwrap();
        file.set_len(length).unwrap();
        for mark in marks {
            file.write_at(&[0xff], *mark).unwrap();
        }
    }

    /// Returns the bytes of `path` at the offsets of `marks`.
    fn read_marks(path: &Path, marks: &[u64]) -> Vec<u8> {
        let file = File::open(path).unwrap();
        let mut byte = [0u8; 1];
        marks
            .iter()
            .map(|mark| {
                file.read_at(&mut byte, *mark).unwrap();
                byte[0]
            })
            .collect()
    }

    /// Returns a device with one chain on its request queue, the zeroing of the
    /// first `length` bytes of `f`.
    ///
    /// `f` is made by `write_marked` with `length` and `marks`. The tuple holds
    /// the export's directory, the device, guest RAM, the address of the used
    /// ring and the address of the reply, which is filled with 0xaa.
    fn device_with_a_zeroing_queued(
        length: u64,
        marks: &[u64],
    ) -> (PathBuf, VirtioFs, Arc<GuestRam>, u64, u64) {
        let (dir, mut dev) = fixture_with_access(true);
        write_marked(&dir.join("f"), length, marks);
        let node = lookup_node(&mut dev, FUSE_ROOT_ID, b"f");
        let fh = open_rw(&mut dev, node);
        let base = 0x4000_0000u64;
        let mem = Arc::new(GuestRam::from_ranges(&[(base, 0x20000)]));
        let (desc, avail, used) = (base, base + 0x100, base + 0x200);
        let mut dev = VirtioFs::new(dev, "rootfs").unwrap();
        set_ready_queue(&mut dev, &mem, 16, desc, avail, used);
        let reply = base + 0x8000;
        let zero = fallocate_request(node, fh, length, FALLOC_FL_ZERO_RANGE);
        queue_chain(&mem, desc, avail, 0, base + 0x1000, reply, &zero);
        mem.write(reply, &[0xaa; 16]).unwrap();
        (dir, dev, mem, used, reply)
    }

    #[test]
    fn zeroing_of_a_long_range_takes_a_step_for_each_part() {
        let (dir, mut dev) = fixture_with_access(true);
        let length = ZERO_STEP_LEN + 4096;
        let marks = [0, ZERO_STEP_LEN - 1, ZERO_STEP_LEN, length - 1];
        write_marked(&dir.join("f"), length, &marks);
        let node = lookup_node(&mut dev, FUSE_ROOT_ID, b"f");
        let fh = open_rw(&mut dev, node);
        let base = 0x4000_0000u64;
        let mem = GuestRam::from_ranges(&[(base, 0x4000)]);

        let zero = fallocate_request(node, fh, length, FALLOC_FL_ZERO_RANGE);
        let Outcome::Slow(slow) = dev.serve(&mem, 0, 16, 0, request_at(&mem, base, &zero), true)
        else {
            panic!("the zeroing should be left to the caller");
        };
        assert_eq!(finish(&mut dev, &mem, slow), 2);
        assert_eq!(reply_errno(&mem, base), 0);
        assert_eq!(fs::metadata(dir.join("f")).unwrap().len(), length);
        assert_eq!(read_marks(&dir.join("f"), &marks), [0; 4]);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn stop_during_a_step_of_a_zeroing_abandons_it_after_the_step() {
        // The stop must land while the one step of the zeroing runs. A try in
        // which the step ended first shows nothing, and is made again.
        let marks = [0, ZERO_STEP_LEN - 1];
        for _ in 0..20 {
            let (dir, dev, mem, used, reply) = device_with_a_zeroing_queued(ZERO_STEP_LEN, &marks);
            let (server, shared) = dev.serving_parts();
            let step = serve_next(&shared, &mut server.lock().unwrap(), &mem, 0, false);
            let Step::Slow(pending) = step else {
                panic!("the worker should get the zeroing back");
            };

            let worker = std::thread::spawn({
                let shared = Arc::clone(&shared);
                let server = Arc::clone(&server);
                let mem = Arc::clone(&mem);
                move || run_slow_request(&shared, &server, &mem, *pending)
            });
            // The step writes from the front of the range.
            let deadline = Instant::now() + Duration::from_secs(5);
            while read_marks(&dir.join("f"), &marks[..1]) != [0] {
                assert!(Instant::now() < deadline, "the step should begin");
                std::thread::yield_now();
            }
            // With the server held, the worker cannot be past its look at the
            // activation after the step.
            let stopped = {
                let server = server.lock().unwrap();
                let in_step = server.slow_target.is_some();
                if in_step {
                    shared.take_at_stop();
                }
                in_step
            };
            worker.join().unwrap();
            if stopped {
                let mut written = [0u8; 16];
                mem.read(reply, &mut written).unwrap();
                assert_eq!(
                    written, [0xaa; 16],
                    "an abandoned request should get no reply"
                );
                assert_eq!(mem.read_u16(used + 2).unwrap(), 0);
                assert!(server.lock().unwrap().slow_target.is_none());
                assert_eq!(read_marks(&dir.join("f"), &marks), [0; 2]);
            }
            drop(dev);
            let _ = fs::remove_dir_all(dir);
            if stopped {
                return;
            }
        }
        panic!("the stop should land during the step in one of the tries");
    }

    // No reply goes to the queues that the reset took back.
    #[test]
    fn reset_before_a_step_of_a_zeroing_abandons_it() {
        let marks = [0, 8191];
        let (dir, mut dev, mem, used, reply) = device_with_a_zeroing_queued(8192, &marks);
        let (server, shared) = dev.serving_parts();
        let step = serve_next(&shared, &mut server.lock().unwrap(), &mem, 0, false);
        let Step::Slow(pending) = step else {
            panic!("the worker should get the zeroing back");
        };

        let reset = std::thread::spawn(move || {
            dev.reset();
            dev
        });
        while shared.lock().active.is_some() {
            std::thread::yield_now();
        }
        assert!(
            !reset.is_finished(),
            "the reset should wait for the request"
        );
        run_slow_request(&shared, &server, &mem, *pending);
        let dev = reset.join().unwrap();
        let mut written = [0u8; 16];
        mem.read(reply, &mut written).unwrap();
        assert_eq!(
            written, [0xaa; 16],
            "an abandoned request should get no reply"
        );
        assert_eq!(mem.read_u16(used + 2).unwrap(), 0);
        assert!(server.lock().unwrap().slow_target.is_none());
        assert_eq!(read_marks(&dir.join("f"), &marks), [0xff; 2]);
        drop(dev);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn abandoned_syncfs_leaves_the_volume_to_the_next_one_unless_it_synced_it() {
        // The steps the SYNCFS finishes, whether the next one runs before the
        // request is abandoned, and whether the volume was synced by then. The
        // first step syncs the open handle and the second the volume.
        for (finished, runs_next, volume_synced) in [
            (0, false, false),
            (0, true, false),
            (1, false, false),
            (1, true, true),
        ] {
            let (dir, mut dev) = fixture_with_access(true);
            write_and_close(&mut dev, "written", b"hello");
            fs::write(dir.join("f"), b"").unwrap();
            let node = lookup_node(&mut dev, FUSE_ROOT_ID, b"f");
            let _fh = open_rw(&mut dev, node);
            let base = 0x4000_0000u64;
            let mem = GuestRam::from_ranges(&[(base, 0x4000)]);
            let syncs = dev.host_sync_count();

            let sync = request(SYNCFS, FUSE_ROOT_ID, &[0u8; 8]);
            let served = dev.serve(&mem, 0, 16, 0, request_at(&mem, base, &sync), true);
            let Outcome::Slow(mut slow) = served else {
                panic!("a SYNCFS with an open handle should leave its sync to the caller");
            };
            for _ in 0..finished {
                let Outcome::Slow(next) = dev.resume(&mem, slow.run()) else {
                    panic!("the SYNCFS should have the volume left to sync");
                };
                slow = next;
            }
            if runs_next {
                dev.abandon_output(slow.run());
            } else {
                dev.abandon(slow);
            }
            let synced = dev.host_sync_count();
            assert_eq!(synced, syncs + u64::from(volume_synced));

            // The next SYNCFS syncs the volume only when it is still unsynced.
            let out = dev.handle_fuse(&sync, 4096);
            assert_eq!(get_u32(&out, 4), Some(0));
            assert_eq!(dev.host_sync_count(), syncs + 1);
            let _ = fs::remove_dir_all(dir);
        }
    }

    // A handle opened for an unlinked file is a duplicate of another handle's
    // descriptor, and the two share their POSIX locks on the host. A release of
    // either must not unlock what the guest locked through the other.
    #[test]
    fn release_of_a_duplicated_handle_keeps_the_other_handles_lock() {
        for release_the_duplicate in [true, false] {
            let (dir, mut dev) = fixture_with_access(true);
            fs::write(dir.join("f"), vec![0u8; 256]).unwrap();
            let host = File::open(dir.join("f")).unwrap();
            let node = lookup_node(&mut dev, FUSE_ROOT_ID, b"f");
            let first = open_rw(&mut dev, node);
            let out = dev.handle_fuse(&request(UNLINK, FUSE_ROOT_ID, b"f\0"), 4096);
            assert_eq!(get_u32(&out, 4), Some(0));
            let second = open_rw(&mut dev, node);

            let range_lock = |fh: u64, start: u64, end: u64| {
                let mut lock = whole_file_write_lock(fh, false);
                lock[16..24].copy_from_slice(&start.to_le_bytes());
                lock[24..32].copy_from_slice(&end.to_le_bytes());
                lock
            };
            for (fh, start, end) in [(first, 0, 9), (second, 100, 109)] {
                let lock = range_lock(fh, start, end);
                let out = dev.handle_fuse(&request(SETLK, node, &lock), 4096);
                assert_eq!(get_u32(&out, 4), Some(0));
            }
            let (released, kept_start) = if release_the_duplicate {
                (second, 0)
            } else {
                (first, 100)
            };
            release_handle(&mut dev, node, released);

            // SAFETY: all zeros is a valid `flock`.
            let mut probe: libc::flock = unsafe { std::mem::zeroed() };
            probe.l_type = libc::F_RDLCK as libc::c_short;
            probe.l_start = kept_start;
            probe.l_len = 10;
            assert!(
                matches!(try_lock(&host, LockCall::Posix(probe)), Err(None)),
                "the other handle should still hold its lock"
            );
            let _ = fs::remove_dir_all(dir);
        }
    }

    // Slow work can keep a file open past the release of its last handle. The
    // locks that the guest made through handles sharing one description go at
    // the release of the last of them, whichever of them made the locks and
    // whenever it did.
    #[test]
    fn release_of_the_last_duplicated_handle_gives_up_the_locks() {
        #[derive(Clone, Copy, PartialEq)]
        enum Locks {
            BeforeTheDuplicate,
            ThroughTheHandleReleasedFirst,
            ThroughTheHandleLeft,
        }
        for locks in [
            Locks::BeforeTheDuplicate,
            Locks::ThroughTheHandleReleasedFirst,
            Locks::ThroughTheHandleLeft,
        ] {
            let (dir, mut dev) = fixture_with_access(true);
            fs::write(dir.join("f"), vec![0u8; 256]).unwrap();
            let host = File::open(dir.join("f")).unwrap();
            let node = lookup_node(&mut dev, FUSE_ROOT_ID, b"f");
            let first = open_rw(&mut dev, node);
            let lock = request(SETLK, node, &whole_file_write_lock(first, false));
            if locks == Locks::BeforeTheDuplicate {
                assert_eq!(get_u32(&dev.handle_fuse(&lock, 4096), 4), Some(0));
            }
            let out = dev.handle_fuse(&request(UNLINK, FUSE_ROOT_ID, b"f\0"), 4096);
            assert_eq!(get_u32(&out, 4), Some(0));
            let second = open_rw(&mut dev, node);

            let last = match locks {
                Locks::BeforeTheDuplicate => {
                    release_handle(&mut dev, node, second);
                    first
                }
                Locks::ThroughTheHandleReleasedFirst => {
                    assert_eq!(get_u32(&dev.handle_fuse(&lock, 4096), 4), Some(0));
                    release_handle(&mut dev, node, first);
                    second
                }
                Locks::ThroughTheHandleLeft => {
                    release_handle(&mut dev, node, second);
                    assert_eq!(get_u32(&dev.handle_fuse(&lock, 4096), 4), Some(0));
                    first
                }
            };
            let base = 0x4000_0000u64;
            let mem = GuestRam::from_ranges(&[(base, 0x4000)]);
            let sync = request(SYNCFS, FUSE_ROOT_ID, &[0u8; 8]);
            let Outcome::Slow(slow) =
                dev.serve(&mem, 0, 16, 0, request_at(&mem, base, &sync), true)
            else {
                panic!("a SYNCFS with an open handle should leave its sync to the caller");
            };
            release_handle(&mut dev, node, last);

            // SAFETY: all zeros is a valid `flock`, and names the whole file.
            let mut probe: libc::flock = unsafe { std::mem::zeroed() };
            probe.l_type = libc::F_RDLCK as libc::c_short;
            assert!(
                try_lock(&host, LockCall::Posix(probe)).is_ok(),
                "the locks should go at the release of the last handle"
            );
            finish(&mut dev, &mem, slow);
            let _ = fs::remove_dir_all(dir);
        }
    }

    // The sync can take long, and the freed request must not wait for it.
    #[test]
    fn worker_answers_a_lock_freed_by_a_waiting_unlock_before_a_slow_step() {
        let (dir, mut dev) = fixture_with_access(true);
        fs::write(dir.join("f"), b"").unwrap();
        let node = lookup_node(&mut dev, FUSE_ROOT_ID, b"f");
        let holder = open_rw(&mut dev, node);
        let waiter = open_rw(&mut dev, node);
        let out = dev.handle_fuse(
            &request(SETLK, node, &whole_file_write_lock(holder, false)),
            4096,
        );
        assert_eq!(get_u32(&out, 4), Some(0));
        let (dev, mem, (desc, avail, used), _) = park_a_setlkw(dev, waiter, node, false);

        let base = 0x4000_0000u64;
        let mut sync = fuse_in_header(56, FSYNC, 0x78, node);
        let mut payload = vec![0u8; 16];
        payload[0..8].copy_from_slice(&waiter.to_le_bytes());
        sync.extend_from_slice(&payload);
        queue_chain(&mem, desc, avail, 1, base + 0x2000, base + 0x9000, &sync);
        let mut unlock = fuse_in_header(88, SETLK, 0x79, node);
        unlock.extend_from_slice(&whole_file_lock(holder, LINUX_F_UNLCK, false));
        queue_chain(&mem, desc, avail, 2, base + 0x3000, base + 0xa000, &unlock);

        let (server, shared) = dev.serving_parts();
        let step = serve_next(&shared, &mut server.lock().unwrap(), &mem, 0, false);
        let Step::Slow(pending) = step else {
            panic!("the worker should get the sync's work back");
        };
        run_slow_request(&shared, &server, &mem, *pending);
        assert_eq!(mem.read_u16(used + 2).unwrap(), 3);
        assert_eq!(mem.read_u16(used + 4).unwrap(), 6, "the unlock is first");
        assert_eq!(mem.read_u16(used + 12).unwrap(), 0, "then the waiter");
        assert_eq!(mem.read_u16(used + 20).unwrap(), 3, "then the sync");
        let _ = fs::remove_dir_all(dir);
    }

    // A guest can also clear the zero range after the device read the mode. The
    // worker then finds no zeroing to run unlocked and serves the request under
    // the server's lock.
    #[test]
    fn fallocate_mode_rewritten_from_a_zero_range_has_no_slow_work() {
        let (dir, mut dev) = fixture_with_access(true);
        fs::write(dir.join("f"), b"hello").unwrap();
        let node = lookup_node(&mut dev, FUSE_ROOT_ID, b"f");
        let fh = open_rw(&mut dev, node);
        let base = 0x4000_0000u64;
        let mem = GuestRam::from_ranges(&[(base, 0x4000)]);

        let zero = fallocate_request(node, fh, 8192, FALLOC_FL_ZERO_RANGE);
        let parsed = request_at(&mem, base, &zero);
        assert!(dev.has_slow_work(&parsed));
        mem.write(base + IN_HEADER_LEN as u64 + 24, &0u32.to_le_bytes())
            .unwrap();
        assert!(matches!(
            dev.serve(&mem, 0, 16, 0, parsed, true),
            Outcome::Reply(_)
        ));
        assert_eq!(reply_errno(&mem, base), 0);
        let content = fs::read(dir.join("f")).unwrap();
        assert_eq!(content.len(), 8192);
        assert_eq!(&content[..5], b"hello", "mode 0 zeroes nothing");
        let _ = fs::remove_dir_all(dir);
    }

    // A lock can be given up while the worker is between two steps of a slow
    // request, and nothing on the queues brings a vCPU in to retry.
    #[test]
    fn worker_retries_a_parked_lock_request_before_a_slow_step() {
        let (dir, mut dev) = fixture_with_access(true);
        fs::write(dir.join("f"), b"").unwrap();
        let node = lookup_node(&mut dev, FUSE_ROOT_ID, b"f");
        let holder = open_rw(&mut dev, node);
        let waiter = open_rw(&mut dev, node);
        let out = dev.handle_fuse(
            &request(SETLK, node, &whole_file_write_lock(holder, false)),
            4096,
        );
        assert_eq!(get_u32(&out, 4), Some(0));
        let (dev, mem, (desc, avail, used), _) = park_a_setlkw(dev, waiter, node, false);
        // The holder unlocks outside the queue, so nothing retries the waiter.
        let unlock = request(SETLK, node, &whole_file_lock(holder, LINUX_F_UNLCK, false));
        let out = dev.lock().handle_fuse(&unlock, 4096);
        assert_eq!(get_u32(&out, 4), Some(0));
        assert!(dev.lock().has_lock_waiters());

        let base = 0x4000_0000u64;
        let mut sync = fuse_in_header(56, FSYNC, 0x78, node);
        let mut payload = vec![0u8; 16];
        payload[0..8].copy_from_slice(&waiter.to_le_bytes());
        sync.extend_from_slice(&payload);
        queue_chain(&mem, desc, avail, 1, base + 0x2000, base + 0x9000, &sync);
        let (server, shared) = dev.serving_parts();
        let step = serve_next(&shared, &mut server.lock().unwrap(), &mem, 0, false);
        let Step::Slow(pending) = step else {
            panic!("the worker should get the sync's work back");
        };
        run_slow_request(&shared, &server, &mem, *pending);
        assert_eq!(mem.read_u16(used + 2).unwrap(), 2);
        assert_eq!(mem.read_u16(used + 4).unwrap(), 0, "the waiter is first");
        assert!(!dev.lock().has_lock_waiters());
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

    // The vCPU that serves a guest holder's unlock answers the parked request
    // itself, whatever the worker is in.
    #[test]
    fn vcpu_answers_a_parked_lock_request_after_the_unlock_it_serves() {
        let (dir, mut dev) = fixture_with_access(true);
        fs::write(dir.join("f"), b"").unwrap();
        let node = lookup_node(&mut dev, FUSE_ROOT_ID, b"f");
        let holder = open_rw(&mut dev, node);
        let waiter = open_rw(&mut dev, node);
        let out = dev.handle_fuse(
            &request(SETLK, node, &whole_file_write_lock(holder, false)),
            4096,
        );
        assert_eq!(get_u32(&out, 4), Some(0));
        let (mut dev, mem, (desc, avail, used), _) = park_a_setlkw(dev, waiter, node, false);

        let base = 0x4000_0000u64;
        let mut unlock = fuse_in_header(88, SETLK, 0x78, node);
        unlock.extend_from_slice(&whole_file_lock(holder, LINUX_F_UNLCK, false));
        queue_chain(&mem, desc, avail, 1, base + 0x2000, base + 0x9000, &unlock);
        dev.notify(&mem, REQ_QUEUE);
        assert_eq!(
            mem.read_u16(used + 2).unwrap(),
            2,
            "the unlock and the waiter it freed"
        );
        assert!(!dev.lock().has_lock_waiters());
        let _ = fs::remove_dir_all(dir);
    }

    // A copy keeps its two files open by itself once it has begun.
    #[test]
    fn copy_outlives_a_release_of_its_handles() {
        let (dir, mut dev) = fixture_with_access(true);
        fs::write(dir.join("source"), vec![7u8; 4096]).unwrap();
        fs::write(dir.join("target"), b"").unwrap();
        let source_node = lookup_node(&mut dev, FUSE_ROOT_ID, b"source");
        let target_node = lookup_node(&mut dev, FUSE_ROOT_ID, b"target");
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
        release_handle(&mut dev, source_node, source_fh);
        release_handle(&mut dev, target_node, target_fh);
        finish(&mut dev, &mem, slow);
        assert_eq!(reply_errno(&mem, base), 0);
        assert_eq!(fs::metadata(dir.join("target")).unwrap().len(), 4096);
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

    // The guest waits for the reply and sends no second notification, so the
    // vCPU must wake the worker for a request it leaves. The requests behind
    // that one are not held up by it.
    #[test]
    fn vcpu_leaves_a_slow_request_to_the_worker_and_serves_the_next() {
        let (dir, mut dev, mem, used, replies) = device_with_a_sync_queued();

        dev.notify(&mem, REQ_QUEUE);
        assert_eq!(
            mem.read_u16(used + 2).unwrap(),
            1,
            "the vCPU serves the flush and not the sync"
        );
        assert_eq!(mem.read_u16(used + 4).unwrap(), 3, "the flush's chain");
        assert!(dev.take_wake(), "the vCPU left the sync and woke no worker");
        dev.drain_notified(&mem);
        assert_eq!(mem.read_u16(used + 2).unwrap(), 2);
        for reply in replies {
            let mut header = [0u8; OUT_HEADER_LEN];
            mem.read(reply, &mut header).unwrap();
            assert_eq!(get_u32(&header, 4), Some(0));
        }
        let _ = fs::remove_dir_all(dir);
    }

    // A reset waits for a slow request in flight, and the worker abandons the
    // request, so no reply reaches a ring that the driver lays out afterwards.
    #[test]
    fn reset_waits_for_a_slow_request_in_flight() {
        let (dir, mut dev, mem, used, _) = device_with_a_sync_queued();
        let (server, shared) = dev.serving_parts();
        let step = serve_next(&shared, &mut server.lock().unwrap(), &mem, 0, false);
        let Step::Slow(pending) = step else {
            panic!("the worker should get the sync's work back");
        };

        let reset = std::thread::spawn(move || {
            dev.reset();
            dev
        });
        std::thread::sleep(Duration::from_millis(50));
        assert!(!reset.is_finished(), "the reset overtook the sync");
        run_slow_request(&shared, &server, &mem, *pending);
        let dev = reset.join().unwrap();
        assert_eq!(mem.read_u16(used + 2).unwrap(), 0);
        drop(dev);
        let _ = fs::remove_dir_all(dir);
    }

    // A sync has no bound, and the VM's stop must not wait for one behind a
    // vCPU that is in a reset.
    #[test]
    fn vcpu_stop_frees_a_reset_that_waits_for_a_slow_request() {
        let (dir, mut dev, mem, used, _) = device_with_a_sync_queued();
        let (server, shared) = dev.serving_parts();
        let step = serve_next(&shared, &mut server.lock().unwrap(), &mem, 0, false);
        let Step::Slow(pending) = step else {
            panic!("the worker should get the sync's work back");
        };

        let reset = std::thread::spawn(move || {
            dev.reset();
            dev
        });
        std::thread::sleep(Duration::from_millis(50));
        shared.stop();
        let dev = reset.join().unwrap();
        run_slow_request(&shared, &server, &mem, *pending);
        assert_eq!(mem.read_u16(used + 2).unwrap(), 0);
        drop(dev);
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
}
