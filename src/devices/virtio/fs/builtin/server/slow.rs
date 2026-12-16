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

//! The requests of the FUSE server with slow host work, which its worker runs
//! in steps.

use std::fs::File;
use std::os::unix::io::{AsFd, OwnedFd};
use std::sync::atomic::Ordering;
use std::sync::Arc;

use super::dispatch::{self, Outcome};
use super::fuse::*;
use super::host::{self, sync_volume, Stat};
use super::readahead::ListingWait;
use super::wire::{error_response, get_u32, get_u64, put_u32, success_response};
use super::Server;
use crate::memory::GuestRam;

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

/// A request with slow host work left, which runs with the server unlocked.
///
/// [`Server::serve`] prepares the work under the server's lock and returns it
/// as [`Outcome::Slow`]. [`run`](Self::run) makes the host calls with the
/// server unlocked, on files the work holds itself. [`Server::resume`] takes
/// the result under the lock again and returns the reply or the next step. A
/// request whose activation ended is abandoned between two steps, with
/// [`Server::abandon`] or [`Server::abandon_output`].
pub(in super::super) struct Request {
    /// The request's `unique`, for its reply.
    pub(super) unique: u64,
    /// The request's opcode, for the statistics.
    pub(super) opcode: u32,
    /// When the request began, for the statistics.
    pub(super) started: std::time::Instant,
    /// The buffers the reply goes to.
    pub(super) output: Vec<(u64, u32)>,
    /// What is left to do.
    pub(super) work: Work,
}

/// The host work of a [`Request`].
pub(super) enum Work {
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
        request: dispatch::Request,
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
pub(super) enum Truncation {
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
    pub(super) fn host_flags(self, flags: u32) -> u32 {
        match self {
            Self::ByDescriptor => flags & !LINUX_O_TRUNC,
            Self::ByHost | Self::Deferred => flags,
        }
    }
}

/// The progress of a SYNCFS.
pub(super) struct Syncfs {
    /// The handles still to sync, as `(is_dir, fh)` pairs.
    rest: Vec<(bool, u64)>,
    /// The first failure. The reply reports it only after every handle and the
    /// volume are synced, since stopping at it would skip the volume's sync
    /// when a write already failed to reach the disk.
    failed: Option<i32>,
    /// Whether the volume is synced after the handles.
    volume: bool,
}

/// The result of a [`Request`]'s host work, with what its reply needs.
pub(in super::super) struct Output {
    /// The request's `unique`.
    unique: u64,
    /// The request's opcode.
    opcode: u32,
    /// When the request began.
    started: std::time::Instant,
    /// The buffers the reply goes to.
    output: Vec<(u64, u32)>,
    /// What the step produced.
    pub(super) step: StepOutput,
}

/// What a step of a [`Request`]'s host work produced.
pub(super) enum StepOutput {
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
        request: dispatch::Request,
        queue_idx: usize,
        queue_size: u16,
        head: u16,
    },
}

impl Request {
    /// Makes the host calls of the next step of the request.
    pub(in super::super) fn run(self) -> Output {
        let Request {
            unique,
            opcode,
            started,
            output,
            work,
        } = self;
        let step = match work {
            Work::Sync { file, flags } => {
                StepOutput::Finished(host::sync_file(&file, flags).map(|()| Vec::new()))
            }
            Work::SyncHandle { file, mut syncfs } => {
                if let Err(err) = file.sync_all() {
                    syncfs.failed.get_or_insert(host::guest_errno(err));
                }
                StepOutput::HandleSynced(syncfs)
            }
            Work::SyncVolume { root, mut syncfs } => {
                let synced = match sync_volume(root.as_fd()) {
                    Ok(()) => true,
                    Err(err) => {
                        syncfs.failed.get_or_insert(host::guest_errno(err));
                        false
                    }
                };
                StepOutput::VolumeSynced { synced, syncfs }
            }
            Work::Copy {
                source,
                target,
                source_offset,
                target_offset,
                len,
            } => {
                let copied = host::copy_range(&source, &target, source_offset, target_offset, len);
                StepOutput::Finished(copied.map(copy_out))
            }
            Work::Zero { file, start, end } => {
                let step_end = end.min(start.saturating_add(ZERO_STEP_LEN));
                match host::zero_range(&file, start, step_end) {
                    Ok(()) if step_end < end => StepOutput::Zeroed {
                        file,
                        start: step_end,
                        end,
                    },
                    result => StepOutput::Finished(result.map(|()| Vec::new())),
                }
            }
            Work::Listing {
                wait,
                request,
                queue_idx,
                queue_size,
                head,
            } => {
                wait.wait();
                StepOutput::Listed {
                    request,
                    queue_idx,
                    queue_size,
                    head,
                }
            }
        };
        Output {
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
pub(super) enum Kind {
    Fsync,
    FsyncDir,
    Syncfs,
    ZeroRange,
    Copy,
}

impl Kind {
    /// Returns the kind of a request with `opcode`, or `None` for a request
    /// that is served whole under the server's lock.
    ///
    /// `fallocate_mode` is the mode of a FALLOCATE. Only one that zeroes a
    /// range writes for long; the other modes are quick.
    pub(super) fn of(opcode: u32, fallocate_mode: Option<u32>) -> Option<Self> {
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

impl Server {
    /// Returns whether `request` has host work that can take long.
    ///
    /// That is a sync, a copy, the zeroing of a range, or a READDIRPLUS of a
    /// directory whose listing a readahead worker is still preparing.
    pub(in super::super) fn has_slow_work(&self, request: &dispatch::Request) -> bool {
        request.slow.is_some()
            || self
                .listing_in_flight(request.nodeid, request.listing)
                .is_some()
    }

    /// Returns how an open with `flags` truncates its file.
    ///
    /// See "Truncation during slow work" in the docs of [`Server`].
    pub(super) fn truncation(&self, flags: u32) -> Truncation {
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
    pub(super) fn try_truncate(&self, file: &File) -> Result<bool, i32> {
        let meta = Stat::of_file(file)?;
        if self.slow_target == Some((meta.dev(), meta.ino())) {
            return Ok(false);
        }
        if meta.is_file() {
            file.set_len(0).map_err(host::guest_errno)?;
        }
        Ok(true)
    }

    /// Continues a slow request after a step of its host work.
    ///
    /// Returns the request answered, or with its next step of work.
    pub(in super::super) fn resume(&mut self, mem: &GuestRam, slow: Output) -> Outcome {
        let Output {
            unique,
            opcode,
            started,
            output,
            step,
        } = slow;
        let next = match step {
            StepOutput::Listed {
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
                return Outcome::Slow(Request {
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
    pub(in super::super) fn abandon(&mut self, slow: Request) {
        let unsynced = match &slow.work {
            Work::SyncHandle { syncfs, .. } => syncfs.volume,
            Work::SyncVolume { .. } => true,
            _ => false,
        };
        let listing = matches!(slow.work, Work::Listing { .. });
        self.abandon_slow_work(slow.opcode, slow.started, unsynced, listing);
    }

    /// Ends a slow request after a step of its host work, with no reply.
    pub(in super::super) fn abandon_output(&mut self, slow: Output) {
        let unsynced = match &slow.step {
            StepOutput::HandleSynced(syncfs) => syncfs.volume,
            StepOutput::VolumeSynced { synced, .. } => {
                self.host_syncs.fetch_add(1, Ordering::Relaxed);
                !synced
            }
            _ => false,
        };
        let listing = matches!(slow.step, StepOutput::Listed { .. });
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
    pub(super) fn finish_slow_work(&mut self, opcode: u32, started: std::time::Instant) {
        // The readahead workers could stat the file while the work changed it.
        if !dispatch::request_is_read_only(opcode, &[]) {
            self.drop_prepared();
        }
        self.slow_target = None;
        self.record_op_time(opcode, started);
    }

    /// Returns the step of slow work after `step`, the request's reply payload
    /// as the inner error when none is left, or the request's errno.
    pub(super) fn next_step(&mut self, step: StepOutput) -> Result<Result<Work, Vec<u8>>, i32> {
        match step {
            // `resume` serves the request that waited for a listing.
            StepOutput::Listed { .. } => unreachable!("a listing wait has no next step"),
            StepOutput::Finished(result) => result.map(Err),
            StepOutput::HandleSynced(syncfs) => self.next_syncfs_step(syncfs),
            StepOutput::Zeroed { file, start, end } => Ok(Ok(Work::Zero { file, start, end })),
            StepOutput::VolumeSynced { synced, syncfs } => {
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
    pub(super) fn prepare_slow_work(
        &mut self,
        kind: Kind,
        node: u64,
        input: &[u8],
    ) -> Result<Result<Work, Vec<u8>>, i32> {
        match kind {
            Kind::Fsync => self.begin_fsync(input).map(Ok),
            Kind::FsyncDir => self.begin_fsync_dir(node, input).map(Ok),
            Kind::ZeroRange => self.begin_fallocate(input),
            Kind::Copy => self.begin_copy_file_range(input).map(Ok),
            Kind::Syncfs => self.begin_syncfs(),
        }
    }

    /// Returns the sync of the file an FSYNC names.
    fn begin_fsync(&self, input: &[u8]) -> Result<Work, i32> {
        let fh = get_u64(input, 0).ok_or(EINVAL)?;
        let flags = get_u32(input, 8).ok_or(EINVAL)?;
        let handle = self.handles.get(&fh).ok_or(EBADF)?;
        Ok(Work::Sync {
            file: Arc::clone(&handle.file),
            flags,
        })
    }

    /// Returns the sync of the directory `node` that an FSYNCDIR asks for.
    ///
    /// The directory is synced through its handle, or through a descriptor of
    /// its own when the request has none.
    fn begin_fsync_dir(&mut self, node: u64, input: &[u8]) -> Result<Work, i32> {
        let fh = get_u64(input, 0).ok_or(EINVAL)?;
        let flags = get_u32(input, 8).ok_or(EINVAL)?;
        if fh != 0 {
            let handle = self.dir_handles.get(&fh).ok_or(EBADF)?;
            return Ok(Work::Sync {
                file: Arc::clone(&handle.file),
                flags,
            });
        }
        // A guest that stopped sending OPENDIR holds no handle, so a duplicate
        // of the directory's cached descriptor is what gets synced.
        let dir = self.node_path(node)?.to_owned();
        let relative = self.relative_path(&dir)?;
        let file = Arc::new(File::from(self.dir_fd_owned(&relative)?));
        Ok(Work::Sync { file, flags })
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
    /// `input` is read from guest RAM again for this handler. A mode that
    /// zeroes a range means the guest rewrote the request after
    /// [`dispatch::Request::parse`] read it, and such a request is refused,
    /// since only slow work zeroes a range.
    pub(super) fn fallocate(&mut self, input: &[u8]) -> Result<Vec<u8>, i32> {
        let request = self.parse_fallocate(input)?;
        if request.mode & FALLOC_FL_ZERO_RANGE != 0 {
            return Err(EINVAL);
        }
        host::fallocate(&request.file, request.offset, request.length, request.mode)?;
        Ok(Vec::new())
    }

    /// Returns the zeroing that a FALLOCATE asks for, with the file grown for
    /// it.
    ///
    /// The inner error is the reply of a request that zeroes no range at this
    /// read.
    fn begin_fallocate(&mut self, input: &[u8]) -> Result<Result<Work, Vec<u8>>, i32> {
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
            return host::fallocate(&file, offset, length, mode).map(|()| Err(Vec::new()));
        }
        // The file is grown here, with the server locked, so no write that a
        // vCPU serves comes between the read of its size and its growth. Only
        // the zeroing runs unlocked.
        let (_, _, end) = host::fallocate_range(offset, length, mode)?;
        let (end, key) = host::prepare_zero_range(&file, end, mode)?;
        self.slow_target = Some(key);
        Ok(Ok(Work::Zero {
            file,
            start: offset,
            end,
        }))
    }

    /// Returns the copy that a COPY_FILE_RANGE asks for, of at most
    /// [`MAX_COPY_LEN`] bytes.
    fn begin_copy_file_range(&mut self, input: &[u8]) -> Result<Work, i32> {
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
        let work = Work::Copy {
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
    fn begin_syncfs(&mut self) -> Result<Result<Work, Vec<u8>>, i32> {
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
        // can write through one. The guest waits for this reply, and one
        // shutting down cannot power off until it has it, so the sync covers
        // one volume and not every mount the host has.
        //
        // XNU drops the writeback's own errors. A failure here comes from the
        // sandbox check (`EPERM`), from a descriptor that is not a vnode
        // (`EINVAL`), from the volume's mount being gone (an ejected volume),
        // or from the cache flush.
        //
        // The cost is still the volume's, so it is only spent for a guest that
        // can write, and only once per batch of writes. A sync that fails
        // leaves the batch pending, so the next SYNCFS tries again, and one
        // that keeps failing is attempted on every SYNCFS. A guest that writes
        // one byte between syncs gets a volume sync per SYNCFS in any case. The
        // dirty bit only saves the sync for a guest that has written nothing.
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
    fn next_syncfs_step(&mut self, mut syncfs: Syncfs) -> Result<Result<Work, Vec<u8>>, i32> {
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
                return Ok(Ok(Work::SyncHandle { file, syncfs }));
            }
        }
        if syncfs.volume {
            syncfs.volume = false;
            match self.dirs.root_fd().try_clone_to_owned() {
                Ok(root) => return Ok(Ok(Work::SyncVolume { root, syncfs })),
                // With no descriptor left for the duplicate, the volume is
                // synced here, with the server locked.
                Err(_) => {
                    self.host_syncs.fetch_add(1, Ordering::Relaxed);
                    if let Err(err) = sync_volume(self.dirs.root_fd()) {
                        self.dirty = true;
                        syncfs.failed.get_or_insert(host::guest_errno(err));
                    }
                }
            }
        }
        syncfs.failed.map_or(Ok(Err(Vec::new())), Err)
    }
}

/// Returns the reply of a COPY_FILE_RANGE that copied `copied` bytes.
fn copy_out(copied: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(8);
    put_u32(&mut out, copied as u32);
    put_u32(&mut out, 0);
    out
}

/// Returns whether the ranges of `length` bytes at `left` and at `right`
/// overlap.
fn ranges_overlap(left: u64, right: u64, length: u64) -> bool {
    if length == 0 {
        return false;
    }
    left < right.saturating_add(length) && right < left.saturating_add(length)
}

#[cfg(test)]
#[allow(clippy::disallowed_methods)]
mod tests {
    use std::fs;
    use std::os::unix::fs::FileExt;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::Ordering;
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use super::super::file;
    use super::super::testing::*;
    use super::*;
    use crate::devices::virtio::fs::builtin::device::VirtioFs;
    use crate::devices::virtio::fs::builtin::queues::{ChainOutcome, ServeContext};
    use crate::devices::virtio::Device as _;

    /// Creates `name` under the root and writes `bytes` into it, leaving the
    /// handle closed, which is the case SYNCFS exists to cover.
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

    // SYNCFS on a writable export ends in a full sync of the export's volume,
    // drive cache included, whose cost lands on everything else on that volume.
    // A guest holding only read-only exports has written nothing to flush, and
    // it sends SYNCFS on every `sync` it runs and once more when it powers off.
    // It must not be able to spend the host's disk that way.
    #[test]
    fn read_only_export_does_not_sync_the_host() {
        let (_dir, mut dev) = fixture_with_access(false);
        let out = dev.handle_fuse(&request(SYNCFS, FUSE_ROOT_ID, &[0u8; 8]), 4096);
        assert_eq!(get_u32(&out, 4), Some(0));
        assert_eq!(dev.host_sync_count(), 0);
    }

    #[test]
    fn writable_export_with_no_writes_does_not_sync_the_host() {
        let (_dir, mut dev) = fixture_with_access(true);
        let out = dev.handle_fuse(&request(SYNCFS, FUSE_ROOT_ID, &[0u8; 8]), 4096);
        assert_eq!(get_u32(&out, 4), Some(0));
        assert_eq!(dev.host_sync_count(), 0);
    }

    // A guest running `sync` in a loop pays for the first volume sync and for
    // nothing after it, until it writes again.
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

    // The writes a failed sync was for stay pending, so the next SYNCFS syncs
    // again rather than treating the batch as done.
    #[test]
    fn failed_volume_sync_is_reported_and_retried() {
        let (_dir, mut dev) = fixture_with_access(true);
        write_and_close(&mut dev, "file", b"hello");

        // The root descriptor stays on the export's volume whatever happens to
        // the root's path, so a pipe takes its place to make the sync fail. The
        // EINVAL comes from XNU's handling of the injected pipe, which the
        // device cannot meet; the test is about the retry and the dirty bit.
        let (reader, _writer) = std::io::pipe().unwrap();
        let root = std::mem::replace(&mut dev.dirs.root, reader.into());
        // A stale ENOSYS passed through would turn SYNCFS off in the guest for
        // the rest of the mount.
        //
        // SAFETY: `__error` returns this thread's errno slot.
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

    // A reset drops every handle without flushing it, so writes made before it
    // are still only in the host's page cache. The bit that says so has to
    // outlive the reset, or the SYNCFS that follows the driver rebinding skips
    // them.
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

    // A vCPU that finds the server locked leaves its chain on the queue and
    // only wakes the worker, so no vCPU serves that chain while the sync runs.
    #[test]
    fn worker_serves_a_waiting_quick_request_before_a_slow_step() {
        let (dir, dev, mem, used, _) = device_with_a_sync_queued();
        let (server, shared) = dev.serving_parts();
        let outcome = ServeContext::new(&server, &shared, &mem)
            .lock_server()
            .serve_next(0);
        let ChainOutcome::Slow(chain) = outcome else {
            panic!("the worker should get the sync's work back");
        };
        ServeContext::new(&server, &shared, &mem).run_slow_request(*chain);
        assert_eq!(mem.read_u16(used + 2).unwrap(), 2);
        assert_eq!(mem.read_u16(used + 4).unwrap(), 3, "the flush is first");
        assert_eq!(mem.read_u16(used + 12).unwrap(), 0, "the sync follows");
        drop(dev);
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
        let outcome = ServeContext::new(&server, &shared, &mem)
            .lock_server()
            .serve_next(0);
        let ChainOutcome::Slow(chain) = outcome else {
            panic!("the worker should get the sync's work back");
        };

        ServeContext::new(&server, &shared, &mem).run_slow_request(*chain);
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
        let outcome = ServeContext::new(&server, &shared, &mem)
            .lock_server()
            .serve_next(0);
        let ChainOutcome::Slow(chain) = outcome else {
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

        ServeContext::new(&server, &shared, &mem).run_slow_request(*chain);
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
        let mut payload = vec![0u8; file::CREATE_NAME_OFFSET];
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
        let outcome = ServeContext::new(&server, &shared, &mem)
            .lock_server()
            .serve_next(0);
        let ChainOutcome::Slow(chain) = outcome else {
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

        ServeContext::new(&server, &shared, &mem).run_slow_request(*chain);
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
    fn begin_zeroing(dev: &mut Server, mem: &GuestRam, at: u64, node: u64, fh: u64) -> Request {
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

        let mut payload = vec![0u8; file::CREATE_NAME_OFFSET];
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
        let outcome = ServeContext::new(&server, &shared, &mem)
            .lock_server()
            .serve_next(0);
        let ChainOutcome::Slow(chain) = outcome else {
            panic!("the worker should get the zeroing back");
        };

        // No vCPU notifies: the chain waits on the queue.
        let open = truncating_open(node);
        queue_chain(&mem, desc, avail, 1, base + 0x2000, base + 0x9000, &open);
        ServeContext::new(&server, &shared, &mem).run_slow_request(*chain);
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
            let outcome = ServeContext::new(&server, &shared, &mem)
                .lock_server()
                .serve_next(0);
            let ChainOutcome::Slow(chain) = outcome else {
                panic!("the worker should get the zeroing back");
            };

            let worker = std::thread::spawn({
                let shared = Arc::clone(&shared);
                let server = Arc::clone(&server);
                let mem = Arc::clone(&mem);
                move || ServeContext::new(&server, &shared, &mem).run_slow_request(*chain)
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
        let outcome = ServeContext::new(&server, &shared, &mem)
            .lock_server()
            .serve_next(0);
        let ChainOutcome::Slow(chain) = outcome else {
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
        ServeContext::new(&server, &shared, &mem).run_slow_request(*chain);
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
        let outcome = ServeContext::new(&server, &shared, &mem)
            .lock_server()
            .serve_next(0);
        let ChainOutcome::Slow(chain) = outcome else {
            panic!("the worker should get the sync's work back");
        };

        let reset = std::thread::spawn(move || {
            dev.reset();
            dev
        });
        std::thread::sleep(Duration::from_millis(50));
        assert!(!reset.is_finished(), "the reset overtook the sync");
        ServeContext::new(&server, &shared, &mem).run_slow_request(*chain);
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
        let outcome = ServeContext::new(&server, &shared, &mem)
            .lock_server()
            .serve_next(0);
        let ChainOutcome::Slow(chain) = outcome else {
            panic!("the worker should get the sync's work back");
        };

        let reset = std::thread::spawn(move || {
            dev.reset();
            dev
        });
        std::thread::sleep(Duration::from_millis(50));
        shared.stop();
        let dev = reset.join().unwrap();
        ServeContext::new(&server, &shared, &mem).run_slow_request(*chain);
        assert_eq!(mem.read_u16(used + 2).unwrap(), 0);
        drop(dev);
        let _ = fs::remove_dir_all(dir);
    }
}
