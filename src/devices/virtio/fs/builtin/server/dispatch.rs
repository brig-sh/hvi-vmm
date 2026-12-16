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

//! The path of a request through the FUSE server, from its descriptor chain to
//! its reply.

use vm_memory::VolatileSlice;

use super::fuse::*;
use super::wire::{error_response, get_u32, get_u64, put_u16, put_u32, success_response};
use super::{file, lock, slow, Server, MAX_WRITE};
use crate::config::CachePolicy;
use crate::devices::virtio::DescriptorChain;
use crate::memory::{GuestRam, IOV_MAX};

const MAX_REQUEST: usize = 2 << 20;

/// A request as its chain lays it out in guest RAM.
pub(in super::super) struct Request {
    /// The address and length of each buffer the device reads, in order.
    pub(super) input: Vec<(u64, u32)>,
    /// The address and length of each buffer the device writes, in order.
    pub(super) output: Vec<(u64, u32)>,
    /// The request's FUSE opcode.
    pub(super) opcode: u32,
    /// The request's `unique`, which its reply carries.
    pub(super) unique: u64,
    /// The node the request names.
    pub(super) nodeid: u64,
    /// The handle and the offset of a READDIRPLUS.
    pub(super) listing: Option<(u64, u64)>,
    /// The kind of slow host work the request has, if any.
    pub(super) slow: Option<slow::Kind>,
}

/// A request taken off its queue and deferred to the worker.
pub(in super::super) struct Deferred {
    pub(in super::super) request: Request,
    /// The index of the request's queue.
    pub(in super::super) queue_idx: usize,
    /// The number of entries of the queue.
    pub(in super::super) queue_size: u16,
    /// The head of the request's chain.
    pub(in super::super) head: u16,
}

impl Request {
    /// Returns the request `chain` holds, or `None` for a chain that is
    /// incomplete, longer than the largest request or shorter than a FUSE
    /// header, or that has no writable buffer for a request with a reply.
    pub(in super::super) fn parse(mem: &GuestRam, mut chain: DescriptorChain<'_>) -> Option<Self> {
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
        let slow = slow::Kind::of(opcode, fallocate_mode);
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
pub(in super::super) enum Outcome {
    /// A written reply of this length.
    Reply(u32),
    /// A SETLKW that waits for its lock, completed later.
    Parked,
    /// Slow host work; see [`slow::Request`].
    Slow(slow::Request),
    /// A request deferred to the worker, with nothing of it served.
    Deferred(Request),
}

/// What a handler produced. `Direct` means the handler already placed its
/// payload in the guest's output descriptors, past the reply header, and
/// `serve_ready` has nothing left to copy.
pub(super) enum Reply {
    Buffered(Vec<u8>),
    Direct(usize),
    /// Slow host work of a prepared request, which runs with the server
    /// unlocked. `started` is when the request began.
    Slow {
        unique: u64,
        started: std::time::Instant,
        work: slow::Work,
    },
    /// No reply, because the handler left the request to the worker.
    Deferred,
}

#[derive(Clone, Copy)]
pub(super) struct RequestContext {
    pub(super) uid: u32,
    pub(super) gid: u32,
}

impl Server {
    /// Returns whether the server can keep one more request for the worker,
    /// from a queue with `queue_size` entries.
    ///
    /// A driver has at most a queue's worth of requests in flight. Without the
    /// bound, a driver that makes the same chain available again and again
    /// would get a request kept for each time.
    pub(in super::super) fn can_defer(&self, queue_size: u16) -> bool {
        self.deferred.len() < usize::from(queue_size)
    }

    /// Defers the request being served to the worker.
    ///
    /// Returns the errno for the handler to return, which no reply carries. The
    /// handler must not have changed the file or its name.
    pub(super) fn defer_current(&mut self) -> i32 {
        self.deferring = true;
        EAGAIN
    }

    /// Keeps `request` for the worker.
    pub(in super::super) fn defer(&mut self, request: Deferred) {
        self.deferred.push_back(request);
    }

    /// Returns whether a request is deferred to the worker.
    pub(in super::super) fn has_deferred(&self) -> bool {
        !self.deferred.is_empty()
    }

    /// Removes and returns the oldest request deferred to the worker, or `None`
    /// when there is none.
    pub(in super::super) fn take_deferred(&mut self) -> Option<Deferred> {
        self.deferred.pop_front()
    }

    /// Serves `request`, which came in the chain `head` of queue `queue_idx`.
    ///
    /// The queue has `queue_size` entries. A request with slow host work
    /// returns as [`Outcome::Slow`] once the work is prepared; see
    /// [`slow::Request`]. With `wait_for_listing`, the wait for a listing that
    /// a readahead worker is preparing is slow work too. Without it, the
    /// handler reads the directory itself when its listing is not ready.
    pub(in super::super) fn serve(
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
            return Outcome::Slow(slow::Request {
                unique: request.unique,
                opcode: request.opcode,
                started: std::time::Instant::now(),
                output: Vec::new(),
                work: slow::Work::Listing {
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
    pub(super) fn serve_ready(
        &mut self,
        mem: &GuestRam,
        queue_idx: usize,
        queue_size: u16,
        head: u16,
        request: Request,
    ) -> Outcome {
        let max_out: usize = request.output.iter().map(|(_, len)| *len as usize).sum();
        let reply = self.dispatch(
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
                return Outcome::Slow(slow::Request {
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
            let cap = lock::Waiter::cap(queue_size);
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
            self.lock_waiters.push(lock::Waiter {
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

    /// Copies a reply into a chain's device-writable descriptors and returns
    /// how much of it landed, which is the chain's used length. A reply the
    /// descriptors cannot hold is not written at all.
    pub(super) fn write_reply(mem: &GuestRam, output: &[(u64, u32)], response: &[u8]) -> u32 {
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
    /// `dispatch_buffered`. `opcode` is the one [`Request::parse`] read. The
    /// header is read from guest RAM again here, and the guest may have changed
    /// it since.
    ///
    /// Only READ and WRITE ever take the direct path below, and only when
    /// the shape is exactly what they need (a real file handle, descriptor
    /// counts under `IOV_MAX`, the declared size matching what the
    /// descriptors actually carry).
    pub(super) fn dispatch(
        &mut self,
        mem: &GuestRam,
        input: &[(u64, u32)],
        output: &[(u64, u32)],
        max_out: usize,
        opcode: u32,
        slow: Option<slow::Kind>,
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
            // returns before `dispatch_buffered`, so they are recorded here.
            // They are the two opcodes a data workload is mostly made of.
            self.count_op(opcode);
            self.record_op_time(opcode, direct_start);
            return reply;
        }

        let total: usize = input.iter().map(|(_, len)| *len as usize).sum();
        let mut request = vec![0u8; total];
        if gather(mem, input, 0, &mut request).is_err() {
            // The opcode is known by now, so the failure is attributable and
            // the report accounts for the request. A header that could not be
            // gathered at all, above, has no opcode to attribute it to.
            self.count_op(opcode);
            self.record_op_time(opcode, direct_start);
            return Reply::Buffered(error_response(unique, EIO));
        }
        self.dispatch_buffered(&request, max_out, opcode, slow)
    }

    /// Returns the reply to the request `raw`, served to its end.
    ///
    /// It waits for a listing that a readahead worker is preparing, and runs
    /// slow work to its end with the server held.
    #[cfg(test)]
    pub(super) fn handle_fuse(&mut self, raw: &[u8], max_out: usize) -> Vec<u8> {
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
        let slow = slow::Kind::of(opcode, get_u32(raw, IN_HEADER_LEN + 24));
        match self.dispatch_buffered(raw, max_out, opcode, slow) {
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
                    let slow = slow::Request {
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
    fn dispatch_buffered(
        &mut self,
        raw: &[u8],
        max_out: usize,
        opcode: u32,
        kind: Option<slow::Kind>,
    ) -> Reply {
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
            self.record_op_time(opcode, op_start);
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
            self.record_op_time(opcode, op_start);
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
            None => self.call_handler(opcode, nodeid, payload, max_out, unique, request_context),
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
        self.record_op_time(opcode, op_start);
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
    fn call_handler(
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
                .saturating_sub(lock::Waiter::cap(ring) as u32)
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

    /// Admits a mutation, and records that SYNCFS now has something to
    /// flush. Every operation that changes the host filesystem passes
    /// through here, so this is the one place the dirty bit has to be set.
    pub(super) fn require_writable(&mut self) -> Result<(), i32> {
        if self.writable {
            self.dirty = true;
            Ok(())
        } else {
            Err(EROFS)
        }
    }
}

/// Returns whether a request of `opcode` with `payload` leaves the share
/// unchanged, so a prepared listing stays valid across it.
///
/// An OPEN is read-only when it asks for no write. A payload too short to
/// say is taken as a write.
pub(super) fn request_is_read_only(opcode: u32, payload: &[u8]) -> bool {
    if opcode == OPEN {
        return match (get_u32(payload, 0), get_u32(payload, 4)) {
            (Some(flags), Some(open_flags)) => !file::open_wants_write(flags, open_flags),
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

pub(super) fn nul_name(input: &[u8], offset: usize) -> Result<&[u8], i32> {
    nul_name_with_end(input, offset).map(|(name, _)| name)
}

pub(super) fn nul_name_with_end(input: &[u8], offset: usize) -> Result<(&[u8], usize), i32> {
    let rest = input.get(offset..).ok_or(EINVAL)?;
    let len = rest.iter().position(|byte| *byte == 0).ok_or(EINVAL)?;
    let name = &rest[..len];
    if name.is_empty() {
        return Err(EINVAL);
    }
    Ok((name, offset + len + 1))
}

pub(super) fn validate_mutation_name(name: &[u8]) -> Result<(), i32> {
    if name.is_empty() || name == b"." || name == b".." || name.contains(&b'/') {
        Err(EINVAL)
    } else {
        Ok(())
    }
}

/// Reads `out.len()` bytes from the logical concatenation of `descs`,
/// starting `skip` bytes in. Errors if the descriptors do not carry that
/// many bytes past the skip -- the same "descriptors do not actually carry
/// what they claim" case a full reconstruction would also reject.
pub(super) fn gather(
    mem: &GuestRam,
    descs: &[(u64, u32)],
    skip: usize,
    out: &mut [u8],
) -> Result<(), ()> {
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
pub(super) fn direct_buffers<'a>(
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

#[cfg(test)]
#[allow(clippy::disallowed_methods)]
mod tests {
    use std::fs;

    use super::super::fuse::opcode_name;
    use super::super::testing::*;
    use super::super::wire::put_u64;
    use super::*;
    use crate::devices::virtio::fs::builtin::device::VirtioFs;
    use crate::devices::virtio::{VIRTQ_DESC_F_NEXT, VIRTQ_DESC_F_WRITE};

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
}
