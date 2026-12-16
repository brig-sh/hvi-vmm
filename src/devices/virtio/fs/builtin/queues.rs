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

//! Serving the queues of a built-in virtio-fs device, for the vCPU that
//! notified one of them and for the device's worker.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError, TryLockError};

use super::device::NUM_QUEUES;
use super::server::{dispatch, lock, slow, Deferred, Outcome, Server};
use crate::devices::virtio::mmio::Interrupt;
use crate::devices::virtio::{worker, Queue, QUEUE_MAX_SIZE};
use crate::memory::GuestRam;

/// The state that a share's device, its worker and the vCPUs have in common.
pub(super) type Shared = worker::Shared<Active>;

/// The queues of an activated device, and the interrupt they raise.
pub(super) struct Active {
    /// The hiprio and request queues, in that order, each `None` when the
    /// driver did not make it ready.
    pub(super) queues: [Option<Queue>; NUM_QUEUES],
    /// The interrupt a completed request raises.
    pub(super) interrupt: Arc<Interrupt>,
    /// The number of the activation, which tells a session of the FUSE server
    /// from the one before it.
    pub(super) session: u64,
}

impl Active {
    /// Returns the size of the smaller ready queue, or 0 with none ready.
    pub(super) fn ring_size(&self) -> u16 {
        self.queues
            .iter()
            .flatten()
            .map(Queue::size)
            .min()
            .unwrap_or(0)
    }

    /// Returns which queues are ready.
    pub(super) fn ready_queues(&self) -> [bool; NUM_QUEUES] {
        [self.queues[0].is_some(), self.queues[1].is_some()]
    }
}

/// What became of the next chain of a queue.
pub(super) enum ChainOutcome {
    /// A chain served, which is on the used ring unless a reset took the queue.
    Served,
    /// A lock request that waits for its lock.
    Parked,
    /// A request deferred to the worker, which the server keeps for
    /// [`LockedContext::serve_deferred`].
    Deferred,
    /// A request with slow host work left, in flight until
    /// [`ServeContext::run_slow_request`] runs the work.
    Slow(Box<SlowChain>),
    /// A chain left on its queue for the worker, since the server keeps as many
    /// requests for the worker as it takes.
    Full,
    /// No chain to serve, or a queue outside the server's session.
    Idle,
}

/// A chain in flight whose request has slow host work left.
pub(super) struct SlowChain {
    /// The request.
    slow: slow::Request,
    /// The activation the chain came in.
    session: Option<u64>,
    /// The chain's queue.
    queue_idx: usize,
    /// The head of the chain.
    head: u16,
}

impl Shared {
    /// Waits up to [`worker::LAST_PASS_TIMEOUT`] for the worker to serve the
    /// chains on the queues and the requests deferred to it.
    pub(super) fn wait_for_last_requests(&self, server: &Mutex<Server>, ram: &GuestRam) {
        // A thread that holds the server can be serving a request.
        let deferred = server
            .try_lock()
            .map_or(true, |server| server.has_deferred());
        self.wait_for_last_pass(
            |active| {
                deferred
                    || active
                        .queues
                        .iter()
                        .flatten()
                        .any(|queue| !queue.is_empty(ram))
            },
            worker::LAST_PASS_TIMEOUT,
        );
    }

    /// Returns whether queue `queue_idx` of an active device has a chain.
    pub(super) fn has_chain(&self, ram: &GuestRam, queue_idx: usize) -> bool {
        let state = self.lock();
        state
            .active
            .as_ref()
            .and_then(|active| active.queues[queue_idx].as_ref())
            .is_some_and(|queue| !queue.is_empty(ram))
    }

    /// Takes a chain out of flight, after putting it on its used ring.
    ///
    /// The chain goes on the ring with a reply of `len` bytes when `len` is
    /// `Some` and the device is in the activation `session`. With `raise`, the
    /// interrupt is raised for it.
    fn complete_call(
        &self,
        ram: &GuestRam,
        session: Option<u64>,
        queue_idx: usize,
        head: u16,
        len: Option<u32>,
        raise: bool,
    ) {
        let mut state = self.lock();
        if let (Some(len), Some(active)) = (len, state.active_in(session)) {
            let added = active.queues[queue_idx]
                .as_mut()
                .is_some_and(|queue| queue.add_used(ram, head, len));
            if added && raise {
                active.interrupt.signal_used_buffer();
            }
        }
        self.end_call(&mut state);
    }

    /// Takes the call that answered the parked requests in `answers` out of
    /// flight, after putting them on their used rings.
    ///
    /// The requests go on their rings, and the interrupt is raised, while the
    /// device is in the activation `session`.
    fn complete_answers(&self, ram: &GuestRam, session: Option<u64>, answers: &[lock::Answer]) {
        let mut state = self.lock();
        if let Some(active) = state.active_in(session) {
            let mut added = false;
            for answer in answers {
                added |= active.queues[answer.queue_idx]
                    .as_mut()
                    .is_some_and(|queue| queue.add_used(ram, answer.head, answer.len));
            }
            if added {
                active.interrupt.signal_used_buffer();
            }
        }
        self.end_call(&mut state);
    }

    /// Raises the interrupt of activation `session`, while the device is in it.
    pub(super) fn raise_interrupt(&self, session: Option<u64>) {
        let mut state = self.lock();
        if let Some(active) = state.active_in(session) {
            active.interrupt.signal_used_buffer();
        }
    }
}

impl worker::State<Active> {
    /// Returns the activation the device is in, or `None` unless it is the one
    /// `session` belongs to.
    fn active_in(&mut self, session: Option<u64>) -> Option<&mut Active> {
        self.active
            .as_mut()
            .filter(|active| Some(active.session) == session)
    }
}

/// Returns the server behind `lock`, whether or not a panic poisoned the lock.
pub(super) fn lock_server(lock: &Mutex<Server>) -> MutexGuard<'_, Server> {
    lock.lock().unwrap_or_else(PoisonError::into_inner)
}

/// What the queues of a share are served with.
pub(super) struct ServeContext<'a> {
    /// The FUSE server.
    server: &'a Mutex<Server>,
    /// The state the device and its worker share.
    shared: &'a Shared,
    /// The guest RAM the queues and the requests are in.
    ram: &'a GuestRam,
}

impl<'a> ServeContext<'a> {
    /// Returns the context of the share that `server` and `shared` belong to.
    pub(super) fn new(server: &'a Mutex<Server>, shared: &'a Shared, ram: &'a GuestRam) -> Self {
        Self {
            server,
            shared,
            ram,
        }
    }

    /// Locks the server, whether or not a panic poisoned its lock.
    pub(super) fn lock_server(&self) -> LockedContext<'_> {
        LockedContext {
            server: lock_server(self.server),
            shared: self.shared,
            ram: self.ram,
        }
    }

    /// Locks the server, or returns `None` while another thread holds it.
    pub(super) fn try_lock_server(&self) -> Option<LockedContext<'_>> {
        let server = match self.server.try_lock() {
            Ok(server) => server,
            Err(TryLockError::Poisoned(poisoned)) => poisoned.into_inner(),
            Err(TryLockError::WouldBlock) => return None,
        };
        Some(LockedContext {
            server,
            shared: self.shared,
            ram: self.ram,
        })
    }

    /// Serves the queues a pass at a time until a pass finds no chain, and
    /// returns whether a SETLKW is left parked.
    ///
    /// A vCPU that leaves a chain during the last pass has signaled the wake,
    /// so the worker's next wait returns at once.
    pub(super) fn serve(&self) -> bool {
        loop {
            // A pass that begins here ends every wait for a last pass so far.
            let last_pass = self.shared.pending_last_pass();
            self.follow_activation();
            let mut served = false;
            // The requests deferred to the worker come first, since they are
            // older than the chains on the queues.
            for _ in 0..QUEUE_MAX_SIZE {
                let outcome = self.lock_server().serve_deferred();
                if !self.finish(outcome) {
                    break;
                }
                served = true;
            }
            for queue_idx in 0..NUM_QUEUES {
                // A pass takes at most a queue's worth of chains. The queue is
                // checked without the server's lock, so a vCPU that notifies
                // then finds the server free.
                for _ in 0..QUEUE_MAX_SIZE {
                    if !self.shared.has_chain(self.ram, queue_idx) {
                        break;
                    }
                    let outcome = self.lock_server().serve_next(queue_idx);
                    if !self.finish(outcome) {
                        break;
                    }
                    served = true;
                }
            }
            // The parked lock requests are retried after the chains, since a
            // guest holder's unlock or RELEASE can be among them.
            let (waiting, deferred) = {
                let mut locked = self.lock_server();
                let waiting = locked.retry_lock_waiters();
                (waiting, locked.server.has_deferred())
            };
            // A request deferred to the worker during this pass, from within a
            // slow request, is served by the next pass, which ends the wait.
            if let Some(pass) = last_pass.filter(|_| !deferred) {
                self.shared.end_last_pass(pass);
            }
            if !served {
                return waiting;
            }
        }
    }

    /// Returns whether `outcome` took a request, after running its slow work
    /// with the server unlocked.
    fn finish(&self, outcome: ChainOutcome) -> bool {
        match outcome {
            ChainOutcome::Served | ChainOutcome::Parked | ChainOutcome::Deferred => true,
            // Only a vCPU and the worker between two slow steps get this.
            ChainOutcome::Full => false,
            ChainOutcome::Slow(chain) => {
                self.run_slow_request(*chain);
                true
            }
            ChainOutcome::Idle => false,
        }
    }

    /// Matches the server's session to the activation the device is in.
    ///
    /// It ends a session whose activation the device left, and begins the
    /// session of the activation the device is in. Ending a session makes host
    /// calls, which run with the server locked and the shared state unlocked.
    /// After the vCPUs' stop, which also takes the queues back, a pass leaves
    /// the session as it is.
    fn follow_activation(&self) {
        let current = {
            let state = self.shared.lock();
            if state.is_stopped() {
                return;
            }
            state
                .active
                .as_ref()
                .map(|active| (active.session, active.ring_size()))
        };
        let mut server = lock_server(self.server);
        match current {
            Some((session, _)) if server.session() == Some(session) => {}
            Some((session, ring_size)) => server.begin_session(session, ring_size),
            None if server.session().is_some() => server.end_session(),
            None => {}
        }
    }

    /// Ends the server's session, unless it has none or it is `current`.
    pub(super) fn end_stale_session(&self, current: Option<u64>) {
        let mut server = lock_server(self.server);
        if server.session().is_some() && server.session() != current {
            server.end_session();
        }
    }

    /// Completes `chain` after running its slow host work with the server
    /// unlocked.
    ///
    /// The server is locked between two steps of the work, and for the reply.
    /// Before each step the worker serves the chains waiting on the queues; see
    /// [`serve_quick`](Self::serve_quick). A request whose activation ended is
    /// abandoned with no reply; see [`Server::abandon`].
    pub(super) fn run_slow_request(&self, chain: SlowChain) {
        let SlowChain {
            mut slow,
            session,
            queue_idx,
            head,
        } = chain;
        loop {
            // A vCPU that finds the server locked leaves its chain on the queue
            // and signals the wake, which the worker does not wait on until the
            // slow request ends.
            self.serve_quick();
            // A reset or the vCPUs' stop ended the activation. The look before
            // the step skips the step, and the look after it sees an end that
            // came during the step.
            if self.shared.lock().active_in(session).is_none() {
                lock_server(self.server).abandon(slow);
                self.shared
                    .complete_call(self.ram, session, queue_idx, head, None, false);
                return;
            }
            let output = slow.run();
            let mut server = lock_server(self.server);
            if self.shared.lock().active_in(session).is_none() {
                server.abandon_output(output);
                drop(server);
                self.shared
                    .complete_call(self.ram, session, queue_idx, head, None, false);
                return;
            }
            let outcome = server.resume(self.ram, output);
            drop(server);
            match outcome {
                Outcome::Slow(next) => slow = next,
                Outcome::Reply(len) => {
                    self.shared
                        .complete_call(self.ram, session, queue_idx, head, Some(len), true);
                    return;
                }
                Outcome::Parked => {
                    self.shared
                        .complete_call(self.ram, session, queue_idx, head, None, false);
                    return;
                }
                // Only an OPEN or a CREATE is deferred by its handler, and a
                // slow request is neither.
                Outcome::Deferred(_) => {
                    unreachable!("a request with slow work was deferred to the worker")
                }
            }
        }
    }

    /// Serves the chains waiting on the queues as a vCPU does.
    ///
    /// A slow request is deferred to the worker's next pass. The parked lock
    /// requests are retried too. The serving ends when a look at the queues
    /// without the server's lock finds no chain, so a vCPU that notifies after
    /// that look finds the server free. It ends with chains left when a guest
    /// keeps the queues full past the budget, or when the server keeps as many
    /// requests for the worker as it takes.
    fn serve_quick(&self) {
        // The budget is the queues' worth of chains, so a guest that keeps them
        // full cannot delay the slow request without bound.
        let mut budget = NUM_QUEUES * usize::from(QUEUE_MAX_SIZE);
        loop {
            // A host process can have given a lock up since the last step, and
            // a chain served below can have released one.
            self.lock_server().retry_lock_waiters();
            if budget == 0 {
                return;
            }
            let mut served = false;
            'queues: while budget > 0 {
                for queue_idx in 0..NUM_QUEUES {
                    if !self.shared.has_chain(self.ram, queue_idx) {
                        continue;
                    }
                    let mut locked = self.lock_server();
                    let session = locked.session();
                    let outcome = locked.serve_next_quick(queue_idx);
                    drop(locked);
                    match outcome {
                        ChainOutcome::Served => {
                            self.shared.raise_interrupt(session);
                            served = true;
                        }
                        // `Idle` is a chain that a vCPU took first. A vCPU can
                        // also have left a chain since the look, so the scan
                        // begins again.
                        ChainOutcome::Deferred | ChainOutcome::Parked | ChainOutcome::Idle => {}
                        // Nothing of this queue can be served now.
                        ChainOutcome::Full => continue,
                        // As for a vCPU: see `VirtioFs::notify`.
                        ChainOutcome::Slow(_) => {
                            unreachable!("slow work was split off a request served quick")
                        }
                    }
                    budget -= 1;
                    continue 'queues;
                }
                break;
            }
            if !served {
                return;
            }
        }
    }
}

/// A [`ServeContext`] with the server locked.
pub(super) struct LockedContext<'a> {
    /// The FUSE server.
    server: MutexGuard<'a, Server>,
    /// The state the device and its worker share.
    shared: &'a Shared,
    /// The guest RAM the queues and the requests are in.
    ram: &'a GuestRam,
}

impl LockedContext<'_> {
    /// Returns the server's session, or `None` when it has none.
    pub(super) fn session(&self) -> Option<u64> {
        self.server.session()
    }

    /// Takes the next chain off queue `queue_idx` and serves it.
    ///
    /// A request with slow work is returned as [`ChainOutcome::Slow`], and the
    /// interrupt is raised for a chain served.
    pub(super) fn serve_next(&mut self, queue_idx: usize) -> ChainOutcome {
        self.take_next(queue_idx, false)
    }

    /// Takes the next chain off queue `queue_idx` and serves it when its
    /// request is quick.
    ///
    /// A request whose host work can take long is deferred to the worker
    /// unserved, and so is one that its handler defers. The interrupt is not
    /// raised for a chain served.
    pub(super) fn serve_next_quick(&mut self, queue_idx: usize) -> ChainOutcome {
        self.take_next(queue_idx, true)
    }

    /// Takes the next chain off queue `queue_idx` and serves it, as
    /// [`serve_next_quick`](Self::serve_next_quick) does with `quick` and as
    /// [`serve_next`](Self::serve_next) does without.
    ///
    /// The chain is popped, parsed and counted in flight under the lock of the
    /// shared state. It is served with that lock released, and completed under
    /// it again. A reset therefore waits for it, and a chain whose queue the
    /// reset took is not completed. A chain of an activation other than the
    /// server's session is left on its queue.
    fn take_next(&mut self, queue_idx: usize, quick: bool) -> ChainOutcome {
        let session = self.server.session();
        let mut state = self.shared.lock();
        let Some(queue) = state
            .active_in(session)
            .and_then(|active| active.queues[queue_idx].as_mut())
        else {
            return ChainOutcome::Idle;
        };
        let size = queue.size();
        if quick && !self.server.can_defer(size) {
            return if queue.is_empty(self.ram) {
                ChainOutcome::Idle
            } else {
                ChainOutcome::Full
            };
        }
        let Some(chain) = queue.pop(self.ram) else {
            return ChainOutcome::Idle;
        };
        let head = chain.head_index();
        let request = dispatch::Request::parse(self.ram, chain);
        self.shared.begin_call(&mut state);
        drop(state);
        let request = match request {
            Some(request) if quick && self.server.has_slow_work(&request) => {
                return self.defer_request(queue_idx, size, head, request);
            }
            request => request,
        };
        self.serve_request(queue_idx, size, head, request, quick)
    }

    /// Serves the oldest request deferred to the worker.
    ///
    /// A deferred request is not in flight, so a reset does not wait for it.
    /// One whose activation a reset ended is dropped here, and the end of the
    /// session drops the rest.
    fn serve_deferred(&mut self) -> ChainOutcome {
        let Some(deferred) = self.server.take_deferred() else {
            return ChainOutcome::Idle;
        };
        let session = self.server.session();
        let mut state = self.shared.lock();
        if state.active_in(session).is_none() {
            return ChainOutcome::Idle;
        }
        self.shared.begin_call(&mut state);
        drop(state);
        let Deferred {
            request,
            queue_idx,
            queue_size,
            head,
        } = deferred;
        self.serve_request(queue_idx, queue_size, head, Some(request), false)
    }

    /// Serves `request`, which is in flight and came in the chain `head` of
    /// queue `queue_idx`.
    ///
    /// The chain is completed here unless the request has slow work left or is
    /// deferred to the worker. With `quick`, the interrupt is not raised.
    /// Without it, a wait for a listing is slow work too, and the interrupt is
    /// raised here.
    fn serve_request(
        &mut self,
        queue_idx: usize,
        queue_size: u16,
        head: u16,
        request: Option<dispatch::Request>,
        quick: bool,
    ) -> ChainOutcome {
        let session = self.server.session();
        let outcome = match request {
            Some(request) => self
                .server
                .serve(self.ram, queue_idx, queue_size, head, request, !quick),
            // A chain that holds no request is returned with nothing written.
            None => Outcome::Reply(0),
        };
        match outcome {
            Outcome::Reply(len) => {
                self.shared
                    .complete_call(self.ram, session, queue_idx, head, Some(len), !quick);
                ChainOutcome::Served
            }
            Outcome::Parked => {
                self.shared
                    .complete_call(self.ram, session, queue_idx, head, None, false);
                ChainOutcome::Parked
            }
            Outcome::Slow(slow) => ChainOutcome::Slow(Box::new(SlowChain {
                slow,
                session,
                queue_idx,
                head,
            })),
            // A handler defers a request only while a slow request writes a
            // file, and the worker serves only quick requests then, in
            // `serve_quick`.
            Outcome::Deferred(_) if !quick => {
                unreachable!("a handler deferred a request outside a slow request")
            }
            Outcome::Deferred(request) => self.defer_request(queue_idx, queue_size, head, request),
        }
    }

    /// Leaves `request` to the worker.
    ///
    /// A request deferred to the worker is not in flight, so its call ends
    /// here.
    fn defer_request(
        &mut self,
        queue_idx: usize,
        queue_size: u16,
        head: u16,
        request: dispatch::Request,
    ) -> ChainOutcome {
        self.server.defer(Deferred {
            request,
            queue_idx,
            queue_size,
            head,
        });
        let mut state = self.shared.lock();
        self.shared.end_call(&mut state);
        ChainOutcome::Deferred
    }

    /// Returns whether a parked SETLKW still waits, after one retry of each
    /// without blocking.
    ///
    /// The answered requests are completed. The retry is counted in flight like
    /// a request, since it writes replies to guest RAM, so a reset waits for
    /// it.
    pub(super) fn retry_lock_waiters(&mut self) -> bool {
        if !self.server.has_lock_waiters() {
            return false;
        }
        let session = self.server.session();
        let mut state = self.shared.lock();
        let Some(ready) = state.active_in(session).map(|active| active.ready_queues()) else {
            return false;
        };
        self.shared.begin_call(&mut state);
        drop(state);
        let (answers, waiting) = self.server.retry_lock_waiters(self.ram, ready);
        self.shared.complete_answers(self.ram, session, &answers);
        waiting
    }
}

#[cfg(test)]
#[allow(clippy::disallowed_methods)]
mod tests {
    use std::fs;
    use std::sync::Arc;

    use super::super::server::testing::numbers::*;
    use super::super::server::testing::*;
    use super::*;
    use crate::devices::virtio::fs::builtin::device::VirtioFs;
    use crate::devices::virtio::{Device as _, VIRTQ_DESC_F_NEXT, VIRTQ_DESC_F_WRITE};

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
                ServeContext::new(&server, &shared, &mem).serve();
            })
        };
        shared.wait_for_last_requests(&server, &mem);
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
                ServeContext::new(&server, &shared, &mem).serve();
            })
        };
        shared.wait_for_last_requests(&server, &mem);
        assert_eq!(
            mem.read_u16(used + 2).unwrap(),
            2,
            "the sync was not served"
        );
        worker.join().unwrap();
        let _ = fs::remove_dir_all(dir);
    }
}
