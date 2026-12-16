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

//! The macOS virtio-fs device behind the transport, and the state it shares
//! with its worker thread.
//!
//! The device has a hiprio queue, one request queue and no DAX window.
//!
//! A request is served by the vCPU that notified its queue when the FUSE server
//! is free and the request's host work is quick, and by the device's worker
//! otherwise; see [`serve_next`]. A vCPU's notification only tries the server's
//! lock, and does not wait for the worker. The vCPU takes a slow request off
//! the queue too and defers it to the worker, so the chains behind it are
//! served. The worker runs a slow request's host work with no lock held; see
//! [`SlowRequest`]. The request stays in flight meanwhile. A reset waits for it
//! until the step in progress ends, and the worker abandons the request there.

use std::io;
#[cfg(test)]
use std::os::fd::{AsFd, AsRawFd};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, TryLockError};

use super::server::{Deferred, LockAnswer, Outcome, Request, Server, SlowRequest};
use super::worker::Worker;
use crate::devices::virtio::mmio::Interrupt;
use crate::devices::virtio::{self, read_config_bytes, worker, Queue, QUEUE_MAX_SIZE};
use crate::memory::GuestRam;

/// How many chains of a queue a vCPU serves in its own exit before it leaves
/// the rest to the device's worker thread.
///
/// A single guest syscall's requests stay on the vCPU, and a deep queue goes to
/// the worker.
pub(super) const INLINE_BUDGET: u16 = 8;

/// The `VIRTIO_RING_F_INDIRECT_DESC` feature bit, which lets the guest put a
/// request's descriptors in a table of its own.
///
/// A request then takes one entry of the queue, whatever it carries.
const F_INDIRECT_DESC: u64 = 1 << virtio_bindings::virtio_ring::VIRTIO_RING_F_INDIRECT_DESC;

/// The number of queues, the hiprio queue and one request queue.
pub(super) const NUM_QUEUES: usize = 2;
/// The length of the mount tag in the configuration space.
const TAG_LEN: usize = 36;
/// The length of the configuration space.
const CONFIG_LEN: usize = TAG_LEN + 4;

/// The state that a share's device, its worker and the vCPUs have in common.
pub(super) type Shared = worker::Shared<Active>;

/// The queues of an activated device, and the interrupt they raise.
pub(super) struct Active {
    /// The hiprio and request queues, in that order, each `None` when the
    /// driver did not make it ready.
    queues: [Option<Queue>; NUM_QUEUES],
    /// The interrupt a completed request raises.
    interrupt: Arc<Interrupt>,
    /// The number of the activation, which tells a session of the FUSE server
    /// from the one before it.
    session: u64,
}

impl Active {
    /// Returns the number of the activation.
    pub(super) fn session(&self) -> u64 {
        self.session
    }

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
pub(super) enum Step {
    /// A chain served, which is on the used ring unless a reset took the queue.
    Served,
    /// A lock request that waits for its lock.
    Parked,
    /// A request deferred to the worker, which the server keeps for
    /// [`serve_deferred`].
    Deferred,
    /// A request with slow host work left, in flight until [`run_slow_request`]
    /// runs the work.
    Slow(Box<Pending>),
    /// A chain left on its queue for the worker, since the server keeps as many
    /// requests for the worker as it takes.
    Full,
    /// No chain to serve, or a queue outside the server's session.
    Idle,
}

/// A chain in flight whose request has slow host work left.
pub(super) struct Pending {
    /// The request.
    slow: SlowRequest,
    /// The activation the chain came in.
    session: Option<u64>,
    /// The chain's queue.
    queue_idx: usize,
    /// The head of the chain.
    head: u16,
}

/// Waits up to [`worker::LAST_PASS_TIMEOUT`] for the worker to serve the chains
/// on the queues and the requests deferred to it.
pub(super) fn wait_for_last_pass(shared: &Shared, server: &Mutex<Server>, ram: &GuestRam) {
    // A thread that holds the server can be serving a request.
    let deferred = server
        .try_lock()
        .map_or(true, |server| server.has_deferred());
    shared.wait_for_last_pass(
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

/// Returns the server behind `lock`, whether or not a panic poisoned the lock.
pub(super) fn lock_server(lock: &Mutex<Server>) -> MutexGuard<'_, Server> {
    lock.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Returns the activation the device is in, or `None` unless it is the one
/// `session` belongs to.
fn session_activation(
    state: &mut worker::State<Active>,
    session: Option<u64>,
) -> Option<&mut Active> {
    state
        .active
        .as_mut()
        .filter(|active| Some(active.session) == session)
}

/// Takes the next chain off queue `queue_idx` and serves it with `server`.
///
/// The chain is popped, parsed and counted in flight under the lock of
/// `shared`. It is served with that lock released, and completed under it
/// again. A reset therefore waits for it, and a chain whose queue the reset
/// took is not completed. A chain of an activation other than the server's
/// session is left on its queue.
///
/// With `inline`, a request whose host work can take long is deferred to the
/// worker unserved, and so is one that its handler defers. The interrupt is not
/// raised for the chains served. Without `inline`, a request with slow work is
/// returned as [`Step::Slow`], and the interrupt is raised for each chain
/// served.
pub(super) fn serve_next(
    shared: &Shared,
    server: &mut Server,
    ram: &GuestRam,
    queue_idx: usize,
    inline: bool,
) -> Step {
    let session = server.session();
    let mut state = shared.lock();
    let Some(queue) = session_activation(&mut state, session)
        .and_then(|active| active.queues[queue_idx].as_mut())
    else {
        return Step::Idle;
    };
    let size = queue.size();
    if inline && !server.can_defer(size) {
        return if queue.is_empty(ram) {
            Step::Idle
        } else {
            Step::Full
        };
    }
    let Some(chain) = queue.pop(ram) else {
        return Step::Idle;
    };
    let head = chain.head_index();
    let request = Request::parse(ram, chain);
    shared.begin_call(&mut state);
    drop(state);
    let request = match request {
        Some(request) if inline && server.has_slow_work(&request) => {
            return defer_request(shared, server, queue_idx, size, head, request);
        }
        request => request,
    };
    serve_request(shared, server, ram, queue_idx, size, head, request, inline)
}

/// Leaves `request` to the worker.
///
/// A request deferred to the worker is not in flight, so its call ends here.
fn defer_request(
    shared: &Shared,
    server: &mut Server,
    queue_idx: usize,
    queue_size: u16,
    head: u16,
    request: Request,
) -> Step {
    server.defer(Deferred {
        request,
        queue_idx,
        queue_size,
        head,
    });
    let mut state = shared.lock();
    shared.end_call(&mut state);
    Step::Deferred
}

/// Serves the oldest request deferred to the worker.
///
/// A deferred request is not in flight, so a reset does not wait for it. One
/// whose activation a reset ended is dropped here, and the end of the session
/// drops the rest.
pub(super) fn serve_deferred(shared: &Shared, server: &mut Server, ram: &GuestRam) -> Step {
    let Some(deferred) = server.take_deferred() else {
        return Step::Idle;
    };
    let session = server.session();
    let mut state = shared.lock();
    if session_activation(&mut state, session).is_none() {
        return Step::Idle;
    }
    shared.begin_call(&mut state);
    drop(state);
    let Deferred {
        request,
        queue_idx,
        queue_size,
        head,
    } = deferred;
    serve_request(
        shared,
        server,
        ram,
        queue_idx,
        queue_size,
        head,
        Some(request),
        false,
    )
}

/// Serves `request`, which is in flight and came in the chain `head` of queue
/// `queue_idx`.
///
/// The chain is completed here unless the request has slow work left or is
/// deferred to the worker. With `inline`, as for [`serve_next`], the interrupt
/// is not raised. Without it, a wait for a listing is slow work too, and the
/// interrupt is raised here.
#[allow(clippy::too_many_arguments)]
fn serve_request(
    shared: &Shared,
    server: &mut Server,
    ram: &GuestRam,
    queue_idx: usize,
    queue_size: u16,
    head: u16,
    request: Option<Request>,
    inline: bool,
) -> Step {
    let session = server.session();
    let outcome = match request {
        Some(request) => server.serve(ram, queue_idx, queue_size, head, request, !inline),
        // A chain that holds no request is returned with nothing written.
        None => Outcome::Reply(0),
    };
    match outcome {
        Outcome::Reply(len) => {
            complete_call(shared, ram, session, queue_idx, head, Some(len), !inline);
            Step::Served
        }
        Outcome::Parked => {
            complete_call(shared, ram, session, queue_idx, head, None, false);
            Step::Parked
        }
        Outcome::Slow(slow) => Step::Slow(Box::new(Pending {
            slow,
            session,
            queue_idx,
            head,
        })),
        // A handler defers a request only while a slow request writes a file,
        // and the worker serves inline then, in `serve_waiting`.
        Outcome::Deferred(_) if !inline => {
            unreachable!("a handler deferred a request outside a slow request")
        }
        Outcome::Deferred(request) => {
            defer_request(shared, server, queue_idx, queue_size, head, request)
        }
    }
}

/// Returns whether a parked SETLKW still waits, after one retry of each without
/// blocking.
///
/// The answered requests are completed. The retry is counted in flight like a
/// request, since it writes replies to guest RAM, so a reset waits for it.
pub(super) fn retry_lock_waiters(shared: &Shared, server: &mut Server, ram: &GuestRam) -> bool {
    if !server.has_lock_waiters() {
        return false;
    }
    let session = server.session();
    let mut state = shared.lock();
    let Some(ready) = session_activation(&mut state, session).map(|active| active.ready_queues())
    else {
        return false;
    };
    shared.begin_call(&mut state);
    drop(state);
    let (answers, waiting) = server.retry_lock_waiters(ram, ready);
    complete_answers(shared, ram, session, &answers);
    waiting
}

/// Completes the chain of `pending` after running its slow host work with the
/// server unlocked.
///
/// The server is locked between two steps of the work, and for the reply.
/// Before each step the worker serves the chains waiting on the queues; see
/// [`serve_waiting`]. A request whose activation ended is abandoned with no
/// reply; see [`Server::abandon`].
pub(super) fn run_slow_request(
    shared: &Shared,
    lock: &Mutex<Server>,
    ram: &GuestRam,
    pending: Pending,
) {
    let Pending {
        mut slow,
        session,
        queue_idx,
        head,
    } = pending;
    loop {
        // A vCPU that finds the server locked leaves its chain on the queue and
        // signals the wake, which the worker does not wait on until the slow
        // request ends.
        serve_waiting(shared, lock, ram);
        // A reset or the vCPUs' stop ended the activation. The look before the
        // step skips the step, and the look after it sees an end that came
        // during the step.
        if session_activation(&mut shared.lock(), session).is_none() {
            lock_server(lock).abandon(slow);
            complete_call(shared, ram, session, queue_idx, head, None, false);
            return;
        }
        let output = slow.run();
        let mut server = lock_server(lock);
        if session_activation(&mut shared.lock(), session).is_none() {
            server.abandon_output(output);
            drop(server);
            complete_call(shared, ram, session, queue_idx, head, None, false);
            return;
        }
        let outcome = server.resume(ram, output);
        drop(server);
        match outcome {
            Outcome::Slow(next) => slow = next,
            Outcome::Reply(len) => {
                complete_call(shared, ram, session, queue_idx, head, Some(len), true);
                return;
            }
            Outcome::Parked => {
                complete_call(shared, ram, session, queue_idx, head, None, false);
                return;
            }
            // Only an OPEN or a CREATE is deferred by its handler, and a slow
            // request is neither.
            Outcome::Deferred(_) => {
                unreachable!("a request with slow work was deferred to the worker")
            }
        }
    }
}

/// Serves the chains waiting on the queues as a vCPU does.
///
/// A slow request is deferred to the worker's next pass. The parked lock
/// requests are retried too. The last step looks at the queues without the
/// server's lock, so the server is free for a vCPU that notifies after that
/// look. The exceptions are a guest that keeps the queues full past the budget,
/// and a server that keeps as many requests for the worker as it takes.
fn serve_waiting(shared: &Shared, lock: &Mutex<Server>, ram: &GuestRam) {
    // The budget is the queues' worth of chains, so a guest that keeps them
    // full cannot delay the slow request without bound.
    let mut budget = NUM_QUEUES * usize::from(QUEUE_MAX_SIZE);
    loop {
        // A host process can have given a lock up since the last step, and a
        // chain served below can have released one.
        retry_lock_waiters(shared, &mut lock_server(lock), ram);
        if budget == 0 {
            return;
        }
        let mut served = false;
        'queues: while budget > 0 {
            for queue_idx in 0..NUM_QUEUES {
                if !has_chain(shared, ram, queue_idx) {
                    continue;
                }
                let mut server = lock_server(lock);
                let session = server.session();
                let step = serve_next(shared, &mut server, ram, queue_idx, true);
                drop(server);
                match step {
                    Step::Served => {
                        raise_interrupt(shared, session);
                        served = true;
                    }
                    // `Idle` is a chain that a vCPU took first. A vCPU can also
                    // have left a chain since the look, so the scan begins
                    // again.
                    Step::Deferred | Step::Parked | Step::Idle => {}
                    // Nothing of this queue can be served now.
                    Step::Full => continue,
                    // As for a vCPU: see `VirtioFs::notify`.
                    Step::Slow(_) => {
                        unreachable!("slow work was split off a request served inline")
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

/// Takes a chain out of flight, after putting it on its used ring.
///
/// The chain goes on the ring with a reply of `len` bytes when `len` is `Some`
/// and the device is in the activation `session`. With `raise`, the interrupt
/// is raised for it.
fn complete_call(
    shared: &Shared,
    ram: &GuestRam,
    session: Option<u64>,
    queue_idx: usize,
    head: u16,
    len: Option<u32>,
    raise: bool,
) {
    let mut state = shared.lock();
    if let (Some(len), Some(active)) = (len, session_activation(&mut state, session)) {
        let added = active.queues[queue_idx]
            .as_mut()
            .is_some_and(|queue| queue.add_used(ram, head, len));
        if added && raise {
            active.interrupt.signal_used_buffer();
        }
    }
    shared.end_call(&mut state);
}

/// Raises the interrupt of activation `session`, while the device is in it.
pub(super) fn raise_interrupt(shared: &Shared, session: Option<u64>) {
    let mut state = shared.lock();
    if let Some(active) = session_activation(&mut state, session) {
        active.interrupt.signal_used_buffer();
    }
}

/// Takes the call that answered the parked requests in `answers` out of flight,
/// after putting them on their used rings.
///
/// The requests go on their rings, and the interrupt is raised, while the
/// device is in the activation `session`.
pub(super) fn complete_answers(
    shared: &Shared,
    ram: &GuestRam,
    session: Option<u64>,
    answers: &[LockAnswer],
) {
    let mut state = shared.lock();
    if let Some(active) = session_activation(&mut state, session) {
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
    shared.end_call(&mut state);
}

/// A virtio-fs device exporting exactly one canonical host directory.
pub struct VirtioFs {
    /// The mount tag, zero-padded, which the configuration space holds.
    tag: [u8; TAG_LEN],
    /// The state the device shares with the vCPUs that serve its requests and
    /// with its worker.
    shared: Arc<Shared>,
    /// The FUSE server.
    server: Arc<Mutex<Server>>,
    /// The number of times the driver activated the device.
    activations: u64,
}

impl VirtioFs {
    /// Returns a device that serves `server`'s export under the mount tag
    /// `tag`.
    ///
    /// # Errors
    ///
    /// Errors if `tag` is empty, longer than 36 bytes or holds a NUL, or the
    /// worker's wake cannot be made.
    pub(crate) fn new(server: Server, tag: &str) -> io::Result<Self> {
        let bytes = tag.as_bytes();
        if bytes.is_empty() || bytes.len() > TAG_LEN || bytes.contains(&0) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "virtio-fs tag must be 1..=36 bytes and contain no NUL",
            ));
        }
        let mut padded = [0u8; TAG_LEN];
        padded[..bytes.len()].copy_from_slice(bytes);
        Ok(Self {
            tag: padded,
            // One wake serves both queues, since the worker serves them in one
            // pass.
            shared: Arc::new(Shared::new(1)?),
            server: Arc::new(Mutex::new(server)),
            activations: 0,
        })
    }

    /// Returns the FUSE server.
    pub(crate) fn server(&self) -> &Arc<Mutex<Server>> {
        &self.server
    }

    /// Returns the worker that serves the requests in `ram` deferred to it.
    pub(crate) fn worker(&self, ram: &Arc<GuestRam>) -> Worker {
        Worker::new(&self.server, &self.shared, ram)
    }

    /// Takes the queues back for the worker to end the session.
    ///
    /// It returns once no request is in flight, as [`worker::Shared::reset`]
    /// describes. The worker closes the files the guest left open, so a vCPU
    /// makes none of those host calls.
    fn end_activation(&mut self) {
        self.shared.reset();
        self.shared.wake(0).signal();
    }
}

impl virtio::Device for VirtioFs {
    fn device_type(&self) -> u32 {
        virtio_bindings::virtio_ids::VIRTIO_ID_FS
    }

    fn features(&self) -> u64 {
        F_INDIRECT_DESC
    }

    fn queue_max_sizes(&self) -> &[u16] {
        &[QUEUE_MAX_SIZE; NUM_QUEUES]
    }

    // The configuration space holds the tag and the request queue count, 1.
    fn read_config(&self, offset: u64, data: &mut [u8]) {
        let mut config = [0u8; CONFIG_LEN];
        config[..TAG_LEN].copy_from_slice(&self.tag);
        config[TAG_LEN..].copy_from_slice(&1u32.to_le_bytes());
        read_config_bytes(&config, offset, data);
    }

    // The worker begins the session of the new activation without waiting for
    // the driver's first notification.
    fn activate(
        &mut self,
        _ram: &GuestRam,
        _driver_features: u64,
        queues: Vec<Option<Queue>>,
        interrupt: Arc<Interrupt>,
    ) -> io::Result<()> {
        let queues = <[Option<Queue>; NUM_QUEUES]>::try_from(queues).unwrap_or([None, None]);
        self.activations += 1;
        self.shared.activate(Some(Active {
            queues,
            interrupt,
            session: self.activations,
        }));
        self.shared.wake(0).signal();
        Ok(())
    }

    // The vCPU serves up to `INLINE_BUDGET` chains of the queue when the server
    // is free, and makes their host calls itself. It leaves a request whose
    // host work can take long to the worker. The worker also gets the chains
    // past the budget, and every chain while another thread holds the server or
    // the worker has not begun the session. The transport's lock on the device
    // lets one vCPU in at a time.
    fn notify(&mut self, ram: &GuestRam, queue: u16) {
        let queue_idx = usize::from(queue);
        if queue_idx >= NUM_QUEUES {
            return;
        }
        let mut server = match self.server.try_lock() {
            Ok(server) => server,
            Err(TryLockError::Poisoned(poisoned)) => poisoned.into_inner(),
            Err(TryLockError::WouldBlock) => {
                self.shared.wake(0).signal();
                return;
            }
        };
        let session = server.session();
        let mut served = false;
        let mut left = false;
        for _ in 0..INLINE_BUDGET {
            match serve_next(&self.shared, &mut server, ram, queue_idx, true) {
                Step::Served => served = true,
                // The worker retries a parked lock request on its tick.
                Step::Deferred | Step::Parked => left = true,
                // The chain and the ones behind it wait for the worker.
                Step::Full => {
                    left = true;
                    break;
                }
                Step::Idle => break,
                // A request with slow work is deferred to the worker before it
                // is served, and only the worker waits for a listing.
                Step::Slow(_) => unreachable!("a vCPU served a request with slow work"),
            }
        }
        // The parked lock requests are retried in every exit that gets the
        // server. A guest holder's unlock is then answered at once, and a host
        // process's unlock is seen during a slow request too.
        retry_lock_waiters(&self.shared, &mut server, ram);
        drop(server);
        if served {
            raise_interrupt(&self.shared, session);
        }
        if left || has_chain(&self.shared, ram, queue_idx) {
            self.shared.wake(0).signal();
        }
    }

    fn reset(&mut self) {
        self.end_activation();
    }

    // The worker serves the queues from its own wake, which the transport's
    // refusal of a notification does not reach.
    fn driver_failed(&mut self) {
        self.end_activation();
    }
}

/// Returns whether queue `queue_idx` of an active device has a chain.
pub(super) fn has_chain(shared: &Shared, ram: &GuestRam, queue_idx: usize) -> bool {
    let state = shared.lock();
    state
        .active
        .as_ref()
        .and_then(|active| active.queues[queue_idx].as_ref())
        .is_some_and(|queue| !queue.is_empty(ram))
}

// The tests of the queues drive the device with these. They run the worker's
// serving on the test's thread, and read the server and the interrupt.
#[cfg(test)]
impl VirtioFs {
    /// Serves the queues as the worker does, and returns whether a SETLKW is
    /// left parked.
    pub(super) fn drain_notified(&self, ram: &GuestRam) -> bool {
        super::worker::ServeContext {
            server: &self.server,
            shared: &self.shared,
            ram,
        }
        .serve()
    }

    /// Returns the server and the shared state, for a thread that serves the
    /// queues beside the device's own.
    pub(super) fn serving_parts(&self) -> (Arc<Mutex<Server>>, Arc<Shared>) {
        (Arc::clone(&self.server), Arc::clone(&self.shared))
    }

    /// Returns the server, locked.
    pub(super) fn lock(&self) -> MutexGuard<'_, Server> {
        lock_server(&self.server)
    }

    /// Returns whether the device's interrupt is raised.
    pub(super) fn is_raised(&self) -> bool {
        let state = self.shared.lock();
        state
            .active
            .as_ref()
            .is_some_and(|active| active.interrupt.is_raised())
    }

    /// Returns whether the worker's wake was signaled since the last call.
    pub(super) fn take_wake(&self) -> bool {
        let wake = self.shared.wake(0);
        let mut fd = libc::pollfd {
            fd: wake.as_fd().as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: `fd` is one entry this function owns, and the wake keeps its
        // descriptor open.
        let signaled = unsafe { libc::poll(&mut fd, 1, 0) } > 0;
        wake.clear();
        signaled
    }
}
