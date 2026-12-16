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

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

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
    slow: slow::Request,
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
    let request = dispatch::Request::parse(ram, chain);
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
    request: dispatch::Request,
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
fn serve_deferred(shared: &Shared, server: &mut Server, ram: &GuestRam) -> Step {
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
    request: Option<dispatch::Request>,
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
    answers: &[lock::Answer],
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

/// Returns whether queue `queue_idx` of an active device has a chain.
pub(super) fn has_chain(shared: &Shared, ram: &GuestRam, queue_idx: usize) -> bool {
    let state = shared.lock();
    state
        .active
        .as_ref()
        .and_then(|active| active.queues[queue_idx].as_ref())
        .is_some_and(|queue| !queue.is_empty(ram))
}

/// What the worker serves the queues with.
pub(super) struct ServeContext<'a> {
    /// The FUSE server.
    pub(super) server: &'a Mutex<Server>,
    /// The state the worker shares with the device.
    pub(super) shared: &'a Shared,
    /// The guest RAM the queues and the requests are in.
    pub(super) ram: &'a GuestRam,
}

impl ServeContext<'_> {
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
                let mut server = lock_server(self.server);
                let step = serve_deferred(self.shared, &mut server, self.ram);
                drop(server);
                if !self.finish(step) {
                    break;
                }
                served = true;
            }
            for queue_idx in 0..NUM_QUEUES {
                // A pass takes at most a queue's worth of chains. The queue is
                // checked without the server's lock, so a vCPU that notifies
                // then finds the server free.
                for _ in 0..QUEUE_MAX_SIZE {
                    if !has_chain(self.shared, self.ram, queue_idx) {
                        break;
                    }
                    let mut server = lock_server(self.server);
                    let step = serve_next(self.shared, &mut server, self.ram, queue_idx, false);
                    drop(server);
                    if !self.finish(step) {
                        break;
                    }
                    served = true;
                }
            }
            // The parked lock requests are retried after the chains, since a
            // guest holder's unlock or RELEASE can be among them.
            let (waiting, deferred) = {
                let mut server = lock_server(self.server);
                let waiting = retry_lock_waiters(self.shared, &mut server, self.ram);
                (waiting, server.has_deferred())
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

    /// Returns whether `step` took a request, after running its slow work with
    /// the server unlocked.
    fn finish(&self, step: Step) -> bool {
        match step {
            Step::Served | Step::Parked | Step::Deferred => true,
            // Only a vCPU and the worker between two slow steps get this.
            Step::Full => false,
            Step::Slow(pending) => {
                run_slow_request(self.shared, self.server, self.ram, *pending);
                true
            }
            Step::Idle => false,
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
                .map(|active| (active.session(), active.ring_size()))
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
}
