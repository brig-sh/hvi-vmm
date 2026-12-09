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
//! A request is served by the vCPU that notified its queue when the FUSE
//! server is free, and by the device's worker otherwise. Either takes the
//! chain off its queue under the lock of the shared state, serves it with the
//! server under the server's own lock, and completes it under the first lock
//! again. A vCPU only tries the server's lock and never waits for it.

use std::io;
#[cfg(test)]
use std::os::fd::{AsFd, AsRawFd};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, TryLockError};

use super::server::{LockAnswer, Request, Server};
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
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Step {
    /// The chain was served, and is on the used ring unless a reset took the
    /// queue meanwhile. `releases` says whether it can have released a lock a
    /// parked request waits for.
    Served { releases: bool },
    /// The chain is a lock request that now waits for its lock.
    Parked,
    /// The queue has no chain, or is not one of the server's session.
    Idle,
}

/// Waits up to [`worker::LAST_PASS_TIMEOUT`] for the worker to serve the
/// requests the guest left on the queues.
///
/// The vCPUs' stop calls it before it takes the queues back, so a request the
/// guest made just before is still served.
pub(super) fn wait_for_last_pass(shared: &Shared, ram: &GuestRam) {
    shared.wait_for_last_pass(
        |active| {
            active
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

/// Takes the next chain off queue `queue_idx` and serves it with `server`.
///
/// The chain is popped, parsed and counted in flight under the lock of
/// `shared`. It is served with that lock released, and completed under it
/// again. A reset therefore waits for it, and a chain whose queue the reset
/// took is not completed. A chain of an activation other than the server's
/// session is left on its queue.
///
/// `raise` says whether the interrupt is raised at once for a chain that
/// reaches the used ring. A caller that passes `false` raises it once for the
/// chains it served, with [`raise_interrupt`].
pub(super) fn serve_next(
    shared: &Shared,
    server: &mut Server,
    ram: &GuestRam,
    queue_idx: usize,
    raise: bool,
) -> Step {
    let session = server.session();
    let mut state = shared.lock();
    let Some(queue) = state
        .active
        .as_mut()
        .filter(|active| Some(active.session) == session)
        .and_then(|active| active.queues[queue_idx].as_mut())
    else {
        return Step::Idle;
    };
    let size = queue.size();
    let Some(chain) = queue.pop(ram) else {
        return Step::Idle;
    };
    let head = chain.head_index();
    let request = Request::parse(ram, chain);
    shared.begin_call(&mut state);
    drop(state);
    let releases = request.as_ref().is_some_and(Request::may_release_lock);
    let reply = match request {
        Some(request) => server.serve(ram, queue_idx, size, head, request),
        // A chain that holds no request is returned with nothing written.
        None => Some(0),
    };
    let mut state = shared.lock();
    if let (Some(len), Some(active)) = (
        reply,
        state
            .active
            .as_mut()
            .filter(|active| Some(active.session) == session),
    ) {
        let added = active.queues[queue_idx]
            .as_mut()
            .is_some_and(|queue| queue.add_used(ram, head, len));
        if added && raise {
            active.interrupt.signal_used_buffer();
        }
    }
    shared.end_call(&mut state);
    match reply {
        Some(_) => Step::Served { releases },
        None => Step::Parked,
    }
}

/// Raises the interrupt of the activation `session`, while the device is in
/// it.
pub(super) fn raise_interrupt(shared: &Shared, session: Option<u64>) {
    let state = shared.lock();
    if let Some(active) = state
        .active
        .as_ref()
        .filter(|active| Some(active.session) == session)
    {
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
    if let Some(active) = state
        .active
        .as_mut()
        .filter(|active| Some(active.session) == session)
    {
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

    /// Returns the worker that serves the requests in `ram` left to it.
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

    // The vCPU serves up to `INLINE_BUDGET` chains of the queue when the
    // server is free, and makes their host calls itself. It wakes the worker
    // for the rest, and for everything when the worker or another vCPU has the
    // server, or the server's session is not this activation's yet.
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
        let mut releases = false;
        for _ in 0..INLINE_BUDGET {
            match serve_next(&self.shared, &mut server, ram, queue_idx, false) {
                Step::Served { releases: released } => {
                    served = true;
                    releases |= released;
                }
                Step::Parked => {}
                Step::Idle => break,
            }
        }
        // A parked request is retried by the worker, which a request that can
        // have released its lock wakes.
        let retry = releases && server.has_lock_waiters();
        drop(server);
        if served {
            raise_interrupt(&self.shared, session);
        }
        // The chains past the budget are the worker's, and so is a queue of an
        // activation whose session the worker has not begun yet.
        if retry || has_chain(&self.shared, ram, queue_idx) {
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
