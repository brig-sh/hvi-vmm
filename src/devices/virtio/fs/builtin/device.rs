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

//! The built-in virtio-fs device behind the transport.
//!
//! The device has a hiprio queue, one request queue and no DAX window.
//!
//! A request is served by the vCPU that notified its queue when the FUSE server
//! is free and the request's host work is quick, and by the device's worker
//! otherwise; see [`serve_next`]. A vCPU's notification only tries the server's
//! lock, and does not wait for the worker. The vCPU takes a slow request off
//! the queue too and defers it to the worker, so the chains behind it are
//! served. The worker runs a slow request's host work with no lock held; see
//! [`slow::Request`](super::server::slow::Request). The request stays in flight
//! meanwhile. A reset waits for it until the step in progress ends, and the
//! worker abandons the request there.

use std::io;
#[cfg(test)]
use std::os::fd::{AsFd, AsRawFd};
#[cfg(test)]
use std::sync::MutexGuard;
use std::sync::{Arc, Mutex, TryLockError};

use super::queues::{
    has_chain, raise_interrupt, retry_lock_waiters, serve_next, Active, Shared, Step,
};
use super::server::Server;
use super::worker::Worker;
use crate::devices::virtio::fs::config_space::{self, TAG_LEN};
use crate::devices::virtio::mmio::Interrupt;
use crate::devices::virtio::{self, read_config_bytes, Queue, QUEUE_MAX_SIZE};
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

/// A virtio-fs device exporting exactly one canonical host directory.
pub struct VirtioFs {
    /// The configuration space, with the mount tag and one request queue.
    config: Vec<u8>,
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
    /// Errors if `tag` is empty, longer than [`TAG_LEN`] bytes or holds a NUL,
    /// or the worker's wake cannot be made.
    pub(crate) fn new(server: Server, tag: &str) -> io::Result<Self> {
        let bytes = tag.as_bytes();
        if bytes.is_empty() || bytes.len() > TAG_LEN || bytes.contains(&0) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("virtio-fs tag must be 1..={TAG_LEN} bytes and contain no NUL"),
            ));
        }
        Ok(Self {
            config: config_space::encode(tag, 1),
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

    /// Returns the worker that serves the device's queues in `ram`.
    pub(crate) fn worker(&self, ram: &Arc<GuestRam>) -> Worker {
        Worker::new(&self.server, &self.shared, ram)
    }

    /// Takes the queues back for the worker to end the session.
    ///
    /// It returns once no request is in flight, as [`Shared::reset`] describes.
    /// The worker closes the files the guest left open, so a vCPU makes none of
    /// those host calls.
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

    fn read_config(&self, offset: u64, data: &mut [u8]) {
        read_config_bytes(&self.config, offset, data);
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

    // The transport passes a failed driver's notifications on no more, but the
    // worker serves the queues on its own wake.
    fn driver_failed(&mut self) {
        self.end_activation();
    }
}

// The tests of the queues drive the device with these. They run the worker's
// serving on the test's thread, and read the server and the interrupt.
#[cfg(test)]
impl VirtioFs {
    /// Serves the queues as the worker does, and returns whether a SETLKW is
    /// left parked.
    pub(super) fn drain_notified(&self, ram: &GuestRam) -> bool {
        super::queues::ServeContext {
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
        super::queues::lock_server(&self.server)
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
