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

//! The macOS virtio-fs device behind the transport.
//!
//! The device has a hiprio queue, one request queue and no DAX window.
//!
//! The device holds the queues. A vCPU and the device's worker thread take the
//! chains off them and serve each with the device's [`Server`].

use std::io;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::task::Waker;

use super::server::Server;
use crate::devices::virtio::mmio::Interrupt;
use crate::devices::virtio::{self, read_config_bytes, DeviceState, Queue, QUEUE_MAX_SIZE};
use crate::memory::GuestRam;

/// How many virtio-fs chains a vCPU services in its own exit before handing the
/// rest to the device's worker thread.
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

/// A virtio-fs device exporting exactly one canonical host directory.
pub struct VirtioFs {
    /// The mount tag, zero-padded, which the configuration space holds.
    tag: [u8; TAG_LEN],
    /// The hiprio and request queues, in that order, each `None` before
    /// activation, after reset, or when the driver did not make it ready.
    pub(super) queues: [Option<Queue>; NUM_QUEUES],
    /// The activation state, with the interrupt once active.
    pub(super) state: DeviceState,
    /// The waker of the device's worker thread, or `None` until one is set.
    waker: Option<Waker>,
    /// A clone of `waker` when a notify left queue work for the worker, or
    /// `None` when it left none.
    pending_wake: Option<Waker>,
    /// Bitmask of the queues notified since the last drain, with bit `i` set
    /// for queue `i`.
    ///
    /// A bit is a flag rather than a count, so a queue notified twice before a
    /// drain gets one pass.
    ///
    /// The set is a release and the take an acquire, so a drain on another
    /// thread sees the descriptor table and avail ring the guest wrote before
    /// the notify. Every access also holds the device mutex, but the orderings
    /// keep the field sound without it.
    notified: AtomicU32,
    /// The FUSE session the chains are served with.
    server: Server,
}

impl VirtioFs {
    /// Returns a device that serves `server`'s export under the mount tag
    /// `tag`.
    ///
    /// # Errors
    ///
    /// Errors if `tag` is empty, longer than 36 bytes or holds a NUL.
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
            queues: [None, None],
            state: DeviceState::Inactive,
            waker: None,
            pending_wake: None,
            notified: AtomicU32::new(0),
            server,
        })
    }

    /// Sets the waker of the worker thread that serves the queue work a vCPU
    /// leaves.
    pub(crate) fn set_waker(&mut self, waker: Waker) {
        self.waker = Some(waker);
    }

    /// Returns the FUSE session.
    pub(crate) fn server(&self) -> &Server {
        &self.server
    }

    /// Takes the queues down and ends the FUSE session.
    fn end_session(&mut self) {
        self.queues = [None, None];
        self.state = DeviceState::Inactive;
        self.pending_wake = None;
        self.notified.store(0, Ordering::Release);
        self.server.end_session();
    }

    /// Flags `queue` as notified, for the next drain to serve.
    pub(super) fn mark_notified(&self, queue: u16) {
        if usize::from(queue) < NUM_QUEUES {
            self.notified.fetch_or(1 << queue, Ordering::Release);
        }
    }

    /// Clears and returns the set of queues notified since the last call.
    fn take_notified(&mut self) -> u32 {
        self.notified.swap(0, Ordering::Acquire)
    }

    /// Drains every queue marked notified since the last drain.
    ///
    /// The worker thread calls it, with the device mutex held, to serve every
    /// chain on each flagged queue with no budget. A vCPU thread never calls
    /// it.
    pub(crate) fn drain_notified(&mut self, mem: &GuestRam) {
        self.drain_notified_bounded(mem, u16::MAX);
    }

    /// Drains every flagged queue, servicing at most `budget` chains from
    /// each. Returns true when work remained, meaning the caller should hand
    /// the rest to the worker thread instead of finishing it itself. A lock
    /// waiter left parked counts as work remaining: only the worker can retry
    /// it on a timer, which a lock a host process holds needs.
    ///
    /// This is what lets the vCPU service a shallow queue in its own exit.
    /// Waking the worker costs a park/unpark and a context switch -- around
    /// 20us measured -- which is far more than a virtio-fs request against a
    /// warm local filesystem actually takes (a 4 KiB write is ~7us of host
    /// time). Handing every request over therefore made small-write workloads
    /// 2.6x slower than servicing them inline. Deep queues still go to the
    /// worker, where the handoff is amortised over many requests and the
    /// overlap with the guest is what matters.
    pub(super) fn drain_notified_bounded(&mut self, mem: &GuestRam, budget: u16) -> bool {
        let mask = self.take_notified();
        let mut served = false;
        let mut remaining = false;
        for idx in 0..NUM_QUEUES {
            if mask & (1 << idx) == 0 {
                continue;
            }
            let (queue_served, queue_remaining) = self.process_queue_bounded(mem, idx, budget);
            served |= queue_served;
            if queue_remaining {
                // Re-flag: the queue still has chains the budget did not
                // cover, and `take_notified` has already cleared the bit.
                self.notified.fetch_or(1 << idx, Ordering::Release);
                remaining = true;
            }
        }
        // After the new chains: a guest holder's unlock or RELEASE was among
        // them, so its waiter is answered in the pass that released it.
        let (answered, waiting) = self.retry_lock_waiters(mem);
        // One raise covers the whole pass, so the guest takes one interrupt for
        // everything the pass served.
        if served || answered {
            self.state.signal_used_buffer();
        }
        remaining || waiting
    }

    /// Repeats every parked SETLKW once, without blocking, and puts the ones
    /// it answered on their used rings.
    ///
    /// Returns whether it answered a waiter, and whether one is still waiting.
    fn retry_lock_waiters(&mut self, mem: &GuestRam) -> (bool, bool) {
        if !self.server.has_lock_waiters() {
            return (false, false);
        }
        let ready = [self.queues[0].is_some(), self.queues[1].is_some()];
        let (answers, waiting) = self.server.retry_lock_waiters(mem, ready);
        let answered = !answers.is_empty();
        for answer in answers {
            self.add_used(mem, answer.queue_idx, answer.head, answer.len);
        }
        (answered, waiting)
    }

    /// Services at most `budget` chains from `queue_idx`.
    ///
    /// Returns whether it put a chain on the used ring, and whether the queue
    /// still has chains available.
    pub(super) fn process_queue_bounded(
        &mut self,
        mem: &GuestRam,
        queue_idx: usize,
        budget: u16,
    ) -> (bool, bool) {
        // At most a queue's worth per pass.
        let mut served = false;
        let size = self.queue_size(queue_idx);
        for _ in 0..budget.min(size) {
            let Some(chain) = self.queues[queue_idx]
                .as_mut()
                .and_then(|queue| queue.pop(mem))
            else {
                break;
            };
            let head = chain.head_index();
            // A chain without a reply yet is a SETLKW parked on a held lock,
            // which `retry_lock_waiters` completes.
            if let Some(used) = self.server.serve_chain(mem, queue_idx, size, chain) {
                served |= self.add_used(mem, queue_idx, head, used);
            }
        }
        let remaining = self.queues[queue_idx]
            .as_ref()
            .is_some_and(|queue| !queue.is_empty(mem));
        (served, remaining)
    }

    /// Puts chain `head` of queue `queue_idx` on its used ring with `len`
    /// device-written bytes, and returns whether it did.
    fn add_used(&mut self, mem: &GuestRam, queue_idx: usize, head: u16, len: u32) -> bool {
        self.queues[queue_idx]
            .as_mut()
            .is_some_and(|queue| queue.add_used(mem, head, len))
    }

    /// Returns the size of queue `queue_idx`, or 0 when it is not ready.
    fn queue_size(&self, queue_idx: usize) -> u16 {
        self.queues[queue_idx].as_ref().map_or(0, Queue::size)
    }

    /// Tells the server the size of the smaller ready queue, or 0 with none
    /// ready.
    pub(super) fn publish_ring_size(&mut self) {
        let size = self
            .queues
            .iter()
            .flatten()
            .map(Queue::size)
            .min()
            .unwrap_or(0);
        self.server.set_ring_size(size);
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

    fn activate(
        &mut self,
        _ram: &GuestRam,
        _driver_features: u64,
        queues: Vec<Option<Queue>>,
        interrupt: Arc<Interrupt>,
    ) -> io::Result<()> {
        if let Ok(queues) = <[Option<Queue>; NUM_QUEUES]>::try_from(queues) {
            self.queues = queues;
        }
        self.publish_ring_size();
        self.state = DeviceState::Active(interrupt);
        Ok(())
    }

    // The vCPU is held for the host calls of the chains it serves here, so no
    // request may make one that blocks.
    fn notify(&mut self, ram: &GuestRam, queue: u16) {
        if !self.state.is_active() {
            return;
        }
        self.mark_notified(queue);
        if self.drain_notified_bounded(ram, INLINE_BUDGET) {
            self.pending_wake = self.waker.clone();
        }
    }

    fn reset(&mut self) {
        self.end_session();
    }

    fn take_pending_wake(&mut self) -> Option<Waker> {
        self.pending_wake.take()
    }
}

// The tests of the device drive it through the session's own fixtures, which
// take the server.
#[cfg(test)]
impl std::ops::Deref for VirtioFs {
    type Target = Server;

    fn deref(&self) -> &Server {
        &self.server
    }
}

#[cfg(test)]
impl std::ops::DerefMut for VirtioFs {
    fn deref_mut(&mut self) -> &mut Server {
        &mut self.server
    }
}
