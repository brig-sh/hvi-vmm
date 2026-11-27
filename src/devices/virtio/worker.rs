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

//! The state a virtio device shares with its worker thread.

use std::io;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};

use super::wake::WorkerWake;
use crate::events::{CapturedEvent, Ledger};
use crate::plugin::IoSink;

/// The state a device and its worker share.
///
/// `A` is what an activation hands the worker: the device's queues and the
/// interrupt they raise.
///
/// The state's lock is never held across a call to the device's backend or to a
/// plugin's sink. It is taken after the lock that orders the records and before
/// the lock of the device's interrupt.
pub(crate) struct Shared<A> {
    /// The state the device and its worker change under one lock.
    state: Mutex<State<A>>,
    /// The condition notified when a call leaves flight and when the vCPUs
    /// stop.
    idle: Condvar,
    /// What wakes the worker, one for each queue, in queue order.
    wakes: Box<[WorkerWake]>,
    /// The lock a thread holds while it moves the pending records to the
    /// ledger, so the worker and the vCPUs' stop add them in the order the
    /// worker captured them.
    recording: Mutex<()>,
}

/// The state behind the lock of [`Shared`].
pub(crate) struct State<A> {
    /// What the activation handed over, from activation until a reset or the
    /// vCPUs' stop.
    pub(in crate::devices::virtio) active: Option<A>,
    /// The sink the worker also feeds, when a plugin installed one.
    pub(in crate::devices::virtio) sink: Option<Arc<dyn IoSink>>,
    /// The number of calls a worker began with [`Shared::begin_call`] and has
    /// not ended with [`Shared::end_call`].
    in_flight: u32,
    /// The records the worker captured that are not in the ledger yet.
    pub(in crate::devices::virtio) events: Vec<CapturedEvent>,
    /// Whether the vCPUs have stopped.
    stopped: bool,
}

impl<A> State<A> {
    /// Returns whether the vCPUs have stopped.
    pub(in crate::devices::virtio) fn is_stopped(&self) -> bool {
        self.stopped
    }

    /// Returns the number of calls in flight.
    #[cfg(test)]
    pub(in crate::devices::virtio) fn in_flight(&self) -> u32 {
        self.in_flight
    }
}

impl<A> Shared<A> {
    /// Returns the state of a device the driver has not activated, with a wake
    /// for each of its `queues`.
    ///
    /// # Errors
    ///
    /// Errors if a wake cannot be made.
    pub(in crate::devices::virtio) fn new(queues: usize) -> io::Result<Self> {
        Ok(Self {
            state: Mutex::new(State {
                active: None,
                sink: None,
                in_flight: 0,
                events: Vec::new(),
                stopped: false,
            }),
            idle: Condvar::new(),
            wakes: (0..queues)
                .map(|_| WorkerWake::new())
                .collect::<io::Result<_>>()?,
            recording: Mutex::new(()),
        })
    }

    /// Returns the wake of `queue`.
    ///
    /// # Panics
    ///
    /// Panics if the device has no such queue.
    pub(in crate::devices::virtio) fn wake(&self, queue: u16) -> &WorkerWake {
        &self.wakes[usize::from(queue)]
    }

    /// Returns the state, locked, whether or not a panic poisoned the lock.
    ///
    /// A worker that panics under the lock poisons it, and the vCPUs' stop
    /// still has to free a vCPU waiting in a reset.
    pub(in crate::devices::virtio) fn lock(&self) -> MutexGuard<'_, State<A>> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Hands `active` to the worker, unless the vCPUs have stopped.
    pub(in crate::devices::virtio) fn activate(&self, active: Option<A>) {
        let mut state = self.lock();
        if !state.stopped {
            state.active = active;
        }
    }

    /// Takes back what the activation handed over.
    ///
    /// It returns once no call is in flight or the vCPUs have stopped. The
    /// worker completes a call in flight only while the device is active, so
    /// once none is in flight, nothing of the reset device reaches guest RAM or
    /// a used ring. When the vCPUs' stop ends the wait instead,
    /// [`stop`](Self::stop) describes what still reaches guest RAM.
    pub(in crate::devices::virtio) fn reset(&self) {
        let mut state = self.lock();
        state.active = None;
        while state.in_flight > 0 && !state.stopped {
            state = self
                .idle
                .wait(state)
                .unwrap_or_else(PoisonError::into_inner);
        }
    }

    /// Takes back what the activation handed over, for good.
    ///
    /// It also frees a vCPU that waits in [`reset`](Self::reset). The vCPUs'
    /// stop calls it, since a vCPU waiting for a slow backend would otherwise
    /// hold up the stop. A call in flight that writes guest RAM still does so
    /// after the reset returns, while the VM is ending.
    pub(in crate::devices::virtio) fn stop(&self) {
        let mut state = self.lock();
        state.stopped = true;
        state.active = None;
        self.idle.notify_all();
    }

    /// Counts one more call in flight, under the lock `state` was returned by.
    ///
    /// [`end_call`](Self::end_call) takes it off again.
    pub(in crate::devices::virtio) fn begin_call(&self, state: &mut State<A>) {
        state.in_flight += 1;
    }

    /// Takes one call out of flight, under the lock `state` was returned by.
    pub(in crate::devices::virtio) fn end_call(&self, state: &mut State<A>) {
        state.in_flight -= 1;
        self.idle.notify_all();
    }

    /// Adds the pending records to `ledger`.
    ///
    /// The records leave the state only here, under a lock of their own, so
    /// each is added once and in the order the worker captured it, whichever
    /// thread adds it. The state's lock is released before the ledger is
    /// called, and both locks before a line about a full ledger is printed.
    pub(in crate::devices::virtio) fn record_pending(&self, ledger: &Ledger) {
        let recording = self
            .recording
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let events = std::mem::take(&mut self.lock().events);
        let report = ledger.captured_unreported(&events);
        drop(recording);
        report.print();
    }
}
