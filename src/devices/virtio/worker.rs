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
use std::time::Duration;

use super::wake::WorkerWake;
use crate::events::{CapturedEvent, Ledger};
use crate::io_threads::HostWork;
use crate::memory::GuestRam;
use crate::plugin::IoSink;

/// How long a reset or the vCPUs' stop waits for a worker's last pass.
pub(in crate::devices::virtio) const LAST_PASS_TIMEOUT: Duration = Duration::from_millis(100);

/// The state a device and its worker share.
///
/// `A` is what an activation hands the worker: the device's queues and the
/// interrupt they raise.
///
/// Calls in flight outside the lock are counted with
/// [`begin_call`](Self::begin_call) and [`end_call`](Self::end_call), and
/// [`reset`](Self::reset) waits for them. A worker with none asks nothing of a
/// reset, and a device whose guest may leave it work asks the worker for a last
/// pass with [`wait_for_last_pass`](Self::wait_for_last_pass).
///
/// The state's lock is never held across a call to the device's backend or to a
/// plugin's sink. It is taken after the lock that orders the records and before
/// the lock of the device's interrupt.
pub(crate) struct Shared<A> {
    /// The state the device and its worker change under one lock.
    state: Mutex<State<A>>,
    /// The condition notified when a call leaves flight, when the worker ends a
    /// last pass and when the vCPUs stop.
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
    /// The number of calls begun with [`Shared::begin_call`] and not ended with
    /// [`Shared::end_call`].
    in_flight: u32,
    /// The records the worker captured that are not in the ledger yet.
    pub(in crate::devices::virtio) events: Vec<CapturedEvent>,
    /// Whether the vCPUs have stopped.
    stopped: bool,
    /// The number of last passes [`Shared::wait_for_last_pass`] asked the
    /// worker for.
    last_passes_requested: u64,
    /// The latest of them the worker has ended.
    last_passes_ended: u64,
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
                last_passes_requested: 0,
                last_passes_ended: 0,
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
    /// It returns once no call is in flight or the vCPUs have stopped. A call
    /// in flight is completed only while the device is active, so once none is
    /// in flight, nothing of the reset device reaches guest RAM or a used ring.
    /// When the vCPUs' stop ends the wait instead, [`stop`](Self::stop)
    /// describes what still reaches guest RAM.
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

    /// Queues in `host` the hook for the vCPUs' stop, which takes the queues
    /// back for good with [`stop`](Self::stop) and writes the pending records
    /// to `ledger`.
    pub(in crate::devices::virtio) fn queue_vcpu_stop(
        self: &Arc<Self>,
        host: &mut HostWork,
        ledger: &Arc<Ledger>,
    ) where
        A: Send + 'static,
    {
        let shared = Arc::clone(self);
        let ledger = Arc::clone(ledger);
        host.on_vcpu_stop(move || {
            shared.stop();
            shared.record_pending(&ledger);
        });
    }

    /// Queues in `host` a hook for the vCPUs' stop that calls `wait`, which
    /// asks the worker for its last pass.
    ///
    /// It must be queued ahead of the hook that calls [`stop`](Self::stop),
    /// which ends every wait for a last pass. The hook lives as long as the
    /// vCPUs' handle, which can outlive the VM, so it holds `ram` weakly and
    /// does nothing once it is gone.
    pub(in crate::devices::virtio) fn queue_last_pass_wait(
        self: &Arc<Self>,
        host: &mut HostWork,
        ram: &Arc<GuestRam>,
        wait: impl Fn(&Self, &GuestRam) + Send + Sync + 'static,
    ) where
        A: Send + Sync + 'static,
    {
        let (shared, ram) = (Arc::clone(self), Arc::downgrade(ram));
        host.on_vcpu_stop(move || {
            if let Some(ram) = ram.upgrade() {
                wait(&shared, &ram);
            }
        });
    }

    /// Asks the worker for a last pass over the queues and waits for it up to
    /// `limit`, when `pending` finds work in the activation that the worker has
    /// not finished.
    ///
    /// The wait ends when the worker ends a pass that began after the call,
    /// when the vCPUs stop, or at `limit`. It does not wait on a device that is
    /// not active or once the vCPUs have stopped.
    pub(in crate::devices::virtio) fn wait_for_last_pass(
        &self,
        pending: impl FnOnce(&A) -> bool,
        limit: Duration,
    ) {
        let mut state = self.lock();
        if state.stopped || !state.active.as_ref().is_some_and(pending) {
            return;
        }
        state.last_passes_requested += 1;
        let asked = state.last_passes_requested;
        for wake in &self.wakes {
            wake.signal();
        }
        drop(
            self.idle
                .wait_timeout_while(state, limit, |state| {
                    state.last_passes_ended < asked && !state.stopped
                })
                .unwrap_or_else(PoisonError::into_inner),
        );
    }

    /// Returns the number of the latest last pass asked for, or `None` when the
    /// worker has ended it.
    ///
    /// A pass that begins after this call serves every wait up to that number.
    pub(in crate::devices::virtio) fn pending_last_pass(&self) -> Option<u64> {
        let state = self.lock();
        (state.last_passes_ended < state.last_passes_requested)
            .then_some(state.last_passes_requested)
    }

    /// Ends the wait for each last pass up to number `pass`.
    pub(in crate::devices::virtio) fn end_last_pass(&self, pass: u64) {
        let mut state = self.lock();
        state.last_passes_ended = state.last_passes_ended.max(pass);
        self.idle.notify_all();
    }

    /// Takes back what the activation handed over, for good.
    ///
    /// It also frees a vCPU that waits in [`reset`](Self::reset) or in
    /// [`wait_for_last_pass`](Self::wait_for_last_pass). A wait in `reset`
    /// would otherwise hold up the vCPUs' stop for as long as a slow backend
    /// takes. A call in flight that writes guest RAM still does so after the
    /// reset returns, while the VM is ending.
    pub(in crate::devices::virtio) fn stop(&self) {
        drop(self.take_at_stop());
    }

    /// Returns what [`stop`](Self::stop) takes back, or `None` when the device
    /// was not active or the vCPUs had stopped already.
    ///
    /// It stops the device as `stop` does.
    pub(in crate::devices::virtio) fn take_at_stop(&self) -> Option<A> {
        let mut state = self.lock();
        state.stopped = true;
        let active = state.active.take();
        self.idle.notify_all();
        active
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
        let report = ledger.add_captured(&events);
        drop(recording);
        report.print();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Returns the state of a device with one queue, activated.
    fn active() -> Shared<()> {
        let shared = Shared::new(1).unwrap();
        shared.activate(Some(()));
        shared
    }

    /// Returns the number of the last pass asked of the worker of `shared`,
    /// once a wait for one has begun.
    fn requested_last_pass(shared: &Shared<()>) -> u64 {
        loop {
            if let Some(pass) = shared.pending_last_pass() {
                return pass;
            }
            std::thread::yield_now();
        }
    }

    /// A limit far longer than a test may run, so only the event under test
    /// ends a wait in time.
    const LIMIT: Duration = Duration::from_secs(600);

    /// Asserts that less than a tenth of [`LIMIT`] has passed since `start`.
    fn assert_ended_early(start: std::time::Instant) {
        assert!(start.elapsed() < LIMIT / 10, "the wait ran to its limit");
    }

    #[test]
    fn wait_for_the_last_pass_ends_when_the_worker_ends_it() {
        let shared = active();
        let start = std::time::Instant::now();
        std::thread::scope(|scope| {
            let wait = scope.spawn(|| shared.wait_for_last_pass(|()| true, LIMIT));
            let pass = requested_last_pass(&shared);
            shared.end_last_pass(pass);
            wait.join().unwrap();
        });
        assert_ended_early(start);
        assert_eq!(shared.pending_last_pass(), None);
    }

    // The worker ends a pass that began before the second wait did, and no pass
    // after it, so the second wait runs to its limit.
    #[test]
    fn wait_for_the_last_pass_outlasts_a_pass_asked_for_earlier() {
        let shared = active();
        let limit = Duration::from_millis(50);
        std::thread::scope(|scope| {
            let first = scope.spawn(|| shared.wait_for_last_pass(|()| true, LIMIT));
            let pass = requested_last_pass(&shared);
            let second = scope.spawn(|| {
                let start = std::time::Instant::now();
                shared.wait_for_last_pass(|()| true, limit);
                start.elapsed()
            });
            while shared.pending_last_pass() == Some(pass) {
                std::thread::yield_now();
            }
            shared.end_last_pass(pass);
            first.join().unwrap();
            assert!(second.join().unwrap() >= limit);
        });
    }

    #[test]
    fn wait_for_the_last_pass_ends_when_the_vcpus_stop() {
        let shared = active();
        let start = std::time::Instant::now();
        std::thread::scope(|scope| {
            let wait = scope.spawn(|| shared.wait_for_last_pass(|()| true, LIMIT));
            requested_last_pass(&shared);
            shared.stop();
            wait.join().unwrap();
        });
        assert_ended_early(start);
    }

    #[test]
    fn no_last_pass_is_asked_for_with_nothing_pending_or_after_the_stop() {
        let shared = active();
        shared.wait_for_last_pass(|()| false, LIMIT);
        assert_eq!(shared.pending_last_pass(), None);
        shared.stop();
        shared.wait_for_last_pass(|()| true, LIMIT);
        assert_eq!(shared.pending_last_pass(), None);
    }
}
