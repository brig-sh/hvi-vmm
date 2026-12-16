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

//! The worker thread of an built-in virtio-fs device; see [`Worker`].

use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use super::device::{self, Shared, Step, NUM_QUEUES};
use super::server::Server;
use crate::devices::virtio::QUEUE_MAX_SIZE;
use crate::io_threads::HostWork;
use crate::memory::GuestRam;
use crate::sandbox::Thread;
use crate::teardown::StopToken;

/// How often the worker retries the SETLKW requests parked on the server, while
/// any is parked.
///
/// Whoever serves a guest holder's unlock retries them at once, so this only
/// bounds the wait on a lock a host process holds. A tick costs one
/// non-blocking lock call per waiter.
const LOCK_RETRY_INTERVAL: Duration = Duration::from_millis(20);

/// The thread that serves the requests of one share that the vCPUs leave to it.
///
/// The worker takes the server's lock for one request at a time, so a vCPU that
/// notifies between two of them finds the server free. It makes the host calls
/// of a slow request with the server unlocked. The worker never takes the
/// transport's device lock.
///
/// It begins the FUSE session of each activation and ends the one before it,
/// with the host calls that closing the guest's files takes.
pub(crate) struct Worker {
    /// The FUSE server.
    server: Arc<Mutex<Server>>,
    /// The state the worker shares with the device.
    shared: Arc<Shared>,
    /// The guest RAM the queues and the requests are in.
    ram: Arc<GuestRam>,
    /// The session of the activation the device was in at the vCPUs' stop.
    ///
    /// It is unset until the stop, and `None` when the device was not active
    /// then.
    stop_session: Arc<OnceLock<Option<u64>>>,
}

impl Worker {
    /// Returns the worker of the device that `server` and `shared` belong to.
    pub(super) fn new(
        server: &Arc<Mutex<Server>>,
        shared: &Arc<Shared>,
        ram: &Arc<GuestRam>,
    ) -> Self {
        Self {
            server: Arc::clone(server),
            shared: Arc::clone(shared),
            ram: Arc::clone(ram),
            stop_session: Arc::new(OnceLock::new()),
        }
    }

    /// Returns the hook for the vCPUs' stop, which takes the queues back for
    /// good.
    ///
    /// It notes the activation the device was in, for the end of
    /// [`run`](Self::run). The hook can run again after the stop, and the first
    /// note stays.
    fn vcpu_stop_hook(&self) -> impl Fn() + Send + Sync + 'static {
        let shared = Arc::clone(&self.shared);
        let stop_session = Arc::clone(&self.stop_session);
        move || {
            let session = shared.take_at_stop().map(|active| active.session());
            let _ = stop_session.set(session);
        }
    }

    /// Queues the worker's thread in `host`, with its hooks for the vCPUs'
    /// stop.
    ///
    /// The first hook waits for the worker's last pass over the queues, and the
    /// second is [`vcpu_stop_hook`](Self::vcpu_stop_hook).
    pub(super) fn queue_thread(self, host: &mut HostWork) {
        let server = Arc::clone(&self.server);
        self.shared
            .queue_last_pass_wait(host, &self.ram, move |shared, ram| {
                device::wait_for_last_pass(shared, &server, ram)
            });
        host.on_vcpu_stop(self.vcpu_stop_hook());
        host.spawn("virtio-fs worker", Thread::Vmm, move |stop| self.run(&stop));
    }

    /// Serves the queues each time the worker is woken, until the I/O threads'
    /// stop.
    ///
    /// While a SETLKW is parked the worker also wakes every
    /// [`LOCK_RETRY_INTERVAL`] to retry it.
    fn run(&self, stop: &StopToken) {
        let mut waiting = false;
        loop {
            let wake = self.shared.wake(0);
            let alive = if waiting {
                wake.wait_timeout(stop, LOCK_RETRY_INTERVAL)
            } else {
                wake.wait(stop)
            };
            if !alive {
                break;
            }
            waiting = self.serve();
        }
        // A reset can come right before the vCPUs' stop, and the stop of the
        // I/O threads can then reach the worker before the reset's wake. The
        // worker ends the session of the activation the reset ended here, which
        // removes its unlinked temporary files from the export. The session of
        // the activation the device was stopped in stays, and the exit of the
        // process closes the guest's files.
        if let Some(stop_session) = self.stop_session.get() {
            self.serving().end_stale_session(*stop_session);
        }
    }

    /// Serves the queues until they are empty, and returns whether a SETLKW is
    /// left parked.
    fn serve(&self) -> bool {
        self.serving().serve()
    }

    /// Returns what the worker serves the queues with.
    fn serving(&self) -> ServeContext<'_> {
        ServeContext {
            server: &self.server,
            shared: &self.shared,
            ram: &self.ram,
        }
    }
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
                let mut server = device::lock_server(self.server);
                let step = device::serve_deferred(self.shared, &mut server, self.ram);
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
                    if !device::has_chain(self.shared, self.ram, queue_idx) {
                        break;
                    }
                    let mut server = device::lock_server(self.server);
                    let step =
                        device::serve_next(self.shared, &mut server, self.ram, queue_idx, false);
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
                let mut server = device::lock_server(self.server);
                let waiting = device::retry_lock_waiters(self.shared, &mut server, self.ram);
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
                device::run_slow_request(self.shared, self.server, self.ram, *pending);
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
        let mut server = device::lock_server(self.server);
        match current {
            Some((session, _)) if server.session() == Some(session) => {}
            Some((session, ring_size)) => server.begin_session(session, ring_size),
            None if server.session().is_some() => server.end_session(),
            None => {}
        }
    }

    /// Ends the server's session, unless it has none or it is `current`.
    fn end_stale_session(&self, current: Option<u64>) {
        let mut server = device::lock_server(self.server);
        if server.session().is_some() && server.session() != current {
            server.end_session();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::CachePolicy;
    use crate::devices::virtio::fs::builtin::device::VirtioFs;
    use crate::devices::virtio::mmio::testing;
    use crate::devices::virtio::Device as _;
    use crate::teardown::StopSource;

    // The guest resets the share as it powers off, and the stop can reach the
    // worker before the wake of that reset does.
    #[allow(clippy::disallowed_methods)]
    #[test]
    fn worker_ends_the_session_when_the_stop_overtakes_a_reset() {
        let dir = std::env::temp_dir().join(format!("hvi-fs-stop-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let root = std::fs::canonicalize(&dir).unwrap();
        let mut dev = VirtioFs::new(
            Server::new(root, false, CachePolicy::Auto).unwrap(),
            "share",
        )
        .unwrap();
        let ram = Arc::new(GuestRam::from_ranges(&[(0x4000_0000, 0x1000)]));
        dev.activate(&ram, 0, vec![None, None], testing::enabled_interrupt().0)
            .unwrap();
        let worker = dev.worker(&ram);
        worker.serve();
        assert!(dev.lock().session().is_some());

        let source = StopSource::new().unwrap();
        source.request_stop();
        dev.reset();
        worker.vcpu_stop_hook()();
        worker.run(&source.token());
        assert!(dev.lock().session().is_none());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[allow(clippy::disallowed_methods)]
    #[test]
    fn worker_ends_the_session_of_a_reset_before_a_new_activation_and_the_stop() {
        let dir = std::env::temp_dir().join(format!("hvi-fs-stop-again-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let root = std::fs::canonicalize(&dir).unwrap();
        let mut dev = VirtioFs::new(
            Server::new(root, false, CachePolicy::Auto).unwrap(),
            "share",
        )
        .unwrap();
        let ram = Arc::new(GuestRam::from_ranges(&[(0x4000_0000, 0x1000)]));
        dev.activate(&ram, 0, vec![None, None], testing::enabled_interrupt().0)
            .unwrap();
        let worker = dev.worker(&ram);
        worker.serve();
        dev.reset();
        dev.activate(&ram, 0, vec![None, None], testing::enabled_interrupt().0)
            .unwrap();

        let source = StopSource::new().unwrap();
        source.request_stop();
        worker.vcpu_stop_hook()();
        worker.run(&source.token());
        assert!(dev.lock().session().is_none());
        let _ = std::fs::remove_dir_all(dir);
    }

    // The stop makes no host calls for a session the guest left open: the
    // process is about to exit, and a close can block on a file system that
    // hangs.
    #[allow(clippy::disallowed_methods)]
    #[test]
    fn worker_leaves_the_session_at_a_stop_without_a_reset() {
        let dir = std::env::temp_dir().join(format!("hvi-fs-stop-alone-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let root = std::fs::canonicalize(&dir).unwrap();
        let mut dev = VirtioFs::new(
            Server::new(root, false, CachePolicy::Auto).unwrap(),
            "share",
        )
        .unwrap();
        let ram = Arc::new(GuestRam::from_ranges(&[(0x4000_0000, 0x1000)]));
        dev.activate(&ram, 0, vec![None, None], testing::enabled_interrupt().0)
            .unwrap();
        let worker = dev.worker(&ram);
        worker.serve();

        // The hooks can run twice, and a pass can run after them: a slow
        // request that ends, or the retry of a parked lock request.
        let hook = worker.vcpu_stop_hook();
        hook();
        hook();
        worker.serve();
        assert!(dev.lock().session().is_some());

        let source = StopSource::new().unwrap();
        source.request_stop();
        worker.run(&source.token());
        assert!(dev.lock().session().is_some());
        let _ = std::fs::remove_dir_all(dir);
    }
}
