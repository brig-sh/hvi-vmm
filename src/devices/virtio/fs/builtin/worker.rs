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

//! The exports of the macOS virtio-fs devices, as [`attach`] builds them, and
//! the worker thread of each; see [`Worker`].

use std::io;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock, TryLockError};
use std::time::Duration;

use super::budget::VmOpenFiles;
use super::device::{self, Shared, Step, VirtioFs, NUM_QUEUES};
use super::server::{self, Server};
use crate::config::{BootConfig, MIN_EXPORT_OPEN_FILES};
use crate::devices::virtio::QUEUE_MAX_SIZE;
use crate::io_threads::HostWork;
use crate::limits;
use crate::memory::GuestRam;
use crate::sandbox::Thread;
use crate::teardown::StopToken;
use crate::LOG_PREFIX;

/// One virtio-fs export as the macOS backend wires it.
pub(crate) struct Export {
    /// The device behind the transport.
    pub(crate) dev: Arc<Mutex<VirtioFs>>,
    /// The device's FUSE server.
    server: Arc<Mutex<Server>>,
    /// The host directory the device serves.
    pub(crate) root: PathBuf,
    /// Whether the guest may write it.
    pub(crate) writable: bool,
}

/// Builds an export for each share `cfg` names, in order, all drawing on one
/// budget of the VM's open files.
///
/// The open-file limit is raised before the first export, since an export holds
/// a host descriptor for each handle the guest has open. macOS gives a process
/// launched outside a terminal 256, which a build inside the guest exhausts,
/// and the guest then sees I/O errors on unrelated files.
///
/// # Errors
///
/// Errors if a share's directory does not resolve, or its device cannot be
/// made.
// An export's root is resolved once, before any guest request; see clippy.toml.
#[allow(clippy::disallowed_methods)]
pub(crate) fn attach(cfg: &BootConfig) -> io::Result<Vec<Export>> {
    let shares = &cfg.fs_shares;
    if shares.is_empty() {
        return Ok(Vec::new());
    }
    // `BootConfig::check` has refused a VM limit too small for the reserve and
    // the exports' floor by the time `boot` gets here. A process limit that is
    // too small only gets a warning below, since whoever started the process
    // set it.
    let raised = limits::raise_open_files();
    // Read after the raise whether or not it worked: a process that could not
    // raise its limit is the one most likely to be short.
    let usable = limits::usable_open_files();
    match raised {
        Ok(()) => eprintln!("{LOG_PREFIX} open-file limit: {usable}"),
        Err(e) => eprintln!("{LOG_PREFIX} {e}; a busy guest may see EMFILE as I/O errors"),
    }
    let open_files = VmOpenFiles::new(cfg, usable);
    let (reserve, floor) = (open_files.reserve, MIN_EXPORT_OPEN_FILES);
    if open_files.is_floored() {
        eprintln!(
            "{LOG_PREFIX} open-file limit: {usable} is less than the {reserve} descriptors \
             hvi reserves for itself and {floor} for the exports; the exports get {floor} \
             anyway"
        );
    }
    // One budget for every export; see `server::DescriptorBudget`.
    let budget = Arc::new(server::DescriptorBudget::with_bound(
        open_files.budget(),
        open_files.bound,
    ));
    eprintln!(
        "{LOG_PREFIX} virtio-fs: the exports may hold {} of the VM's {} open files \
         together; hvi reserves {reserve} for itself",
        budget.limit(),
        open_files.limit
    );
    let mut exports = Vec::with_capacity(shares.len());
    for (index, share) in shares.iter().enumerate() {
        let root = std::fs::canonicalize(&share.path)?;
        let writable = share.mode.writable();
        eprintln!(
            "{LOG_PREFIX} virtio-fs[{index}]: {} as {:?} ({})",
            root.display(),
            share.tag,
            if writable { "read-write" } else { "read-only" }
        );
        let mut server =
            Server::with_budget(root.clone(), writable, share.cache, &budget, shares.len())?;
        server.set_guest_ids(server::GuestIds {
            uid: share.uid,
            gid: share.gid,
        });
        let dev = VirtioFs::new(server, &share.tag)?;
        exports.push(Export {
            server: Arc::clone(dev.server()),
            dev: Arc::new(Mutex::new(dev)),
            root,
            writable,
        });
    }
    Ok(exports)
}

impl Export {
    /// Queues in `host` the device's worker thread and its readahead workers,
    /// with the stop action that ends the readahead workers and the worker's
    /// hooks for the vCPUs' stop.
    ///
    /// The worker serves the requests in `ram`; see [`Worker`].
    pub(crate) fn queue_threads(&self, ram: &Arc<GuestRam>, host: &mut HostWork) {
        self.dev.lock().unwrap().worker(ram).queue_thread(host);
        let (workers, stop) = device::lock_server(&self.server).readahead_workers();
        for worker in workers {
            host.spawn("virtio-fs readahead", Thread::Vmm, move |_| worker());
        }
        host.on_io_stop(move || stop.stop());
    }

    /// Prints the device's peak handle count, operation counts and times, and
    /// parked-descriptor and readahead counts, as export `index`.
    ///
    /// A worker stuck in a host call at the stop deadline can hold the server,
    /// so the lock is only tried. When the server is held, or a panic poisoned
    /// its lock, one line says so and the statistics are skipped.
    pub(crate) fn report_usage(&self, index: usize) {
        let server = match self.server.try_lock() {
            Ok(server) => server,
            Err(TryLockError::Poisoned(_)) => {
                stderrln!("{LOG_PREFIX} virtio-fs[{index}]: statistics skipped after a panic");
                return;
            }
            Err(TryLockError::WouldBlock) => {
                stderrln!(
                    "{LOG_PREFIX} virtio-fs[{index}]: statistics skipped, the device is still in use"
                );
                return;
            }
        };
        stderrln!(
            "{LOG_PREFIX} virtio-fs[{index}]: peak {} guest handles; the VM's exports may hold \
             {} open files together",
            server.peak_handles(),
            server.descriptor_budget()
        );
        let hist: Vec<String> = server
            .op_stats()
            .into_iter()
            .map(|(o, c, n)| {
                format!(
                    "{}({})={}/{:.1}ms",
                    server::opcode_name(o),
                    o,
                    c,
                    n as f64 / 1e6
                )
            })
            .collect();
        stderrln!("{LOG_PREFIX} virtio-fs[{index}] ops: {}", hist.join(" "));
        match server.parked_stats() {
            Some(parked) => stderrln!("{LOG_PREFIX} virtio-fs[{index}] parked: {parked}"),
            // Nothing is parked, and every open would read as a miss.
            None => stderrln!("{LOG_PREFIX} virtio-fs[{index}] parked: off (cache=none)"),
        }
        let (hits, waits, misses) = server.readahead_stats();
        stderrln!(
            "{LOG_PREFIX} virtio-fs[{index}] readahead: hits={hits} waits={waits} misses={misses}"
        );
    }
}

/// How often the worker retries the SETLKW requests parked on the server, while
/// any is parked.
///
/// Whoever serves a guest holder's unlock retries them at once, so this only
/// bounds the wait on a lock a host process holds. A tick costs one
/// non-blocking lock call per waiter.
const LOCK_RETRY_INTERVAL: Duration = Duration::from_millis(20);

/// The thread that serves the requests of one share that are deferred to it.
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
    fn queue_thread(self, host: &mut HostWork) {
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
    use std::time::Instant;

    use super::*;
    use crate::config::CachePolicy;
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

    // A worker stuck in a host call holds the server past the stop deadline.
    // The report must not wait for it, or `boot` never returns the error that
    // names the worker.
    #[allow(clippy::disallowed_methods)]
    #[test]
    fn usage_report_skips_a_server_another_thread_holds() {
        let dir = std::env::temp_dir().join(format!("hvi-fs-usage-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let root = std::fs::canonicalize(&dir).unwrap();
        let dev = VirtioFs::new(
            Server::new(root.clone(), false, CachePolicy::Auto).unwrap(),
            "share",
        )
        .unwrap();
        let export = Arc::new(Export {
            server: Arc::clone(dev.server()),
            dev: Arc::new(Mutex::new(dev)),
            root,
            writable: false,
        });
        let (held, holding) = std::sync::mpsc::channel();
        let (release, released) = std::sync::mpsc::channel::<()>();
        let worker = {
            let server = Arc::clone(&export.server);
            std::thread::spawn(move || {
                let _server = server.lock().unwrap();
                held.send(()).unwrap();
                let _ = released.recv();
            })
        };
        holding.recv().unwrap();
        let report = {
            let export = Arc::clone(&export);
            std::thread::spawn(move || export.report_usage(0))
        };
        let deadline = Instant::now() + Duration::from_secs(1);
        while !report.is_finished() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(1));
        }
        let finished = report.is_finished();
        release.send(()).unwrap();
        worker.join().unwrap();
        report.join().unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        assert!(finished, "the report waited for the server");
    }
}
