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
//! otherwise; see [`ServeContext`]. A vCPU's notification only tries the
//! server's lock, and does not wait for the worker. The vCPU takes a slow
//! request off the queue too and defers it to the worker, so the chains behind
//! it are served. The worker runs a slow request's host work with no lock held;
//! see [`slow::Request`](super::server::slow::Request). The request stays in
//! flight meanwhile. A reset waits for it until the step in progress ends, and
//! the worker abandons the request there.

use std::io;
#[cfg(test)]
use std::os::fd::{AsFd, AsRawFd};
#[cfg(test)]
use std::sync::MutexGuard;
use std::sync::{Arc, Mutex};

use super::queues::{Active, ChainOutcome, ServeContext, Shared};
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
const INLINE_BUDGET: u16 = 8;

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

    /// Returns what the queues are served with.
    fn serve_context<'a>(&'a self, ram: &'a GuestRam) -> ServeContext<'a> {
        ServeContext::new(&self.server, &self.shared, ram)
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
        let context = self.serve_context(ram);
        let Some(mut locked) = context.try_lock_server() else {
            self.shared.wake(0).signal();
            return;
        };
        let session = locked.session();
        let mut served = false;
        let mut left = false;
        for _ in 0..INLINE_BUDGET {
            match locked.serve_next_quick(queue_idx) {
                ChainOutcome::Served => served = true,
                // The worker retries a parked lock request on its tick.
                ChainOutcome::Deferred | ChainOutcome::Parked => left = true,
                // The chain and the ones behind it wait for the worker.
                ChainOutcome::Full => {
                    left = true;
                    break;
                }
                ChainOutcome::Idle => break,
                // A request with slow work is deferred to the worker before it
                // is served, and only the worker waits for a listing.
                ChainOutcome::Slow(_) => unreachable!("a vCPU served a request with slow work"),
            }
        }
        // The parked lock requests are retried in every exit that gets the
        // server. A guest holder's unlock is then answered at once, and a host
        // process's unlock is seen during a slow request too.
        locked.retry_lock_waiters();
        drop(locked);
        if served {
            self.shared.raise_interrupt(session);
        }
        if left || self.shared.has_chain(ram, queue_idx) {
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
        self.serve_context(ram).serve()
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

#[cfg(test)]
#[allow(clippy::disallowed_methods)]
mod tests {
    use std::fs;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    use super::super::server::testing::numbers::*;
    use super::super::server::testing::*;
    use super::*;
    use crate::devices::virtio::mmio::testing::{self, Rings};
    use crate::devices::virtio::{
        Device as _, VIRTQ_DESC_F_INDIRECT, VIRTQ_DESC_F_NEXT, VIRTQ_DESC_F_WRITE,
    };

    #[test]
    fn common_registers_follow_virtio_1_2() {
        let (dir, dev) = fixture();
        let base = 0x4000_0000u64;
        let mem = Arc::new(GuestRam::from_ranges(&[(base, 0x4000)]));
        let rings = Rings {
            size: 8,
            desc_table: base,
            avail_ring: base + 0x1000,
            used_ring: base + 0x2000,
        };
        let dev = VirtioFs::new(dev, "rootfs").unwrap();
        testing::assert_common_registers(dev, &mem, rings);
        let _ = fs::remove_dir_all(dir);
    }

    // The worker can find the device activated again before it has looked at
    // the reset in between. It still ends the session first, so a request
    // parked in the old one reaches no ring of the new one.
    #[test]
    fn activation_right_after_a_reset_begins_a_new_session() {
        let (dir, mut dev) = fixture_with_access(true);
        fs::write(dir.join("f"), b"").unwrap();
        let node = lookup_node(&mut dev, FUSE_ROOT_ID, b"f");
        let holder = open_rw(&mut dev, node);
        let waiter = open_rw(&mut dev, node);
        let out = dev.handle_fuse(
            &request(SETLK, node, &whole_file_write_lock(holder, true)),
            4096,
        );
        assert_eq!(out[4..8], [0; 4], "the holder takes the flock");

        let (mut dev, mem, (desc, avail, used), _) = park_a_setlkw(dev, waiter, node, true);
        dev.reset();
        mem.write_u16(avail + 2, 0).unwrap();
        set_ready_queue(&mut dev, &mem, 16, desc, avail, used);
        assert!(!dev.lock().has_lock_waiters());
        assert_eq!(open_handle_count(&dev.lock()), 0);
        assert_eq!(mem.read_u16(used + 2).unwrap(), 0);
        let _ = fs::remove_dir_all(dir);
    }

    // Linux lays a request out in an indirect table when the device offers
    // `VIRTIO_RING_F_INDIRECT_DESC`.
    #[test]
    fn request_in_an_indirect_table_is_served() {
        let (dir, mut dev) = fixture_with_access(true);
        fs::write(dir.join("f"), b"hello").unwrap();
        let node = lookup_node(&mut dev, FUSE_ROOT_ID, b"f");
        let fh = open_rw(&mut dev, node);

        let base = 0x4000_0000u64;
        let mem = GuestRam::from_ranges(&[(base, 0x10000)]);
        let (desc, avail, used) = (base, base + 0x100, base + 0x200);
        let (in_buf, out, table) = (base + 0x1000, base + 0x2000, base + 0x3000);
        let mut dev = VirtioFs::new(dev, "rootfs").unwrap();
        assert_ne!(
            dev.features() & (1 << virtio_bindings::virtio_ring::VIRTIO_RING_F_INDIRECT_DESC),
            0
        );
        set_ready_queue(&mut dev, &mem, 8, desc, avail, used);

        let mut req = fuse_in_header(80, READ, 0x1234, node);
        let mut args = vec![0u8; 40];
        args[0..8].copy_from_slice(&fh.to_le_bytes());
        args[16..20].copy_from_slice(&5u32.to_le_bytes());
        req.extend_from_slice(&args);
        mem.write(in_buf, &req).unwrap();
        write_desc(
            &mem,
            table,
            0,
            in_buf,
            req.len() as u32,
            VIRTQ_DESC_F_NEXT,
            1,
        );
        write_desc(
            &mem,
            table,
            1,
            out,
            OUT_HEADER_LEN as u32 + 5,
            VIRTQ_DESC_F_WRITE,
            0,
        );
        write_desc(&mem, desc, 0, table, 2 * 16, VIRTQ_DESC_F_INDIRECT, 0);
        notify_head(&mut dev, &mem, avail, 0);

        assert_eq!(mem.read_u16(used + 2).unwrap(), 1);
        let mut got = [0u8; 5];
        mem.read(out + OUT_HEADER_LEN as u64, &mut got).unwrap();
        assert_eq!(&got, b"hello");
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn concurrent_notifies_during_a_drain_leave_nothing_stranded() {
        const REQS: u16 = 64;
        const QUEUE_SIZE: u32 = 128;
        // A GETATTR reply is well under 0x200 bytes, so it cannot reach the
        // next request's input buffer.
        const STRIDE: u64 = 0x400;

        let (dir, dev) = fixture();
        let dev = Arc::new(Mutex::new(VirtioFs::new(dev, "rootfs").unwrap()));

        let base = 0x4000_0000u64;
        let mem = Arc::new(GuestRam::from_ranges(&[(base, 0x20000)]));
        let (desc, avail, used) = (base, base + 0x1000, base + 0x2000);
        let bufs = base + 0x4000;

        {
            let mut d = dev.lock().unwrap();
            set_ready_queue(&mut d, &mem, QUEUE_SIZE, desc, avail, used);
        }

        // The chains are laid out once. Only the avail and used rings move as
        // requests are published and served.
        for i in 0..REQS {
            let head = i * 2;
            let in_buf = bufs + u64::from(i) * STRIDE;
            let out_buf = in_buf + STRIDE / 2;
            let req = request(GETATTR, FUSE_ROOT_ID, &[]);
            mem.write(in_buf, &req).unwrap();
            write_desc(
                &mem,
                desc,
                head,
                in_buf,
                req.len() as u32,
                VIRTQ_DESC_F_NEXT,
                head + 1,
            );
            write_desc(
                &mem,
                desc,
                head + 1,
                out_buf,
                (STRIDE / 2) as u32,
                VIRTQ_DESC_F_WRITE,
                0,
            );
        }

        let stop = Arc::new(AtomicBool::new(false));

        // Stands in for the vCPU thread. It publishes one request at a time and
        // notifies the queue after each, and the notify serves the request when
        // the worker does not have the server.
        let producer = {
            let dev = Arc::clone(&dev);
            let mem = Arc::clone(&mem);
            std::thread::spawn(move || {
                for i in 0..REQS {
                    mem.write_u16(avail + 4 + u64::from(i) * 2, i * 2).unwrap();
                    mem.write_u16(avail + 2, i + 1).unwrap(); // avail.idx
                    dev.lock().unwrap().notify(&mem, REQ_QUEUE);
                    std::thread::yield_now();
                }
            })
        };

        // Stands in for the worker thread, which serves without the device's
        // lock.
        let drainer = {
            let (server, shared) = dev.lock().unwrap().serving_parts();
            let mem = Arc::clone(&mem);
            let stop = Arc::clone(&stop);
            std::thread::spawn(move || {
                let context = ServeContext::new(&server, &shared, &mem);
                while !stop.load(Ordering::Relaxed) {
                    context.serve();
                    std::thread::yield_now();
                }
                // Stands in for the pass that the wake of the last notify
                // starts. It sees every notify the producer made, since
                // `producer.join()` happens before `stop.store` below.
                context.serve();
            })
        };

        producer.join().unwrap();
        stop.store(true, Ordering::Relaxed);
        drainer.join().unwrap();

        assert_eq!(
            mem.read_u16(used + 2).unwrap(),
            REQS,
            "every published request must be serviced exactly once, none \
             stranded, none double-serviced"
        );
        let _ = fs::remove_dir_all(dir);
    }

    // The requests a vCPU handed to the worker hold chains of the queues the
    // reset takes back. One that outlived the reset would be answered into the
    // ring the driver lays out next.
    #[test]
    fn reset_drops_the_requests_deferred_to_the_worker() {
        let (dir, mut dev, mem, used, _) = device_with_a_sync_queued();
        dev.notify(&mem, REQ_QUEUE);
        assert!(dev.lock().has_deferred(), "the sync waits for the worker");

        dev.reset();
        let base = 0x4000_0000u64;
        let (desc, avail) = (base, base + 0x100);
        mem.write_u16(avail + 2, 0).unwrap();
        mem.write_u16(used + 2, 0).unwrap();
        set_ready_queue(&mut dev, &mem, 16, desc, avail, used);
        assert!(!dev.lock().has_deferred());
        assert_eq!(mem.read_u16(used + 2).unwrap(), 0);
        let _ = fs::remove_dir_all(dir);
    }

    // A driver that makes one chain available again and again gets no request
    // kept for each time. What the server does not keep stays on the queue, and
    // the worker serves it there.
    #[test]
    fn vcpu_leaves_no_more_requests_than_the_queue_has_entries() {
        let (dir, mut dev, mem, used, _) = device_with_a_sync_queued();
        let avail = 0x4000_0000u64 + 0x100;
        // The ring of 16 entries names the sync's chain 16 times, and then 16
        // times more.
        for slot in 0..16u64 {
            mem.write_u16(avail + 4 + slot * 2, 0).unwrap();
        }
        mem.write_u16(avail + 2, 16).unwrap();
        dev.notify(&mem, REQ_QUEUE);
        dev.notify(&mem, REQ_QUEUE);
        assert!(!dev.lock().can_defer(16), "the vCPU kept 16 for the worker");
        mem.write_u16(avail + 2, 32).unwrap();
        dev.notify(&mem, REQ_QUEUE);
        assert!(
            dev.lock().can_defer(17),
            "more were kept than a queue holds"
        );
        assert_eq!(mem.read_u16(used + 2).unwrap(), 0);

        dev.drain_notified(&mem);
        assert_eq!(
            mem.read_u16(used + 2).unwrap(),
            32,
            "each chain made available is answered once"
        );
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn driver_failure_ends_the_session() {
        let (dir, mut dev, mem, used, _) = device_with_a_sync_queued();
        dev.driver_failed();
        assert!(dev.take_wake(), "the worker ends the session");
        dev.notify(&mem, REQ_QUEUE);
        dev.drain_notified(&mem);
        assert_eq!(mem.read_u16(used + 2).unwrap(), 0);
        assert_eq!(open_handle_count(&dev.lock()), 0);
        let _ = fs::remove_dir_all(dir);
    }

    /// Publishes `count` independent READ chains of 5 bytes of `fh` on the ring
    /// at `desc` and `avail`.
    ///
    /// Each chain is a request descriptor followed by a writable reply
    /// descriptor. Chain `i` reads its request from `base + 0x1000 + i * 0x200`
    /// and writes its reply to `base + 0x8000 + i * 0x200`.
    fn publish_reads(
        mem: &GuestRam,
        (desc, avail): (u64, u64),
        base: u64,
        node: u64,
        fh: u64,
        count: u16,
    ) {
        for i in 0..count {
            let in_buf = base + 0x1000 + u64::from(i) * 0x200;
            let out = base + 0x8000 + u64::from(i) * 0x200;
            let mut req = fuse_in_header(80, READ, 0x100 + u64::from(i), node);
            let mut args = vec![0u8; 40];
            args[0..8].copy_from_slice(&fh.to_le_bytes());
            args[16..20].copy_from_slice(&5u32.to_le_bytes());
            req.extend_from_slice(&args);
            mem.write(in_buf, &req).unwrap();
            write_desc(
                mem,
                desc,
                i * 2,
                in_buf,
                req.len() as u32,
                VIRTQ_DESC_F_NEXT,
                i * 2 + 1,
            );
            write_desc(
                mem,
                desc,
                i * 2 + 1,
                out,
                OUT_HEADER_LEN as u32 + 5,
                VIRTQ_DESC_F_WRITE,
                0,
            );
            mem.write_u16(avail + 4 + u64::from(i) * 2, i * 2).unwrap();
        }
        mem.write_u16(avail + 2, count).unwrap();
    }

    // A vCPU serves a shallow queue in its own exit. The guest waits for the
    // replies and sends no second notification, so a vCPU that leaves chains
    // past its budget must wake the worker.
    #[test]
    fn notify_serves_the_budget_and_leaves_the_rest_to_the_worker() {
        let (dir, mut dev) = fixture_with_access(true);
        fs::write(dir.join("f"), b"hello").unwrap();
        let node = lookup_node(&mut dev, FUSE_ROOT_ID, b"f");
        let fh = open_rw(&mut dev, node);
        let mut dev = VirtioFs::new(dev, "rootfs").unwrap();

        let base = 0x4000_0000u64;
        let mem = GuestRam::from_ranges(&[(base, 0x20000)]);
        // Two descriptors a chain, so the ring of 32 holds every chain below.
        let (desc, avail, used) = (base, base + 0x400, base + 0x600);
        set_ready_queue(&mut dev, &mem, 32, desc, avail, used);
        // The activation signaled the wake, so the test clears it first.
        dev.take_wake();
        let chains = INLINE_BUDGET + 2;
        publish_reads(&mem, (desc, avail), base, node, fh, chains);

        dev.notify(&mem, REQ_QUEUE);
        assert_eq!(mem.read_u16(used + 2).unwrap(), INLINE_BUDGET);
        assert!(dev.is_raised());
        assert!(
            dev.take_wake(),
            "a queue deeper than the budget should wake the worker"
        );

        dev.drain_notified(&mem);
        assert_eq!(mem.read_u16(used + 2).unwrap(), chains);

        publish_reads(&mem, (desc, avail), base, node, fh, chains + 1);
        dev.notify(&mem, REQ_QUEUE);
        assert_eq!(mem.read_u16(used + 2).unwrap(), chains + 1);
        assert!(!dev.take_wake(), "a shallow queue wakes no worker");
        let _ = fs::remove_dir_all(dir);
    }
}
