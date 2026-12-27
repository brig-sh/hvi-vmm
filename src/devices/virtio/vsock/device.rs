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

//! The vsock device, whose queues and connections a worker thread serves.

use std::io;
use std::os::unix::fs::FileTypeExt;
use std::os::unix::net::UnixListener;
use std::sync::{Arc, Mutex, Once};

#[cfg(target_os = "linux")]
use vmm_sys_util::eventfd::EventFd;

use super::packet::{AGENT_PORT, GUEST_CID};
use super::worker::{
    Active, RxWait, Shared, Worker, BRIDGE_DESCRIPTORS, EVENT_QUEUE, MAX_HOST_CONNECTIONS, QUEUES,
    RX_QUEUE,
};
use crate::devices::virtio::mmio::Interrupt;
use crate::devices::virtio::{self, read_config_bytes, Queue, QUEUE_MAX_SIZE};
use crate::memory::GuestRam;
use crate::LOG_PREFIX;

/// A virtio-vsock device whose guest end is the agent, and whose host end is
/// the agent socket its worker serves.
pub struct VirtioVsock {
    /// The state the device shares with its worker.
    shared: Arc<Shared>,
    /// The number of times the driver activated the device.
    activations: u64,
    /// The guest RAM the device's queues are in.
    ram: Arc<GuestRam>,
}

/// The vsock device and its worker, as [`open`] returns them.
///
/// They come together since the worker owns the listener `open` binds.
pub(crate) struct Agent {
    /// The device.
    pub(crate) device: Arc<Mutex<VirtioVsock>>,
    /// The worker, which holds the agent socket.
    pub(crate) worker: Worker,
}

/// Returns the device and its worker, bound to the agent socket at `path`, or
/// `None` when `path` is `None`.
///
/// It raises the soft open-file limit by the descriptors the worker and its
/// connections hold at the bound, once for the process.
///
/// # Errors
///
/// Errors if the socket cannot be bound or put in non-blocking mode, or the
/// device's wakes or the worker's poll cannot be made.
pub(crate) fn open(path: Option<&str>, ram: &Arc<GuestRam>) -> io::Result<Option<Agent>> {
    let Some(path) = path else {
        return Ok(None);
    };
    let listener = bind(path)?;
    let shared = Arc::new(Shared::new(QUEUES)?);
    let worker = Worker::new(listener, ram, &shared)?;
    let device = Arc::new(Mutex::new(VirtioVsock {
        shared,
        activations: 0,
        ram: Arc::clone(ram),
    }));
    static RAISED: Once = Once::new();
    // The soft limit a process starts with can be lower than what the worker
    // and its connections hold at the bound. The host would then refuse the
    // worker a descriptor before it reached the bound, and refuse the rest of
    // the VMM too.
    RAISED.call_once(|| {
        let needed = BRIDGE_DESCRIPTORS;
        if let Err(e) = crate::limits::reserve_open_files(needed) {
            eprintln!(
                "{LOG_PREFIX} virtio-vsock: raising the open-file limit by {needed}: {e}; \
                 the host may refuse a connection before the agent bridge relays \
                 {MAX_HOST_CONNECTIONS} at once"
            );
        }
    });
    eprintln!(
        "{LOG_PREFIX} virtio-vsock: agent bridge on {path} (guest cid {GUEST_CID}, port {AGENT_PORT})"
    );
    Ok(Some(Agent { device, worker }))
}

/// Binds the agent socket at `path`, in non-blocking mode.
///
/// A stale socket at `path` is replaced first.
///
/// # Errors
///
/// Errors if the socket cannot be bound, as when a file that is not a socket is
/// at `path`, or refuses non-blocking mode.
// The host-path ban in clippy.toml is aimed at the virtio-fs device, where
// every component of a path comes from the guest. This path is the operator's.
#[allow(clippy::disallowed_methods)]
pub(super) fn bind(path: &str) -> io::Result<UnixListener> {
    if std::fs::symlink_metadata(path).is_ok_and(|meta| meta.file_type().is_socket()) {
        let _ = std::fs::remove_file(path);
    }
    let listener = UnixListener::bind(path)
        .map_err(|e| io::Error::new(e.kind(), format!("binding the agent socket {path}: {e}")))?;
    listener.set_nonblocking(true)?;
    Ok(listener)
}

impl virtio::Device for VirtioVsock {
    fn device_type(&self) -> u32 {
        virtio_bindings::virtio_ids::VIRTIO_ID_VSOCK
    }

    fn features(&self) -> u64 {
        0
    }

    fn queue_max_sizes(&self) -> &[u16] {
        &[QUEUE_MAX_SIZE; QUEUES]
    }

    // The configuration space holds the guest's CID, a `u64`.
    fn read_config(&self, offset: u64, data: &mut [u8]) {
        read_config_bytes(&GUEST_CID.to_le_bytes(), offset, data);
    }

    // The worker is woken, so it starts to accept on the agent socket.
    fn activate(
        &mut self,
        ram: &GuestRam,
        _driver_features: u64,
        queues: Vec<Option<Queue>>,
        interrupt: Arc<Interrupt>,
    ) -> io::Result<()> {
        let mut queues = <[Option<Queue>; QUEUES]>::try_from(queues).unwrap_or([None, None, None]);
        // The device takes no chain off the event queue, so it needs no
        // notification of one.
        if let Some(queue) = queues[usize::from(EVENT_QUEUE)].as_mut() {
            queue.disable_notification(ram);
        }
        self.activations += 1;
        self.shared.activate(Some(Active {
            queues,
            interrupt,
            activation: self.activations,
            malformed_rx: false,
            rx_wait: RxWait::default(),
        }));
        self.shared.wake(RX_QUEUE).signal();
        Ok(())
    }

    fn notify(&mut self, _ram: &GuestRam, queue: u16) {
        if queue <= EVENT_QUEUE {
            self.shared.wake(queue).signal();
        }
    }

    #[cfg(target_os = "linux")]
    fn notify_fds(&self) -> Vec<&EventFd> {
        (RX_QUEUE..=EVENT_QUEUE)
            .map(|queue| self.shared.wake(queue).eventfd())
            .collect()
    }

    // A guest resets its devices as it powers off, right behind the last bytes
    // of a connection, so the reset first waits for the worker to take them.
    // The worker reads and writes guest RAM only under the lock the reset then
    // takes. The worker is then woken to drop the connections, since the guest
    // agent that initializes the device again has never seen their
    // `OP_REQUEST`.
    fn reset(&mut self) {
        self.shared.wait_for_last_transmit(&self.ram);
        self.shared.reset();
        self.shared.wake(RX_QUEUE).signal();
    }

    fn driver_failed(&mut self) {
        self.shared.reset();
        self.shared.wake(RX_QUEUE).signal();
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::net::UnixStream;

    use super::*;
    use crate::devices::virtio::mmio::testing::{self, Rings};
    use crate::devices::virtio::Device;

    /// Returns guest RAM for [`open`].
    fn ram() -> Arc<GuestRam> {
        Arc::new(GuestRam::from_ranges(&[(0x4000_0000, 0x1000)]))
    }

    #[test]
    fn no_agent_socket_opens_nothing() {
        let ram = ram();
        assert!(open(None, &ram).unwrap().is_none());
    }

    // The test removes the socket it bound; see clippy.toml.
    #[allow(clippy::disallowed_methods)]
    #[test]
    fn agent_socket_accepts_once_opened() {
        let ram = ram();
        let path = std::env::temp_dir().join(format!("hvi-agent-{}", std::process::id()));
        let path = path.to_str().expect("the temporary path should be UTF-8");
        let agent = open(Some(path), &ram)
            .unwrap()
            .expect("a socket path should open an agent");
        let connected = UnixStream::connect(path);
        let _ = std::fs::remove_file(path);
        connected.expect("the bound socket should accept");
        drop(agent);
    }

    /// Returns the result of binding the agent socket at `path`.
    fn bind_at(path: &std::path::Path) -> io::Result<UnixListener> {
        bind(path.to_str().expect("the temporary path should be UTF-8"))
    }

    // The tests make and remove files of their own; see clippy.toml.
    #[allow(clippy::disallowed_methods)]
    #[test]
    fn bind_keeps_a_file_that_is_not_a_socket() {
        let path = std::env::temp_dir().join(format!("hvi-agent-file-{}", std::process::id()));
        std::fs::write(&path, b"keep").unwrap();
        let bound = bind_at(&path);
        let kept = std::fs::read(&path).unwrap();
        let _ = std::fs::remove_file(&path);
        assert!(bound.is_err());
        assert_eq!(kept, b"keep");
    }

    #[allow(clippy::disallowed_methods)]
    #[test]
    fn bind_replaces_a_stale_socket() {
        let path = std::env::temp_dir().join(format!("hvi-agent-stale-{}", std::process::id()));
        let _ = std::fs::remove_file(&path);
        drop(UnixListener::bind(&path).unwrap());
        let bound = bind_at(&path);
        let _ = std::fs::remove_file(&path);
        bound.expect("the stale socket should be replaced");
    }

    // The used ring's flags are its first 16 bits.
    #[test]
    fn event_queue_notifications_are_off_from_activation() {
        const BASE: u64 = 0x4000_0000;
        let ram = Arc::new(GuestRam::from_ranges(&[(BASE, 0x9000)]));
        let used = |queue: u64| BASE + queue * 0x3000 + 0x2000;
        let queues = (0..3)
            .map(|queue| {
                let rings = Rings {
                    size: 8,
                    desc_table: BASE + queue * 0x3000,
                    avail_ring: BASE + queue * 0x3000 + 0x1000,
                    used_ring: used(queue),
                };
                Some(testing::ready_queue(QUEUE_MAX_SIZE, rings, &ram))
            })
            .collect();
        let mut device = VirtioVsock {
            shared: Arc::new(Shared::new(QUEUES).unwrap()),
            activations: 0,
            ram: Arc::clone(&ram),
        };

        device
            .activate(&ram, 0, queues, testing::enabled_interrupt().0)
            .unwrap();

        assert_eq!(ram.read_u16(used(2)).unwrap(), 1);
    }

    #[test]
    fn common_registers_follow_virtio_1_2() {
        const BASE: u64 = 0x4000_0000;
        let ram = Arc::new(GuestRam::from_ranges(&[(BASE, 0x4000)]));
        let rings = Rings {
            size: 8,
            desc_table: BASE,
            avail_ring: BASE + 0x1000,
            used_ring: BASE + 0x2000,
        };
        let device = VirtioVsock {
            shared: Arc::new(Shared::new(QUEUES).unwrap()),
            activations: 0,
            ram: Arc::clone(&ram),
        };
        testing::assert_common_registers(device, &ram, rings);
    }
}
