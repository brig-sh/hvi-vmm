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

//! The virtio-net device, and the network the `--net` options open for it.

#[cfg(target_os = "linux")]
use std::fs::File;
use std::io;
use std::mem::offset_of;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use virtio_bindings::virtio_net::virtio_net_config;
#[cfg(target_os = "linux")]
use vmm_sys_util::eventfd::EventFd;

use super::backend::Backend;
use super::stub::{self, stub_stack_line, GUEST_MAC};
use super::worker::{Active, Shared, Worker};
use crate::config::BootConfig;
use crate::devices::virtio::mmio::Interrupt;
#[cfg(target_os = "linux")]
use crate::devices::virtio::tap;
use crate::devices::virtio::{self, read_config_bytes, Queue, QUEUE_MAX_SIZE};
use crate::events::Ledger;
use crate::memory::GuestRam;
use crate::plugin::IoSink;
use crate::unix_socket::UnixStream;
use crate::LOG_PREFIX;

/// `VIRTIO_NET_F_MAC`: the configuration space carries the guest's MAC.
const F_MAC: u64 = 1 << virtio_bindings::virtio_net::VIRTIO_NET_F_MAC;

/// `VIRTIO_NET_F_STATUS`: the configuration space carries the link's status.
const F_STATUS: u64 = 1 << virtio_bindings::virtio_net::VIRTIO_NET_F_STATUS;

/// The length of the configuration space, which ends with `status`.
const CONFIG_LEN: usize = offset_of!(virtio_net_config, status) + size_of::<u16>();

/// `VIRTIO_NET_S_LINK_UP`: the status bit of a link that carries frames.
pub(super) const S_LINK_UP: u16 = virtio_bindings::virtio_net::VIRTIO_NET_S_LINK_UP as u16;

/// virtio-net header length with `VIRTIO_F_VERSION_1`.
///
/// Taken from the header layout rather than written down: this is the number of
/// bytes the device prepends to every frame, so a guest and a host that
/// disagree about it misalign every packet.
pub const NET_HDR_LEN: usize =
    std::mem::size_of::<virtio_bindings::virtio_net::virtio_net_hdr_v1>();

/// The largest frame the device carries in either direction.
///
/// Descriptor lengths are guest-controlled, so a longer transmit chain is
/// dropped. No MTU the device serves comes near it.
pub(super) const MAX_FRAME_LEN: usize = 65_536;

/// The index of the receive queue.
pub(super) const RX_QUEUE: u16 = 0;
/// The index of the transmit queue.
pub(super) const TX_QUEUE: u16 = 1;

/// How the guest's network reaches the host, as [`connect`] set it up.
#[derive(Debug)]
pub(crate) enum NetOutcome {
    /// A tap device, by name.
    #[cfg(target_os = "linux")]
    Tap(String),
    /// A gvisor-tap-vsock gateway, by the path of its socket.
    Gateway(String),
    /// The built-in stub stack.
    Stub,
}

impl std::fmt::Display for NetOutcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            #[cfg(target_os = "linux")]
            Self::Tap(ifname) => write!(f, "virtio-net: tap {ifname}"),
            Self::Gateway(socket) => write!(f, "virtio-net: gvisor-tap gateway via {socket}"),
            Self::Stub => write!(f, "virtio-net: {}", stub_stack_line()),
        }
    }
}

/// Opens the network `cfg` asks for, or returns `None` when it asks for none.
///
/// It prints how the network reaches the host. The MAC address in `cfg` applies
/// to the device whichever way it reaches the host.
///
/// # Errors
///
/// Errors when the tap does not open, the gateway cannot be reached or the
/// device cannot be made, as [`connect`] describes.
pub(crate) fn open(cfg: &BootConfig) -> Result<Option<Arc<Mutex<VirtioNet>>>, String> {
    let Some((mut device, outcome)) = connect(cfg)? else {
        return Ok(None);
    };
    eprintln!("{LOG_PREFIX} {outcome}");
    if let Some(mac) = cfg.net_mac {
        device.set_mac(mac);
    }
    Ok(Some(Arc::new(Mutex::new(device))))
}

/// Sets up the network `cfg` asks for, or returns `None` when it asks for none.
///
/// A tap takes precedence over a gateway, and a gateway over the stub stack.
/// Windows has the gateway but no tap, which `BootConfig::check` refuses there.
///
/// # Errors
///
/// Errors when the tap does not open or the gateway cannot be reached: on the
/// stub stack the guest would be on the wrong network and nothing outside the
/// guest could tell. Errors when the device's wakes cannot be made, or the
/// gateway's socket refuses non-blocking mode.
fn connect(cfg: &BootConfig) -> Result<Option<(VirtioNet, NetOutcome)>, String> {
    // The caller created the tap, so this only attaches to it, which brings
    // carrier up.
    #[cfg(target_os = "linux")]
    if let Some(ifname) = &cfg.net_tap {
        let file = tap::open(ifname).map_err(|e| format!("--net-tap {ifname}: {e}"))?;
        let device = VirtioNet::with_tap(file).map_err(|e| format!("--net-tap {ifname}: {e}"))?;
        return Ok(Some((device, NetOutcome::Tap(ifname.clone()))));
    }
    if let Some(socket) = &cfg.net_gateway {
        let stream = UnixStream::connect(socket)
            .map_err(|e| format!("--net-gateway {socket}: connecting to the gateway: {e}"))?;
        let device = VirtioNet::gateway(stream, socket.clone())
            .map_err(|e| format!("--net-gateway {socket}: {e}"))?;
        return Ok(Some((device, NetOutcome::Gateway(socket.clone()))));
    }
    if cfg.net {
        let device = VirtioNet::new().map_err(|e| format!("virtio-net: {e}"))?;
        return Ok(Some((device, NetOutcome::Stub)));
    }
    Ok(None)
}

/// What a device's frames travel over, until its worker takes it.
enum Link {
    /// The built-in stack.
    Stub,
    /// A gateway's socket, and the name it has in a log line.
    Gateway(UnixStream, String),
    /// A tap.
    #[cfg(target_os = "linux")]
    Tap(File),
}

/// A virtio-net device, whose queues and backend a worker thread serves.
pub struct VirtioNet {
    /// The MAC handed to the guest through config space.
    mac: [u8; 6],
    /// Whether the link is up, which the guest reads from config space. The
    /// device shares it with its worker.
    link_up: Arc<AtomicBool>,
    /// What the frames travel over, until the worker takes it.
    link: Option<Link>,
    /// The state the device shares with its worker.
    shared: Arc<Shared>,
    /// The number of times the driver activated the device.
    activations: u64,
    /// The guest RAM the worker serves the queues in, once the worker is taken.
    ram: Option<Arc<GuestRam>>,
}

impl VirtioNet {
    /// Returns a device on the built-in stack.
    ///
    /// # Errors
    ///
    /// Errors if a wake of the device's worker cannot be made.
    pub fn new() -> io::Result<Self> {
        Self::with_link(Link::Stub)
    }

    /// Returns a device whose frames go to the gateway behind `stream`, the
    /// connection to the gateway's QEMU stream socket.
    ///
    /// It puts the socket in non-blocking mode, which a clone of it shares.
    ///
    /// # Errors
    ///
    /// Errors if the socket refuses non-blocking mode, or a wake of the
    /// device's worker cannot be made.
    ///
    /// Unix only: the stream is the standard library's `UnixStream`, and on
    /// Windows the stream is this crate's own Winsock socket, which is not
    /// public.
    #[cfg(unix)]
    pub fn with_gateway(stream: UnixStream) -> io::Result<Self> {
        let socket = stream
            .peer_addr()
            .ok()
            .and_then(|addr| Some(addr.as_pathname()?.display().to_string()))
            .unwrap_or_else(|| "an unnamed socket".to_string());
        Self::gateway(stream, socket)
    }

    /// Returns a device whose frames go to the gateway behind `stream`, which
    /// log lines call `socket`.
    fn gateway(stream: UnixStream, socket: String) -> io::Result<Self> {
        // A send with `MSG_DONTWAIT` still blocks on a full socket on macOS, so
        // the socket itself is non-blocking.
        stream.set_nonblocking(true)?;
        Self::with_link(Link::Gateway(stream, socket))
    }

    /// Returns a device whose frames go to `tap`, a tap already attached and in
    /// non-blocking mode.
    ///
    /// # Errors
    ///
    /// Errors if a wake of the device's worker cannot be made.
    #[cfg(target_os = "linux")]
    pub fn with_tap(tap: File) -> io::Result<Self> {
        Self::with_link(Link::Tap(tap))
    }

    /// Returns a device whose frames travel over `link`.
    fn with_link(link: Link) -> io::Result<Self> {
        Ok(Self {
            mac: GUEST_MAC,
            link_up: Arc::new(AtomicBool::new(true)),
            link: Some(link),
            shared: Arc::new(Shared::new(2)?),
            activations: 0,
            ram: None,
        })
    }

    /// Feeds each L2 frame the guest sends or takes to `sink`, beside the flow
    /// records the ledger gets.
    ///
    /// Each frame goes in raw and unparsed, whichever backend carries it, so
    /// the reader decodes it with its own stack.
    pub fn set_io_sink(&self, sink: Arc<dyn IoSink>) {
        self.shared.lock().sink = Some(sink);
    }

    /// Overrides the MAC presented to the guest.
    ///
    /// It decides what the guest reads from config space. On the built-in stack
    /// it also decides the L2 destination of each IPv4 reply, for a worker
    /// taken after the call.
    pub fn set_mac(&mut self, mac: [u8; 6]) {
        self.mac = mac;
    }

    /// Returns the worker that serves the device's queues in `ram` and records
    /// each flow in `ledger`, or `None` when it was already taken.
    pub(crate) fn take_worker(
        &mut self,
        ram: &Arc<GuestRam>,
        ledger: &Arc<Ledger>,
    ) -> Option<Worker> {
        let backend = match self.link.take()? {
            Link::Stub => {
                // A console line is a synchronous write to stderr per packet,
                // so it is opt-in.
                let trace = std::env::var_os("HVI_NET_TRACE").is_some();
                Backend::stub(stub::Stack::new(self.mac, trace))
            }
            Link::Gateway(stream, socket) => Backend::gateway(stream, socket),
            #[cfg(target_os = "linux")]
            Link::Tap(file) => Backend::tap(file),
        };
        self.ram = Some(Arc::clone(ram));
        Some(Worker::new(
            backend,
            ram,
            ledger,
            &self.shared,
            &self.link_up,
        ))
    }
}

impl virtio::Device for VirtioNet {
    fn device_type(&self) -> u32 {
        virtio_bindings::virtio_ids::VIRTIO_ID_NET
    }

    fn features(&self) -> u64 {
        F_MAC | F_STATUS
    }

    fn queue_max_sizes(&self) -> &[u16] {
        &[QUEUE_MAX_SIZE; 2]
    }

    // The configuration space is the MAC the guest takes, then the link's
    // status.
    fn read_config(&self, offset: u64, data: &mut [u8]) {
        let status = if self.link_up.load(Ordering::Acquire) {
            S_LINK_UP
        } else {
            0
        };
        let mut config = [0; CONFIG_LEN];
        config[offset_of!(virtio_net_config, mac)..][..self.mac.len()].copy_from_slice(&self.mac);
        config[offset_of!(virtio_net_config, status)..][..size_of::<u16>()]
            .copy_from_slice(&status.to_le_bytes());
        read_config_bytes(&config, offset, data);
    }

    // The worker is woken, so it starts to read the backend for the guest. The
    // driver is notified of a link that is down: it can hold a status it read
    // before a reset, and the link can have gone down with no device activated.
    fn activate(
        &mut self,
        ram: &GuestRam,
        _driver_features: u64,
        queues: Vec<Option<Queue>>,
        interrupt: Arc<Interrupt>,
    ) -> io::Result<()> {
        let mut queues = <[Option<Queue>; 2]>::try_from(queues).unwrap_or([None, None]);
        // The worker tracks whether each queue's notifications are off, from
        // on, whatever flag the driver left in the ring.
        for queue in queues.iter_mut().flatten() {
            queue.enable_notification(ram);
        }
        self.activations += 1;
        self.shared.activate(Some(Active {
            queues,
            interrupt: Arc::clone(&interrupt),
            activation: self.activations,
            quiet: [false; 2],
            frame_held: false,
        }));
        if !self.link_up.load(Ordering::Acquire) {
            interrupt.signal_config_change();
        }
        self.shared.wake(RX_QUEUE).signal();
        Ok(())
    }

    fn notify(&mut self, _ram: &GuestRam, queue: u16) {
        self.shared.wake(queue).signal();
    }

    #[cfg(target_os = "linux")]
    fn notify_fds(&self) -> Vec<&EventFd> {
        [RX_QUEUE, TX_QUEUE]
            .map(|queue| self.shared.wake(queue).eventfd())
            .into()
    }

    // A guest resets its devices as it powers off, right behind its last
    // frames, so the reset first waits for the worker to take them, with
    // `Shared::wait_for_last_transmit`. The worker reads and writes guest RAM
    // only under the lock the reset then takes, so nothing of the reset device
    // reaches guest RAM or a used ring after the STATUS write returns. The
    // link's status is kept, since a lost backend stays lost.
    fn reset(&mut self) {
        if let Some(ram) = &self.ram {
            self.shared.wait_for_last_transmit(ram);
        }
        self.shared.reset();
    }

    // The worker serves the queues from its own wakes and from its backend,
    // which the transport's refusal of a notification does not reach.
    fn driver_failed(&mut self) {
        self.shared.reset();
    }
}
// The tests bind and remove gateway sockets of their own; see clippy.toml.
#[cfg(test)]
#[allow(clippy::disallowed_methods)]
mod tests {
    use super::*;
    use crate::devices::virtio::mmio::testing::{self, Rings};
    use crate::devices::virtio::Device as _;

    // The guest reads the MAC the device was given from config space, and the
    // device offers `VIRTIO_NET_F_MAC`. Without the feature a driver does not
    // read config space and makes up an address. A tap's redirect then drops
    // every reply to the guest.
    #[test]
    fn config_space_reports_the_override_mac() {
        let mut net = VirtioNet::new().unwrap();
        let mac = [0x02, 0x42, 0xac, 0x11, 0x00, 0x02];
        net.set_mac(mac);
        assert_ne!(net.features() & F_MAC, 0, "VIRTIO_NET_F_MAC is offered");

        for (i, &b) in mac.iter().enumerate() {
            let mut byte = [0];
            net.read_config(i as u64, &mut byte);
            assert_eq!(byte, [b], "config-space byte {i}");
        }
        // Past the status, config space reads as zero and leaks no state.
        let mut past = [0xff];
        net.read_config(8, &mut past);
        assert_eq!(past, [0]);
    }

    // A driver that accepts `VIRTIO_NET_F_STATUS` takes the link's status from
    // the two bytes after the MAC.
    #[test]
    fn config_space_reports_the_link_up() {
        let net = VirtioNet::new().unwrap();
        assert_ne!(net.features() & F_STATUS, 0);
        let mut status = [0xff; 2];
        net.read_config(6, &mut status);
        assert_eq!(u16::from_le_bytes(status), S_LINK_UP);
    }

    #[test]
    fn common_registers_follow_virtio_1_2() {
        const BASE: u64 = 0x4000_0000;
        let mem = Arc::new(GuestRam::from_ranges(&[(BASE, 0x4000)]));
        let rings = Rings {
            size: 8,
            desc_table: BASE,
            avail_ring: BASE + 0x1000,
            used_ring: BASE + 0x2000,
        };
        testing::assert_common_registers(VirtioNet::new().unwrap(), &mem, rings);
    }

    #[test]
    fn notification_signals_the_wake_of_its_queue() {
        use crate::poll::{AsSource, Interest, Poll};
        use std::time::Instant;

        let mut net = VirtioNet::new().unwrap();
        let mem = GuestRam::from_ranges(&[(0x4000_0000, 0x1000)]);
        let signaled = |net: &VirtioNet, queue| {
            let mut poll = Poll::new();
            let wake = poll.add(net.shared.wake(queue).as_source(), Interest::READABLE);
            poll.wait_deadline(Some(Instant::now()))
                .unwrap()
                .is_readable(wake)
        };

        net.notify(&mem, TX_QUEUE);

        assert!(signaled(&net, TX_QUEUE));
        assert!(!signaled(&net, RX_QUEUE));
    }

    #[test]
    fn worker_is_taken_once() {
        let mem = Arc::new(GuestRam::from_ranges(&[(0x4000_0000, 0x1000)]));
        let ledger = Arc::new(Ledger::new(None, "net-test").unwrap());
        let mut net = VirtioNet::new().unwrap();
        assert!(net.take_worker(&mem, &ledger).is_some());
        assert!(net.take_worker(&mem, &ledger).is_none());
    }

    /// Returns a socket path under the temporary directory that nothing has
    /// bound, unique to this process and `name`.
    #[cfg(unix)]
    fn socket_path(name: &str) -> String {
        let path = std::env::temp_dir().join(format!("hvi-net-{name}-{}", std::process::id()));
        let _ = std::fs::remove_file(&path);
        path.to_str().expect("a UTF-8 temporary path").to_string()
    }

    #[test]
    fn no_network_option_connects_nothing() {
        assert!(connect(&BootConfig::with_no_devices(1)).unwrap().is_none());
    }

    // `--net-stub` beside the gateway does not change the error.
    #[cfg(unix)]
    #[test]
    fn unreachable_gateway_is_an_error_that_names_the_socket() {
        let socket = socket_path("unreachable");
        for net in [false, true] {
            let cfg = BootConfig {
                net_gateway: Some(socket.clone()),
                net,
                ..BootConfig::with_no_devices(1)
            };
            let Err(error) = connect(&cfg) else {
                panic!("an unreachable gateway should be an error");
            };
            assert!(
                error.starts_with(&format!(
                    "--net-gateway {socket}: connecting to the gateway: "
                )),
                "{error}"
            );
        }
    }

    #[test]
    fn open_sets_the_override_mac() {
        let mac = [0x52, 0x54, 0x00, 0xe2, 0xe0, 0x01];
        let cfg = BootConfig {
            net: true,
            net_mac: Some(mac),
            ..BootConfig::with_no_devices(1)
        };
        let device = open(&cfg).unwrap().expect("a network");
        assert_eq!(device.lock().unwrap().mac, mac);
    }

    // A gateway wins over the stub stack, and its socket is the one the device
    // names in its log lines.
    #[cfg(unix)]
    #[test]
    fn reachable_gateway_is_the_device_s_link() {
        let socket = socket_path("reachable");
        let _listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
        let cfg = BootConfig {
            net_gateway: Some(socket.clone()),
            net: true,
            ..BootConfig::with_no_devices(1)
        };
        let (device, outcome) = connect(&cfg).unwrap().expect("a network");
        let _ = std::fs::remove_file(&socket);
        assert!(matches!(&device.link, Some(Link::Gateway(_, named)) if *named == socket));
        assert!(matches!(outcome, NetOutcome::Gateway(named) if named == socket));
    }
}
