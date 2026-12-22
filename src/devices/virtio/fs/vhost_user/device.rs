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

//! The vhost-user frontend of one export.

use std::io;
use std::os::fd::{AsRawFd, BorrowedFd, RawFd};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use vhost::vhost_user::message::{VhostUserProtocolFeatures, VhostUserVirtioFeatures};
use vhost::vhost_user::{Frontend, VhostUserFrontend};
use vhost::{VhostBackend, VhostUserMemoryRegionInfo, VringConfigData};
use virtio_bindings::virtio_config::VIRTIO_F_VERSION_1;
use vmm_sys_util::eventfd::EventFd;

use super::connection::{Connection, Handover, Request, Requests, Socket};
use crate::devices::virtio::fs::config_space;
use crate::devices::virtio::mmio::Interrupt;
use crate::devices::virtio::{self, read_config_bytes, Queue};
use crate::memory::GuestRam;
use crate::teardown::StopToken;
use crate::LOG_PREFIX;

/// The `VIRTIO_F_VERSION_1` feature bit, which a daemon has to offer.
const F_VERSION_1: u64 = 1 << VIRTIO_F_VERSION_1;
/// The `VIRTIO_RING_F_INDIRECT_DESC` feature bit, which lets the guest put a
/// request's descriptors in a table of its own.
const F_INDIRECT_DESC: u64 = 1 << virtio_bindings::virtio_ring::VIRTIO_RING_F_INDIRECT_DESC;
/// The `VIRTIO_RING_F_EVENT_IDX` feature bit, which lets each side name the
/// ring index at which it wants the next notification.
const F_EVENT_IDX: u64 = 1 << virtio_bindings::virtio_ring::VIRTIO_RING_F_EVENT_IDX;
/// The feature bits the guest may negotiate, before intersecting with what the
/// daemon offers.
///
/// The daemon walks the rings, so it is the daemon that serves both.
const GUEST_FEATURES: u64 = F_INDIRECT_DESC | F_EVENT_IDX;

/// Returns the virtqueue count for a device with `request_queues` request
/// queues, counting the hiprio queue the spec puts first.
fn queue_count(request_queues: usize) -> usize {
    request_queues + 1
}

/// What a shutdown needs from a device, held apart from the device.
///
/// See [`VhostUserFs::shutdown_fds`] for why a shutdown does not go through the
/// device itself.
#[derive(Clone, Debug)]
pub struct ShutdownFds {
    /// The vhost-user socket to the daemon.
    socket: Arc<Socket>,
    /// Whether this shutdown has begun, which the connection's thread reads.
    stopping: Arc<AtomicBool>,
}

impl ShutdownFds {
    /// Shuts down the connection to the daemon.
    ///
    /// The device stays usable, and its messages fail from then on.
    pub fn shutdown(&self) {
        self.stopping.store(true, Ordering::SeqCst);
        self.socket.shutdown();
    }
}

/// How long a DRIVER_OK waits for the daemon's answer to the handover.
///
/// The daemon records the rings and maps guest RAM before it answers, and
/// neither depends on what the guest is doing.
const HANDOVER_TIMEOUT: Duration = Duration::from_secs(5);

/// How long [`VhostUserFs::connect`] waits for a daemon's socket, so a daemon
/// started beside hvi has time to listen.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(60);

/// How long [`connect_timeout`] sleeps between two attempts.
const SOCKET_RETRY_INTERVAL: Duration = Duration::from_millis(100);

/// Connects to `socket`, retrying for up to `timeout` while it is missing or
/// refuses the connection.
///
/// A caller that runs its own daemon can start it and the VMM at once, so the
/// socket may not exist yet, or may not listen yet, when the VMM boots. Any
/// other error ends the wait at once.
///
/// # Errors
///
/// Errors with the last failure once `timeout` has passed, or with the first
/// failure that a retry would not change.
pub fn connect_timeout(socket: &Path, timeout: Duration) -> io::Result<UnixStream> {
    let deadline = Instant::now() + timeout;
    loop {
        match UnixStream::connect(socket) {
            Ok(stream) => return Ok(stream),
            Err(e) => {
                let later = matches!(
                    e.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused
                );
                if !later || Instant::now() >= deadline {
                    let waited = if later {
                        format!(" (waited {}s)", timeout.as_secs())
                    } else {
                        String::new()
                    };
                    return Err(io::Error::new(
                        e.kind(),
                        format!(
                            "vhost-user: connecting to {}: {e}{waited}",
                            socket.display()
                        ),
                    ));
                }
            }
        }
        std::thread::sleep(SOCKET_RETRY_INTERVAL);
    }
}

/// One virtio-fs device behind the virtio-mmio transport, holding the
/// vhost-user connection to the daemon that serves its queues.
///
/// The connection's thread sends the messages of a handover and of a reset, and
/// the device waits for it. A message waits on the daemon until it answers, so
/// a daemon that stops answering holds the thread until
/// [`ShutdownFds::shutdown`] ends the connection. A reset waits with it, and a
/// handover for a few seconds.
pub struct VhostUserFs {
    /// The mount tag, for log lines and errors.
    tag: String,
    /// The connection to the daemon, until its thread takes it.
    connection: Option<Connection>,
    /// The device's end of the connection.
    requests: Requests,
    /// The vhost-user socket to the daemon.
    socket: Arc<Socket>,
    /// Whether the VMM's stop has begun to shut the socket down.
    stopping: Arc<AtomicBool>,
    /// The memfd behind guest RAM, which the daemon maps.
    ram_fd: RawFd,
    /// The eventfd per queue that a queue notification writes for the daemon.
    kick: Arc<[EventFd]>,
    /// The eventfd per queue the daemon writes once it has used a buffer.
    call: Arc<[EventFd]>,
    /// The configuration space, which [`config_space::encode`] builds.
    config: Vec<u8>,
    /// What the daemon offers, already intersected with [`GUEST_FEATURES`].
    device_features: u64,
    /// The largest size of each queue, the hiprio queue first.
    queue_max_sizes: Vec<u16>,
    /// How long a DRIVER_OK waits for the daemon's answer to the handover.
    handover_timeout: Duration,
}

impl VhostUserFs {
    /// Connects to the daemon listening on `socket` and prepares a device that
    /// mounts under `tag`.
    ///
    /// The connect waits up to [`CONNECT_TIMEOUT`] for the daemon, as
    /// [`connect_timeout`] describes. The handshake up to `SET_FEATURES`
    /// happens here, before the VMM installs its seccomp filters. Connecting a
    /// Unix socket is on no allowlist. The messages that follow are sendmsg and
    /// recvmsg, which the list of the connection's thread has.
    ///
    /// # Errors
    ///
    /// Errors if the socket cannot be reached in time, if the daemon does not
    /// offer `VIRTIO_F_VERSION_1` or refuses the feature handshake, or if it
    /// serves fewer queues than `request_queues` needs.
    pub fn connect(
        socket: &Path,
        tag: &str,
        request_queues: usize,
        queue_size: u16,
        ram_fd: RawFd,
    ) -> io::Result<Self> {
        let stream = connect_timeout(socket, CONNECT_TIMEOUT)?;
        Self::from_stream(stream, tag, request_queues, queue_size, ram_fd)
    }

    /// Prepares a device over an already connected vhost-user socket, with
    /// `request_queues` request queues of up to `queue_size` entries each.
    ///
    /// # Errors
    ///
    /// Errors if the daemon does not offer `VIRTIO_F_VERSION_1` or refuses the
    /// feature handshake, or if it serves fewer queues than `request_queues`
    /// needs.
    pub fn from_stream(
        stream: UnixStream,
        tag: &str,
        request_queues: usize,
        queue_size: u16,
        ram_fd: RawFd,
    ) -> io::Result<Self> {
        let queues = queue_count(request_queues);
        let socket = Arc::new(Socket::new(&stream)?);
        let frontend = Frontend::from_stream(stream, queues as u64);
        Self::from_frontend(frontend, socket, tag, request_queues, queue_size, ram_fd)
    }

    /// Runs the feature handshake and builds the device around `frontend`.
    fn from_frontend(
        mut frontend: Frontend,
        socket: Arc<Socket>,
        tag: &str,
        request_queues: usize,
        queue_size: u16,
        ram_fd: RawFd,
    ) -> io::Result<Self> {
        let queues = queue_count(request_queues);
        frontend
            .set_owner()
            .map_err(|e| io::Error::other(format!("vhost-user: SET_OWNER: {e}")))?;
        let offered = frontend
            .get_features()
            .map_err(|e| io::Error::other(format!("vhost-user: GET_FEATURES: {e}")))?;
        // The transport offers `VIRTIO_F_VERSION_1` to every driver, so a
        // daemon without it cannot serve the guest.
        if offered & F_VERSION_1 == 0 {
            return Err(io::Error::other(format!(
                "virtio-fs {tag:?}: the daemon does not offer VIRTIO_F_VERSION_1"
            )));
        }

        // Protocol features are a vhost-user negotiation, not a virtio one. MQ
        // is the only one we need, for GET_QUEUE_NUM. Acking
        // VHOST_USER_F_PROTOCOL_FEATURES itself is what makes the daemon start
        // every ring disabled, until SET_VRING_ENABLE.
        let mut protocol_features = VhostUserProtocolFeatures::empty();
        let protocol_features_offered =
            offered & VhostUserVirtioFeatures::PROTOCOL_FEATURES.bits() != 0;
        if protocol_features_offered {
            let available = frontend
                .get_protocol_features()
                .map_err(|e| io::Error::other(format!("vhost-user: GET_PROTOCOL_FEATURES: {e}")))?;
            protocol_features = available & VhostUserProtocolFeatures::MQ;
            frontend
                .set_protocol_features(protocol_features)
                .map_err(|e| io::Error::other(format!("vhost-user: SET_PROTOCOL_FEATURES: {e}")))?;
        }
        // Only a daemon with MQ says how many queues it serves. One without it
        // is taken to serve the hiprio queue and one request queue, which is
        // all virtio-fs needs.
        let served = if protocol_features.contains(VhostUserProtocolFeatures::MQ) {
            let served = frontend
                .get_queue_num()
                .map_err(|e| io::Error::other(format!("vhost-user: GET_QUEUE_NUM: {e}")))?;
            usize::try_from(served).unwrap_or(usize::MAX)
        } else {
            queue_count(1)
        };
        if queues > served {
            return Err(io::Error::other(format!(
                "virtio-fs {tag:?}: num_queues={request_queues} needs {queues} queues, \
                 and the daemon serves {served}"
            )));
        }

        let mut kick = Vec::with_capacity(queues);
        let mut call = Vec::with_capacity(queues);
        for _ in 0..queues {
            // The kick side is only written: by KVM, by the vCPU thread that
            // passes the device a queue notification, and by the connection's
            // thread after a late handover. The call side is an irqfd, or is
            // read by a thread per queue that blocks on it.
            kick.push(EventFd::new(libc::EFD_NONBLOCK)?);
            call.push(EventFd::new(0)?);
        }

        let kick: Arc<[EventFd]> = kick.into();
        let call: Arc<[EventFd]> = call.into();
        let stopping = Arc::new(AtomicBool::new(false));
        let (connection, requests) = Connection::new(
            frontend,
            Arc::clone(&socket),
            tag,
            protocol_features_offered,
            Arc::clone(&kick),
            Arc::clone(&call),
            Arc::clone(&stopping),
        )?;
        Ok(Self {
            tag: tag.to_string(),
            connection: Some(connection),
            requests,
            socket,
            stopping,
            ram_fd,
            kick,
            call,
            config: config_space::encode(tag, request_queues as u32),
            device_features: offered & GUEST_FEATURES,
            queue_max_sizes: vec![queue_size; queues],
            handover_timeout: HANDOVER_TIMEOUT,
        })
    }

    /// Returns the mount tag the guest reads from the config space.
    #[must_use]
    pub fn tag(&self) -> &str {
        &self.tag
    }

    /// Returns the number of virtqueues, which is how many call descriptors the
    /// device has.
    #[must_use]
    pub fn queues(&self) -> usize {
        self.queue_max_sizes.len()
    }

    /// Returns a duplicate of the call descriptor for queue `index`, or `None`
    /// when there is no such queue.
    ///
    /// # Errors
    ///
    /// Errors if the descriptor cannot be duplicated.
    pub fn call_fd(&self, index: usize) -> Option<io::Result<EventFd>> {
        self.call.get(index).map(EventFd::try_clone)
    }

    /// Returns the call descriptors of every queue, duplicated.
    ///
    /// The daemon signals one when it has used buffers of its queue, and the
    /// export's interrupt is raised for it.
    ///
    /// # Errors
    ///
    /// Errors if a descriptor cannot be duplicated.
    pub fn call_fds(&self) -> io::Result<Vec<EventFd>> {
        self.call.iter().map(EventFd::try_clone).collect()
    }

    /// Returns what a shutdown needs, which it uses without taking the device
    /// lock.
    ///
    /// A reset that waits on an unresponsive daemon holds that lock, and only
    /// the shutdown frees it.
    #[must_use]
    pub fn shutdown_fds(&self) -> ShutdownFds {
        ShutdownFds {
            socket: Arc::clone(&self.socket),
            stopping: Arc::clone(&self.stopping),
        }
    }

    /// Takes the connection to the daemon, for the thread that serves it, or
    /// returns `None` when it is taken.
    pub(super) fn take_connection(&mut self) -> Option<Connection> {
        self.connection.take()
    }

    /// Returns what a handover needs: the features the driver accepted, guest
    /// RAM, the ready `queues` and the device's `interrupt`.
    fn handover(
        &self,
        mem: &GuestRam,
        driver_features: u64,
        queues: &[Option<Queue>],
        interrupt: Arc<Interrupt>,
    ) -> Handover {
        let rings = queues
            .iter()
            .enumerate()
            .map(|(index, queue)| {
                let queue = queue.as_ref()?;
                let [desc, avail, used] = queue
                    .ring_extents()
                    .map(|(address, len)| host_addr(mem, address, len));
                let config = || {
                    Ok(VringConfigData {
                        queue_max_size: self.queue_max_sizes[index],
                        queue_size: queue.size(),
                        flags: 0,
                        desc_table_addr: desc?,
                        used_ring_addr: used?,
                        avail_ring_addr: avail?,
                        log_addr: None,
                    })
                };
                Some(config())
            })
            .collect();
        Handover {
            driver_features,
            regions: self.memory_table(mem),
            rings,
            interrupt,
        }
    }

    /// Returns the memory table that describes guest RAM to the daemon, region
    /// by region.
    ///
    /// The daemon maps the same memfd this process did, so a region needs its
    /// offset in that object alongside the address it has here. The ring
    /// addresses sent to the daemon are addresses in this process, and the
    /// daemon translates them through this table.
    fn memory_table(&self, mem: &GuestRam) -> io::Result<Vec<VhostUserMemoryRegionInfo>> {
        mem.regions()
            .into_iter()
            .map(|region| {
                Ok(VhostUserMemoryRegionInfo {
                    guest_phys_addr: region.gpa,
                    memory_size: region.size,
                    userspace_addr: host_addr(mem, region.gpa, 1)?,
                    mmap_offset: region.file_offset,
                    mmap_handle: self.ram_fd,
                })
            })
            .collect()
    }
}

impl virtio::Device for VhostUserFs {
    fn device_type(&self) -> u32 {
        virtio_bindings::virtio_ids::VIRTIO_ID_FS
    }

    fn features(&self) -> u64 {
        self.device_features
    }

    fn queue_max_sizes(&self) -> &[u16] {
        &self.queue_max_sizes
    }

    fn read_config(&self, offset: u64, data: &mut [u8]) {
        read_config_bytes(&self.config, offset, data);
    }

    fn activate(
        &mut self,
        ram: &GuestRam,
        driver_features: u64,
        queues: Vec<Option<Queue>>,
        interrupt: Arc<Interrupt>,
    ) -> io::Result<()> {
        let handover = self.handover(ram, driver_features, &queues, interrupt);
        let Some(handed_over) = self
            .requests
            .call_timeout(Request::Handover(handover), self.handover_timeout)
        else {
            // The rings are the daemon's from here on, whenever it reads the
            // messages. The driver's requests wait in them until then.
            stderrln!(
                "{LOG_PREFIX} virtio-fs {}: handing over the queues: the daemon has not answered \
                 within {:?}; the guest's requests wait for it",
                self.tag,
                self.handover_timeout
            );
            return Ok(());
        };
        if let Err(e) = handed_over {
            // The daemon may already serve the queues sent before the failure.
            // The guest reuses the rings only after a reset, which waits for
            // this request too, so nothing waits here.
            let _ = self.requests.post(Request::Reset);
            return Err(io::Error::other(format!("virtio-fs {}: {e}", self.tag)));
        }
        Ok(())
    }

    fn notify(&mut self, _ram: &GuestRam, queue: u16) {
        if let Some(fd) = self.kick.get(usize::from(queue)) {
            let _ = fd.write(1);
        }
    }

    fn notify_fds(&self) -> Vec<&EventFd> {
        self.kick.iter().collect()
    }

    // The daemon walks the rings in its own process. Left enabled on rings the
    // driver has released, it would write used entries into pages the guest has
    // given to something else.
    fn reset(&mut self) {
        // A reset goes ahead whatever the daemon answers, and with no thread to
        // ask.
        let _ = self.requests.call(Request::Reset);
    }

    // The daemon serves the queues from its own process, which the transport's
    // refusal of a notification does not reach. The guest reuses the rings only
    // after a reset, which waits for this request too, so nothing waits here.
    fn driver_failed(&mut self) {
        let _ = self.requests.post(Request::Reset);
    }
}

/// Raises `interrupt` each time the daemon signals `call`, until `stop` is
/// requested.
///
/// A signal on a queue's call descriptor says buffers were used, and the guest
/// learns it from the interrupt status. It takes neither the device lock nor
/// the transport lock, so a reset that waits on the daemon does not delay a
/// delivery.
pub(crate) fn serve_interrupts(interrupt: &Interrupt, call: &EventFd, stop: &StopToken) {
    // SAFETY: `call` is borrowed for the whole function, so its descriptor
    // stays open while `fd` lives.
    let fd = unsafe { BorrowedFd::borrow_raw(call.as_raw_fd()) };
    loop {
        match stop.wait(fd) {
            Ok(true) => {}
            Ok(false) => return,
            Err(e) => {
                stderrln!("{LOG_PREFIX} virtio-fs: queue interrupts stopped: {e}");
                return;
            }
        }
        if let Err(e) = call.read() {
            stderrln!("{LOG_PREFIX} virtio-fs: queue interrupts stopped: {e}");
            return;
        }
        interrupt.signal_used_buffer();
    }
}

/// Returns the address `gpa` has in this process, once `len` bytes from it are
/// known to be backed by guest RAM.
fn host_addr(mem: &GuestRam, gpa: u64, len: u64) -> io::Result<u64> {
    let len = usize::try_from(len).map_err(io::Error::other)?;
    mem.host_ptr(gpa, len).map(|p| p as u64)
}

#[cfg(test)]
#[allow(clippy::disallowed_methods)]
mod tests {
    use std::io::{self, Read, Write};
    use std::os::fd::AsRawFd;
    use std::os::unix::net::UnixStream;
    use std::sync::{mpsc, Arc, Mutex};
    use std::thread::JoinHandle;
    use std::time::{Duration, Instant};

    use vhost::vhost_user::message::{
        FrontendReq, VhostUserProtocolFeatures, VhostUserVirtioFeatures,
    };
    use virtio_bindings::virtio_config::{
        VIRTIO_CONFIG_S_DRIVER_OK as DRIVER_OK, VIRTIO_CONFIG_S_FAILED as FAILED,
        VIRTIO_CONFIG_S_NEEDS_RESET as NEEDS_RESET, VIRTIO_F_VERSION_1,
    };
    use virtio_bindings::virtio_mmio::VIRTIO_MMIO_CONFIG_GENERATION;

    use vmm_sys_util::eventfd::EventFd;

    use super::{connect_timeout, serve_interrupts, VhostUserFs};
    use crate::devices::irq;
    use crate::devices::virtio::fs::vhost_user::Export;
    use crate::devices::virtio::mmio::testing::{
        self, CountingTrigger, Driver, IrqfdTrigger, Rings,
    };
    use crate::devices::virtio::mmio::{Interrupt, QUEUE_NUM_MAX, QUEUE_READY, QUEUE_SEL, STATUS};
    use crate::devices::virtio::{Device as _, Queue};
    use crate::io_threads::HostWork;
    use crate::memory::{GuestRam, RamRegion, SharedRam};
    use crate::teardown::StopSource;

    /// Guest-physical address of the RAM the tests map.
    const BASE: u64 = 0x4000_0000;

    /// The features a daemon offers by default, `VIRTIO_F_VERSION_1` and
    /// `VHOST_USER_F_PROTOCOL_FEATURES`.
    const OFFERED: u64 =
        (1 << VIRTIO_F_VERSION_1) | VhostUserVirtioFeatures::PROTOCOL_FEATURES.bits();

    /// The `handover_delay` of a stand-in that lags.
    ///
    /// It is far longer than a DRIVER_OK takes to return when it does not wait
    /// for the daemon.
    const HANDOVER_DELAY: Duration = Duration::from_millis(50);

    /// The requests a stand-in daemon answers.
    #[derive(Clone, Copy)]
    enum ReplyPolicy {
        /// Every request that has a reply. `GET_VRING_BASE` gets the ring's
        /// index and a base of 0.
        All,
        /// As `All`, except that the first `GET_VRING_BASE` gets a reply to
        /// `GET_FEATURES`, which the frontend rejects.
        WrongReplyFirst,
        /// As `All`, except `GET_VRING_BASE`.
        NoVringBase,
        /// The requests of the attach, and none from the first `SET_FEATURES`
        /// on, which starts a handover.
        AttachOnly,
    }

    /// What a stand-in daemon offers and how it answers.
    #[derive(Clone, Copy)]
    struct DaemonConfig {
        /// The features it offers.
        features: u64,
        /// The protocol features it offers.
        protocol_features: VhostUserProtocolFeatures,
        /// The requests it answers.
        replies: ReplyPolicy,
        /// How long it waits after it reads `SET_FEATURES`, before it reads the
        /// rest of the handover.
        handover_delay: Duration,
        /// Whether it closes the socket after that wait, with the handover
        /// unanswered.
        exit_in_handover: bool,
        /// Whether it closes the socket once it has answered a handover.
        exit_after_handover: bool,
        /// Whether it sends one byte that no request asked for once it has
        /// answered a handover.
        stray_byte_after_handover: bool,
    }

    impl Default for DaemonConfig {
        fn default() -> Self {
            Self {
                features: OFFERED,
                protocol_features: VhostUserProtocolFeatures::MQ,
                replies: ReplyPolicy::All,
                handover_delay: Duration::ZERO,
                exit_after_handover: false,
                exit_in_handover: false,
                stray_byte_after_handover: false,
            }
        }
    }

    impl DaemonConfig {
        /// Returns a running stand-in with this configuration, and the
        /// frontend's end of its socket.
        fn spawn(self) -> (Daemon, UnixStream) {
            let (ours, theirs) = UnixStream::pair().expect("socket pair");
            let seen = Arc::new(Mutex::new(Vec::new()));
            let thread = std::thread::spawn({
                let seen = Arc::clone(&seen);
                move || serve(theirs, self, &seen)
            });
            (Daemon { thread, seen }, ours)
        }
    }

    /// A vhost-user daemon stand-in on one end of a socket pair.
    struct Daemon {
        /// The thread that answers the requests.
        thread: JoinHandle<()>,
        /// The requests it has read.
        seen: Arc<Mutex<Vec<FrontendReq>>>,
    }

    impl Daemon {
        /// Returns a running stand-in that answers as `replies` says, and the
        /// frontend's end of its socket.
        fn spawn(replies: ReplyPolicy) -> (Self, UnixStream) {
            DaemonConfig {
                replies,
                ..DaemonConfig::default()
            }
            .spawn()
        }

        /// Returns the requests the stand-in has read so far.
        fn requests(&self) -> Vec<FrontendReq> {
            self.seen.lock().unwrap().clone()
        }

        /// Returns the requests the stand-in read, once the frontend's end has
        /// closed.
        fn join(self) -> Vec<FrontendReq> {
            let Self { thread, seen } = self;
            thread.join().expect("the stand-in daemon");
            let seen = seen.lock().unwrap();
            seen.clone()
        }
    }

    /// Answers the requests on `socket` until it closes, as a daemon of two
    /// queues with `config`.
    ///
    /// It records each request in `seen` before it answers.
    fn serve(mut socket: UnixStream, config: DaemonConfig, seen: &Mutex<Vec<FrontendReq>>) {
        let DaemonConfig {
            features,
            protocol_features,
            replies,
            handover_delay,
            exit_in_handover,
            exit_after_handover,
            stray_byte_after_handover,
        } = config;
        let mut wrong_reply_sent = false;
        let mut handing_over = false;
        let mut header = [0u8; 12];
        while socket.read_exact(&mut header).is_ok() {
            let word =
                |at: usize| u32::from_le_bytes(header[at..at + 4].try_into().expect("a word"));
            let request = FrontendReq::try_from(word(0)).expect("a known request");
            let mut body = vec![0u8; word(8) as usize];
            if socket.read_exact(&mut body).is_err() {
                break;
            }
            seen.lock().unwrap().push(request);
            if request == FrontendReq::SET_FEATURES {
                handing_over = true;
                std::thread::sleep(handover_delay);
                if exit_in_handover {
                    break;
                }
            }
            let reply = match request {
                _ if handing_over && matches!(replies, ReplyPolicy::AttachOnly) => None,
                FrontendReq::GET_FEATURES => Some((request, features.to_le_bytes().to_vec())),
                FrontendReq::GET_PROTOCOL_FEATURES => {
                    Some((request, protocol_features.bits().to_le_bytes().to_vec()))
                }
                // The hiprio queue and one request queue.
                FrontendReq::GET_QUEUE_NUM => Some((request, 2u64.to_le_bytes().to_vec())),
                FrontendReq::GET_VRING_BASE => match replies {
                    ReplyPolicy::NoVringBase => None,
                    ReplyPolicy::WrongReplyFirst if !wrong_reply_sent => {
                        wrong_reply_sent = true;
                        Some((FrontendReq::GET_FEATURES, vec![0; 8]))
                    }
                    ReplyPolicy::All | ReplyPolicy::WrongReplyFirst | ReplyPolicy::AttachOnly => {
                        Some((request, [&body[..4], &[0u8; 4][..]].concat()))
                    }
                },
                _ => None,
            };
            if let Some((code, payload)) = reply {
                let mut message = Vec::with_capacity(12 + payload.len());
                message.extend_from_slice(&u32::from(code).to_le_bytes());
                // Version 1, with the reply bit set.
                message.extend_from_slice(&0x5u32.to_le_bytes());
                message.extend_from_slice(&(payload.len() as u32).to_le_bytes());
                message.extend_from_slice(&payload);
                if socket.write_all(&message).is_err() {
                    break;
                }
                if handing_over && request == FrontendReq::GET_FEATURES {
                    if exit_after_handover {
                        break;
                    }
                    if stray_byte_after_handover && socket.write_all(&[0]).is_err() {
                        break;
                    }
                }
            }
        }
    }

    /// Returns 1 MiB of shareable guest RAM, mapped at [`BASE`].
    fn guest_ram() -> (SharedRam, Arc<GuestRam>) {
        let ram = SharedRam::new(RamRegion::ALIGN as usize).expect("allocate");
        let mem = GuestRam::new(&ram, &[ram.region_at(BASE)]).expect("map");
        (ram, Arc::new(mem))
    }

    /// Returns a ring of 8 descriptors at `at`.
    fn rings(at: u64) -> Rings {
        Rings {
            size: 8,
            desc_table: at,
            avail_ring: at + 0x100,
            used_ring: at + 0x200,
        }
    }

    /// Returns a driver of an export over `stream`, with one request queue of
    /// up to 1024 entries, whose daemon maps guest RAM through `ram_fd`.
    fn driver(stream: UnixStream, mem: &Arc<GuestRam>, ram_fd: i32) -> Driver<VhostUserFs> {
        let dev = VhostUserFs::from_stream(stream, "t", 1, 1024, ram_fd).expect("handshake");
        Driver::new(spawn_connection(dev), mem)
    }

    /// Returns `dev` with a thread that serves its connection until `dev` is
    /// dropped.
    fn spawn_connection(mut dev: VhostUserFs) -> VhostUserFs {
        let connection = dev.take_connection().expect("a new device");
        let source = StopSource::new().expect("a stop source");
        std::thread::spawn(move || connection.serve(&source.token()));
        dev
    }

    // A reply to another request leaves the frontend unable to say which
    // message the daemon is answering.
    #[test]
    fn connection_that_failed_is_sent_nothing_more() {
        let (daemon, stream) = Daemon::spawn(ReplyPolicy::WrongReplyFirst);
        let (ram, mem) = guest_ram();
        let driver = driver(stream, &mem, ram.as_raw_fd());
        driver.start(&[rings(BASE), rings(BASE + 0x1000)]);
        // The reset reads the wrong reply to queue 0's GET_VRING_BASE.
        driver.reset();
        driver.start(&[rings(BASE)]);
        drop(driver);

        let seen = daemon.join();
        let failed = seen
            .iter()
            .position(|&r| r == FrontendReq::GET_VRING_BASE)
            .expect("a GET_VRING_BASE");
        let kicks = seen[..failed]
            .iter()
            .filter(|&&r| r == FrontendReq::SET_VRING_KICK)
            .count();
        assert_eq!(kicks, 2, "the first handover did not complete: {seen:?}");
        assert!(
            seen[failed + 1..].is_empty(),
            "sent after the failure: {seen:?}"
        );
    }

    // A memory table with no descriptor behind it is refused by the frontend
    // before it sends anything, after SET_FEATURES went out, so the handover
    // fails partway on a connection that is still sound. A driver marks a
    // device failed by adding FAILED to the status it reads back. No ring was
    // sent, so the reset takes none back.
    #[test]
    fn failed_handover_is_not_run_again_before_a_reset() {
        let (daemon, stream) = Daemon::spawn(ReplyPolicy::All);
        let (_ram, mem) = guest_ram();
        let driver = driver(stream, &mem, -1);
        driver.start(&[rings(BASE)]);
        assert_ne!(driver.read(STATUS) & NEEDS_RESET, 0, "NEEDS_RESET is set");
        driver.write(STATUS, driver.read(STATUS) | FAILED);
        driver.driver_ok();
        driver.reset();
        drop(driver);

        assert_eq!(
            daemon.join(),
            [
                FrontendReq::SET_OWNER,
                FrontendReq::GET_FEATURES,
                FrontendReq::GET_PROTOCOL_FEATURES,
                FrontendReq::SET_PROTOCOL_FEATURES,
                FrontendReq::GET_QUEUE_NUM,
                FrontendReq::SET_FEATURES,
            ]
        );
    }

    #[test]
    fn daemon_without_version_1_is_refused_at_attach() {
        let (daemon, stream) = DaemonConfig {
            features: VhostUserVirtioFeatures::PROTOCOL_FEATURES.bits(),
            ..DaemonConfig::default()
        }
        .spawn();
        let (ram, _mem) = guest_ram();
        let error = VhostUserFs::from_stream(stream, "t", 1, 1024, ram.as_raw_fd())
            .err()
            .expect("the attach should fail");
        assert!(error.to_string().contains("VIRTIO_F_VERSION_1"), "{error}");
        assert_eq!(
            daemon.join(),
            [FrontendReq::SET_OWNER, FrontendReq::GET_FEATURES]
        );
    }

    #[test]
    fn common_registers_follow_virtio_1_2() {
        let (daemon, stream) = Daemon::spawn(ReplyPolicy::All);
        let (ram, mem) = guest_ram();
        let dev =
            VhostUserFs::from_stream(stream, "t", 1, 1024, ram.as_raw_fd()).expect("handshake");
        testing::assert_common_registers(dev, &mem, rings(BASE));
        daemon.join();
    }

    #[test]
    fn more_request_queues_than_the_daemon_serves_are_refused() {
        let (daemon, stream) = Daemon::spawn(ReplyPolicy::All);
        let (ram, _mem) = guest_ram();
        let err = VhostUserFs::from_stream(stream, "t", 2, 1024, ram.as_raw_fd())
            .err()
            .expect("three queues from a daemon that serves two");
        assert!(
            err.to_string()
                .contains("num_queues=2 needs 3 queues, and the daemon serves 2"),
            "{err}"
        );
        daemon.join();
    }

    #[test]
    fn queue_num_max_is_the_exports_queue_size() {
        let (daemon, stream) = Daemon::spawn(ReplyPolicy::All);
        let (ram, mem) = guest_ram();
        let dev =
            VhostUserFs::from_stream(stream, "t", 1, 256, ram.as_raw_fd()).expect("handshake");
        let driver = Driver::new(dev, &mem);
        assert_eq!(driver.read(QUEUE_NUM_MAX), 256);
        drop(driver);
        daemon.join();
    }

    #[test]
    fn shutdown_frees_a_reset_waiting_on_a_silent_daemon() {
        let (daemon, stream) = Daemon::spawn(ReplyPolicy::NoVringBase);
        let (ram, mem) = guest_ram();
        let driver = driver(stream, &mem, ram.as_raw_fd());
        driver.start(&[rings(BASE)]);
        let stop = driver.device.lock().unwrap().shutdown_fds();

        let (tx, rx) = mpsc::channel();
        let resetting = std::thread::spawn(move || {
            driver.reset();
            tx.send(()).expect("the test is waiting");
            driver
        });
        assert!(
            rx.recv_timeout(Duration::from_millis(500)).is_err(),
            "the reset returned with no answer from the daemon"
        );
        stop.shutdown();
        rx.recv_timeout(Duration::from_secs(5))
            .expect("the shutdown freed the reset");
        drop(resetting.join().expect("the resetting thread"));
        daemon.join();
    }

    // A reset that waits on the daemon holds the device, and the guest still
    // learns of the buffers the daemon used.
    #[test]
    fn used_buffer_raises_the_interrupt_while_the_device_is_held() {
        let (daemon, stream) = Daemon::spawn(ReplyPolicy::All);
        let (ram, _mem) = guest_ram();
        let dev = Arc::new(Mutex::new(
            VhostUserFs::from_stream(stream, "t", 1, 1024, ram.as_raw_fd()).expect("handshake"),
        ));
        let call = dev
            .lock()
            .expect("the device")
            .call_fd(0)
            .expect("queue 0")
            .expect("a call descriptor");
        let (interrupt, trigger) = testing::enabled_interrupt();
        let stop = StopSource::new().expect("a stop pair");
        let serving = {
            let (call, token) = (call.try_clone().unwrap(), stop.token());
            std::thread::spawn(move || serve_interrupts(&interrupt, &call, &token))
        };

        let held = dev.lock().expect("the device");
        call.write(1).expect("signal a used buffer");
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while trigger.count() == 0 && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(1));
        }
        drop(held);
        assert_eq!(trigger.count(), 1, "a used buffer triggered no interrupt");

        stop.request_stop();
        serving.join().expect("the stop ended the thread");
        drop(dev);
        daemon.join();
    }

    /// A trigger that takes the first irqfd and refuses every later one, as an
    /// arm64 trigger does once the process is out of descriptors.
    #[derive(Default)]
    struct TakesOneIrqfd(std::sync::atomic::AtomicBool);

    impl irq::Trigger for TakesOneIrqfd {
        fn trigger(&self) -> io::Result<()> {
            Ok(())
        }

        fn register_irqfd(&self, _fd: &EventFd) -> io::Result<()> {
            if self.0.swap(true, std::sync::atomic::Ordering::SeqCst) {
                return Err(io::Error::from_raw_os_error(libc::EMFILE));
            }
            Ok(())
        }
    }

    /// Returns what [`Export::queue_interrupts`] answers for an export of two
    /// queues whose interrupt calls `trigger`, with the names of the threads it
    /// queued.
    fn queue_interrupts_with(
        trigger: Arc<dyn irq::Trigger>,
    ) -> (io::Result<()>, Vec<&'static str>) {
        let (daemon, stream) = Daemon::spawn(ReplyPolicy::All);
        let (ram, _mem) = guest_ram();
        let dev =
            VhostUserFs::from_stream(stream, "t", 1, 1024, ram.as_raw_fd()).expect("handshake");
        let export = Export {
            stop: dev.shutdown_fds(),
            dev: Arc::new(Mutex::new(dev)),
        };
        let mut host = HostWork::default();
        let queued = export.queue_interrupts(&Arc::new(Interrupt::new(trigger)), &mut host);
        let names = host.thread_names();
        drop((export, host));
        daemon.join();
        (queued, names)
    }

    #[test]
    fn export_queues_its_connection_thread() {
        let (daemon, stream) = Daemon::spawn(ReplyPolicy::All);
        let (ram, _mem) = guest_ram();
        let dev =
            VhostUserFs::from_stream(stream, "t", 1, 1024, ram.as_raw_fd()).expect("handshake");
        let export = Export {
            stop: dev.shutdown_fds(),
            dev: Arc::new(Mutex::new(dev)),
        };
        let mut host = HostWork::default();
        export
            .queue_threads(
                &Arc::new(Interrupt::new(Arc::new(IrqfdTrigger::default()))),
                &mut host,
            )
            .expect("the registrations should succeed");
        assert_eq!(host.thread_names(), ["virtio-fs connection"]);
        drop((export, host));
        daemon.join();
    }

    // A vCPU would wait with no end for a thread that is gone. The DRIVER_OK is
    // waiting when the connection goes, and the reset comes after.
    #[test]
    fn handover_and_reset_fail_once_the_connection_thread_has_stopped() {
        let (daemon, stream) = Daemon::spawn(ReplyPolicy::All);
        let (ram, mem) = guest_ram();
        let mut dev =
            VhostUserFs::from_stream(stream, "t", 1, 1024, ram.as_raw_fd()).expect("handshake");
        let connection = dev.take_connection().expect("a new device");
        let driver = Driver::new(dev, &mem);

        let (tx, rx) = mpsc::channel();
        let starting = std::thread::spawn(move || {
            driver.start(&[rings(BASE)]);
            tx.send(()).expect("the test is waiting");
            driver
        });
        assert!(
            rx.recv_timeout(Duration::from_millis(200)).is_err(),
            "DRIVER_OK returned with no thread to answer it"
        );
        // A thread that ends drops its connection.
        drop(connection);
        rx.recv_timeout(Duration::from_secs(10))
            .expect("the end of the connection freed DRIVER_OK");
        let driver = starting.join().expect("the starting thread");
        assert_ne!(driver.read(STATUS) & NEEDS_RESET, 0, "NEEDS_RESET is set");
        driver.reset();
        drop(driver);
        assert!(!daemon.join().contains(&FrontendReq::SET_FEATURES));
    }

    #[test]
    fn call_descriptors_taken_as_irqfds_queue_no_thread() {
        let trigger = Arc::new(IrqfdTrigger::default());
        let (queued, names) = queue_interrupts_with(Arc::clone(&trigger) as _);
        queued.expect("the registrations should succeed");
        assert_eq!(trigger.irqfds(), 2);
        assert!(names.is_empty(), "{names:?}");
    }

    #[test]
    fn interrupt_without_irqfds_gets_a_thread_per_queue() {
        let (queued, names) = queue_interrupts_with(Arc::new(CountingTrigger::default()));
        queued.expect("the fallback should succeed");
        assert_eq!(names, ["virtio-fs interrupts"; 2]);
    }

    #[test]
    fn refused_irqfd_fails_and_queues_no_thread() {
        let (queued, names) = queue_interrupts_with(Arc::new(TakesOneIrqfd::default()));
        let error = queued.expect_err("the second registration was refused");
        assert!(
            error
                .to_string()
                .starts_with("registering the call descriptor of queue 1: "),
            "{error}"
        );
        assert!(names.is_empty(), "{names:?}");
    }

    /// Returns a path for a socket in a fresh directory of its own.
    fn socket_path(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("hvi-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("a scratch directory");
        dir.join("vhost.sock")
    }

    // A caller can start its daemon and the VMM at once, so the socket can
    // appear only after the VMM asks for it.
    #[test]
    fn connect_waits_for_a_socket_that_appears_late() {
        let path = socket_path("late");
        let binder = {
            let path = path.clone();
            std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(300));
                std::os::unix::net::UnixListener::bind(&path).expect("bind")
            })
        };
        let stream = connect_timeout(&path, Duration::from_secs(5));
        let listener = binder.join().expect("the binder");
        stream.expect("the connect waited for the socket");
        drop(listener);
    }

    #[test]
    fn connect_gives_up_on_a_socket_that_never_appears() {
        let path = socket_path("never");
        let err = connect_timeout(&path, Duration::from_millis(250)).expect_err("no socket");
        assert_eq!(err.kind(), std::io::ErrorKind::NotFound);
        let text = err.to_string();
        assert!(text.contains(&path.display().to_string()), "{text}");
        assert!(text.contains("waited"), "{text}");
    }

    // A daemon that is restarting leaves its socket file behind, and a connect
    // to it is refused until the new one listens.
    #[test]
    fn connect_waits_on_a_stale_socket_until_it_listens() {
        let path = socket_path("stale");
        drop(std::os::unix::net::UnixListener::bind(&path).expect("bind"));
        let binder = {
            let path = path.clone();
            std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(300));
                std::fs::remove_file(&path).expect("the stale file");
                std::os::unix::net::UnixListener::bind(&path).expect("bind")
            })
        };
        let stream = connect_timeout(&path, Duration::from_secs(5));
        let listener = binder.join().expect("the binder");
        stream.expect("the connect waited for the listener");
        drop(listener);
    }

    #[test]
    fn connect_does_not_wait_out_an_error_a_retry_cannot_change() {
        let file = socket_path("notdir");
        std::fs::write(&file, b"").expect("a plain file");
        let path = file.join("vhost.sock");
        let started = std::time::Instant::now();
        let err = connect_timeout(&path, Duration::from_secs(30)).expect_err("not a directory");
        assert!(started.elapsed() < Duration::from_secs(5), "{err}");
        assert!(!err.to_string().contains("waited"), "{err}");
    }

    #[test]
    fn reset_takes_back_a_ring_the_guest_cleared_after_driver_ok() {
        let (daemon, stream) = Daemon::spawn(ReplyPolicy::All);
        let (ram, mem) = guest_ram();
        let driver = driver(stream, &mem, ram.as_raw_fd());
        driver.start(&[rings(BASE), rings(BASE + 0x1000)]);
        driver.write(QUEUE_SEL, 1);
        driver.write(QUEUE_READY, 0);
        driver.reset();
        drop(driver);

        let seen = daemon.join();
        let taken_back = seen
            .iter()
            .filter(|&&r| r == FrontendReq::GET_VRING_BASE)
            .count();
        assert_eq!(
            taken_back, 2,
            "a ring the daemon serves was left with it: {seen:?}"
        );
    }

    // The stand-in lags once the handover starts, so a DRIVER_OK that does not
    // wait for it returns before the stand-in has read the enables.
    #[test]
    fn driver_ok_waits_for_the_daemon_to_enable_the_rings() {
        let (daemon, stream) = DaemonConfig {
            handover_delay: HANDOVER_DELAY,
            ..DaemonConfig::default()
        }
        .spawn();
        let (ram, mem) = guest_ram();
        let driver = driver(stream, &mem, ram.as_raw_fd());
        driver.start(&[rings(BASE), rings(BASE + 0x1000)]);
        let seen = daemon.requests();
        let enabled = seen
            .iter()
            .filter(|&&r| r == FrontendReq::SET_VRING_ENABLE)
            .count();
        assert_eq!(enabled, 2, "DRIVER_OK returned first: {seen:?}");
        drop(driver);
        daemon.join();
    }

    // Without protocol features a ring starts, already enabled, on
    // SET_VRING_KICK, so the wait has to cover the last SET_VRING_KICK.
    #[test]
    fn driver_ok_waits_for_a_daemon_without_protocol_features_to_start_the_rings() {
        let (daemon, stream) = DaemonConfig {
            features: 1 << VIRTIO_F_VERSION_1,
            protocol_features: VhostUserProtocolFeatures::empty(),
            handover_delay: HANDOVER_DELAY,
            ..DaemonConfig::default()
        }
        .spawn();
        let (ram, mem) = guest_ram();
        let driver = driver(stream, &mem, ram.as_raw_fd());
        driver.start(&[rings(BASE), rings(BASE + 0x1000)]);
        let seen = daemon.requests();
        let started = seen
            .iter()
            .filter(|&&r| r == FrontendReq::SET_VRING_KICK)
            .count();
        assert_eq!(started, 2, "DRIVER_OK returned first: {seen:?}");
        drop(driver);
        daemon.join();
    }

    #[test]
    fn shutdown_frees_a_driver_ok_waiting_on_a_silent_daemon() {
        let (daemon, stream) = Daemon::spawn(ReplyPolicy::AttachOnly);
        let (ram, mem) = guest_ram();
        let driver = driver_with_timeout(stream, &mem, ram.as_raw_fd(), Duration::from_secs(600));
        let stop = driver.device.lock().unwrap().shutdown_fds();

        let (tx, rx) = mpsc::channel();
        let starting = std::thread::spawn(move || {
            driver.start(&[rings(BASE)]);
            tx.send(()).expect("the test is waiting");
            driver
        });
        assert!(
            rx.recv_timeout(Duration::from_millis(500)).is_err(),
            "DRIVER_OK returned with no answer from the daemon"
        );
        stop.shutdown();
        rx.recv_timeout(Duration::from_secs(5))
            .expect("the shutdown freed DRIVER_OK");
        drop(starting.join().expect("the starting thread"));
        daemon.join();
    }

    /// Returns a driver of a device whose DRIVER_OK waits `timeout` for the
    /// daemon behind `stream`.
    fn driver_with_timeout(
        stream: UnixStream,
        mem: &Arc<GuestRam>,
        ram_fd: i32,
        timeout: Duration,
    ) -> Driver<VhostUserFs> {
        let driver = driver(stream, mem, ram_fd);
        driver.device.lock().unwrap().handover_timeout = timeout;
        driver
    }

    /// Returns a stand-in daemon that takes `delay` to answer a handover.
    fn slow_daemon(delay: Duration) -> (Daemon, UnixStream) {
        DaemonConfig {
            handover_delay: delay,
            ..DaemonConfig::default()
        }
        .spawn()
    }

    #[test]
    fn driver_ok_returns_when_a_silent_daemon_passes_the_limit() {
        let (daemon, stream) = Daemon::spawn(ReplyPolicy::AttachOnly);
        let (ram, mem) = guest_ram();
        let driver = driver_with_timeout(stream, &mem, ram.as_raw_fd(), Duration::from_millis(50));

        let (tx, rx) = mpsc::channel();
        let starting = std::thread::spawn(move || {
            driver.start(&[rings(BASE)]);
            tx.send(()).expect("the test is waiting");
            driver
        });
        rx.recv_timeout(Duration::from_secs(10))
            .expect("DRIVER_OK returned at its limit");
        let driver = starting.join().expect("the starting thread");
        let status = driver.read(STATUS);
        assert_ne!(status & DRIVER_OK, 0, "DRIVER_OK is set");
        assert_eq!(status & NEEDS_RESET, 0, "the device failed");
        driver.device.lock().unwrap().shutdown_fds().shutdown();
        drop(driver);
        daemon.join();
    }

    #[test]
    fn failed_driver_takes_the_rings_back() {
        let (daemon, stream) = Daemon::spawn(ReplyPolicy::All);
        let (ram, mem) = guest_ram();
        let driver = driver(stream, &mem, ram.as_raw_fd());
        driver.start(&[rings(BASE)]);
        driver.write(STATUS, driver.read(STATUS) | FAILED);
        let end = Instant::now() + Duration::from_secs(10);
        while !daemon.requests().contains(&FrontendReq::GET_VRING_BASE) && Instant::now() < end {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(daemon.requests().contains(&FrontendReq::GET_VRING_BASE));
        // The reset finds no ring left with the daemon.
        driver.reset();
        drop(driver);
        let taken_back = daemon
            .join()
            .iter()
            .filter(|&&request| request == FrontendReq::GET_VRING_BASE)
            .count();
        assert_eq!(taken_back, 1);
    }

    // The thread is waiting on the daemon, and the write of FAILED must not
    // wait for it.
    #[test]
    fn failed_driver_does_not_wait_for_a_silent_daemon() {
        let (daemon, stream) = Daemon::spawn(ReplyPolicy::AttachOnly);
        let (ram, mem) = guest_ram();
        let driver = driver_with_timeout(stream, &mem, ram.as_raw_fd(), Duration::from_millis(50));
        driver.start(&[rings(BASE)]);

        let (tx, rx) = mpsc::channel();
        let failing = std::thread::spawn(move || {
            driver.write(STATUS, driver.read(STATUS) | FAILED);
            tx.send(()).expect("the test is waiting");
            driver
        });
        rx.recv_timeout(Duration::from_secs(10))
            .expect("the write of FAILED returned");
        let driver = failing.join().expect("the failing thread");
        driver.device.lock().unwrap().shutdown_fds().shutdown();
        drop(driver);
        daemon.join();
    }

    /// Returns two queues whose handover fails with the first one sent and the
    /// connection sound: the second queue's rings have no address in `mem`.
    ///
    /// The transport refuses such rings, so a test that uses them activates
    /// the device itself.
    fn queues_with_an_unmapped_second(mem: &GuestRam) -> Vec<Option<Queue>> {
        let other = SharedRam::new(RamRegion::ALIGN as usize).expect("allocate");
        let elsewhere = BASE + RamRegion::ALIGN;
        let other_mem = GuestRam::new(&other, &[other.region_at(elsewhere)]).expect("map");
        vec![
            Some(testing::ready_queue(1024, rings(BASE), mem)),
            Some(testing::ready_queue(1024, rings(elsewhere), &other_mem)),
        ]
    }

    #[test]
    fn failed_handover_takes_the_rings_back_without_a_wait() {
        let (daemon, stream) = Daemon::spawn(ReplyPolicy::AttachOnly);
        let (ram, mem) = guest_ram();
        let queues = queues_with_an_unmapped_second(&mem);
        let mut dev = spawn_connection(
            VhostUserFs::from_stream(stream, "t", 1, 1024, ram.as_raw_fd()).expect("handshake"),
        );
        let (interrupt, _trigger) = testing::enabled_interrupt();

        let (tx, rx) = mpsc::channel();
        let activating = std::thread::spawn(move || {
            let activated = dev.activate(&mem, 1 << VIRTIO_F_VERSION_1, queues, interrupt);
            tx.send(activated.is_err()).expect("the test is waiting");
            dev
        });
        let failed = rx
            .recv_timeout(Duration::from_secs(10))
            .expect("the failed DRIVER_OK returned");
        assert!(failed, "the handover succeeded");
        let dev = activating.join().expect("the activating thread");
        let end = Instant::now() + Duration::from_secs(10);
        while !daemon.requests().contains(&FrontendReq::GET_VRING_BASE) && Instant::now() < end {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(daemon.requests().contains(&FrontendReq::GET_VRING_BASE));
        dev.shutdown_fds().shutdown();
        drop(dev);
        assert!(daemon.join().contains(&FrontendReq::SET_VRING_ADDR));
    }

    // With no time to wait, the vCPU has left before the handover fails, or
    // takes the failure and asks for the rings itself. A guest's notification
    // reaches the daemon through the queue's eventfd whatever the device's
    // status reads, so the rings do not stay with it.
    #[test]
    fn handover_that_fails_past_the_limit_takes_the_rings_back() {
        let (daemon, stream) = Daemon::spawn(ReplyPolicy::All);
        let (ram, mem) = guest_ram();
        let queues = queues_with_an_unmapped_second(&mem);
        let mut dev = spawn_connection(
            VhostUserFs::from_stream(stream, "t", 1, 1024, ram.as_raw_fd()).expect("handshake"),
        );
        dev.handover_timeout = Duration::ZERO;
        let (interrupt, _trigger) = testing::enabled_interrupt();
        let _ = dev.activate(&mem, 1 << VIRTIO_F_VERSION_1, queues, interrupt);
        let end = Instant::now() + Duration::from_secs(10);
        while !daemon.requests().contains(&FrontendReq::GET_VRING_BASE) && Instant::now() < end {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(daemon.requests().contains(&FrontendReq::GET_VRING_BASE));
        drop(dev);
        assert!(daemon.join().contains(&FrontendReq::SET_VRING_ADDR));
    }

    // The driver may have notified a queue while the daemon had not enabled it,
    // and a daemon can drop such a notification. The transport's own
    // notification at DRIVER_OK is one of those.
    #[test]
    fn handover_answered_past_the_limit_notifies_each_queue() {
        let (daemon, stream) = slow_daemon(Duration::from_millis(300));
        let (ram, mem) = guest_ram();
        let driver = driver_with_timeout(stream, &mem, ram.as_raw_fd(), Duration::from_millis(50));
        driver.start(&[rings(BASE), rings(BASE + 0x1000)]);
        // Each queue gets the transport's notification at DRIVER_OK and the
        // thread's once the daemon has answered.
        let answered = Instant::now() + Duration::from_secs(10);
        let mut counts = vec![0, 0];
        while counts != [2, 2] && Instant::now() < answered {
            std::thread::sleep(Duration::from_millis(10));
            for (count, new) in counts.iter_mut().zip(kick_counts(&driver)) {
                *count += new;
            }
        }
        assert_eq!(counts, [2, 2]);
        drop(driver);
        daemon.join();
    }

    #[test]
    fn handover_answered_within_the_limit_notifies_no_queue() {
        let (daemon, stream) = slow_daemon(HANDOVER_DELAY);
        let (ram, mem) = guest_ram();
        let driver = driver_with_timeout(stream, &mem, ram.as_raw_fd(), Duration::from_secs(60));
        driver.start(&[rings(BASE)]);
        // The reset is answered after the handover has ended on the thread.
        driver.reset();
        assert_eq!(kick_counts(&driver), [1, 0], "the transport's at DRIVER_OK");
        drop(driver);
        daemon.join();
    }

    // The driver was told the device is live at the limit, so the failure
    // reaches it as a device that needs a reset.
    #[test]
    fn handover_that_fails_past_the_limit_marks_the_device() {
        let (daemon, stream) = DaemonConfig {
            handover_delay: Duration::from_millis(300),
            exit_in_handover: true,
            ..DaemonConfig::default()
        }
        .spawn();
        let (ram, mem) = guest_ram();
        let driver = driver_with_timeout(stream, &mem, ram.as_raw_fd(), Duration::from_millis(50));
        driver.start(&[rings(BASE)]);
        daemon.join();
        let end = Instant::now() + Duration::from_secs(10);
        while driver.read(STATUS) & NEEDS_RESET == 0 && Instant::now() < end {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_ne!(driver.read(STATUS) & NEEDS_RESET, 0, "NEEDS_RESET is set");
    }

    // The shutdown at the VMM's stop fails the answer the thread still waits
    // for. That is no failure of the export, and the driver is told nothing.
    #[test]
    fn stop_during_a_handover_past_the_limit_marks_no_device() {
        let (daemon, stream) = Daemon::spawn(ReplyPolicy::AttachOnly);
        let (ram, mem) = guest_ram();
        let driver = driver_with_timeout(stream, &mem, ram.as_raw_fd(), Duration::from_millis(50));
        driver.start(&[rings(BASE)]);
        let raised = driver.trigger.count();
        driver.device.lock().unwrap().shutdown_fds().shutdown();
        // The device's reset is answered after the thread has ended the
        // handover. The transport's would clear a mark.
        driver.device.lock().unwrap().reset();
        assert_eq!(driver.read(STATUS) & NEEDS_RESET, 0, "NEEDS_RESET is set");
        assert_eq!(driver.trigger.count(), raised, "the driver was interrupted");
        drop(driver);
        daemon.join();
    }

    // A reset is what keeps the daemon out of memory the guest reuses. The
    // messages of the handover come first on the socket, so the reset returns
    // once the daemon has answered both.
    #[test]
    fn reset_waits_for_a_handover_still_in_progress() {
        let delay = Duration::from_millis(300);
        let (daemon, stream) = slow_daemon(delay);
        let (ram, mem) = guest_ram();
        let driver = driver_with_timeout(stream, &mem, ram.as_raw_fd(), Duration::from_millis(50));
        let started = Instant::now();
        driver.start(&[rings(BASE)]);
        driver.reset();
        assert!(started.elapsed() >= delay, "the reset left the handover");
        drop(driver);
        let seen = daemon.join();
        let position = |request| seen.iter().position(|&r| r == request);
        let handed_over = position(FrontendReq::SET_VRING_KICK).expect("a handover");
        let taken_back = position(FrontendReq::GET_VRING_BASE).expect("a reset");
        assert!(handed_over < taken_back, "{seen:?}");
    }

    // The daemon was sent the queues and has not answered, so nothing says it
    // has stopped using them.
    #[test]
    fn reset_waits_for_a_silent_daemon_past_the_handover_limit() {
        let (daemon, stream) = Daemon::spawn(ReplyPolicy::AttachOnly);
        let (ram, mem) = guest_ram();
        let driver = driver_with_timeout(stream, &mem, ram.as_raw_fd(), Duration::from_millis(50));
        driver.start(&[rings(BASE)]);
        let stop = driver.device.lock().unwrap().shutdown_fds();

        let (tx, rx) = mpsc::channel();
        let resetting = std::thread::spawn(move || {
            driver.reset();
            tx.send(()).expect("the test is waiting");
            driver
        });
        assert!(
            rx.recv_timeout(Duration::from_millis(500)).is_err(),
            "the reset returned with no answer from the daemon"
        );
        stop.shutdown();
        rx.recv_timeout(Duration::from_secs(5))
            .expect("the shutdown freed the reset");
        drop(resetting.join().expect("the resetting thread"));
        daemon.join();
    }

    #[test]
    fn daemon_that_closes_its_socket_ends_the_connection() {
        let (daemon, stream) = DaemonConfig {
            exit_after_handover: true,
            ..DaemonConfig::default()
        }
        .spawn();
        let (ram, mem) = guest_ram();
        let driver = driver(stream, &mem, ram.as_raw_fd());
        driver.start(&[rings(BASE)]);
        assert_ne!(driver.read(STATUS) & DRIVER_OK, 0, "the handover failed");
        daemon.join();
        // A closed socket stays readable, and each time the thread acts on it
        // the device's configuration generation goes up.
        let generation = || driver.read(u64::from(VIRTIO_MMIO_CONFIG_GENERATION));
        let end = Instant::now() + Duration::from_secs(10);
        while generation() == 0 && Instant::now() < end {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_ne!(driver.read(STATUS) & NEEDS_RESET, 0, "NEEDS_RESET is set");
        std::thread::sleep(Duration::from_millis(100));
        assert_eq!(generation(), 1, "the thread acted on the close again");
    }

    // The shutdown at the VMM's stop makes the socket readable, as a daemon's
    // close does.
    #[test]
    fn stop_with_an_idle_daemon_marks_no_device() {
        let (daemon, stream) = Daemon::spawn(ReplyPolicy::All);
        let (ram, mem) = guest_ram();
        let driver = driver(stream, &mem, ram.as_raw_fd());
        driver.start(&[rings(BASE)]);
        let raised = driver.trigger.count();
        driver.device.lock().unwrap().shutdown_fds().shutdown();
        // Long enough for the thread to see the socket before it has a request.
        // A reset it took first would end the connection by another path.
        std::thread::sleep(Duration::from_millis(100));
        // The device's reset is answered after the thread has seen the socket.
        // The transport's would clear a mark.
        driver.device.lock().unwrap().reset();
        assert_eq!(driver.read(STATUS) & NEEDS_RESET, 0, "NEEDS_RESET is set");
        assert_eq!(driver.trigger.count(), raised, "the driver was interrupted");
        drop(driver);
        daemon.join();
    }

    // The frontend cannot tell bytes no request asked for from the next
    // request's answer. The daemon is still running, so hvi's shutdown of the
    // socket is what stops it.
    #[test]
    fn daemon_that_sends_with_no_request_ends_the_connection() {
        let (daemon, stream) = DaemonConfig {
            stray_byte_after_handover: true,
            ..DaemonConfig::default()
        }
        .spawn();
        let (ram, mem) = guest_ram();
        let driver = driver(stream, &mem, ram.as_raw_fd());
        driver.start(&[rings(BASE)]);
        assert_ne!(driver.read(STATUS) & DRIVER_OK, 0, "the handover failed");
        let marked = || driver.read(STATUS) & NEEDS_RESET != 0;
        let end = Instant::now() + Duration::from_secs(10);
        while !(daemon.thread.is_finished() && marked()) && Instant::now() < end {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(daemon.thread.is_finished(), "the daemon is still running");
        assert!(marked(), "NEEDS_RESET is not set");
        driver.reset();
        drop(driver);
        daemon.join();
    }

    #[test]
    fn daemon_that_waits_for_requests_keeps_the_connection() {
        let (daemon, stream) = Daemon::spawn(ReplyPolicy::All);
        let (ram, mem) = guest_ram();
        let driver = driver(stream, &mem, ram.as_raw_fd());
        driver.start(&[rings(BASE)]);
        // Long enough for the thread to act on a socket it took for closed.
        std::thread::sleep(Duration::from_millis(200));
        driver.reset();
        drop(driver);
        assert!(daemon.join().contains(&FrontendReq::GET_VRING_BASE));
    }

    // The transport refuses a ring outside guest RAM at QUEUE_READY, so the
    // handover sends none of it, and the daemon has nothing to enable and
    // nothing to give back.
    #[test]
    fn refused_ring_is_neither_enabled_nor_taken_back() {
        let (daemon, stream) = Daemon::spawn(ReplyPolicy::All);
        let (ram, mem) = guest_ram();
        let driver = driver(stream, &mem, ram.as_raw_fd());
        driver.start(&[rings(BASE), rings(BASE + 0x20_0000)]);
        driver.reset();
        drop(driver);

        assert_eq!(
            daemon.join(),
            [
                FrontendReq::SET_OWNER,
                FrontendReq::GET_FEATURES,
                FrontendReq::GET_PROTOCOL_FEATURES,
                FrontendReq::SET_PROTOCOL_FEATURES,
                FrontendReq::GET_QUEUE_NUM,
                FrontendReq::SET_FEATURES,
                FrontendReq::SET_MEM_TABLE,
                FrontendReq::SET_VRING_NUM,
                FrontendReq::SET_VRING_ADDR,
                FrontendReq::SET_VRING_BASE,
                FrontendReq::SET_VRING_CALL,
                FrontendReq::SET_VRING_KICK,
                FrontendReq::SET_VRING_ENABLE,
                FrontendReq::GET_FEATURES,
                FrontendReq::SET_VRING_ENABLE,
                FrontendReq::GET_VRING_BASE,
            ]
        );
    }

    // KVM signals the eventfds `notify_fds` returns. A notification that
    // reaches `notify` instead, such as the replay at DRIVER_OK, has to signal
    // the same ones.
    #[test]
    fn trapped_notification_signals_the_queues_notify_fd() {
        let (daemon, stream) = Daemon::spawn(ReplyPolicy::All);
        let (ram, mem) = guest_ram();
        let driver = driver(stream, &mem, ram.as_raw_fd());
        driver.start(&[rings(BASE), rings(BASE + 0x1000)]);
        assert_eq!(kick_counts(&driver), [1, 1], "the replay at DRIVER_OK");
        driver.notify(1);
        assert_eq!(kick_counts(&driver), [0, 1]);
        driver.reset();
        drop(driver);
        daemon.join();
    }

    // The daemon still serves the rings it was given when a reset cannot take
    // them back. Shutting the socket down ends it while the device lives on.
    #[test]
    fn broken_connection_is_shut_down() {
        let (daemon, stream) = Daemon::spawn(ReplyPolicy::WrongReplyFirst);
        let (ram, mem) = guest_ram();
        let driver = driver(stream, &mem, ram.as_raw_fd());
        driver.start(&[rings(BASE), rings(BASE + 0x1000)]);
        // The reset reads the wrong reply to queue 0's GET_VRING_BASE.
        driver.reset();
        let (ended, has_ended) = mpsc::channel();
        std::thread::spawn(move || ended.send(daemon.join()).unwrap());
        assert!(
            has_ended.recv_timeout(Duration::from_secs(5)).is_ok(),
            "the daemon's end of the socket is still open"
        );
        drop(driver);
    }

    /// Returns and clears the count of each kick eventfd of the device `driver`
    /// drives.
    fn kick_counts(driver: &Driver<VhostUserFs>) -> Vec<u64> {
        let device = driver.device.lock().unwrap();
        let fds = device.notify_fds();
        fds.iter().map(|fd| fd.read().unwrap_or(0)).collect()
    }

    // Negotiating VHOST_USER_F_PROTOCOL_FEATURES leaves every ring disabled
    // until SET_VRING_ENABLE, with or without MQ. Without the enable, the
    // guest's first request hangs.
    #[test]
    fn rings_are_enabled_on_a_daemon_without_mq() {
        let (daemon, stream) = DaemonConfig {
            protocol_features: VhostUserProtocolFeatures::empty(),
            ..DaemonConfig::default()
        }
        .spawn();
        let (ram, mem) = guest_ram();
        let driver = driver(stream, &mem, ram.as_raw_fd());
        driver.start(&[rings(BASE)]);
        driver.reset();
        drop(driver);

        assert_eq!(
            daemon.join(),
            [
                FrontendReq::SET_OWNER,
                FrontendReq::GET_FEATURES,
                FrontendReq::GET_PROTOCOL_FEATURES,
                FrontendReq::SET_PROTOCOL_FEATURES,
                FrontendReq::SET_FEATURES,
                FrontendReq::SET_MEM_TABLE,
                FrontendReq::SET_VRING_NUM,
                FrontendReq::SET_VRING_ADDR,
                FrontendReq::SET_VRING_BASE,
                FrontendReq::SET_VRING_CALL,
                FrontendReq::SET_VRING_KICK,
                FrontendReq::SET_VRING_ENABLE,
                FrontendReq::GET_FEATURES,
                FrontendReq::SET_VRING_ENABLE,
                FrontendReq::GET_VRING_BASE,
            ]
        );
    }

    #[test]
    fn hiprio_queue_is_counted() {
        assert_eq!(super::queue_count(1), 2);
        assert_eq!(super::queue_count(4), 5);
    }
}
