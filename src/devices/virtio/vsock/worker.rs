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

//! The vsock device's worker thread, and the state it shares with the device.

use std::io::{self, Read};
use std::os::fd::{AsFd, AsRawFd, RawFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::Arc;
use std::time::{Duration, Instant};

use mio::unix::SourceFd;
use mio::{Events, Interest, Token};

use super::muxer::{end_stream, host_has_ended, Muxer, ReadMode, RX_BUFFER_PAYLOAD};
use super::packet::HDR_LEN;
use crate::devices::virtio::mmio::Interrupt;
use crate::devices::virtio::{worker, DescriptorChain, Queue};
use crate::io_threads::HostWork;
use crate::memory::GuestRam;
use crate::sandbox::Thread;
use crate::teardown::StopToken;
use crate::LOG_PREFIX;

/// The index of the receive queue, which carries packets to the guest.
pub(super) const RX_QUEUE: u16 = 0;
/// The index of the transmit queue, which carries the guest's packets.
pub(super) const TX_QUEUE: u16 = 1;
/// The index of the event queue, which the device never fills.
pub(super) const EVENT_QUEUE: u16 = 2;
/// The number of queues the device has.
pub(super) const QUEUES: usize = 3;

/// The most host connections the worker relays at once.
///
/// With no bound, a host that opens connections faster than they end takes
/// descriptors that the rest of the VMM needs. Past the bound the worker
/// accepts a connection and closes it at once.
///
/// An exec is one connection for as long as it runs, so a burst of execs stays
/// far below the bound.
pub(crate) const MAX_HOST_CONNECTIONS: usize = 1023;

/// The descriptors the worker holds beside its connections: the agent socket,
/// its poll, and for each queue the two ends of the pipe that wakes it on
/// macOS.
const WORKER_DESCRIPTORS: usize = 2 + 2 * QUEUES;

/// The descriptors the worker and its connections hold at the bound.
pub(crate) const BRIDGE_DESCRIPTORS: usize = MAX_HOST_CONNECTIONS + WORKER_DESCRIPTORS;

/// How long the worker waits before it accepts again after the host refused it
/// a descriptor.
const ACCEPT_RETRY: Duration = Duration::from_millis(100);

/// The largest packet a transmit chain may assemble.
///
/// Descriptor lengths are guest-controlled, so without a ceiling the guest
/// decides how much the host allocates and zeroes for one packet.
///
/// The ceiling is the guest's own per-packet limit, which Linux spells
/// `VIRTIO_VSOCK_MAX_PKT_BUF_SIZE`. A guest with credit to spare sends 64 KiB
/// at a time. A chain goes on the used ring whether or not it gave a packet, so
/// a packet refused here looks to the guest like a write that succeeded.
pub(super) const MAX_TX_PACKET: usize = HDR_LEN + 64 * 1024;

/// The most receive chains one read of a host socket fills.
const READ_CHAINS: usize = 16;

/// The most reads of one host socket in a turn of the worker, so one busy
/// connection does not hold the others up.
const READ_BURST: usize = 16;

/// The most connections accepted in a turn of the worker, so a host that
/// connects without pause does not hold the open connections up.
const ACCEPT_BURST: usize = 16;

/// How long the end of a run spends on the clients still queued on the agent
/// socket, so a host that connects without pause does not hold the stop up.
const FINISH_TIMEOUT: Duration = Duration::from_millis(100);

/// The poll's token for the I/O threads' stop.
const STOP: Token = Token(0);
/// The poll's token for the listener.
const LISTENER: Token = Token(1);
/// The poll's token for the wake of queue 0, which the other queues' tokens
/// follow.
///
/// A connection's token is its host port, which is above every wake token.
const FIRST_WAKE: usize = 2;

/// The state the vsock device and its worker share.
pub(super) type Shared = worker::Shared<Active>;

/// The queues of an activated device, and the interrupt they raise.
pub(super) struct Active {
    /// The receive, the transmit and the event queue, in that order, each
    /// `None` when the driver did not make it ready.
    pub(super) queues: [Option<Queue>; QUEUES],
    /// The interrupt a used buffer raises.
    pub(super) interrupt: Arc<Interrupt>,
    /// Which activation of the device this is, counted from one.
    pub(super) activation: u64,
    /// Whether the guest posted a malformed receive buffer.
    pub(super) malformed_rx: bool,
    /// What the turn's takers of receive buffers wait for.
    pub(super) rx_wait: RxWait,
}

/// What the takers of receive buffers wait for as a turn of the worker ends,
/// which decides the receive queue's notifications for the worker's wait.
///
/// A packet for the guest and each host socket with bytes take buffers from the
/// one queue, in turn. One that gets no buffer is tried again at every turn.
#[derive(Default)]
pub(super) enum RxWait {
    /// No taker waits for a buffer.
    #[default]
    Nothing,
    /// A taker found the queue empty, or a pass ended at its bound of malformed
    /// chains.
    Buffer,
    /// Host bytes found no payload room in the buffer at the head of the queue.
    PayloadRoom {
        /// Whether a buffer went on the used ring after they found none.
        used: bool,
    },
}

impl Active {
    /// Returns whether the transmit queue in `ram` has a chain the worker has
    /// not taken.
    fn has_packets(&self, ram: &GuestRam) -> bool {
        self.queues[usize::from(TX_QUEUE)]
            .as_ref()
            .is_some_and(|queue| !queue.is_empty(ram))
    }

    /// Takes the next chain off the transmit queue in `ram` and puts it on the
    /// used ring.
    ///
    /// Returns `None` when the queue has no chain. Otherwise it returns the
    /// chain's packet, as [`read_tx`](Self::read_tx) gives it, and whether the
    /// used ring took the chain.
    ///
    /// The queue's notifications are off once a chain is taken, and on once
    /// none is found.
    pub(super) fn take_transmitted(&mut self, ram: &GuestRam) -> Option<(Option<Vec<u8>>, bool)> {
        let tx = self.queues[usize::from(TX_QUEUE)].as_mut()?;
        let chain = tx.pop_or_enable_notification(ram)?;
        let head = chain.head_index();
        let packet = Self::read_tx(ram, chain);
        Some((packet, tx.add_used(ram, head, 0)))
    }

    /// Returns one packet (header and payload) from a transmit chain, or `None`
    /// when the chain is incomplete or unreadable, longer than
    /// [`MAX_TX_PACKET`] or shorter than a header.
    pub(super) fn read_tx(ram: &GuestRam, chain: DescriptorChain<'_>) -> Option<Vec<u8>> {
        chain
            .read_to_vec(ram, MAX_TX_PACKET)
            .filter(|buf| buf.len() >= HDR_LEN)
    }

    /// Pops the next well-formed chain off the receive queue in `ram`.
    ///
    /// The malformed chains ahead of it go back to the guest empty, at most a
    /// queue's worth per call. Returns the chain, or `None` when the queue has
    /// none, and whether a buffer went on the used ring.
    fn pop_rx(&mut self, ram: &GuestRam) -> (Option<RxChain>, bool) {
        let Some(rx) = self.queues[usize::from(RX_QUEUE)].as_mut() else {
            return (None, false);
        };
        let mut used = false;
        for _ in 0..rx.size() {
            let Some(chain) = rx.pop(ram) else {
                break;
            };
            let head = chain.head_index();
            if let Some(chain) = RxChain::new(ram, chain) {
                return (Some(chain), used);
            }
            if rx.add_used(ram, head, 0) {
                used = true;
                self.malformed_rx = true;
            }
        }
        self.rx_wait = RxWait::Buffer;
        (None, used)
    }

    /// Returns whether the worker is to look at the receive queue again before
    /// it waits, after setting the queue's notifications in `ram` for the wait.
    ///
    /// With a taker that waits for a buffer, the driver is asked to notify, and
    /// the worker looks again when a buffer came meanwhile. Otherwise the
    /// driver is asked not to notify: no taker waits, or host bytes wait for
    /// the buffer at the head of the queue to leave it, which no notification
    /// tells. The worker then looks again when a buffer went on the used ring
    /// after the host bytes found no payload room.
    fn set_rx_notification(&mut self, ram: &GuestRam) -> bool {
        let wait = std::mem::take(&mut self.rx_wait);
        let Some(rx) = self.queues[usize::from(RX_QUEUE)].as_mut() else {
            return false;
        };
        match wait {
            RxWait::Buffer => rx.enable_notification(ram),
            RxWait::PayloadRoom { used } => {
                rx.disable_notification(ram);
                used
            }
            RxWait::Nothing => {
                rx.disable_notification(ram);
                false
            }
        }
    }

    /// Writes `header` and then `payload` into `chain` in `ram` and puts the
    /// chain on the used ring.
    ///
    /// # Panics
    ///
    /// Panics if the chain has less room than the two take.
    fn fill(&mut self, ram: &GuestRam, chain: &RxChain, header: &[u8], payload: &[u8]) {
        let mut parts = [header, payload];
        let mut written = 0u32;
        for &(addr, len) in &chain.segments {
            let mut addr = addr;
            let mut room = len as usize;
            for part in &mut parts {
                let n = part.len().min(room);
                if n == 0 {
                    continue;
                }
                // `RxChain::new` checked every segment with the same lookup, so
                // a failure here is a bug in that check, not a guest's buffer.
                ram.write(addr, &part[..n])
                    .expect("a segment of a receive chain should be in guest RAM");
                *part = &part[n..];
                addr += n as u64;
                room -= n;
                written += n as u32;
            }
        }
        assert!(
            parts.iter().all(|part| part.is_empty()),
            "a receive chain should have room for the packet written to it"
        );
        if let Some(rx) = self.queues[usize::from(RX_QUEUE)].as_mut() {
            rx.add_used(ram, chain.head, written);
        }
        if let RxWait::PayloadRoom { used } = &mut self.rx_wait {
            *used = true;
        }
    }

    /// Moves the next control packet `muxer` has into a buffer of the receive
    /// queue in `ram`.
    ///
    /// Returns what became of the packet, and whether a buffer went on the used
    /// ring.
    pub(super) fn deliver(&mut self, ram: &GuestRam, muxer: &mut Muxer) -> (Delivery, bool) {
        let (chain, used) = self.pop_rx(ram);
        let Some(chain) = chain else {
            return (Delivery::Refused, used);
        };
        match muxer.take_packet() {
            Some(packet) => {
                self.fill(ram, &chain, &packet, &[]);
                (Delivery::Delivered, true)
            }
            None => {
                self.undo_pop(1);
                (Delivery::Refused, used)
            }
        }
    }

    /// Pops into `chains` up to `most` chains of the receive queue in `ram`
    /// that have room for host bytes.
    ///
    /// The chains are the last ones popped, in order, so
    /// [`undo_pop`](Self::undo_pop) can put back the ones a read leaves unused.
    /// The pops stop at a chain that has no room past a header, or at a
    /// malformed chain after the first chain taken. That chain stays in the
    /// queue. Returns whether a buffer went on the used ring.
    fn pop_read_chains(&mut self, ram: &GuestRam, most: usize, chains: &mut Vec<RxChain>) -> bool {
        chains.clear();
        let (first, used) = self.pop_rx(ram);
        let Some(first) = first else {
            return used;
        };
        if first.payload_room() == 0 {
            self.undo_pop(1);
            // A taker that found the queue empty takes precedence, whichever
            // came first in the turn: the look after its request finds any
            // buffer, this one included.
            if matches!(self.rx_wait, RxWait::Nothing) {
                self.rx_wait = RxWait::PayloadRoom { used: false };
            }
            return used;
        }
        chains.push(first);
        while chains.len() < most {
            let Some(rx) = self.queues[usize::from(RX_QUEUE)].as_mut() else {
                break;
            };
            let Some(chain) = rx.pop(ram) else {
                break;
            };
            match RxChain::new(ram, chain) {
                Some(chain) if chain.payload_room() > 0 => chains.push(chain),
                _ => {
                    rx.undo_pop();
                    break;
                }
            }
        }
        used
    }

    /// Puts the last `count` chains popped off the receive queue back, so the
    /// next pops return them again.
    fn undo_pop(&mut self, count: usize) {
        if let Some(rx) = self.queues[usize::from(RX_QUEUE)].as_mut() {
            for _ in 0..count {
                rx.undo_pop();
            }
        }
    }
}

/// A receive chain popped off the queue.
pub(super) struct RxChain {
    /// The index of the chain's head descriptor.
    head: u16,
    /// The chain's writable segments, each an address and a length in guest
    /// RAM.
    pub(super) segments: Vec<(u64, u32)>,
}

impl RxChain {
    /// Returns the receive chain `chain` with its writable segments, or `None`
    /// when the chain is incomplete, has a segment outside guest RAM or has
    /// less writable room than a header.
    pub(super) fn new(ram: &GuestRam, mut chain: DescriptorChain<'_>) -> Option<Self> {
        let head = chain.head_index();
        let segments: Vec<(u64, u32)> = chain
            .by_ref()
            .filter(|descriptor| descriptor.is_write_only())
            .map(|descriptor| (descriptor.addr().0, descriptor.len()))
            .collect();
        // An incomplete chain may be a cycle that yields one descriptor many
        // times, and the caller would then size a packet from capacity that
        // does not exist.
        if !chain.is_complete() {
            return None;
        }
        if segments
            .iter()
            .any(|&(addr, len)| !ram.contains(addr, u64::from(len)))
        {
            return None;
        }
        let room: usize = segments.iter().map(|&(_, len)| len as usize).sum();
        (room >= HDR_LEN).then_some(Self { head, segments })
    }

    /// Returns the room the chain has past a packet header, in bytes.
    fn payload_room(&self) -> usize {
        let room: usize = self.segments.iter().map(|&(_, len)| len as usize).sum();
        room - HDR_LEN
    }
}

/// How a read of a connection's host socket ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HostRead {
    /// The socket has no more for now, or the connection ended. The poll
    /// reports the next bytes.
    Done,
    /// The socket is not to be read now, as [`Muxer::read_mode`] decides, or
    /// the guest has no receive buffer with room. The worker reads again at the
    /// guest's next packet, at a buffer posted to an empty queue, and after
    /// another taker's buffer left the queue.
    Blocked,
    /// The burst is done and the socket may have more.
    More,
}

/// What became of a control packet that [`Active::deliver`] was to move.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Delivery {
    /// A receive buffer took the packet.
    Delivered,
    /// The guest has no receive buffer, or the muxer has no packet.
    Refused,
}

impl Shared {
    /// Waits up to [`worker::LAST_PASS_TIMEOUT`] for the worker to take the
    /// packets the transmit queue in `ram` holds, so what a guest sent just
    /// before a reset or the vCPUs' stop reaches the host socket when it has
    /// room.
    pub(super) fn wait_for_last_transmit(&self, ram: &GuestRam) {
        self.wait_for_last_pass(|active| active.has_packets(ram), worker::LAST_PASS_TIMEOUT);
    }

    /// Returns what `f` returns for the queues of `activation` in `ram`, under
    /// the lock, or `None` when the device is no longer in that activation.
    fn with_active<R>(
        &self,
        ram: &GuestRam,
        activation: Option<u64>,
        f: impl FnOnce(&mut Active, &GuestRam) -> R,
    ) -> Option<R> {
        self.lock()
            .active
            .as_mut()
            .filter(|active| Some(active.activation) == activation)
            .map(|active| f(active, ram))
    }
}

/// The thread that serves the vsock device's queues, accepts the connections on
/// the agent socket and relays each to the guest's agent.
///
/// It never takes the transport's device lock.
pub(crate) struct Worker {
    /// The agent socket.
    listener: UnixListener,
    /// The connections and the packets framed for the guest.
    pub(super) muxer: Muxer,
    /// The guest RAM the queues and the buffers are in.
    ram: Arc<GuestRam>,
    /// The state the worker shares with the device.
    shared: Arc<Shared>,
    /// What the worker waits on.
    poll: mio::Poll,
    /// The most connections relayed at once.
    pub(super) bound: usize,
    /// The activation the connections belong to, or `None` with no device
    /// activated.
    activation: Option<u64>,
    /// Whether the listener may have a connection the worker has not accepted.
    accepting: bool,
    /// When to accept again after the host refused a descriptor.
    accept_retry: Option<Instant>,
    /// The connections whose host socket may have bytes the worker has not
    /// read.
    readable_ports: Vec<u32>,
    /// The port the next turn starts its reads from.
    read_turn: u32,
    /// The buffer every read of a host socket goes through.
    read_buffer: Box<[u8]>,
    /// The receive chains popped for the read in progress.
    read_chains: Vec<RxChain>,
    /// The connections whose host socket reported room since the last turn.
    writable_ports: Vec<u32>,
    /// The connections whose host shut down its write half or closed its end
    /// since the last turn.
    finished_ports: Vec<u32>,
    /// The connections whose host closed its end, or whose socket reported an
    /// error, since the last turn.
    closed_ports: Vec<u32>,
    /// Whether a malformed receive buffer was reported, so only the first is.
    malformed_reported: bool,
    /// The clients accepted while the device was being reset, which wait for
    /// the next activation.
    parked: Vec<UnixStream>,
    /// Whether a refused accept was reported since the last accept that
    /// succeeded.
    accept_failure_reported: bool,
    /// Whether a client refused at the bound was reported since a client last
    /// found the bound not reached.
    bound_refusal_reported: bool,
    /// Whether a failed relay was reported since the last one that succeeded.
    relay_failure_reported: bool,
}

impl Drop for Worker {
    /// Takes the unread bytes off the sockets of the parked clients, with
    /// [`end_stream`].
    fn drop(&mut self) {
        for stream in &self.parked {
            end_stream(stream);
        }
    }
}

impl Worker {
    /// Returns the worker that serves the queues of `shared` in `ram` and
    /// relays the connections on `listener`, which must be in non-blocking
    /// mode.
    ///
    /// # Errors
    ///
    /// Errors if the poll cannot be made.
    pub(super) fn new(
        listener: UnixListener,
        ram: &Arc<GuestRam>,
        shared: &Arc<Shared>,
    ) -> io::Result<Self> {
        Ok(Self {
            listener,
            muxer: Muxer::new(),
            ram: Arc::clone(ram),
            shared: Arc::clone(shared),
            poll: mio::Poll::new()?,
            bound: MAX_HOST_CONNECTIONS,
            activation: None,
            accepting: false,
            accept_retry: None,
            readable_ports: Vec::new(),
            read_turn: 0,
            read_buffer: vec![0; READ_CHAINS * RX_BUFFER_PAYLOAD].into_boxed_slice(),
            read_chains: Vec::with_capacity(READ_CHAINS),
            writable_ports: Vec::new(),
            finished_ports: Vec::new(),
            closed_ports: Vec::new(),
            malformed_reported: false,
            parked: Vec::new(),
            accept_failure_reported: false,
            bound_refusal_reported: false,
            relay_failure_reported: false,
        })
    }

    /// Queues the worker's thread in `host`, under the `vsock` filter, with its
    /// hooks for the vCPUs' stop.
    pub(crate) fn queue_thread(self, host: &mut HostWork) {
        self.shared
            .queue_last_pass_wait(host, &self.ram, Shared::wait_for_last_transmit);
        let shared = Arc::clone(&self.shared);
        host.on_vcpu_stop(move || shared.stop());
        let mut worker = self;
        host.spawn("virtio-vsock", Thread::Vsock, move |stop| worker.run(&stop));
    }

    /// Serves the queues and the connections until the I/O threads' stop, then
    /// drops every connection.
    ///
    /// # Panics
    ///
    /// Panics if the poll refuses the stop or a wake, or the wait fails, since
    /// the device would no longer be served.
    fn run(&mut self, stop: &StopToken) {
        self.watch(stop)
            .unwrap_or_else(|e| panic!("watching the stop and the wakes of the vsock worker: {e}"));
        let mut events = Events::with_capacity(64);
        let mut more = false;
        while self.wait(&mut events, more) {
            more = self.serve();
        }
        self.finish();
    }

    /// Ends the worker's run: drops every connection, and accepts and closes
    /// the clients still queued on the agent socket, for up to
    /// [`FINISH_TIMEOUT`].
    ///
    /// A client left in the backlog of a listener that closes has its
    /// connection reset. One that is accepted first, and closed with nothing
    /// unread, reads the end of the stream.
    fn finish(&mut self) {
        self.muxer.clear();
        let deadline = Instant::now() + FINISH_TIMEOUT;
        while Instant::now() < deadline {
            match self.listener.accept() {
                Ok((stream, _)) => end_stream(&stream),
                // The client has gone already, or a signal came.
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::ConnectionAborted | io::ErrorKind::Interrupted
                    ) => {}
                // The backlog is empty, or the host refuses a descriptor.
                Err(_) => break,
            }
        }
    }

    /// Watches the I/O threads' stop and the queues' wakes.
    ///
    /// # Errors
    ///
    /// Errors if the poll refuses one of them.
    pub(super) fn watch(&self, stop: &StopToken) -> io::Result<()> {
        self.register(stop.as_fd().as_raw_fd(), STOP, Interest::READABLE)?;
        for queue in [RX_QUEUE, TX_QUEUE, EVENT_QUEUE] {
            let fd = self.shared.wake(queue).as_fd().as_raw_fd();
            self.register(
                fd,
                Token(FIRST_WAKE + usize::from(queue)),
                Interest::READABLE,
            )?;
        }
        Ok(())
    }

    /// Waits for the poll as long as [`timeout`](Self::timeout) allows, and
    /// notes what it reports.
    ///
    /// Returns `false` at the I/O threads' stop.
    ///
    /// # Panics
    ///
    /// Panics if the wait fails, since the device would no longer be served.
    pub(super) fn wait(&mut self, events: &mut Events, more: bool) -> bool {
        loop {
            match self.poll.poll(events, self.timeout(more)) {
                Ok(()) => break,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => panic!("waiting for the vsock queues and connections: {e}"),
            }
        }
        for event in &*events {
            match event.token() {
                STOP => return false,
                LISTENER => self.accepting = true,
                // A wake is cleared before its queue is served, so a
                // notification that comes during the turn wakes the worker
                // again.
                Token(wake) if wake < FIRST_WAKE + QUEUES => {
                    self.shared.wake((wake - FIRST_WAKE) as u16).clear()
                }
                Token(port) => {
                    let port = port as u32;
                    if event.is_readable() || event.is_read_closed() || event.is_error() {
                        self.readable_ports.push(port);
                    }
                    if event.is_writable() {
                        self.writable_ports.push(port);
                    }
                    if event.is_read_closed() {
                        self.finished_ports.push(port);
                    }
                    if event.is_write_closed() || event.is_error() {
                        self.closed_ports.push(port);
                    }
                }
            }
        }
        true
    }

    /// Returns how long the next wait may last, or `None` for no limit.
    ///
    /// It is zero when `more` says the last turn left work. After a refused
    /// accept, it is the time to the next accept.
    fn timeout(&self, more: bool) -> Option<Duration> {
        if more {
            return Some(Duration::ZERO);
        }
        self.accept_retry
            .map(|at| at.saturating_duration_since(Instant::now()))
    }

    /// Adds `fd` to the poll under `token`.
    fn register(&self, fd: RawFd, token: Token, interest: Interest) -> io::Result<()> {
        self.poll
            .registry()
            .register(&mut SourceFd(&fd), token, interest)
    }

    /// Serves what the queues and the connections have, without waiting.
    ///
    /// Returns whether it left work that needs no wake.
    ///
    /// It takes the guest's packets first and hands them to the muxer, which
    /// writes to the host sockets. That ends a last pass. It then writes what
    /// the host sockets have room for, accepts, and reads the host sockets into
    /// the guest's receive buffers. Control packets go to the guest before and
    /// after the reads. It ends by setting the receive queue's notifications
    /// for the wait.
    pub(super) fn serve(&mut self) -> bool {
        // The pending last pass is read before the activation. A pass asked for
        // after this point is for an activation the turn may not follow yet,
        // and the next turn ends it.
        let last_pass = self.shared.pending_last_pass();
        self.follow_activation();
        let (mut used, more_to_send) = self.transmit();
        if let Some(pass) = last_pass {
            self.shared.end_last_pass(pass);
        }
        for port in std::mem::take(&mut self.writable_ports) {
            self.muxer.send_to_host(port);
        }
        // A finished host's end is found by a read, or by a probe while the
        // guest has no credit or no receive buffer.
        for port in std::mem::take(&mut self.finished_ports) {
            self.muxer.record_host_finished(port);
            self.readable_ports.push(port);
        }
        // A host that shut down only its write half and then closed its end
        // sends no byte to say so. Only the poll reports the close.
        for port in std::mem::take(&mut self.closed_ports) {
            self.muxer.record_host_closed(port);
            self.readable_ports.push(port);
        }
        let more_to_accept = self.accept();
        used |= self.fill_rx();
        let (read_used, more_to_read) = self.read_hosts();
        used |= read_used;
        used |= self.fill_rx();
        // A malformed buffer always goes on the used ring, so its flag counts
        // only when the interrupt is raised.
        let (malformed, more_to_receive) = self
            .with_active(|active, ram| {
                if used {
                    active.interrupt.signal_used_buffer();
                }
                (used && active.malformed_rx, active.set_rx_notification(ram))
            })
            .unwrap_or((false, false));
        if malformed && !std::mem::replace(&mut self.malformed_reported, true) {
            stderrln!(
                "{LOG_PREFIX} virtio-vsock: a receive buffer is malformed or lies outside guest \
                 RAM; it goes back to the guest empty, and later ones are not reported"
            );
        }
        more_to_send || more_to_accept || more_to_read || more_to_receive
    }

    /// Updates the connections and the listener to the device's activation.
    ///
    /// A change of activation drops the connections, since the guest agent of a
    /// later activation never saw them. The listener is watched only while a
    /// device is activated, so a client that connects with none waits in the
    /// listener's backlog. A change to an activated device admits the parked
    /// clients.
    fn follow_activation(&mut self) {
        let current = self.current_activation();
        if current == self.activation {
            return;
        }
        self.muxer.clear();
        self.readable_ports.clear();
        self.writable_ports.clear();
        self.finished_ports.clear();
        self.closed_ports.clear();
        let fd = self.listener.as_raw_fd();
        if self.activation.is_some() {
            // The listener may not be registered after a failed registration.
            let _ = self.poll.registry().deregister(&mut SourceFd(&fd));
        }
        self.accepting = false;
        self.accept_retry = None;
        if current.is_some() {
            match self.register(fd, LISTENER, Interest::READABLE) {
                Ok(()) => self.accepting = true,
                Err(e) => stderrln!(
                    "{LOG_PREFIX} virtio-vsock: watching the agent socket: {e}; no \
                     connection is accepted until the guest resets the device"
                ),
            }
        }
        self.activation = current;
        if current.is_some() {
            for stream in std::mem::take(&mut self.parked) {
                self.admit(stream);
            }
        }
    }

    /// Returns the activation the device is in now, or `None` with no device
    /// activated.
    fn current_activation(&self) -> Option<u64> {
        self.shared
            .lock()
            .active
            .as_ref()
            .map(|active| active.activation)
    }

    /// Takes at most a queue's worth of packets off the transmit queue and
    /// hands each to the muxer.
    ///
    /// Returns whether a chain went on the used ring, and whether the queue has
    /// chains left. A queue with none left has its notifications on.
    ///
    /// Each packet is copied out of guest RAM under the lock. The muxer gets it
    /// with no lock held, since it writes to the host sockets.
    fn transmit(&mut self) -> (bool, bool) {
        let mut used = false;
        let mut left = None;
        loop {
            let taken = self.with_active(|active, ram| {
                let tx = active.queues[usize::from(TX_QUEUE)].as_mut()?;
                let left = left.get_or_insert(tx.size());
                if *left == 0 {
                    // The pass took its last chain with the notifications off,
                    // so they go on unless the queue has more.
                    return Some(Err(tx.enable_notification(ram)));
                }
                *left -= 1;
                active.take_transmitted(ram).map(Ok)
            });
            match taken.flatten() {
                Some(Ok((packet, on_used_ring))) => {
                    used |= on_used_ring;
                    if let Some(packet) = packet {
                        self.muxer.handle_packet(&packet);
                    }
                }
                Some(Err(more)) => return (used, more),
                None => return (used, false),
            }
        }
    }

    /// Moves the muxer's control packets into the receive queue, as far as the
    /// queue has buffers.
    ///
    /// Returns whether a buffer went on the used ring.
    fn fill_rx(&mut self) -> bool {
        let mut used = false;
        while self.muxer.has_packet() {
            let muxer = &mut self.muxer;
            let delivery = self
                .shared
                .with_active(&self.ram, self.activation, |active, ram| {
                    active.deliver(ram, muxer)
                });
            let Some((delivery, buffer_used)) = delivery else {
                break;
            };
            used |= buffer_used;
            if delivery == Delivery::Refused {
                break;
            }
        }
        used
    }

    /// Accepts at most [`ACCEPT_BURST`] of the connections queued on the agent
    /// socket.
    ///
    /// Each goes to [`admit`](Self::admit), or waits in `parked` when the guest
    /// reset the device during the turn. Returns whether the socket may have
    /// more queued.
    fn accept(&mut self) -> bool {
        if self.accept_retry.is_some_and(|at| at > Instant::now()) {
            return false;
        }
        self.accept_retry = None;
        for _ in 0..ACCEPT_BURST {
            if !self.accepting {
                break;
            }
            let stream = match self.listener.accept() {
                Ok((stream, _)) => stream,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    self.accepting = false;
                    break;
                }
                // The client has gone already, or a signal came.
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::ConnectionAborted | io::ErrorKind::Interrupted
                    ) =>
                {
                    continue;
                }
                Err(e) => {
                    // The host is out of descriptors, most likely. The client
                    // stays queued, and the poll reports it no more.
                    if !std::mem::replace(&mut self.accept_failure_reported, true) {
                        stderrln!(
                            "{LOG_PREFIX} virtio-vsock: accepting a connection: {e}; \
                             trying again until the host allows it"
                        );
                    }
                    self.accept_retry = Some(Instant::now() + ACCEPT_RETRY);
                    break;
                }
            };
            self.accept_failure_reported = false;
            // The guest reset the device during this turn. The client waits for
            // the next activation, as one in the listener's backlog does.
            if self.current_activation() != self.activation {
                self.parked.push(stream);
                return true;
            }
            self.admit(stream);
        }
        self.accepting && self.accept_retry.is_none()
    }

    /// Relays an accepted client, or closes it when the bound is reached.
    fn admit(&mut self, stream: UnixStream) {
        if self.muxer.places_taken() >= self.bound {
            if !std::mem::replace(&mut self.bound_refusal_reported, true) {
                stderrln!(
                    "{LOG_PREFIX} virtio-vsock: at the limit of {} connections; closing new \
                     ones until one ends",
                    self.bound
                );
            }
            end_stream(&stream);
            return;
        }
        self.bound_refusal_reported = false;
        if let Err(e) = self.relay(stream) {
            if !std::mem::replace(&mut self.relay_failure_reported, true) {
                stderrln!("{LOG_PREFIX} virtio-vsock: relaying a connection: {e}; it is closed");
            }
        } else {
            self.relay_failure_reported = false;
        }
    }

    /// Registers `stream` with the muxer and the poll, and queues the REQUEST
    /// to the guest's agent.
    ///
    /// # Errors
    ///
    /// Errors if the stream refuses non-blocking mode or the poll refuses it.
    /// The connection is closed then.
    fn relay(&mut self, stream: UnixStream) -> io::Result<()> {
        let port = self.muxer.add_connection(stream)?;
        let fd = self
            .muxer
            .stream(port)
            .expect("a connection just added should be there")
            .as_raw_fd();
        let token = Token(port as usize);
        if let Err(e) = self.register(fd, token, Interest::READABLE | Interest::WRITABLE) {
            self.muxer.remove(port);
            return Err(e);
        }
        self.muxer.connect(port);
        Ok(())
    }

    /// Reads each host socket that may have bytes into the guest's receive
    /// buffers.
    ///
    /// The sockets the poll will not report again stay on the list: those the
    /// guest takes nothing from now, and those whose burst is done. Returns
    /// whether a buffer went on the used ring, and whether a burst is done with
    /// more to read.
    ///
    /// Each turn starts one connection after the one the last turn started
    /// with, so a connection with much to send does not take every receive
    /// buffer of every turn.
    fn read_hosts(&mut self) -> (bool, bool) {
        let mut ports = std::mem::take(&mut self.readable_ports);
        ports.sort_unstable();
        ports.dedup();
        let first = ports.partition_point(|&port| port < self.read_turn);
        ports.rotate_left(first);
        if let Some(&port) = ports.first() {
            self.read_turn = port.wrapping_add(1);
        }
        let mut used = false;
        let mut more = false;
        ports.retain(|&port| {
            let (read_used, read) = self.read_host(port);
            used |= read_used;
            more |= read == HostRead::More;
            read != HostRead::Done
        });
        self.readable_ports = ports;
        (used, more)
    }

    /// Reads the host socket of `port` into the guest's receive buffers,
    /// without waiting, until the socket has no more, the guest takes no more
    /// or [`READ_BURST`] reads are done.
    ///
    /// Returns whether a buffer went on the used ring, and how the read ended.
    ///
    /// A read takes no more than the guest has credit and receive buffers for.
    /// The buffers are popped under the lock, and the socket is read into the
    /// worker's buffer with no lock held. The bytes then go to guest RAM under
    /// the lock again, unless the device was reset in between. The first read
    /// pops one buffer, and a read that filled its buffers pops up to
    /// [`READ_CHAINS`] for the next.
    fn read_host(&mut self, port: u32) -> (bool, HostRead) {
        let mut used = false;
        let mut most = 1;
        for _ in 0..READ_BURST {
            let credit = match self.muxer.read_mode(port) {
                ReadMode::Probe if self.muxer.stream(port).is_some_and(host_has_ended) => {
                    self.muxer.record_host_eof(port);
                    return (used, HostRead::Done);
                }
                ReadMode::Probe | ReadMode::Wait => {
                    let ended = self.muxer.stream(port).is_none();
                    return (
                        used,
                        if ended {
                            HostRead::Done
                        } else {
                            HostRead::Blocked
                        },
                    );
                }
                ReadMode::Discard => match self.read_socket(port, self.read_buffer.len()) {
                    None => return (used, HostRead::Done),
                    Some(0) => {
                        self.muxer.record_host_eof(port);
                        return (used, HostRead::Done);
                    }
                    Some(_) => continue,
                },
                ReadMode::Deliver(credit) => credit,
            };
            let (popped, room) = self.pop_read_chains(most, credit);
            used |= popped;
            if room == 0 {
                // No receive buffer has room for a host byte, so no read finds
                // the end of a host that sends nothing more.
                if self.muxer.is_host_finished(port)
                    && self.muxer.stream(port).is_some_and(host_has_ended)
                {
                    self.muxer.record_host_eof(port);
                    return (used, HostRead::Done);
                }
                return (used, HostRead::Blocked);
            }
            let read = self.read_socket(port, room);
            let delivered = self.deliver_read(port, read.unwrap_or(0));
            used |= delivered.unwrap_or(false);
            match read {
                None => return (used, HostRead::Done),
                Some(0) => {
                    self.muxer.record_host_eof(port);
                    return (used, HostRead::Done);
                }
                Some(len) => most = if len == room { READ_CHAINS } else { 1 },
            }
            // The device was reset under the read, and the worker's next turn
            // drops the connection.
            if delivered.is_none() {
                return (used, HostRead::Done);
            }
        }
        (used, HostRead::More)
    }

    /// Pops up to `most` receive chains for a read of a host socket, under the
    /// lock, and keeps them for [`deliver_read`](Self::deliver_read).
    ///
    /// Returns whether a buffer went on the used ring, and how many bytes the
    /// read may take. That is the least of the chains' room, `credit` and the
    /// worker's buffer, and 0 with no chain.
    fn pop_read_chains(&mut self, most: usize, credit: usize) -> (bool, usize) {
        let mut chains = std::mem::take(&mut self.read_chains);
        let used = self
            .with_active(|active, ram| active.pop_read_chains(ram, most, &mut chains))
            .unwrap_or(false);
        let room: usize = chains.iter().map(RxChain::payload_room).sum();
        self.read_chains = chains;
        (used, room.min(credit).min(self.read_buffer.len()))
    }

    /// Writes the first `len` bytes of the worker's buffer as `OP_RW` packets
    /// of `port` into the chains [`pop_read_chains`](Self::pop_read_chains)
    /// kept.
    ///
    /// The chains it leaves unused go back on the queue. Returns whether a
    /// chain went on the used ring, or `None` when the device is no longer in
    /// the activation the chains were popped in. It then touches no chain.
    fn deliver_read(&mut self, port: u32, len: usize) -> Option<bool> {
        let chains = std::mem::take(&mut self.read_chains);
        let muxer = &mut self.muxer;
        let buffer = &self.read_buffer[..len];
        let delivered = self
            .shared
            .with_active(&self.ram, self.activation, |active, ram| {
                let mut rest = buffer;
                let mut filled = 0;
                for chain in &chains {
                    if rest.is_empty() {
                        break;
                    }
                    let (payload, tail) = rest.split_at(rest.len().min(chain.payload_room()));
                    let header = muxer.rw_header(port, payload.len());
                    active.fill(ram, chain, &header, payload);
                    rest = tail;
                    filled += 1;
                }
                active.undo_pop(chains.len() - filled);
                filled > 0
            });
        self.read_chains = chains;
        self.read_chains.clear();
        delivered
    }

    /// Reads up to `len` bytes of the host socket of `port` into the worker's
    /// buffer, without waiting.
    ///
    /// Returns the number of bytes read, which is 0 at the end of the stream or
    /// when the read fails, or `None` when the socket has none for now or the
    /// connection is gone.
    fn read_socket(&mut self, port: u32, len: usize) -> Option<usize> {
        let mut stream = self.muxer.stream(port)?;
        loop {
            match stream.read(&mut self.read_buffer[..len]) {
                Ok(read) => return Some(read),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return None,
                Err(_) => return Some(0),
            }
        }
    }

    /// Returns what `f` returns for the queues of the activation the worker
    /// follows, under the lock, or `None` when the device is no longer in that
    /// activation.
    fn with_active<R>(&mut self, f: impl FnOnce(&mut Active, &GuestRam) -> R) -> Option<R> {
        self.shared.with_active(&self.ram, self.activation, f)
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::net::Shutdown;
    use std::os::unix::net::UnixStream;
    use std::path::PathBuf;

    use super::super::device::bind;
    use super::super::muxer::{MAX_PACKETS_PER_CONNECTION, MAX_PENDING_REPLIES};
    use super::super::packet::*;
    use super::*;
    use crate::devices::virtio::mmio::testing::{self, Rings};
    use crate::devices::virtio::{QUEUE_MAX_SIZE, VIRTQ_DESC_F_NEXT, VIRTQ_DESC_F_WRITE};
    use crate::limits::OpenFileLimit;
    use crate::teardown::StopSource;

    /// The first address of guest RAM.
    const BASE: u64 = 0x4000_0000;
    /// The guest RAM one activation's rings and buffers take.
    const ACTIVATION_STRIDE: u64 = 0x2_0000;
    /// The entries of each ring.
    const RING: u16 = 8;
    /// The size of a receive buffer a Linux guest posts.
    const RXBUF: u64 = (HDR_LEN + RX_BUFFER_PAYLOAD) as u64;
    /// The room of one transmit buffer.
    const TXBUF: u64 = 0x1100;
    /// The receive buffer a Linux guest advertises by default.
    const GUEST_BUF_ALLOC: u32 = 256 * 1024;

    /// The guest's side of one activation: its rings, and the buffers it posts.
    struct Guest {
        ram: Arc<GuestRam>,
        /// The first address of the activation's rings and buffers.
        base: u64,
        /// The size of each receive buffer.
        rx_size: u64,
        /// The receive buffers made available so far.
        rx_posted: u16,
        /// The used receive buffers taken so far.
        rx_seen: u16,
        /// The receive buffers that came back with nothing written.
        returned_empty: usize,
        /// The transmit chains made available so far.
        tx_sent: u16,
    }

    impl Guest {
        const RX_DESC: u64 = 0;
        const RX_AVAIL: u64 = 0x200;
        const RX_USED: u64 = 0x400;
        const RX_DATA: u64 = 0x1000;
        const TX_DESC: u64 = 0xa000;
        const TX_AVAIL: u64 = 0xa200;
        const TX_USED: u64 = 0xa400;
        const TX_DATA: u64 = 0xb000;

        /// Returns a guest whose rings are at `base`, with eight receive
        /// buffers of the size a Linux guest posts.
        fn new(ram: &Arc<GuestRam>, base: u64) -> Self {
            Self::with_buffers(ram, base, RXBUF, false)
        }

        /// Returns a guest whose rings are at `base`, with receive buffers of
        /// `size` bytes posted.
        ///
        /// With `split_header` it posts four, each a chain of a descriptor for
        /// the header and one for the payload, as Linux before 6.4 does.
        /// Otherwise it posts eight of one descriptor each.
        fn with_buffers(ram: &Arc<GuestRam>, base: u64, size: u64, split_header: bool) -> Self {
            assert!(size <= RXBUF);
            let count = if split_header { RING / 2 } else { RING };
            let describe = |index: u64, addr: u64, len: u64, flags: u16, next: u64| {
                let descriptor = base + Self::RX_DESC + index * 16;
                ram.write_u64(descriptor, addr).unwrap();
                ram.write_u32(descriptor + 8, len as u32).unwrap();
                ram.write_u16(descriptor + 12, flags).unwrap();
                ram.write_u16(descriptor + 14, next as u16).unwrap();
            };
            for i in 0..u64::from(count) {
                let buffer = base + Self::RX_DATA + i * size;
                if split_header {
                    let header = HDR_LEN as u64;
                    let payload = u64::from(count) + i;
                    describe(
                        i,
                        buffer,
                        header,
                        VIRTQ_DESC_F_WRITE | VIRTQ_DESC_F_NEXT,
                        payload,
                    );
                    describe(
                        payload,
                        buffer + header,
                        size - header,
                        VIRTQ_DESC_F_WRITE,
                        0,
                    );
                } else {
                    describe(i, buffer, size, VIRTQ_DESC_F_WRITE, 0);
                }
                ram.write_u16(base + Self::RX_AVAIL + 4 + i * 2, i as u16)
                    .unwrap();
            }
            ram.write_u16(base + Self::RX_AVAIL + 2, count).unwrap();
            Self {
                ram: Arc::clone(ram),
                base,
                rx_size: size,
                rx_posted: count,
                rx_seen: 0,
                returned_empty: 0,
                tx_sent: 0,
            }
        }

        /// Returns the queues a transport hands over for these rings.
        fn queues(&self) -> [Option<Queue>; QUEUES] {
            let queue = |desc, avail, used| {
                let rings = Rings {
                    size: RING.into(),
                    desc_table: self.base + desc,
                    avail_ring: self.base + avail,
                    used_ring: self.base + used,
                };
                Some(testing::ready_queue(QUEUE_MAX_SIZE, rings, &self.ram))
            };
            [
                queue(Self::RX_DESC, Self::RX_AVAIL, Self::RX_USED),
                queue(Self::TX_DESC, Self::TX_AVAIL, Self::TX_USED),
                None,
            ]
        }

        /// Returns whether the device asked the driver not to notify the queue
        /// whose used ring is at `used`.
        fn has_no_notify(&self, used: u64) -> bool {
            self.ram.read_u16(self.base + used).unwrap() & 1 != 0
        }

        /// Returns the number of transmit chains the device took.
        fn tx_used(&self) -> u16 {
            self.ram.read_u16(self.base + Self::TX_USED + 2).unwrap()
        }

        /// Makes `packet` available on the transmit queue.
        fn send(&mut self, packet: &[u8]) {
            assert!(packet.len() as u64 <= TXBUF);
            let slot = u64::from(self.tx_sent % RING);
            let buffer = self.base + Self::TX_DATA + slot * TXBUF;
            self.ram.write(buffer, packet).unwrap();
            let descriptor = self.base + Self::TX_DESC + slot * 16;
            self.ram.write_u64(descriptor, buffer).unwrap();
            self.ram
                .write_u32(descriptor + 8, packet.len() as u32)
                .unwrap();
            self.ram.write_u16(descriptor + 12, 0).unwrap();
            self.ram.write_u16(descriptor + 14, 0).unwrap();
            self.ram
                .write_u16(self.base + Self::TX_AVAIL + 4 + slot * 2, slot as u16)
                .unwrap();
            self.tx_sent = self.tx_sent.wrapping_add(1);
            self.ram
                .write_u16(self.base + Self::TX_AVAIL + 2, self.tx_sent)
                .unwrap();
        }

        /// Returns the packets the device delivered since the last call.
        ///
        /// Each used buffer is posted again. One that came back empty is
        /// counted in `returned_empty`.
        fn take_received(&mut self) -> Vec<(Hdr, Vec<u8>)> {
            let used = self.ram.read_u16(self.base + Self::RX_USED + 2).unwrap();
            let mut packets = Vec::new();
            while self.rx_seen != used {
                let entry = self.base + Self::RX_USED + 4 + u64::from(self.rx_seen % RING) * 8;
                let id = u64::from(self.ram.read_u32(entry).unwrap());
                let len = self.ram.read_u32(entry + 4).unwrap() as usize;
                if len == 0 {
                    self.returned_empty += 1;
                } else {
                    let mut packet = vec![0u8; len];
                    self.ram
                        .read(self.base + Self::RX_DATA + id * self.rx_size, &mut packet)
                        .unwrap();
                    let header =
                        Hdr::parse(&packet).expect("a delivered packet should have a header");
                    assert_eq!(header.len as usize, len - HDR_LEN, "the header's length");
                    packets.push((header, packet[HDR_LEN..].to_vec()));
                }
                self.ram
                    .write_u16(
                        self.base + Self::RX_AVAIL + 4 + u64::from(self.rx_posted % RING) * 2,
                        id as u16,
                    )
                    .unwrap();
                self.rx_posted = self.rx_posted.wrapping_add(1);
                self.ram
                    .write_u16(self.base + Self::RX_AVAIL + 2, self.rx_posted)
                    .unwrap();
                self.rx_seen = self.rx_seen.wrapping_add(1);
            }
            packets
        }
    }

    /// Returns `len` bytes that differ from one place to the next, so a lost or
    /// reordered byte shows.
    fn pattern(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i % 251) as u8).collect()
    }

    /// Returns the payloads of the `OP_RW` packets in `packets`, joined.
    fn host_bytes(packets: &[(Hdr, Vec<u8>)]) -> Vec<u8> {
        packets
            .iter()
            .filter(|(header, _)| header.op == OP_RW)
            .flat_map(|(_, body)| body.iter().copied())
            .collect()
    }

    /// Returns a packet of `op` from the guest's agent to host port `port`,
    /// with `credit` as its `(buf_alloc, fwd_cnt)`.
    fn guest_packet(op: u16, port: u32, flags: u32, credit: (u32, u32), body: &[u8]) -> Vec<u8> {
        let header = Hdr {
            src_cid: GUEST_CID,
            dst_cid: HOST_CID,
            src_port: AGENT_PORT,
            dst_port: port,
            len: body.len() as u32,
            typ: TYPE_STREAM,
            op,
            flags,
            buf_alloc: credit.0,
            fwd_cnt: credit.1,
        };
        let mut packet = header.to_bytes().to_vec();
        packet.extend_from_slice(body);
        packet
    }

    /// Returns what `client` has to read without waiting, and whether it read
    /// the end of the stream.
    fn read_ready(client: &mut UnixStream) -> (Vec<u8>, bool) {
        client.set_nonblocking(true).unwrap();
        let mut bytes = Vec::new();
        let mut buffer = [0u8; 8192];
        loop {
            match client.read(&mut buffer) {
                Ok(0) => return (bytes, true),
                Ok(n) => bytes.extend_from_slice(&buffer[..n]),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return (bytes, false),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                // A reset connection has ended too.
                Err(_) => return (bytes, true),
            }
        }
    }

    /// Closes `stream` so that its other end sees the close at once.
    ///
    /// A child process that another test starts holds a copy of every
    /// descriptor until it execs, and a plain drop would leave the stream open
    /// in the copy.
    fn close(stream: UnixStream) {
        let _ = stream.shutdown(Shutdown::Both);
    }

    /// Returns whether `client` reads the end of its stream now.
    ///
    /// # Panics
    ///
    /// Panics if the stream ends in an error, as one that was reset does.
    fn reads_end(client: &mut UnixStream) -> bool {
        client.set_nonblocking(true).unwrap();
        let mut buffer = [0u8; 8192];
        loop {
            match client.read(&mut buffer) {
                Ok(0) => return true,
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return false,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => panic!("the stream ended in an error: {e}"),
            }
        }
    }

    /// A worker on a bound agent socket, its device's shared state, and the
    /// guest's side of the activation in force.
    struct Fixture {
        worker: Worker,
        shared: Arc<Shared>,
        ram: Arc<GuestRam>,
        guest: Guest,
        activations: u64,
        events: Events,
        path: PathBuf,
        _stop: StopSource,
    }

    impl Fixture {
        /// Returns a fixture whose worker is on a new agent socket, named after
        /// `name`, with the device activated once by a guest that
        /// [`Guest::new`] describes.
        fn new(name: &str) -> Self {
            Self::with_buffers(name, RXBUF, false)
        }

        /// Returns a fixture as [`new`](Self::new) does, activated by a guest
        /// that [`Guest::with_buffers`] describes.
        #[allow(clippy::disallowed_methods)]
        fn with_buffers(name: &str, size: u64, split_header: bool) -> Self {
            let path =
                std::env::temp_dir().join(format!("hvi-vsock-{name}-{}", std::process::id()));
            let _ = std::fs::remove_file(&path);
            let ram = Arc::new(GuestRam::from_ranges(&[(
                BASE,
                2 * ACTIVATION_STRIDE as usize,
            )]));
            let shared = Arc::new(Shared::new(QUEUES).unwrap());
            let listener =
                bind(path.to_str().expect("the temporary path should be UTF-8")).unwrap();
            let worker = Worker::new(listener, &ram, &shared).unwrap();
            let stop = StopSource::new().unwrap();
            worker.watch(&stop.token()).unwrap();
            let guest = Guest::with_buffers(&ram, BASE, size, split_header);
            let mut fixture = Self {
                worker,
                shared,
                ram,
                guest,
                activations: 0,
                events: Events::with_capacity(64),
                path,
                _stop: stop,
            };
            fixture.activate_guest();
            fixture
        }

        /// Activates the device with new rings at `base`, as a driver does.
        fn activate(&mut self, base: u64) {
            self.guest = Guest::new(&self.ram, base);
            self.activate_guest();
        }

        /// Activates the device with the guest's rings.
        fn activate_guest(&mut self) {
            self.activations += 1;
            self.shared.activate(Some(Active {
                queues: self.guest.queues(),
                interrupt: testing::enabled_interrupt().0,
                activation: self.activations,
                malformed_rx: false,
                rx_wait: RxWait::default(),
            }));
        }

        /// Lets the worker wait and serve until it leaves no work.
        ///
        /// The event queue's wake ends each wait, so a turn with nothing to do
        /// returns. Everything else reaches the worker through its poll.
        fn step(&mut self) {
            for _ in 0..10_000 {
                self.shared.wake(EVENT_QUEUE).signal();
                assert!(self.worker.wait(&mut self.events, false));
                if !self.worker.serve() {
                    self.assert_may_wait();
                    return;
                }
            }
            panic!("the worker never ran out of work");
        }

        /// Panics if the worker, with no work left, would wait for something no
        /// notification brings.
        ///
        /// A packet the driver sends next needs the transmit queue's
        /// notifications to be on. A packet for the guest, or a host socket
        /// with bytes and credit, that waits for a receive buffer needs the
        /// queue to be empty with its notifications on. Host bytes may also
        /// wait behind a buffer at the head of the queue that has no room for
        /// them.
        fn assert_may_wait(&mut self) {
            let mut state = self.shared.lock();
            let Some(active) = state.active.as_mut() else {
                return;
            };
            if active.queues[usize::from(TX_QUEUE)].is_some() {
                assert!(
                    !self.guest.has_no_notify(Guest::TX_USED),
                    "the worker waits for a packet with the notifications off"
                );
            }
            let worker = &self.worker;
            let packet = worker.muxer.has_packet();
            let bytes = worker
                .readable_ports
                .iter()
                .any(|&port| matches!(worker.muxer.read_mode(port), ReadMode::Deliver(_)));
            if !packet && !bytes {
                return;
            }
            // The room of the chain at the head of the receive queue, `None`
            // for a malformed chain, and nothing for an empty queue.
            let head = active.queues[usize::from(RX_QUEUE)]
                .as_mut()
                .and_then(|rx| {
                    let chain = rx.pop(&self.ram)?;
                    let room = RxChain::new(&self.ram, chain).map(|chain| chain.payload_room());
                    rx.undo_pop();
                    Some(room)
                });
            match head {
                None => assert!(
                    !self.guest.has_no_notify(Guest::RX_USED),
                    "the worker waits for a receive buffer with the notifications off"
                ),
                Some(Some(0)) if !packet => {}
                Some(room) => panic!("the worker waits with a receive buffer at hand: {room:?}"),
            }
        }

        /// Connects a client to the agent socket.
        fn connect(&self) -> UnixStream {
            UnixStream::connect(&self.path).unwrap()
        }

        /// Makes `packet` available on the transmit queue and steps the worker.
        fn send(&mut self, packet: &[u8]) {
            self.guest.send(packet);
            self.shared.wake(TX_QUEUE).signal();
            self.step();
        }

        /// Returns the packets the guest takes as `client` writes `data` from
        /// `written` on, until a round moves nothing.
        ///
        /// Each round writes what the socket takes, steps the worker and has
        /// the guest take what arrived. The guest's buffers are posted again as
        /// it takes them, so only its credit holds the host's bytes back.
        fn feed(
            &mut self,
            client: &mut UnixStream,
            data: &[u8],
            written: &mut usize,
        ) -> Vec<(Hdr, Vec<u8>)> {
            client.set_nonblocking(true).unwrap();
            let mut taken = Vec::new();
            for _ in 0..10_000 {
                let before = *written;
                while *written < data.len() {
                    match client.write(&data[*written..]) {
                        Ok(n) => *written += n,
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                        Err(e) => panic!("the host's write failed: {e}"),
                    }
                }
                self.step();
                let packets = self.guest.take_received();
                if packets.is_empty() && *written == before {
                    return taken;
                }
                taken.extend(packets);
            }
            panic!("the host's bytes never stopped moving");
        }

        /// Has the guest grant credit for `taken` bytes consumed, with a
        /// receive buffer of `buf_alloc`.
        fn grant(&mut self, port: u32, buf_alloc: u32, taken: usize) {
            self.send(&guest_packet(
                OP_CREDIT_UPDATE,
                port,
                0,
                (buf_alloc, taken as u32),
                &[],
            ));
        }

        /// Returns a new client and its host port, after the guest accepts it
        /// with `buf_alloc` of credit.
        fn accept_client(&mut self, buf_alloc: u32) -> (UnixStream, u32) {
            let client = self.connect();
            self.step();
            let request = self.guest.take_received();
            assert_eq!(request.len(), 1, "one REQUEST for one client");
            assert_eq!(request[0].0.op, OP_REQUEST);
            let port = request[0].0.src_port;
            self.send(&guest_packet(OP_RESPONSE, port, 0, (buf_alloc, 0), &[]));
            (client, port)
        }
    }

    impl Drop for Fixture {
        #[allow(clippy::disallowed_methods)]
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.path);
        }
    }

    #[test]
    fn bytes_cross_both_ways() {
        let mut fixture = Fixture::new("both-ways");
        let (mut client, port) = fixture.accept_client(GUEST_BUF_ALLOC);

        client.write_all(b"ping").unwrap();
        fixture.step();
        let received = fixture.guest.take_received();
        assert_eq!(received.len(), 1);
        assert_eq!(
            (received[0].0.op, &received[0].1[..]),
            (OP_RW, &b"ping"[..])
        );

        fixture.send(&guest_packet(OP_RW, port, 0, (GUEST_BUF_ALLOC, 4), b"pong"));
        assert_eq!(read_ready(&mut client), (b"pong".to_vec(), false));
    }

    // The poll reports a socket's bytes once. A read that stops for want of
    // credit has to go on when the guest grants some, with no new byte from the
    // host to report.
    #[test]
    fn stalled_read_resumes_on_credit_alone() {
        const TOTAL: usize = 256 * 1024;
        let mut fixture = Fixture::new("stalled");
        let (mut client, port) = fixture.accept_client(RX_BUFFER_PAYLOAD as u32);

        client.set_nonblocking(true).unwrap();
        let mut written = 0;
        let mut taken = 0usize;
        let mut rounds = 0;
        while taken < TOTAL {
            rounds += 1;
            assert!(rounds < 10_000, "the read never resumed at {taken} bytes");
            // The host writes what its socket takes. Once all is written, only
            // the guest's credit moves the rest.
            while written < TOTAL {
                match client.write(&[b'h'; 8192][..(TOTAL - written).min(8192)]) {
                    Ok(n) => written += n,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(e) => panic!("the host's write failed: {e}"),
                }
            }
            fixture.step();
            for (header, body) in fixture.guest.take_received() {
                assert_eq!(header.op, OP_RW);
                taken += body.len();
            }
            fixture.send(&guest_packet(
                OP_CREDIT_UPDATE,
                port,
                0,
                (RX_BUFFER_PAYLOAD as u32, taken as u32),
                &[],
            ));
            for (header, body) in fixture.guest.take_received() {
                assert_eq!(header.op, OP_RW);
                taken += body.len();
            }
        }
        assert_eq!(taken, TOTAL);
    }

    // Guest bytes a full host socket did not take go out when the host reads,
    // with no packet from the guest to prompt them.
    #[test]
    fn held_guest_bytes_go_out_when_the_host_reads() {
        let mut fixture = Fixture::new("held");
        let (mut client, port) = fixture.accept_client(GUEST_BUF_ALLOC);

        let mut sent = 0usize;
        while fixture.worker.muxer.connections[&port].to_host.is_empty() {
            assert!(sent < 64 << 20, "the host socket never filled");
            fixture.send(&guest_packet(
                OP_RW,
                port,
                0,
                (GUEST_BUF_ALLOC, 0),
                &[b'g'; 4096],
            ));
            sent += 4096;
        }

        let mut got = 0;
        let mut rounds = 0;
        while got < sent {
            rounds += 1;
            assert!(rounds < 10_000, "held bytes stayed held at {got} of {sent}");
            got += read_ready(&mut client).0.len();
            fixture.step();
        }
        assert!(fixture.worker.muxer.connections[&port].to_host.is_empty());
    }

    // A host that half-closed and then closes sends no byte, so no read sees
    // the close. The close still has to reach the guest, or the guest keeps
    // writing to a host that is gone.
    #[test]
    fn host_close_after_a_half_close_reaches_an_idle_guest() {
        let mut fixture = Fixture::new("half-close");
        let (client, port) = fixture.accept_client(GUEST_BUF_ALLOC);

        client.shutdown(Shutdown::Write).unwrap();
        fixture.step();
        let received = fixture.guest.take_received();
        assert_eq!(received.len(), 1);
        assert_eq!(
            (received[0].0.op, received[0].0.flags),
            (OP_SHUTDOWN, SHUTDOWN_SEND)
        );
        assert!(fixture.worker.muxer.connections.contains_key(&port));

        close(client);
        fixture.step();
        let received = fixture.guest.take_received();
        assert_eq!(received.len(), 1, "the close did not reach the guest");
        assert_eq!(
            (received[0].0.op, received[0].0.flags),
            (OP_SHUTDOWN, SHUTDOWN_BOTH)
        );
        assert!(!fixture.worker.muxer.connections.contains_key(&port));
    }

    // The read of a host socket stops for a guest that receives nothing more
    // and still sends. A host that closes then has to be read to its end, or
    // the guest keeps writing to a host that is gone.
    #[test]
    fn host_close_reaches_a_guest_that_receives_nothing_more() {
        let mut fixture = Fixture::new("shut-rd");
        let (mut client, port) = fixture.accept_client(GUEST_BUF_ALLOC);
        fixture.send(&guest_packet(
            OP_SHUTDOWN,
            port,
            SHUTDOWN_RCV,
            (GUEST_BUF_ALLOC, 0),
            &[],
        ));
        client.write_all(b"unread").unwrap();
        fixture.step();
        assert!(fixture.guest.take_received().is_empty());

        close(client);
        fixture.step();
        let received = fixture.guest.take_received();
        assert_eq!(received.len(), 1, "the close did not reach the guest");
        assert_eq!(received[0].0.op, OP_SHUTDOWN);
        assert_ne!(received[0].0.flags & SHUTDOWN_RCV, 0);
    }

    #[test]
    fn reset_drops_the_connections_and_the_next_activation_accepts() {
        let mut fixture = Fixture::new("reset");
        let (mut first, _port) = fixture.accept_client(GUEST_BUF_ALLOC);
        first.write_all(b"lost").unwrap();

        fixture.shared.reset();
        fixture.step();
        assert_eq!(fixture.worker.muxer.len(), 0);
        assert!(read_ready(&mut first).1, "the host saw no end");

        let mut waiting = fixture.connect();
        fixture.step();
        assert_eq!(fixture.worker.muxer.len(), 0, "accepted with no device");

        fixture.activate(BASE + ACTIVATION_STRIDE);
        fixture.step();
        let received = fixture.guest.take_received();
        assert_eq!(received.len(), 1, "only the waiting client is offered");
        assert_eq!(received[0].0.op, OP_REQUEST);
        assert_eq!(fixture.worker.muxer.len(), 1);
        assert_eq!(read_ready(&mut waiting), (Vec::new(), false));
    }

    #[test]
    fn connections_past_the_bound_are_closed() {
        const BOUND: usize = 4;
        let mut fixture = Fixture::new("bound");
        fixture.worker.bound = BOUND;

        let mut open: Vec<UnixStream> = (0..BOUND).map(|_| fixture.connect()).collect();
        let mut past = fixture.connect();
        fixture.step();
        assert!(
            read_ready(&mut past).1,
            "a connection past the bound was kept"
        );
        for (i, client) in open.iter_mut().enumerate() {
            assert!(
                !read_ready(client).1,
                "connection {i}, within the bound, was closed"
            );
        }
        assert_eq!(fixture.worker.muxer.len(), BOUND);

        // The guest refuses one, and its place is free.
        let port = fixture.guest.take_received()[0].0.src_port;
        fixture.send(&guest_packet(OP_RST, port, 0, (0, 0), &[]));
        assert_eq!(fixture.worker.muxer.len(), BOUND - 1);
        let mut next = fixture.connect();
        fixture.step();
        assert!(!read_ready(&mut next).1, "the freed place was not given");
        assert_eq!(fixture.worker.muxer.len(), BOUND);
    }

    // A client past the bound wrote its request before hvi closed it. It reads
    // the end of the stream, as a client the guest refused does.
    #[test]
    fn client_past_the_bound_that_wrote_reads_the_end() {
        let mut fixture = Fixture::new("bound-wrote");
        fixture.worker.bound = 1;
        let _first = fixture.connect();
        fixture.step();
        let mut past = fixture.connect();
        past.write_all(b"request").unwrap();

        fixture.step();

        assert_eq!(fixture.worker.muxer.len(), 1);
        assert!(reads_end(&mut past));
    }

    // A client that wrote is accepted while the guest resets the device, and
    // the VM stops before the device is activated again.
    #[test]
    fn parked_client_that_wrote_reads_the_end_when_the_worker_is_dropped() {
        let mut fixture = Fixture::new("parked-wrote");
        fixture.step();
        let mut client = fixture.connect();
        client.write_all(b"request").unwrap();
        assert!(fixture.worker.wait(&mut fixture.events, true));
        fixture.worker.follow_activation();
        fixture.shared.reset();
        fixture.worker.accept();
        assert_eq!(fixture.worker.parked.len(), 1);

        drop(fixture);

        assert!(reads_end(&mut client));
    }

    #[test]
    fn burst_of_clients_is_accepted_over_turns() {
        const CLIENTS: usize = 3 * ACCEPT_BURST + 1;
        let mut fixture = Fixture::new("burst");
        let clients: Vec<UnixStream> = (0..CLIENTS).map(|_| fixture.connect()).collect();
        fixture.step();
        assert_eq!(fixture.worker.muxer.len(), CLIENTS);
        drop(clients);
    }

    // A reset under the transport's lock waits for the packets the guest made
    // available just before it. The wait has to wake a worker that sleeps, and
    // the worker has to end it.
    #[test]
    fn last_transmit_is_taken_before_the_wait_returns() {
        let mut fixture = Fixture::new("last-pass");
        let (mut client, port) = fixture.accept_client(GUEST_BUF_ALLOC);
        // The guest does not notify the device, as when its reset comes first.
        fixture.guest.send(&guest_packet(
            OP_RW,
            port,
            0,
            (GUEST_BUF_ALLOC, 0),
            b"last words",
        ));

        let Fixture {
            worker,
            shared,
            ram,
            events,
            ..
        } = &mut fixture;
        std::thread::scope(|scope| {
            scope.spawn(|| {
                assert!(worker.wait(events, false));
                worker.serve();
            });
            shared.wait_for_last_transmit(ram);
            assert_eq!(read_ready(&mut client).0, b"last words");
            assert!(shared.pending_last_pass().is_none());
        });
    }

    // Every exec has this shape: the client writes its request as soon as it
    // connects, before the guest's agent has answered.
    #[test]
    fn host_bytes_before_the_guests_answer_arrive_after_it() {
        let mut fixture = Fixture::new("early");
        let mut client = fixture.connect();
        client.write_all(b"early").unwrap();
        fixture.step();
        let request = fixture.guest.take_received();
        assert_eq!(request.len(), 1, "only the REQUEST before the answer");
        assert_eq!(request[0].0.op, OP_REQUEST);
        assert!(!fixture.worker.serve(), "the worker spins on the wait");

        let port = request[0].0.src_port;
        fixture.send(&guest_packet(
            OP_RESPONSE,
            port,
            0,
            (GUEST_BUF_ALLOC, 0),
            &[],
        ));
        assert_eq!(host_bytes(&fixture.guest.take_received()), b"early");
    }

    #[test]
    fn host_bytes_span_small_receive_buffers() {
        const SIZE: u64 = 2048;
        let mut fixture = Fixture::with_buffers("small", SIZE, false);
        let (mut client, _port) = fixture.accept_client(GUEST_BUF_ALLOC);
        let data = pattern(12_000);
        let taken = fixture.feed(&mut client, &data, &mut 0);
        assert!(taken
            .iter()
            .all(|(_, body)| body.len() <= SIZE as usize - HDR_LEN));
        assert_eq!(host_bytes(&taken), data);
    }

    // Linux before 6.4 posts the header and the payload as two descriptors.
    #[test]
    fn split_receive_buffers_take_host_bytes() {
        let mut fixture = Fixture::with_buffers("split", RXBUF, true);
        let (mut client, _port) = fixture.accept_client(GUEST_BUF_ALLOC);
        let data = pattern(3 * RX_BUFFER_PAYLOAD + 100);
        let taken = fixture.feed(&mut client, &data, &mut 0);
        assert_eq!(host_bytes(&taken), data);
    }

    // A buffer that holds exactly a header cannot carry a payload. It takes the
    // control packets, and the host's bytes wait in the socket.
    #[test]
    fn header_only_receive_buffers_get_no_host_bytes() {
        let mut fixture = Fixture::with_buffers("header-only", HDR_LEN as u64, false);
        let (mut client, port) = fixture.accept_client(GUEST_BUF_ALLOC);
        fixture.guest.take_received();
        client.write_all(b"waits").unwrap();
        fixture.step();
        assert!(
            fixture.guest.take_received().is_empty(),
            "a header-only buffer was used for the host's bytes"
        );
        assert!(!fixture.worker.serve(), "the worker spins on the buffers");
        assert_eq!(fixture.guest.returned_empty, 0);
        assert!(fixture.worker.muxer.connections.contains_key(&port));
    }

    // A Linux guest resets a connection that overruns its receive buffer, so a
    // read never takes more than the guest has room for, however many buffers
    // it posted.
    #[test]
    fn reads_stay_within_the_guests_credit_and_put_back_unfilled_buffers() {
        const CREDIT: usize = 6000;
        let mut fixture = Fixture::new("credit");
        let (mut client, port) = fixture.accept_client(CREDIT as u32);
        let data = pattern(20_000);
        let mut written = 0;
        let mut taken = Vec::new();
        while taken.len() < data.len() {
            let round = host_bytes(&fixture.feed(&mut client, &data, &mut written));
            let left = data.len() - taken.len();
            assert_eq!(round.len(), left.min(CREDIT), "at {} bytes", taken.len());
            assert!(!fixture.worker.serve(), "the worker spins without credit");
            taken.extend(round);
            fixture.grant(port, CREDIT as u32, taken.len());
        }
        assert_eq!(taken, data);

        // A read pops more buffers than a short credit fills, and puts back the
        // ones it leaves. With credit for all eight, eight packets arrive
        // before the guest posts any again.
        fixture.grant(port, GUEST_BUF_ALLOC, taken.len());
        fixture.guest.take_received();
        let mut arrived = 0;
        for _ in 0..100 {
            let _ = client.write(&[0u8; RX_BUFFER_PAYLOAD]);
            fixture.step();
            let used = fixture.ram.read_u16(BASE + Guest::RX_USED + 2).unwrap();
            arrived = used.wrapping_sub(fixture.guest.rx_seen);
            if arrived == RING {
                break;
            }
        }
        assert_eq!(arrived, RING, "a read lost receive buffers");
    }

    // With every receive buffer used and none posted again, the host's bytes
    // wait in the socket, and the worker waits for the guest.
    #[test]
    fn host_bytes_wait_for_a_receive_buffer() {
        let mut fixture = Fixture::new("no-buffer");
        let (mut client, _port) = fixture.accept_client(GUEST_BUF_ALLOC);
        client.set_nonblocking(true).unwrap();
        let data = pattern(16 * RX_BUFFER_PAYLOAD);
        let mut written = 0;
        // `accept_client` posted the REQUEST's buffer again, so all eight
        // buffers are available. This loop posts none again.
        loop {
            match client.write(&data[written..]) {
                Ok(n) => written += n,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) => panic!("the host's write failed: {e}"),
            }
            fixture.step();
            if written == data.len() {
                break;
            }
        }
        assert!(!fixture.worker.serve(), "the worker spins without a buffer");
        assert!(
            !fixture.guest.has_no_notify(Guest::RX_USED),
            "the guest's next buffer does not notify"
        );
        let mut taken = host_bytes(&fixture.guest.take_received());
        assert!(
            taken.len() <= 8 * RX_BUFFER_PAYLOAD,
            "more packets than buffers"
        );

        // `take_received` above posted the buffers again, and the guest
        // notifies the worker.
        fixture.shared.wake(RX_QUEUE).signal();
        taken.extend(host_bytes(&fixture.feed(&mut client, &data, &mut written)));
        assert_eq!(taken, data);
    }

    // A read pops several buffers at once. A malformed buffer ends that run,
    // stays in the queue and goes back empty at the next pop. The bytes on both
    // sides of it keep their order.
    #[test]
    fn malformed_buffer_amid_a_read_goes_back_empty() {
        let mut fixture = Fixture::new("malformed");
        let (mut client, _port) = fixture.accept_client(GUEST_BUF_ALLOC);
        // The REQUEST took buffer 0 and the guest posted it again, behind the
        // seven others. Buffer 3 is the third the next reads pop.
        let descriptor = BASE + Guest::RX_DESC + 3 * 16;
        fixture.ram.write_u64(descriptor, BASE - 0x1000).unwrap();
        let data = pattern(6 * RX_BUFFER_PAYLOAD);
        let taken = fixture.feed(&mut client, &data, &mut 0);
        assert_eq!(host_bytes(&taken), data);
        assert!(fixture.guest.returned_empty >= 1, "the buffer was kept");
    }

    // The host's close must not drop the bytes the guest has no credit for yet.
    // The shutdown after the last of them carries both flags.
    #[test]
    fn host_close_delivers_every_byte_before_the_shutdown() {
        let mut fixture = Fixture::new("close");
        let (mut client, port) = fixture.accept_client(RX_BUFFER_PAYLOAD as u32);
        let data = pattern(6000);
        let mut written = 0;
        let first = fixture.feed(&mut client, &data, &mut written);
        assert_eq!(written, data.len());
        assert_eq!(host_bytes(&first).len(), RX_BUFFER_PAYLOAD);
        close(client);
        fixture.step();
        assert!(
            fixture.guest.take_received().is_empty(),
            "a shutdown before the bytes"
        );
        assert!(fixture.worker.muxer.connections.contains_key(&port));

        fixture.grant(port, RX_BUFFER_PAYLOAD as u32, RX_BUFFER_PAYLOAD);
        let rest = fixture.guest.take_received();
        let mut taken = host_bytes(&first);
        taken.extend(host_bytes(&rest));
        assert_eq!(taken, data);
        let last = &rest.last().expect("the guest should receive a shutdown").0;
        assert_eq!((last.op, last.flags), (OP_SHUTDOWN, SHUTDOWN_BOTH));
        assert!(!fixture.worker.muxer.connections.contains_key(&port));
    }

    // A guest write after a full host close must not reset the connection while
    // host bytes still wait for the guest. The guest would read a short input
    // and a plain EOF.
    #[test]
    fn guest_write_after_the_host_has_gone_keeps_the_unread_bytes() {
        let mut fixture = Fixture::new("gone");
        let (mut client, port) = fixture.accept_client(RX_BUFFER_PAYLOAD as u32);
        let data = pattern(6000);
        let mut written = 0;
        let mut taken = host_bytes(&fixture.feed(&mut client, &data, &mut written));
        assert_eq!(written, data.len());
        close(client);

        // The guest still advertises its 4 KiB, so the write grants nothing.
        fixture.send(&guest_packet(
            OP_RW,
            port,
            0,
            (RX_BUFFER_PAYLOAD as u32, 0),
            b"echo",
        ));
        assert!(
            fixture.worker.muxer.connections.contains_key(&port),
            "the unread bytes were dropped"
        );
        let between = fixture.guest.take_received();
        assert!(host_bytes(&between).is_empty());

        fixture.grant(port, RX_BUFFER_PAYLOAD as u32, RX_BUFFER_PAYLOAD);
        let rest = fixture.guest.take_received();
        taken.extend(host_bytes(&rest));
        assert_eq!(taken, data);
        assert_eq!(
            rest.last().expect("the guest should receive a reset").0.op,
            OP_RST
        );
        assert!(!fixture.worker.muxer.connections.contains_key(&port));
    }

    #[test]
    fn guest_shut_wr_keeps_host_bytes_flowing_to_the_guest() {
        let mut fixture = Fixture::new("shut-wr");
        let (mut client, port) = fixture.accept_client(GUEST_BUF_ALLOC);
        fixture.send(&guest_packet(OP_RW, port, 0, (GUEST_BUF_ALLOC, 0), b"req"));
        fixture.send(&guest_packet(
            OP_SHUTDOWN,
            port,
            SHUTDOWN_SEND,
            (GUEST_BUF_ALLOC, 0),
            &[],
        ));
        assert!(
            fixture.worker.muxer.connections.contains_key(&port),
            "both directions ended"
        );
        assert_eq!(read_ready(&mut client), (b"req".to_vec(), true));
        fixture.guest.take_received();

        let taken = fixture.feed(&mut client, b"answer", &mut 0);
        assert_eq!(host_bytes(&taken), b"answer");

        // The host closes too, so the connection ends without a reset.
        close(client);
        fixture.step();
        let end = fixture.guest.take_received();
        assert_eq!(end.len(), 1);
        assert_eq!((end[0].0.op, end[0].0.flags), (OP_SHUTDOWN, SHUTDOWN_BOTH));
        assert!(!fixture.worker.muxer.connections.contains_key(&port));
    }

    // A host `shutdown(SHUT_WR)` reaches the guest as a shutdown of the host's
    // sends only. A shutdown of both directions fails the guest's reply with
    // EPIPE.
    #[test]
    fn host_shut_wr_lets_the_guest_reply() {
        let mut fixture = Fixture::new("host-shut-wr");
        let (mut client, port) = fixture.accept_client(GUEST_BUF_ALLOC);
        fixture.send(&guest_packet(OP_RW, port, 0, (GUEST_BUF_ALLOC, 0), b"hi"));
        assert_eq!(read_ready(&mut client), (b"hi".to_vec(), false));
        let mut seen = fixture.guest.take_received();

        client.write_all(b"REQ\n").unwrap();
        client.shutdown(Shutdown::Write).unwrap();
        fixture.step();
        seen.extend(fixture.guest.take_received());
        let ops: Vec<_> = seen
            .iter()
            .map(|(header, body)| (header.op, body.len()))
            .collect();
        assert_eq!(ops, [(OP_CREDIT_UPDATE, 0), (OP_RW, 4), (OP_SHUTDOWN, 0)]);
        // The guest takes this header's credit, and a zero would stop the reply
        // below in a real guest.
        let shutdown = &seen.last().unwrap().0;
        assert_eq!((shutdown.flags, shutdown.fwd_cnt), (SHUTDOWN_SEND, 2));
        assert!(
            fixture.worker.muxer.connections.contains_key(&port),
            "the host end was dropped"
        );

        fixture.send(&guest_packet(
            OP_RW,
            port,
            0,
            (GUEST_BUF_ALLOC, 4),
            b"REPLY 4\n",
        ));
        assert_eq!(read_ready(&mut client), (b"REPLY 4\n".to_vec(), false));

        fixture.send(&guest_packet(
            OP_SHUTDOWN,
            port,
            SHUTDOWN_BOTH,
            (GUEST_BUF_ALLOC, 4),
            &[],
        ));
        assert!(!fixture.worker.muxer.connections.contains_key(&port));
        assert!(read_ready(&mut client).1, "the host saw no end");
        let end = fixture.guest.take_received();
        assert_eq!(
            end.last().expect("the guest should receive a reset").0.op,
            OP_RST,
            "no reset, so the guest's close waits for its timeout"
        );
    }

    #[test]
    fn guest_shut_rd_gets_no_host_bytes_and_keeps_writing() {
        let mut fixture = Fixture::new("shut-rd-writes");
        let (mut client, port) = fixture.accept_client(GUEST_BUF_ALLOC);
        fixture.send(&guest_packet(
            OP_SHUTDOWN,
            port,
            SHUTDOWN_RCV,
            (GUEST_BUF_ALLOC, 0),
            &[],
        ));
        fixture.guest.take_received();
        let taken = fixture.feed(&mut client, b"more", &mut 0);
        assert!(host_bytes(&taken).is_empty());
        assert!(
            !fixture.worker.serve(),
            "the worker spins on the unread bytes"
        );

        fixture.send(&guest_packet(
            OP_RW,
            port,
            0,
            (GUEST_BUF_ALLOC, 0),
            b"still",
        ));
        assert_eq!(read_ready(&mut client), (b"still".to_vec(), false));
    }

    // A connection with much to send finds a receive buffer free before the
    // others do. Without turns it would take every buffer of every turn, and
    // the others would wait until it had sent everything.
    #[test]
    fn connections_take_turns_at_the_receive_buffers() {
        let mut fixture = Fixture::new("turns");
        let (mut first, first_port) = fixture.accept_client(GUEST_BUF_ALLOC);
        let (mut second, second_port) = fixture.accept_client(GUEST_BUF_ALLOC);
        fixture.guest.take_received();
        // Each has more to send than two rounds of the guest's eight buffers
        // carry.
        let data = pattern(32 * RX_BUFFER_PAYLOAD);
        for client in [&mut first, &mut second] {
            client.set_nonblocking(true).unwrap();
            let _ = client.write(&data);
        }

        let mut ports = Vec::new();
        for _ in 0..2 {
            fixture.step();
            ports.extend(
                fixture
                    .guest
                    .take_received()
                    .iter()
                    .map(|(header, _)| header.src_port),
            );
        }
        assert!(ports.contains(&first_port), "the first got no turn");
        assert!(ports.contains(&second_port), "the second got no turn");
    }

    // The worker reads a host socket with no lock held, so a reset can take the
    // queues between the pop of the receive buffers and the write into them.
    // The buffers then belong to the driver again and must not be written, nor
    // put on the used ring of the queues that follow.
    #[test]
    fn reset_under_a_read_touches_no_receive_buffer() {
        let mut fixture = Fixture::new("reset-read");
        let (mut client, port) = fixture.accept_client(GUEST_BUF_ALLOC);
        fixture.guest.take_received();
        client.write_all(b"too late").unwrap();
        let used_ring = BASE + Guest::RX_USED + 2;
        let used_before = fixture.ram.read_u16(used_ring).unwrap();

        let (_, room) = fixture.worker.pop_read_chains(1, GUEST_BUF_ALLOC as usize);
        assert_eq!(room, RX_BUFFER_PAYLOAD, "the read popped no buffer");
        // The driver resets the device and sets it up again with other rings.
        fixture.shared.reset();
        fixture.activate(BASE + ACTIVATION_STRIDE);
        let new_used_ring = BASE + ACTIVATION_STRIDE + Guest::RX_USED + 2;
        let read = fixture.worker.read_socket(port, room);
        assert_eq!(read, Some(8));
        assert_eq!(fixture.worker.deliver_read(port, 8), None);
        assert_eq!(fixture.ram.read_u16(used_ring).unwrap(), used_before);
        assert_eq!(fixture.ram.read_u16(new_used_ring).unwrap(), 0);

        fixture.step();
        assert_eq!(fixture.worker.muxer.len(), 0);
        assert_eq!(fixture.ram.read_u16(used_ring).unwrap(), used_before);
        assert!(fixture.guest.take_received().is_empty());
    }

    /// The environment variable that makes [`refused_accept_child`] run.
    const REFUSED_ACCEPT: &str = "HVI_TEST_REFUSED_ACCEPT";

    // A host out of descriptors refuses the accept and leaves the client
    // queued, and the poll does not report the client again. The worker has to
    // try again by itself, without spinning in between.
    #[test]
    fn refused_accept_is_tried_again() {
        // The descriptor limit is the whole process's, so the test lowers it in
        // a process of its own.
        let mut child = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "devices::virtio::vsock::worker::tests::refused_accept_child",
                "--nocapture",
            ])
            .env(REFUSED_ACCEPT, "1")
            .spawn()
            .unwrap();
        // A child that waits on a worker that never wakes is ended here, so it
        // fails this test and does not hold up the run.
        let deadline = Instant::now() + Duration::from_secs(60);
        let status = loop {
            if let Some(status) = child.try_wait().unwrap() {
                break status;
            }
            if Instant::now() >= deadline {
                child.kill().unwrap();
                child.wait().unwrap();
                panic!("the child did not end in time");
            }
            std::thread::sleep(Duration::from_millis(20));
        };
        assert_eq!(
            status.code(),
            Some(REFUSED_ACCEPT_OK),
            "the child ended with {status:?}"
        );
    }

    /// The status [`refused_accept_child`] exits with once its checks pass, so
    /// a child that ran no test does not pass.
    const REFUSED_ACCEPT_OK: i32 = 17;

    // The child half of `refused_accept_is_tried_again`. It returns at once in
    // a normal run.
    #[test]
    fn refused_accept_child() {
        if std::env::var_os(REFUSED_ACCEPT).is_none() {
            return;
        }
        let mut fixture = Fixture::new("refused");
        let clients: Vec<UnixStream> = (0..3).map(|_| fixture.connect()).collect();

        // No descriptor is free below the next one, so a limit of that number
        // refuses every new descriptor.
        // SAFETY: `dup` of standard input returns the lowest free descriptor,
        // which is closed again.
        let next = unsafe {
            let next = libc::dup(0);
            assert!(next >= 0);
            libc::close(next);
            next
        };
        let limit = OpenFileLimit::current().unwrap();
        OpenFileLimit {
            soft: next as u64,
            ..limit
        }
        .set()
        .unwrap();
        fixture.step();
        assert_eq!(fixture.worker.muxer.len(), 0, "accepted past the limit");
        assert!(fixture.worker.accept_retry.is_some(), "no retry is due");
        assert!(!fixture.worker.serve(), "the worker spins on the refusal");

        limit.set().unwrap();
        // Nothing wakes the worker now: each wait ends by itself for the retry
        // that is due.
        let deadline = Instant::now() + Duration::from_secs(10);
        while fixture.worker.accept_retry.is_some() {
            assert!(Instant::now() < deadline, "the retry stayed due");
            assert!(fixture.worker.wait(&mut fixture.events, false));
            fixture.worker.serve();
        }
        // Linux keeps the client whose accept it refused in the queue. macOS
        // drops that one, and the others are still there.
        let relayed = fixture.worker.muxer.len();
        assert!(
            relayed >= clients.len() - 1,
            "the accept was not tried again: {relayed} of {} relayed",
            clients.len()
        );
        drop(fixture);
        std::process::exit(REFUSED_ACCEPT_OK);
    }

    // A read takes no more than the guest's credit, so a host that sends
    // exactly that much and then ends leaves no credit to read its end with.
    // The end still has to reach the guest.
    #[test]
    fn host_end_at_zero_credit_reaches_the_guest() {
        const CREDIT: usize = 8;
        let mut fixture = Fixture::new("zero-credit");
        let (mut client, port) = fixture.accept_client(CREDIT as u32);
        client.write_all(&pattern(CREDIT)).unwrap();
        fixture.step();
        assert_eq!(host_bytes(&fixture.guest.take_received()).len(), CREDIT);

        client.shutdown(Shutdown::Write).unwrap();
        fixture.step();
        let received = fixture.guest.take_received();
        assert_eq!(received.len(), 1, "the half-close did not reach the guest");
        assert_eq!(
            (received[0].0.op, received[0].0.flags),
            (OP_SHUTDOWN, SHUTDOWN_SEND)
        );

        close(client);
        fixture.step();
        let received = fixture.guest.take_received();
        assert_eq!(received.len(), 1, "the close did not reach the guest");
        assert_eq!(
            (received[0].0.op, received[0].0.flags),
            (OP_SHUTDOWN, SHUTDOWN_BOTH)
        );
        assert!(!fixture.worker.muxer.connections.contains_key(&port));
    }

    #[test]
    fn host_end_waits_behind_bytes_the_guest_has_no_credit_for() {
        const CREDIT: usize = 8;
        let mut fixture = Fixture::new("end-behind-bytes");
        let (mut client, port) = fixture.accept_client(CREDIT as u32);
        let data = pattern(CREDIT + 4);
        client.write_all(&data).unwrap();
        close(client);
        fixture.step();
        let first = fixture.guest.take_received();
        assert_eq!(host_bytes(&first), &data[..CREDIT]);
        assert_eq!(first.len(), 1, "an end before the last bytes");
        assert!(!fixture.worker.serve(), "the worker spins on the wait");

        fixture.grant(port, CREDIT as u32, CREDIT);
        let rest = fixture.guest.take_received();
        assert_eq!(host_bytes(&rest), &data[CREDIT..]);
        assert_eq!(rest.last().unwrap().0.op, OP_SHUTDOWN);
    }

    // A guest that never answers must not let clients that came and went fill
    // the bound.
    #[test]
    fn client_that_leaves_before_the_guest_answers_frees_its_place() {
        let mut fixture = Fixture::new("left-early");
        let client = fixture.connect();
        fixture.step();
        assert_eq!(fixture.worker.muxer.len(), 1);
        close(client);
        fixture.step();
        assert_eq!(fixture.worker.muxer.len(), 0, "the place is still taken");
    }

    // The guest resets the device in the middle of a turn, after the worker
    // looked at the activation and before it accepts. The client accepted then
    // waits for the next activation, as a client that connects later does.
    #[test]
    fn client_accepted_under_a_reset_waits_for_the_next_activation() {
        let mut fixture = Fixture::new("accept-reset");
        fixture.step();
        let mut client = fixture.connect();
        assert!(fixture.worker.wait(&mut fixture.events, true));
        fixture.worker.follow_activation();
        fixture.shared.reset();
        fixture.worker.accept();
        assert_eq!(fixture.worker.muxer.len(), 0, "relayed to a reset device");

        fixture.step();
        assert_eq!(
            read_ready(&mut client),
            (Vec::new(), false),
            "it was closed"
        );

        fixture.activate(BASE + ACTIVATION_STRIDE);
        fixture.step();
        let received = fixture.guest.take_received();
        assert_eq!(received.len(), 1, "the client was not offered");
        assert_eq!(received[0].0.op, OP_REQUEST);
        assert_eq!(read_ready(&mut client), (Vec::new(), false));
    }

    // The receive queue keeps buffers after the REQUEST took one, and nothing
    // waits for another, so the guest need not notify of the next.
    #[test]
    fn receive_queue_with_buffers_needs_no_notification() {
        let mut fixture = Fixture::new("receive-notifications");
        let _client = fixture.accept_client(GUEST_BUF_ALLOC);
        assert!(fixture.guest.has_no_notify(Guest::RX_USED));
    }

    // A read finds no room in a header-only buffer at the head of the queue and
    // leaves it there. The other connection's end then takes that buffer for
    // its SHUTDOWN, after the reads of the turn, and the guest is not asked to
    // notify of a queue that has buffers.
    #[test]
    fn read_resumes_when_a_control_packet_takes_the_header_only_buffer() {
        let mut fixture = Fixture::new("header-only-head");
        let (mut reader, _) = fixture.accept_client(GUEST_BUF_ALLOC);
        let (closer, _) = fixture.accept_client(GUEST_BUF_ALLOC);
        fixture.guest.take_received();
        let head = u64::from(fixture.guest.rx_seen % RING);
        let id = fixture
            .ram
            .read_u16(BASE + Guest::RX_AVAIL + 4 + head * 2)
            .unwrap();
        let descriptor = BASE + Guest::RX_DESC + u64::from(id) * 16;
        fixture
            .ram
            .write_u32(descriptor + 8, HDR_LEN as u32)
            .unwrap();

        reader.write_all(b"waits for room").unwrap();
        close(closer);
        fixture.step();

        let taken = fixture.guest.take_received();
        assert_eq!(host_bytes(&taken), b"waits for room");
    }

    // A taker that found the receive queue empty takes precedence over host
    // bytes that found no payload room, whichever came first. Here a packet
    // for the guest finds the queue empty, and a read then finds the
    // header-only buffer the guest posted since, which the packet fits.
    #[test]
    fn packet_that_found_no_buffer_is_tried_again_once_a_header_only_one_came() {
        let mut fixture = Fixture::new("header-only-later");
        let ram = Arc::clone(&fixture.ram);
        let mut state = fixture.shared.lock();
        let active = state.active.as_mut().unwrap();
        while let (Some(chain), _) = active.pop_rx(&ram) {
            active.fill(&ram, &chain, &[0; HDR_LEN], &[]);
        }
        assert!(!active.set_rx_notification(&ram), "no buffer came");
        assert!(active.pop_rx(&ram).0.is_none());
        drop(state);

        assert_eq!(fixture.guest.take_received().len(), usize::from(RING));
        let head = u64::from(fixture.guest.rx_seen % RING);
        let id = ram.read_u16(BASE + Guest::RX_AVAIL + 4 + head * 2).unwrap();
        let descriptor = BASE + Guest::RX_DESC + u64::from(id) * 16;
        ram.write_u32(descriptor + 8, HDR_LEN as u32).unwrap();
        let mut state = fixture.shared.lock();
        let active = state.active.as_mut().unwrap();
        let mut chains = Vec::new();
        active.pop_read_chains(&ram, 1, &mut chains);
        assert!(chains.is_empty(), "the read took a header-only buffer");

        assert!(
            active.set_rx_notification(&ram),
            "the packet is not tried again"
        );
    }

    // One taker finds the receive queue empty. The guest then posts buffers,
    // and a later taker of the same turn takes one and leaves the other. The
    // first taker gave up before the buffers came, so the worker looks again
    // and asks for no notification of a queue that has a buffer.
    #[test]
    fn taker_that_found_no_buffer_is_tried_again_once_buffers_came() {
        let mut fixture = Fixture::new("later-taker");
        let ram = Arc::clone(&fixture.ram);
        let mut state = fixture.shared.lock();
        let active = state.active.as_mut().unwrap();
        while let (Some(chain), _) = active.pop_rx(&ram) {
            active.fill(&ram, &chain, &[0; HDR_LEN], &[]);
        }
        assert!(!active.set_rx_notification(&ram), "no buffer came");
        drop(state);
        assert!(!fixture.guest.has_no_notify(Guest::RX_USED));

        let mut state = fixture.shared.lock();
        let active = state.active.as_mut().unwrap();
        assert!(active.pop_rx(&ram).0.is_none());
        drop(state);
        // The guest takes the used buffers and posts them again.
        assert_eq!(fixture.guest.take_received().len(), usize::from(RING));
        let mut state = fixture.shared.lock();
        let active = state.active.as_mut().unwrap();
        let chain = active.pop_rx(&ram).0.expect("a buffer the guest posted");
        active.fill(&ram, &chain, &[0; HDR_LEN], &[]);

        assert!(
            active.set_rx_notification(&ram),
            "the first taker is not tried again"
        );
        drop(state);
        assert!(fixture.guest.has_no_notify(Guest::RX_USED));
    }

    // The device knows of the queue's packets while it takes one, and needs a
    // notification of the next once it finds no other.
    #[test]
    fn transmit_notifications_are_on_only_for_an_empty_queue() {
        let mut fixture = Fixture::new("notifications");
        let (_client, port) = fixture.accept_client(GUEST_BUF_ALLOC);
        fixture.guest.send(&guest_packet(
            OP_CREDIT_UPDATE,
            port,
            0,
            (GUEST_BUF_ALLOC, 0),
            &[],
        ));
        let mut state = fixture.shared.lock();
        let active = state.active.as_mut().unwrap();

        assert!(active.take_transmitted(&fixture.ram).is_some());
        assert!(fixture.guest.has_no_notify(Guest::TX_USED));

        assert!(active.take_transmitted(&fixture.ram).is_none());
        assert!(!fixture.guest.has_no_notify(Guest::TX_USED));
    }

    // A transmit pass ends at a queue's worth of packets. The last one it took
    // may have been the queue's last.
    #[test]
    fn transmit_pass_that_ends_at_its_bound_asks_for_a_notification() {
        let mut fixture = Fixture::new("transmit-bound");
        let (_client, port) = fixture.accept_client(GUEST_BUF_ALLOC);
        for _ in 0..RING {
            fixture.guest.send(&guest_packet(
                OP_CREDIT_UPDATE,
                port,
                0,
                (GUEST_BUF_ALLOC, 0),
                &[],
            ));
        }
        fixture.shared.wake(TX_QUEUE).signal();
        fixture.step();
        assert!(
            !fixture.guest.has_no_notify(Guest::TX_USED),
            "the guest's next packet does not notify"
        );
    }

    // With every receive buffer outside guest RAM, each buffer goes back empty
    // once and the worker waits. The host's bytes arrive whole once the guest
    // posts buffers inside guest RAM.
    #[test]
    fn host_bytes_wait_while_every_receive_buffer_is_malformed() {
        let mut fixture = Fixture::new("all-malformed");
        let (mut client, _port) = fixture.accept_client(GUEST_BUF_ALLOC);
        fixture.guest.take_received();
        let descriptor = |i: u64| BASE + Guest::RX_DESC + i * 16;
        let good: Vec<u64> = (0..u64::from(RING))
            .map(|i| fixture.ram.read_u64(descriptor(i)).unwrap())
            .collect();
        for i in 0..u64::from(RING) {
            fixture.ram.write_u64(descriptor(i), BASE - 0x1000).unwrap();
        }
        let data = pattern(3 * RX_BUFFER_PAYLOAD);
        client.set_nonblocking(true).unwrap();
        let mut written = client.write(&data).unwrap();
        fixture.step();
        assert!(
            !fixture.guest.has_no_notify(Guest::RX_USED),
            "the guest's next buffer does not notify"
        );
        assert!(!fixture.worker.serve(), "the worker spins on the buffers");
        assert!(fixture.guest.take_received().is_empty());
        assert_eq!(fixture.guest.returned_empty, usize::from(RING));

        for (i, addr) in (0..).zip(good) {
            fixture.ram.write_u64(descriptor(i), addr).unwrap();
        }
        fixture.shared.wake(RX_QUEUE).signal();
        let taken = fixture.feed(&mut client, &data, &mut written);
        assert_eq!(host_bytes(&taken), data);
    }

    // A buffer whose header fits and whose payload descriptor lies outside
    // guest RAM takes nothing, not even the header.
    #[test]
    fn buffer_with_a_bad_second_segment_goes_back_empty() {
        let mut fixture = Fixture::with_buffers("bad-segment", RXBUF, true);
        let (mut client, _port) = fixture.accept_client(GUEST_BUF_ALLOC);
        fixture.guest.take_received();
        // Chain 2 is the header descriptor 2 and the payload descriptor 6.
        let payload = BASE + Guest::RX_DESC + 6 * 16;
        fixture.ram.write_u64(payload, BASE - 0x1000).unwrap();
        let data = pattern(6 * RX_BUFFER_PAYLOAD);
        let taken = fixture.feed(&mut client, &data, &mut 0);
        assert_eq!(host_bytes(&taken), data);
        assert!(fixture.guest.returned_empty >= 1, "the buffer was used");
    }

    // A malformed chain ends the run without being lost.
    #[test]
    fn chains_a_read_leaves_unused_are_popped_again_in_order() {
        let ram = Arc::new(GuestRam::from_ranges(&[(BASE, ACTIVATION_STRIDE as usize)]));
        let guest = Guest::new(&ram, BASE);
        let mut active = Active {
            queues: guest.queues(),
            interrupt: testing::enabled_interrupt().0,
            activation: 1,
            malformed_rx: false,
            rx_wait: RxWait::default(),
        };
        let heads = |chains: &[RxChain]| chains.iter().map(|chain| chain.head).collect::<Vec<_>>();
        let mut chains = Vec::new();

        active.pop_read_chains(&ram, 3, &mut chains);
        assert_eq!(heads(&chains), [0, 1, 2]);
        active.undo_pop(2);
        active.pop_read_chains(&ram, 3, &mut chains);
        assert_eq!(heads(&chains), [1, 2, 3], "the unused chains were lost");
        active.undo_pop(3);

        // Buffer 2 is malformed: the run ends before it, and it comes back
        // empty at the start of the next.
        ram.write_u64(BASE + Guest::RX_DESC + 2 * 16, BASE - 0x1000)
            .unwrap();
        active.pop_read_chains(&ram, 3, &mut chains);
        assert_eq!(heads(&chains), [1]);
        let used = active.pop_read_chains(&ram, 3, &mut chains);
        assert!(used, "the malformed buffer did not go back");
        assert_eq!(heads(&chains), [3, 4, 5]);
        assert!(active.malformed_rx);
    }

    // A client writes its request before the guest refuses the connection. The
    // client reads the end of the stream, not an error: the bytes nobody read
    // are taken off the socket before it closes.
    #[test]
    fn client_that_wrote_reads_the_end_when_the_guest_refuses() {
        let mut fixture = Fixture::new("refused-wrote");
        let mut client = fixture.connect();
        client.write_all(b"request").unwrap();
        fixture.step();
        let request = fixture.guest.take_received();
        assert_eq!(request[0].0.op, OP_REQUEST);
        let port = request[0].0.src_port;

        fixture.send(&guest_packet(OP_RST, port, 0, (0, 0), &[]));

        assert_eq!(fixture.worker.muxer.len(), 0);
        assert!(reads_end(&mut client));
    }

    #[test]
    fn client_reads_the_end_when_the_guest_resets_with_bytes_waiting() {
        let mut fixture = Fixture::new("reset-waiting");
        let (mut client, port) = fixture.accept_client(4);
        let data = pattern(1000);
        let mut written = 0;
        let taken = fixture.feed(&mut client, &data, &mut written);
        assert_eq!(taken.iter().map(|(_, body)| body.len()).sum::<usize>(), 4);

        fixture.send(&guest_packet(OP_RST, port, 0, (4, 4), &[]));

        assert_eq!(fixture.worker.muxer.len(), 0);
        assert!(reads_end(&mut client));
    }

    #[test]
    fn client_reads_the_end_when_the_device_is_reset_with_bytes_waiting() {
        let mut fixture = Fixture::new("device-reset-waiting");
        let (mut client, _port) = fixture.accept_client(4);
        let data = pattern(1000);
        let mut written = 0;
        fixture.feed(&mut client, &data, &mut written);

        fixture.shared.reset();
        fixture.step();

        assert_eq!(fixture.worker.muxer.len(), 0);
        assert!(reads_end(&mut client));
    }

    // The guest has credit, and every receive buffer it posted holds a header
    // and no more. No host byte fits, so no read finds that the host has
    // closed. The close still has to reach the guest in one of those buffers.
    #[test]
    fn host_close_reaches_a_guest_whose_buffers_hold_only_a_header() {
        let mut fixture = Fixture::new("header-only-close");
        let (client, port) = fixture.accept_client(GUEST_BUF_ALLOC);
        fixture.guest.take_received();
        for i in 0..u64::from(RING) {
            let descriptor = BASE + Guest::RX_DESC + i * 16;
            fixture
                .ram
                .write_u32(descriptor + 8, HDR_LEN as u32)
                .unwrap();
        }

        close(client);
        fixture.step();

        let received = fixture.guest.take_received();
        assert!(
            received
                .iter()
                .any(|(header, _)| header.src_port == port && header.op == OP_SHUTDOWN),
            "the guest never heard of the host's close: {} packets",
            received.len()
        );
    }

    // The report says that later malformed buffers are not reported, so a reset
    // of the device does not clear it.
    #[test]
    fn malformed_buffer_report_is_not_due_again_after_a_reset() {
        let mut fixture = Fixture::new("malformed-once");
        let (mut client, _port) = fixture.accept_client(GUEST_BUF_ALLOC);
        fixture.guest.take_received();
        for i in 0..u64::from(RING) {
            let descriptor = BASE + Guest::RX_DESC + i * 16;
            fixture.ram.write_u64(descriptor, BASE - 0x1000).unwrap();
        }
        client.write_all(b"bytes").unwrap();
        fixture.step();
        assert!(fixture.worker.malformed_reported);

        fixture.shared.reset();
        fixture.activate(BASE + ACTIVATION_STRIDE);
        fixture.step();

        assert!(fixture.worker.malformed_reported);
    }

    // A client connects while no device is activated, so it waits in the
    // listener's backlog, and the VM stops. The client reads the end of the
    // stream, as one the worker had accepted does.
    #[test]
    fn client_in_the_backlog_reads_the_end_when_the_run_ends() {
        let mut fixture = Fixture::new("backlog-stop");
        fixture.shared.reset();
        fixture.step();
        let mut client = fixture.connect();
        client.write_all(b"request").unwrap();
        fixture.step();
        assert_eq!(fixture.worker.muxer.len(), 0);

        fixture.worker.finish();
        drop(fixture);

        assert!(reads_end(&mut client));
    }

    #[test]
    fn end_of_a_run_returns_while_clients_keep_connecting() {
        let mut fixture = Fixture::new("finish-flood");
        fixture.shared.reset();
        fixture.step();
        let path = fixture.path.clone();
        let done = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let flood: Vec<_> = (0..8)
            .map(|_| {
                let (done, path) = (Arc::clone(&done), path.clone());
                std::thread::spawn(move || {
                    // The clients stop by themselves too, so an end that waits
                    // for them fails the test and does not hang it.
                    let limit = Instant::now() + Duration::from_secs(3);
                    while !done.load(std::sync::atomic::Ordering::Relaxed) && Instant::now() < limit
                    {
                        drop(UnixStream::connect(&path));
                    }
                })
            })
            .collect();
        // The clients are queued before the end starts.
        std::thread::sleep(Duration::from_millis(50));

        let start = Instant::now();
        fixture.worker.finish();
        let took = start.elapsed();
        done.store(true, std::sync::atomic::Ordering::Relaxed);
        // A client waiting on a full backlog is refused once the listener
        // closes.
        drop(fixture);
        for thread in flood {
            thread.join().unwrap();
        }

        assert!(took < Duration::from_secs(1), "the end took {took:?}");
    }

    // A guest takes no packet and keeps asking for its credit. One update waits
    // for the connection, with the newest count when it goes, so the queue does
    // not grow and the guest's packets are all taken.
    #[test]
    fn credit_requests_queue_one_update_for_a_connection() {
        let mut fixture = Fixture::new("one-credit");
        let (_client, port) = fixture.accept_client(GUEST_BUF_ALLOC);
        let request = guest_packet(OP_CREDIT_REQUEST, port, 0, (GUEST_BUF_ALLOC, 0), &[]);

        for _ in 0..3 * MAX_PENDING_REPLIES {
            fixture.send(&request);
        }

        assert_eq!(
            fixture.guest.tx_used(),
            fixture.guest.tx_sent,
            "a packet waits"
        );
        assert!(
            fixture.worker.muxer.pending_count() <= 1,
            "{} control packets wait",
            fixture.worker.muxer.pending_count()
        );
    }

    // A guest takes no packet and keeps asking for connections, which the
    // device refuses with a reset each. Every request is taken, a bound of
    // resets waits, and the requests past it get none. A request gets its reset
    // again once the guest has taken those that waited.
    #[test]
    fn guest_requests_past_the_bound_get_no_reset() {
        let mut fixture = Fixture::new("reply-bound");
        let request = guest_packet(OP_REQUEST, 9000, 0, (GUEST_BUF_ALLOC, 0), &[]);
        let resets = |fixture: &mut Fixture| {
            let mut resets = 0;
            loop {
                let received = fixture.guest.take_received();
                if received.is_empty() && fixture.worker.muxer.pending_count() == 0 {
                    return resets;
                }
                resets += received
                    .iter()
                    .filter(|(header, _)| header.op == OP_RST)
                    .count();
                fixture.shared.wake(RX_QUEUE).signal();
                fixture.step();
            }
        };
        // The guest takes nothing, so its eight buffers take the first resets.
        for _ in 0..8 + 2 * MAX_PENDING_REPLIES {
            fixture.send(&request);
        }

        assert_eq!(
            fixture.guest.tx_used(),
            fixture.guest.tx_sent,
            "a request waits"
        );
        assert_eq!(fixture.worker.muxer.pending_count(), MAX_PENDING_REPLIES);

        assert_eq!(resets(&mut fixture), 8 + MAX_PENDING_REPLIES);
        fixture.send(&request);
        assert_eq!(resets(&mut fixture), 1, "a later request got no reset");
    }

    // Host clients connect faster than the guest takes their requests, and more
    // of their packets wait than the bound on resets for the guest. The worker
    // still takes every packet the guest sends.
    #[test]
    fn guest_packets_are_taken_while_host_packets_wait() {
        let mut fixture = Fixture::new("host-burst");
        let clients: Vec<UnixStream> = (0..2 * MAX_PENDING_REPLIES)
            .map(|_| {
                let client = fixture.connect();
                fixture.step();
                client
            })
            .collect();
        assert!(fixture.worker.muxer.pending_count() > MAX_PENDING_REPLIES);

        fixture.send(&guest_packet(OP_RST, 9000, 0, (0, 0), &[]));

        assert_eq!(
            fixture.guest.tx_used(),
            fixture.guest.tx_sent,
            "the guest's packet waits"
        );
        drop(clients);
    }

    // A client connects and closes without a byte, again and again, and the
    // guest takes no packet. A closed connection keeps its place until the
    // guest has been sent its packets, so the bound on the connections bounds
    // the packets that wait for them too.
    #[test]
    fn closed_connections_keep_their_place_until_their_packets_go() {
        const BOUND: usize = 4;
        let mut fixture = Fixture::new("closed-places");
        fixture.worker.bound = BOUND;
        // The guest takes nothing, so its eight buffers go to the first
        // clients' packets.
        for _ in 0..40 * BOUND {
            close(fixture.connect());
            fixture.step();
        }

        assert!(
            fixture.worker.muxer.pending_count() <= BOUND * MAX_PACKETS_PER_CONNECTION,
            "{} control packets wait for {BOUND} places",
            fixture.worker.muxer.pending_count()
        );

        // The places are free again once the guest has taken the packets.
        for _ in 0..40 {
            fixture.guest.take_received();
            fixture.shared.wake(RX_QUEUE).signal();
            fixture.step();
        }
        assert_eq!(fixture.worker.muxer.pending_count(), 0);
        let mut client = fixture.connect();
        fixture.step();
        assert!(!read_ready(&mut client).1, "a freed place was not given");
    }
}
