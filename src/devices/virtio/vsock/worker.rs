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

use std::io;
use std::os::fd::{AsFd, AsRawFd, RawFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::Arc;
use std::time::{Duration, Instant};

use mio::unix::SourceFd;
use mio::{Events, Interest, Token};

use super::muxer::{HostRead, Muxer};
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

/// The descriptors the open-file limit is raised by for one connection.
const DESCRIPTORS_PER_CONNECTION: usize = 3;

/// The descriptors the worker's connections hold at the bound.
pub(crate) const BRIDGE_DESCRIPTORS: usize = MAX_HOST_CONNECTIONS * DESCRIPTORS_PER_CONNECTION;

/// How long the worker waits before it accepts again after the host refused it
/// a descriptor.
const ACCEPT_RETRY: Duration = Duration::from_millis(100);

/// Guest to device: ceiling on the packet a transmit chain may assemble.
///
/// Descriptor lengths are guest-controlled, so without a ceiling the guest
/// decides how much the host allocates and zeroes for one packet.
///
/// The bound is the guest's own per-packet limit, which Linux spells
/// `VIRTIO_VSOCK_MAX_PKT_BUF_SIZE`: a guest with credit to spare sends 64 KiB
/// at a time, and a chain is completed whether or not it gave a packet, so a
/// packet refused here would look to the guest like a write that succeeded.
pub(super) const MAX_TX_PACKET: usize = HDR_LEN + 64 * 1024;

/// The bytes one read of a host socket takes.
const READ_LEN: usize = 8192;

/// The most connections accepted in a turn of the worker, so a host that
/// connects without pause does not hold the open connections up.
const ACCEPT_BURST: usize = 16;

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
    pub(super) fn take_transmitted(&mut self, ram: &GuestRam) -> Option<(Option<Vec<u8>>, bool)> {
        let tx = self.queues[usize::from(TX_QUEUE)].as_mut()?;
        let chain = tx.pop(ram)?;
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

    /// Returns the writable segments of a receive chain, or `None` when the
    /// chain is incomplete, has a segment outside guest RAM or has less
    /// writable room than a header.
    pub(super) fn rx_chain(
        ram: &GuestRam,
        mut chain: DescriptorChain<'_>,
    ) -> Option<Vec<(u64, u32)>> {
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
        (room >= HDR_LEN).then_some(segments)
    }

    /// Moves the next packet `muxer` has ready into a buffer of the receive
    /// queue in `ram`.
    ///
    /// The muxer has a packet ready, and gives it without a call to the host.
    /// A packet longer than the buffer is cut, and the rest stays first in
    /// line.
    pub(super) fn deliver(&mut self, ram: &GuestRam, muxer: &mut Muxer) -> Delivery {
        let Some(rx) = self.queues[usize::from(RX_QUEUE)].as_mut() else {
            return Delivery::default();
        };
        let mut used = false;
        // A malformed buffer goes back to the guest empty, and the packet waits
        // for the next buffer. At most a queue's worth go back per call.
        for _ in 0..rx.size() {
            // No guest RX buffer: keep the packet pending.
            let Some(chain) = rx.pop(ram) else {
                break;
            };
            let head = chain.head_index();
            let Some(segments) = Self::rx_chain(ram, chain) else {
                if rx.add_used(ram, head, 0) {
                    used = true;
                    self.malformed_rx = true;
                }
                continue;
            };
            let cap: usize = segments.iter().map(|&(_, l)| l as usize).sum();
            // A buffer that holds exactly a header cannot carry a payload:
            // splitting there would hand the guest a zero-payload RW packet and
            // push the whole of the original back, consuming every buffer it
            // posts without moving a byte. Such a head blocks the packets
            // behind it. As in the NIC's delivery, leave the queue alone rather
            // than complete it with a partial packet.
            if muxer.next_packet_len() > cap && cap == HDR_LEN {
                rx.undo_pop();
                break;
            }
            let packet = muxer.take_packet(cap);
            let mut off = 0usize;
            for (addr, len) in segments {
                if off == packet.len() {
                    break;
                }
                let n = (packet.len() - off).min(len as usize);
                // `rx_chain` checked every segment with the same lookup, so a
                // failure here is a bug in that check, not a guest's buffer.
                ram.write(addr, &packet[off..off + n])
                    .expect("a segment rx_chain checked should be in guest RAM");
                off += n;
            }
            rx.add_used(ram, head, off as u32);
            return Delivery {
                delivered: true,
                used: true,
            };
        }
        Delivery {
            delivered: false,
            used,
        }
    }
}

/// What [`Active::deliver`] did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct Delivery {
    /// Whether a buffer took the packet. When none did, the packet waits for
    /// the guest's next buffer.
    pub(super) delivered: bool,
    /// Whether a buffer went on the used ring.
    pub(super) used: bool,
}

impl Shared {
    /// Waits up to [`worker::LAST_PASS_TIMEOUT`] for the worker to take the
    /// packets the transmit queue in `ram` holds, so what a guest sent just
    /// before a reset or the vCPUs' stop reaches the host socket when it has
    /// room.
    pub(super) fn wait_for_last_transmit(&self, ram: &GuestRam) {
        self.wait_for_last_pass(|active| active.has_packets(ram), worker::LAST_PASS_TIMEOUT);
    }
}

/// The thread that serves the vsock device's queues, accepts the connections
/// on the agent socket and relays each to the guest's agent.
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
    /// The connections whose host socket reported room since the last turn.
    writable_ports: Vec<u32>,
    /// The connections whose host closed its end, or whose socket reported an
    /// error, since the last turn.
    closed_ports: Vec<u32>,
    /// Whether a malformed receive buffer was reported, so only the first is.
    malformed_rx_reported: bool,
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
            writable_ports: Vec::new(),
            closed_ports: Vec::new(),
            malformed_rx_reported: false,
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
        self.muxer.clear();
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

    /// Waits for work, without limit unless `more` says the last turn left
    /// some or an accept is to be tried again, and notes what the poll
    /// reports.
    ///
    /// Returns `false` at the stop of the run.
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
    /// the host sockets have room for, accepts, and moves the host's bytes to
    /// the guest.
    pub(super) fn serve(&mut self) -> bool {
        self.follow_activation();
        let last_pass = self.shared.pending_last_pass();
        let (mut used, more_to_send) = self.transmit();
        if let Some(pass) = last_pass {
            self.shared.end_last_pass(pass);
        }
        for port in std::mem::take(&mut self.writable_ports) {
            self.muxer.send_to_host(port);
        }
        // A host that shut down only its write half and then closed its end
        // sends no byte to say so. One that closed while the guest takes
        // nothing is read to its end.
        for port in std::mem::take(&mut self.closed_ports) {
            self.muxer.record_host_closed(port);
            self.readable_ports.push(port);
        }
        let more_to_accept = self.accept();
        used |= self.fill_rx();
        self.read_hosts();
        used |= self.fill_rx();
        // The fill made room in the backlogs. A connection that still has no
        // room waits for the guest's credit or receive buffers, which wake the
        // worker.
        let more_to_read = self
            .readable_ports
            .iter()
            .any(|&port| self.muxer.wants_host_data(port));
        // A malformed buffer went on the used ring, so the lock is taken here.
        let malformed = used && {
            let state = self.shared.lock();
            state
                .active
                .as_ref()
                .filter(|active| Some(active.activation) == self.activation)
                .is_some_and(|active| {
                    active.interrupt.signal_used_buffer();
                    active.malformed_rx
                })
        };
        if malformed && !self.malformed_rx_reported {
            self.malformed_rx_reported = true;
            stderrln!(
                "{LOG_PREFIX} virtio-vsock: a receive buffer is malformed or lies outside guest \
                 RAM; it goes back to the guest empty, and later ones are not reported"
            );
        }
        more_to_send || more_to_accept || more_to_read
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
    /// chains left.
    ///
    /// Each packet is copied out of guest RAM under the lock. The muxer gets it
    /// with no lock held, since it writes to the host sockets.
    fn transmit(&mut self) -> (bool, bool) {
        let mut used = false;
        let mut left = None;
        loop {
            let packet = {
                let mut state = self.shared.lock();
                let Some(active) = state
                    .active
                    .as_mut()
                    .filter(|active| Some(active.activation) == self.activation)
                else {
                    return (used, false);
                };
                let Some(size) = active.queues[usize::from(TX_QUEUE)]
                    .as_ref()
                    .map(Queue::size)
                else {
                    return (used, false);
                };
                let left = left.get_or_insert(size);
                if *left == 0 {
                    return (used, active.has_packets(&self.ram));
                }
                *left -= 1;
                let Some((packet, on_used_ring)) = active.take_transmitted(&self.ram) else {
                    return (used, false);
                };
                used |= on_used_ring;
                packet
            };
            if let Some(packet) = packet {
                self.muxer.handle_packet(&packet);
            }
        }
    }

    /// Moves the muxer's packets into the receive queue, as far as the queue
    /// has buffers, and returns whether a buffer went on the used ring.
    ///
    /// The muxer frames each packet with no lock held, since that can end a
    /// connection. The lock is held only for the copy into guest RAM.
    fn fill_rx(&mut self) -> bool {
        let mut used = false;
        while self.muxer.has_packet() {
            let mut state = self.shared.lock();
            let Some(active) = state
                .active
                .as_mut()
                .filter(|active| Some(active.activation) == self.activation)
            else {
                break;
            };
            let delivery = active.deliver(&self.ram, &mut self.muxer);
            used |= delivery.used;
            if !delivery.delivered {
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
        if self.muxer.len() >= self.bound {
            if !std::mem::replace(&mut self.bound_refusal_reported, true) {
                stderrln!(
                    "{LOG_PREFIX} virtio-vsock: at the limit of {} connections; closing new \
                     ones until one ends",
                    self.bound
                );
            }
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
            .stream_fd(port)
            .expect("a connection just added should be there");
        let token = Token(port as usize);
        if let Err(e) = self.register(fd, token, Interest::READABLE | Interest::WRITABLE) {
            // The guest was not asked for it yet, so it hears nothing.
            self.muxer.remove(port);
            return Err(e);
        }
        self.muxer.connect(port);
        Ok(())
    }

    /// Reads each host socket that may have bytes into its connection's
    /// backlog, and keeps the ones whose read stopped before the socket was
    /// empty.
    fn read_hosts(&mut self) {
        let mut buf = [0u8; READ_LEN];
        let mut ports = std::mem::take(&mut self.readable_ports);
        ports.sort_unstable();
        ports.dedup();
        ports.retain(|&port| match self.muxer.read_host(port, &mut buf) {
            HostRead::Stalled => true,
            HostRead::Drained | HostRead::Ended => false,
        });
        self.readable_ports = ports;
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::net::Shutdown;
    use std::os::unix::net::UnixStream;
    use std::path::PathBuf;

    use super::super::device::bind;
    use super::super::muxer::{HOST_BACKLOG_MAX, RX_BUFFER_PAYLOAD};
    use super::super::packet::*;
    use super::*;
    use crate::devices::virtio::mmio::testing::{self, Rings};
    use crate::devices::virtio::{QUEUE_MAX_SIZE, VIRTQ_DESC_F_WRITE};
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
        /// The used receive buffers taken so far.
        rx_seen: u16,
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

        /// Returns a guest whose rings are at `base`, with every receive
        /// buffer posted.
        fn new(ram: &Arc<GuestRam>, base: u64) -> Self {
            for i in 0..u64::from(RING) {
                let descriptor = base + Self::RX_DESC + i * 16;
                ram.write_u64(descriptor, base + Self::RX_DATA + i * RXBUF)
                    .unwrap();
                ram.write_u32(descriptor + 8, RXBUF as u32).unwrap();
                ram.write_u16(descriptor + 12, VIRTQ_DESC_F_WRITE).unwrap();
                ram.write_u16(descriptor + 14, 0).unwrap();
                ram.write_u16(base + Self::RX_AVAIL + 4 + i * 2, i as u16)
                    .unwrap();
            }
            ram.write_u16(base + Self::RX_AVAIL + 2, RING).unwrap();
            Self {
                ram: Arc::clone(ram),
                base,
                rx_seen: 0,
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

        /// Returns the packets the device delivered since the last call, and
        /// posts their buffers again.
        fn take_received(&mut self) -> Vec<(Hdr, Vec<u8>)> {
            let used = self.ram.read_u16(self.base + Self::RX_USED + 2).unwrap();
            let mut packets = Vec::new();
            while self.rx_seen != used {
                let entry = self.base + Self::RX_USED + 4 + u64::from(self.rx_seen % RING) * 8;
                let id = u64::from(self.ram.read_u32(entry).unwrap());
                let len = self.ram.read_u32(entry + 4).unwrap() as usize;
                let mut packet = vec![0u8; len];
                self.ram
                    .read(self.base + Self::RX_DATA + id * RXBUF, &mut packet)
                    .unwrap();
                let header = Hdr::parse(&packet).expect("a delivered packet has a header");
                packets.push((header, packet[HDR_LEN..].to_vec()));
                let posted = RING.wrapping_add(self.rx_seen);
                self.ram
                    .write_u16(
                        self.base + Self::RX_AVAIL + 4 + u64::from(posted % RING) * 2,
                        id as u16,
                    )
                    .unwrap();
                self.ram
                    .write_u16(self.base + Self::RX_AVAIL + 2, posted.wrapping_add(1))
                    .unwrap();
                self.rx_seen = self.rx_seen.wrapping_add(1);
            }
            packets
        }
    }

    /// Returns a packet from the guest's agent to host port `port`, which
    /// advertises `credit` as `(buf_alloc, fwd_cnt)`.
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

    /// A worker on a bound agent socket, its device's shared state, and the
    /// guest's side of the activation in force.
    /// Closes `stream` so that its other end sees the close at once.
    ///
    /// A child process that another test starts holds a copy of every
    /// descriptor until it execs, and a plain drop would leave the stream open
    /// in the copy.
    fn close(stream: UnixStream) {
        let _ = stream.shutdown(Shutdown::Both);
    }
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
        /// Returns a worker on a new agent socket, named after `name`, with the
        /// device activated once.
        #[allow(clippy::disallowed_methods)]
        fn new(name: &str) -> Self {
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
            let guest = Guest::new(&ram, BASE);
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
            fixture.activate(BASE);
            fixture
        }

        /// Activates the device with new rings at `base`, as a driver does.
        fn activate(&mut self, base: u64) {
            self.guest = Guest::new(&self.ram, base);
            self.activations += 1;
            self.shared.activate(Some(Active {
                queues: self.guest.queues(),
                interrupt: testing::enabled_interrupt().0,
                activation: self.activations,
                malformed_rx: false,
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
                    return;
                }
            }
            panic!("the worker never ran out of work");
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

        /// Connects a client, has the guest accept it with `buf_alloc` of
        /// credit, and returns the client with its host port.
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

    // The poll reports a socket's bytes once. A read that stops at a full
    // backlog has to go on when the guest grants credit, with no new byte from
    // the host to report.
    #[test]
    fn stalled_read_resumes_on_credit_alone() {
        const TOTAL: usize = 4 * HOST_BACKLOG_MAX;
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

    // More than `ACCEPT_BURST` clients queue at once. The worker takes them
    // over several turns and loses none.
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

    // The guest resets the device while the worker is in a turn, after the
    // worker looked at the activation and before it accepts. The client it
    // accepts then is one the agent of the next activation has to be asked
    // for, as it is for a client that connects a moment later.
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

    // A second activation with a malformed receive buffer prints nothing more:
    // the report says that later ones are not reported.
    #[test]
    fn malformed_receive_buffer_is_reported_once_for_the_run() {
        let mut fixture = Fixture::new("malformed-once");
        let (mut client, _port) = fixture.accept_client(GUEST_BUF_ALLOC);
        fixture.guest.take_received();
        for i in 0..u64::from(RING) {
            let descriptor = BASE + Guest::RX_DESC + i * 16;
            fixture.ram.write_u64(descriptor, BASE - 0x1000).unwrap();
        }
        client.write_all(b"bytes").unwrap();
        fixture.step();
        assert!(fixture.worker.malformed_rx_reported);

        fixture.shared.reset();
        fixture.activate(BASE + ACTIVATION_STRIDE);
        fixture.step();

        assert!(fixture.worker.malformed_rx_reported);
    }
}
