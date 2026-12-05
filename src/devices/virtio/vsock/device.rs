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

//! The vsock device and its connections.

use std::os::unix::net::UnixStream;
use std::sync::Arc;

use super::muxer::{Connection, HostGate, Muxer};
use super::packet::{GUEST_CID, HDR_LEN};
use crate::devices::virtio::mmio::Interrupt;
use crate::devices::virtio::{
    self, read_config_bytes, DescriptorChain, DeviceState, Queue, QUEUE_MAX_SIZE,
};
use crate::memory::GuestRam;
use crate::LOG_PREFIX;

const RX_QUEUE: u16 = 0; // device -> guest
const TX_QUEUE: u16 = 1; // guest -> device
/// The event queue (index 2) exists in the config but we never post to it.
#[allow(dead_code)]
const EVENT_QUEUE: u16 = 2;

/// Guest to device: ceiling on the packet a transmit chain may assemble.
///
/// Descriptor lengths are guest-controlled, so without a ceiling the guest
/// decides how much the host allocates and zeroes for one packet.
///
/// The bound is the guest's own per-packet limit, which Linux spells
/// `VIRTIO_VSOCK_MAX_PKT_BUF_SIZE`, and not one of the two constants above:
/// those govern what this device sends, and a ceiling taken from either of
/// them would reject ordinary traffic.
/// A guest with credit to spare legitimately sends 64 KiB at a time, and
/// `process_tx` completes a descriptor whether or not `read_tx` returned a
/// packet, so a packet refused here would look to the guest like a write that
/// succeeded.
const MAX_TX_PACKET: usize = HDR_LEN + 64 * 1024;

/// A virtio-vsock device bridged to a host Unix socket.
pub struct VirtioVsock {
    /// The RX, TX and event queues, in that order, each `None` before
    /// activation, after reset, or when the driver did not make it ready.
    queues: [Option<Queue>; 3],
    /// The activation state, with the interrupt once active.
    state: DeviceState,
    /// The connections and the packets framed for the guest.
    muxer: Muxer,
    /// Whether a malformed receive buffer was reported, so only the first is.
    malformed_rx_reported: bool,
}

impl VirtioVsock {
    #[must_use]
    pub fn new() -> Self {
        VirtioVsock {
            queues: [None, None, None],
            state: DeviceState::Inactive,
            muxer: Muxer::new(),
            malformed_rx_reported: false,
        }
    }

    /// Registers a new host connection, returning its assigned local port.
    ///
    /// The stream goes into non-blocking mode, so a send from a vCPU never
    /// waits on the host reader. `MSG_DONTWAIT` alone does not make a
    /// Unix-socket send non-blocking on macOS.
    ///
    /// # Errors
    ///
    /// Errors if the stream refuses non-blocking mode. The connection is not
    /// registered then.
    pub fn add_connection(&mut self, stream: UnixStream) -> std::io::Result<u32> {
        self.muxer.add_connection(stream)
    }

    /// Drops every connection, which ends their bridge threads.
    ///
    /// The bridge calls it once it stops accepting. Each drop shuts the host
    /// stream down and opens both gates.
    pub fn drop_connections(&mut self) {
        self.muxer.connections.clear();
    }

    /// Queues a connection REQUEST to the guest agent and delivers it.
    pub fn connect(&mut self, mem: &GuestRam, host_port: u32) {
        if self.muxer.has_connection(host_port) {
            self.muxer.connect(host_port);
            self.fill_rx(mem);
        }
    }

    /// Queues host bytes for the guest, and returns the gate to wait on when
    /// the connection's backlog is full.
    ///
    /// The bytes go out as the guest's credit and receive buffers allow, and
    /// not before the guest accepts the connection. The caller should not
    /// read more from the host socket until the returned gate opens.
    ///
    /// A guest that receives nothing more gets none of them. While it still
    /// sends, the gate stays closed, so the host's writes back up and are not
    /// read only to be dropped. Once it sends nothing more either, the bytes
    /// are dropped and no gate comes back, so the host can write to its end and
    /// then read the guest bytes waiting for it. The connection ends once the
    /// host has taken them.
    pub fn host_data(
        &mut self,
        mem: &GuestRam,
        host_port: u32,
        data: &[u8],
    ) -> Option<Arc<HostGate>> {
        if self.muxer.host_data(host_port, data) {
            self.fill_rx(mem);
        }
        self.muxer.reader_gate(host_port)
    }

    /// Signals the guest that the host sends nothing more, once the guest has
    /// the connection's backlog.
    ///
    /// The bridge reader calls it at EOF. When the host closed both halves of
    /// its end, the guest gets an `OP_SHUTDOWN` for both directions. When the
    /// host shut down only its write half, the `OP_SHUTDOWN` says that the host
    /// sends nothing more, and guest bytes keep going to the host.
    ///
    /// A connection the guest has not accepted yet keeps its backlog too, so
    /// a client that writes and closes before the accept loses nothing. The
    /// guest's `OP_RESPONSE` or `OP_RST` settles it, and a device reset drops
    /// it. An accepted connection with a backlog waits for the guest to read
    /// it or close. Guest bytes the host socket has not taken still go out
    /// before the connection is dropped.
    ///
    /// Returns whether the host is half open. The bridge reader then waits in
    /// [`wait_host_close`](super::wait_host_close) and calls
    /// [`VirtioVsock::record_host_hung_up`].
    pub fn record_host_eof(&mut self, mem: &GuestRam, host_port: u32) -> bool {
        if !self.muxer.record_host_eof(host_port) {
            return false;
        }
        self.fill_rx(mem);
        self.muxer
            .connections
            .get(&host_port)
            .is_some_and(Connection::host_half_open)
    }

    /// Records that a host that shut down only its write half has closed its
    /// end.
    ///
    /// The guest then learns that the host receives nothing more, as after a
    /// full close, so a guest that sends nothing does not hold the connection
    /// open for a client that has gone.
    pub fn record_host_hung_up(&mut self, mem: &GuestRam, host_port: u32) {
        if self.muxer.record_host_hung_up(host_port) {
            self.fill_rx(mem);
        }
    }

    /// Records that the host end of `host_port` has gone, as a failed send or
    /// a failed wait for the socket shows.
    ///
    /// The guest bytes waiting for the host are dropped, and so are the ones
    /// already on their way. All of them go back to the guest as credit, so
    /// the guest can still read the backlog the host left. An `OP_SHUTDOWN`
    /// with only the receive flag makes the guest's later sends fail with
    /// EPIPE, and its reads go on. The guest gets `OP_RST` after the last host
    /// byte.
    pub fn host_gone(&mut self, mem: &GuestRam, host_port: u32) {
        self.muxer.record_host_gone(host_port);
        self.fill_rx(mem);
    }

    /// Gives up connection `host_port` after the host refused to start its
    /// relay threads.
    ///
    /// The connection is dropped, and the guest gets `OP_RST` unless a reset
    /// was already sent or the guest reset the connection itself. No host bytes
    /// were relayed on it, so the guest has none to read first.
    pub(super) fn give_up(&mut self, mem: &GuestRam, host_port: u32) {
        if self.muxer.give_up(host_port) {
            self.fill_rx(mem);
        }
    }

    /// Returns the writer gate of `host_port`, or `None` when there is no such
    /// connection.
    ///
    /// The gate is open while guest bytes wait for the host socket. A bridge
    /// writer waits on it, then for the socket to take bytes, then calls
    /// [`VirtioVsock::flush_to_host`].
    #[must_use]
    pub fn writer_gate(&self, host_port: u32) -> Option<Arc<HostGate>> {
        self.muxer
            .connections
            .get(&host_port)
            .map(|c| Arc::clone(&c.writer_gate))
    }

    /// Returns whether connection `host_port` is still registered, so the
    /// device still holds its host stream.
    #[must_use]
    pub(crate) fn has_connection(&self, host_port: u32) -> bool {
        self.muxer.has_connection(host_port)
    }

    /// Sends what the host socket takes of the guest bytes waiting for it, and
    /// returns whether the connection still needs its bridge writer.
    ///
    /// The send never blocks. The bytes the socket took go back to the guest
    /// as credit. A send that fails for any reason but a full socket means the
    /// host has gone, see [`VirtioVsock::host_gone`].
    pub fn flush_to_host(&mut self, mem: &GuestRam, host_port: u32) -> bool {
        let needs_writer = self.muxer.send_to_host(host_port);
        self.fill_rx(mem);
        needs_writer
    }

    /// Drains the guest's transmit queue: connection responses, RW data
    /// (written to the host socket), credit, and shutdowns.
    fn process_tx(&mut self, mem: &GuestRam) {
        // The drain takes the transmit queue out of `self.queues`, so handling
        // a packet can borrow `self` mutably and queue replies for the receive
        // queue.
        let Some(mut tx) = self.queues[TX_QUEUE as usize].take() else {
            return;
        };
        let served = tx.serve(mem, |chain| {
            if let Some(packet) = Self::read_tx(mem, chain) {
                self.muxer.handle_packet(&packet);
            }
            0
        });
        self.queues[TX_QUEUE as usize] = Some(tx);
        // The replies, and the backlog an accept or new credit lets out, go to
        // the receive queue in one fill, so one transmit notification returns
        // at most a queue's worth of malformed buffers.
        let filled = self.fill_rx_buffers(mem);
        if served || filled {
            self.state.signal_used_buffer();
        }
    }

    /// Returns one packet (header and payload) from a TX descriptor chain, or
    /// `None` when the chain is incomplete or shorter than a header.
    fn read_tx(mem: &GuestRam, chain: DescriptorChain<'_>) -> Option<Vec<u8>> {
        chain
            .read_to_vec(mem, MAX_TX_PACKET)
            .filter(|buf| buf.len() >= HDR_LEN)
    }

    /// Returns the writable segments of RX `chain`, in order, or `None` when
    /// the chain is incomplete, a segment lies outside guest RAM, or the chain
    /// has less room than a packet header.
    ///
    /// The check covers every segment, including the ones the next packet
    /// would not reach, so a buffer that cannot be written is found before
    /// `fill_rx_queue` takes a packet off `pending`.
    ///
    /// Linux posts one buffer per packet today, but the chained form is just as
    /// legal: older guests split the header off into its own descriptor, and a
    /// device that reads only the head silently drops the body.
    fn rx_chain(mem: &GuestRam, mut chain: DescriptorChain<'_>) -> Option<Vec<(u64, u32)>> {
        let segs: Vec<(u64, u32)> = chain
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
        if segs
            .iter()
            .any(|&(addr, len)| !mem.contains(addr, u64::from(len)))
        {
            return None;
        }
        let room: usize = segs.iter().map(|&(_, len)| len as usize).sum();
        (room >= HDR_LEN).then_some(segs)
    }

    /// Delivers pending host -> guest packets into the guest's RX buffers.
    ///
    /// One used-buffer notification covers every buffer it filled.
    fn fill_rx(&mut self, mem: &GuestRam) {
        if self.fill_rx_buffers(mem) {
            self.state.signal_used_buffer();
        }
    }

    /// Moves pending packets into the receive queue's buffers.
    ///
    /// Returns whether it put a buffer on the used ring, which is `false` when
    /// the receive queue is not ready.
    fn fill_rx_buffers(&mut self, mem: &GuestRam) -> bool {
        // The fill takes the receive queue out of `self.queues`, so it can
        // borrow `self` mutably.
        let Some(mut rx) = self.queues[RX_QUEUE as usize].take() else {
            return false;
        };
        let filled = self.fill_rx_queue(mem, &mut rx);
        self.queues[RX_QUEUE as usize] = Some(rx);
        filled
    }

    /// Moves pending packets into the buffers the guest posted on `rx` while
    /// packets wait and the guest has buffers posted.
    ///
    /// Packets in `pending` go out in order. Backlog is framed one packet at a
    /// time, only when `pending` is empty, so at most one RW packet waits for
    /// an RX buffer.
    ///
    /// A buffer is malformed when `rx_chain` rejects it: an incomplete chain,
    /// a segment outside guest RAM, or less room than a header. It goes back
    /// to the guest empty, and the packet waits for the next buffer.
    ///
    /// Returns whether it put a buffer on the used ring.
    fn fill_rx_queue(&mut self, mem: &GuestRam, rx: &mut Queue) -> bool {
        let mut filled = false;
        let mut malformed = 0u16;
        loop {
            if self.muxer.pending.is_empty() && !self.muxer.frame_backlog() {
                return filled;
            }
            // No guest RX buffer: keep the packet pending.
            let Some(chain) = rx.pop(mem) else {
                return filled;
            };
            let head = chain.head_index();
            // A malformed buffer goes back to the guest empty, and the packet
            // waits for the next buffer. At most a queue's worth go back per
            // fill.
            let Some(segs) = Self::rx_chain(mem, chain) else {
                if rx.add_used(mem, head, 0) {
                    filled = true;
                    if !self.malformed_rx_reported {
                        self.malformed_rx_reported = true;
                        stderrln!(
                            "{LOG_PREFIX} virtio-vsock: a receive buffer is malformed or lies \
                             outside guest RAM; it goes back to the guest empty, and later ones \
                             are not reported"
                        );
                    }
                }
                malformed += 1;
                if malformed >= rx.size() {
                    return filled;
                }
                continue;
            };
            let cap: usize = segs.iter().map(|&(_, l)| l as usize).sum();
            let waiting = self.muxer.pending.front().map_or(0, Vec::len);
            // A buffer that holds exactly a header cannot carry a payload:
            // splitting there would hand the guest a zero-payload RW packet and
            // push the whole of the original back, consuming every buffer it
            // posts without moving a byte. Such a head blocks the packets
            // behind it. As in the NIC's delivery, leave the queue alone rather
            // than complete it with a partial packet.
            if waiting > cap && cap == HDR_LEN {
                rx.undo_pop();
                return filled;
            }
            let packet = self.muxer.pending.pop_front().unwrap();
            let packet = if packet.len() > cap {
                self.muxer.split_pending(packet, cap)
            } else {
                packet
            };
            let mut off = 0usize;
            for (addr, len) in segs {
                if off == packet.len() {
                    break;
                }
                let n = (packet.len() - off).min(len as usize);
                // `rx_chain` checked every segment with the same lookup, so a
                // failure here is a bug in that check, not a guest's buffer.
                mem.write(addr, &packet[off..off + n])
                    .expect("a segment rx_chain checked should be in guest RAM");
                off += n;
            }
            rx.add_used(mem, head, off as u32);
            filled = true;
        }
    }
}

impl Default for VirtioVsock {
    fn default() -> Self {
        Self::new()
    }
}

impl virtio::Device for VirtioVsock {
    fn device_type(&self) -> u32 {
        virtio_bindings::virtio_ids::VIRTIO_ID_VSOCK
    }

    fn features(&self) -> u64 {
        0
    }

    fn queue_max_sizes(&self) -> &[u16] {
        &[QUEUE_MAX_SIZE; 3]
    }

    // The configuration space holds the guest's CID, a `u64`.
    fn read_config(&self, offset: u64, data: &mut [u8]) {
        read_config_bytes(&GUEST_CID.to_le_bytes(), offset, data);
    }

    fn activate(
        &mut self,
        _ram: &GuestRam,
        _driver_features: u64,
        queues: Vec<Option<Queue>>,
        interrupt: Arc<Interrupt>,
    ) -> std::io::Result<()> {
        if let Ok(queues) = <[Option<Queue>; 3]>::try_from(queues) {
            self.queues = queues;
        }
        self.state = DeviceState::Active(interrupt);
        Ok(())
    }

    fn notify(&mut self, ram: &GuestRam, queue: u16) {
        if !self.state.is_active() {
            return;
        }
        match queue {
            TX_QUEUE => self.process_tx(ram),
            RX_QUEUE => self.fill_rx(ram),
            _ => {}
        }
    }

    // Every connection is dropped with the queues, since the guest agent that
    // initializes the device again has never seen their `OP_REQUEST`.
    fn reset(&mut self) {
        self.queues = [None, None, None];
        self.state = DeviceState::Inactive;
        self.muxer.pending.clear();
        self.muxer.connections.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn silences_unused_ops() {
        // Keep the event constant referenced. The credit-request one is
        // exercised for real by
        // `credit_request_answers_only_a_live_connection`.
        assert_eq!(EVENT_QUEUE, 2);
    }
}

#[cfg(test)]
mod session_tests {
    use std::io::Write;
    use std::net::Shutdown;

    use super::super::bridge::{wait_host_close, WriterGates, HALF_CLOSE_POLL};
    use super::super::muxer::*;
    use super::super::packet::*;
    use super::*;
    use crate::devices::virtio::Device as _;
    use std::io::Read;
    use std::time::{Duration, Instant};

    use crate::devices::virtio::mmio::testing::{self, Rings};
    use crate::devices::virtio::{VIRTQ_DESC_F_NEXT, VIRTQ_DESC_F_WRITE};

    fn mem_of(len: usize) -> GuestRam {
        GuestRam::from_ranges(&[(0x4000_0000, len)])
    }

    /// Hands `packet` to `dev` as the only packet of a transmit drain: handles
    /// it, then fills the receive queue as the end of the drain does.
    fn transmit(dev: &mut VirtioVsock, mem: &GuestRam, packet: &[u8]) {
        dev.muxer.handle_packet(packet);
        dev.fill_rx_buffers(mem);
    }

    /// The receive buffer a Linux guest advertises by default.
    const GUEST_BUF_ALLOC: u32 = 256 * 1024;

    /// Returns a well-formed packet from the guest agent to host port
    /// `dst_port`, advertising `GUEST_BUF_ALLOC` and nothing consumed.
    fn packet(op: u16, dst_port: u32, body: &[u8]) -> Vec<u8> {
        guest_packet(op, dst_port, (GUEST_BUF_ALLOC, 0), body)
    }

    /// Returns a header-only packet from the guest agent advertising
    /// `buf_alloc` and `fwd_cnt`.
    fn credit_packet(op: u16, dst_port: u32, buf_alloc: u32, fwd_cnt: u32) -> Vec<u8> {
        guest_packet(op, dst_port, (buf_alloc, fwd_cnt), &[])
    }

    /// Returns a packet from the guest agent to host port `dst_port` that
    /// carries `body` and advertises `credit` as `(buf_alloc, fwd_cnt)`.
    fn guest_packet(op: u16, dst_port: u32, credit: (u32, u32), body: &[u8]) -> Vec<u8> {
        let h = Hdr {
            src_cid: GUEST_CID,
            dst_cid: HOST_CID,
            src_port: AGENT_PORT,
            dst_port,
            len: body.len() as u32,
            typ: TYPE_STREAM,
            op,
            buf_alloc: credit.0,
            fwd_cnt: credit.1,
            ..Hdr::default()
        };
        let mut p = h.to_bytes().to_vec();
        p.extend_from_slice(body);
        p
    }

    /// Puts an 8-entry queue `index` into `dev`, ready at the given rings.
    ///
    /// The first call also makes `dev` active, with an interrupt no test reads.
    fn set_ready_queue(
        dev: &mut VirtioVsock,
        mem: &GuestRam,
        index: u16,
        desc: u64,
        avail: u64,
        used: u64,
    ) {
        let rings = Rings {
            size: 8,
            desc_table: desc,
            avail_ring: avail,
            used_ring: used,
        };
        dev.queues[usize::from(index)] = Some(testing::ready_queue(QUEUE_MAX_SIZE, rings, mem));
        if !dev.state.is_active() {
            dev.state = DeviceState::Active(testing::enabled_interrupt().0);
        }
    }

    /// Returns chain `head` as the device pops it, after making it the next
    /// entry of the avail ring at `avail` of queue `index`, which
    /// [`set_ready_queue`] set up.
    fn pop<'r>(
        dev: &mut VirtioVsock,
        mem: &'r GuestRam,
        index: u16,
        avail: u64,
        head: u16,
    ) -> DescriptorChain<'r> {
        let idx = mem.read_u16(avail + 2).unwrap();
        mem.write_u16(avail + 4 + u64::from(idx % 8) * 2, head)
            .unwrap();
        mem.write_u16(avail + 2, idx.wrapping_add(1)).unwrap();
        dev.queues[usize::from(index)]
            .as_mut()
            .expect("the queue should be ready")
            .pop(mem)
            .expect("the chain should be available")
    }

    /// Posts descriptor `idx`, a 64-byte writable buffer at `buffer`, as the
    /// next entry of an 8-entry avail ring.
    fn post_rx_buffer(mem: &GuestRam, desc: u64, avail: u64, idx: u16, buffer: u64) {
        let descriptor = desc + u64::from(idx) * 16;
        mem.write_u64(descriptor, buffer).unwrap();
        mem.write_u32(descriptor + 8, 64).unwrap();
        mem.write_u16(descriptor + 12, VIRTQ_DESC_F_WRITE).unwrap();
        mem.write_u16(descriptor + 14, 0).unwrap();
        let avail_idx = mem.read_u16(avail + 2).unwrap();
        mem.write_u16(avail + 4 + u64::from(avail_idx % 8) * 2, idx)
            .unwrap();
        mem.write_u16(avail + 2, avail_idx.wrapping_add(1)).unwrap();
    }

    #[test]
    fn common_registers_follow_virtio_1_2() {
        const BASE: u64 = 0x4000_0000;
        let mem = Arc::new(mem_of(0x4000));
        let rings = Rings {
            size: 8,
            desc_table: BASE,
            avail_ring: BASE + 0x1000,
            used_ring: BASE + 0x2000,
        };
        testing::assert_common_registers(VirtioVsock::new(), &mem, rings);
    }

    // A packet queued before the reset must not reach the ring the guest
    // programs after it.
    #[test]
    fn reset_drops_the_sessions_and_closes_their_host_ends() {
        const BASE: u64 = 0x4000_0000;
        let mem = mem_of(0x8000);
        let mut dev = VirtioVsock::new();
        set_ready_queue(&mut dev, &mem, RX_QUEUE, BASE, BASE + 0x1000, BASE + 0x2000);
        post_rx_buffer(&mem, BASE, BASE + 0x1000, 0, BASE + 0x3000);

        let (first, mut first_peer) = UnixStream::pair().unwrap();
        let (second, mut second_peer) = UnixStream::pair().unwrap();
        // The clones stand in for the reader thread's copies of the sockets.
        // Timeouts are set before the reset, since macOS refuses the option on
        // a socket whose peer has shut down.
        let mut first_reader = first.try_clone().unwrap();
        let mut second_reader = second.try_clone().unwrap();
        for socket in [&first_peer, &second_peer, &first_reader, &second_reader] {
            socket
                .set_read_timeout(Some(Duration::from_millis(200)))
                .unwrap();
        }
        let first_port = dev.add_connection(first).unwrap();
        dev.connect(&mem, first_port);
        assert_eq!(
            mem.read_u16(BASE + 0x2000 + 2).unwrap(),
            1,
            "the first REQUEST took the one RX buffer"
        );
        // No buffer is left, so this REQUEST waits in `pending`.
        let second_port = dev.add_connection(second).unwrap();
        dev.connect(&mem, second_port);

        dev.reset();
        for socket in [
            &mut first_reader,
            &mut second_reader,
            &mut first_peer,
            &mut second_peer,
        ] {
            assert_eq!(socket.read(&mut [0u8; 1]).unwrap(), 0, "the socket saw EOF");
        }

        set_ready_queue(
            &mut dev,
            &mem,
            RX_QUEUE,
            BASE + 0x4000,
            BASE + 0x5000,
            BASE + 0x6000,
        );
        post_rx_buffer(&mem, BASE + 0x4000, BASE + 0x5000, 0, BASE + 0x7000);
        post_rx_buffer(&mem, BASE + 0x4000, BASE + 0x5000, 1, BASE + 0x7100);
        dev.notify(&mem, RX_QUEUE);
        dev.host_data(&mem, first_port, b"late");
        assert_eq!(
            mem.read_u16(BASE + 0x6000 + 2).unwrap(),
            0,
            "nothing from before the reset reached the fresh ring"
        );
    }

    fn recv(s: &mut UnixStream, n: usize) -> Option<Vec<u8>> {
        // macOS refuses the timeout on a socket whose peer has shut down, and
        // a read on that socket does not block anyway.
        let _ = s.set_read_timeout(Some(Duration::from_millis(200)));
        let mut buf = vec![0u8; n];
        s.read_exact(&mut buf).ok().map(|()| buf)
    }

    /// A descriptor length is guest-controlled, and the transmit path sized an
    /// allocation from it directly. A chain claiming more than the largest
    /// packet this device carries must be refused before anything is
    /// allocated.
    #[test]
    fn oversized_transmit_chain_is_refused() {
        const BASE: u64 = 0x4000_0000;
        let mem = mem_of(0x20000);
        let mut dev = VirtioVsock::new();
        let (desc, avail, used, data) = (BASE, BASE + 0x1000, BASE + 0x2000, BASE + 0x3000);

        set_ready_queue(&mut dev, &mem, TX_QUEUE, desc, avail, used);

        // One byte past the ceiling, and still inside guest RAM, so only the
        // ceiling can reject it.
        let oversized = (MAX_TX_PACKET + 1) as u32;
        mem.write_u64(desc, data).unwrap();
        mem.write_u32(desc + 8, oversized).unwrap();
        mem.write_u16(desc + 12, 0).unwrap();
        mem.write_u16(desc + 14, 0).unwrap();

        let chain = pop(&mut dev, &mem, TX_QUEUE, avail, 0);
        assert_eq!(VirtioVsock::read_tx(&mem, chain), None);
    }

    /// A Linux guest splits a vsock send at `VIRTIO_VSOCK_MAX_PKT_BUF_SIZE`,
    /// 64 KiB, and the credit we advertise lets it fill that. A packet that
    /// size is ordinary traffic and must be carried: `process_tx` completes
    /// the descriptor whether or not `read_tx` returned a packet, so dropping
    /// one here would report a successful write to a guest whose bytes were
    /// discarded.
    #[test]
    fn full_size_guest_packet_is_carried() {
        const BASE: u64 = 0x4000_0000;
        const PAYLOAD: usize = 64 * 1024;
        let mem = mem_of(0x30000);
        let mut dev = VirtioVsock::new();
        let (desc, avail, used, data) = (BASE, BASE + 0x1000, BASE + 0x2000, BASE + 0x3000);

        set_ready_queue(&mut dev, &mem, TX_QUEUE, desc, avail, used);

        let full = packet(OP_RW, 40000, &vec![0xa5u8; PAYLOAD]);
        assert_eq!(full.len(), HDR_LEN + PAYLOAD);
        mem.write(data, &full).unwrap();
        mem.write_u64(desc, data).unwrap();
        mem.write_u32(desc + 8, full.len() as u32).unwrap();
        mem.write_u16(desc + 12, 0).unwrap();
        mem.write_u16(desc + 14, 0).unwrap();

        let chain = pop(&mut dev, &mem, TX_QUEUE, avail, 0);
        assert_eq!(
            VirtioVsock::read_tx(&mem, chain).map(|p| p.len()),
            Some(HDR_LEN + PAYLOAD)
        );
    }

    // A readable descriptor that points back at itself ends at the queue size
    // and gives no packet. Without the bound, its eight copies would make one.
    #[test]
    fn tx_descriptor_cycle_gives_no_packet() {
        const BASE: u64 = 0x4000_0000;
        let mem = GuestRam::from_ranges(&[(BASE, 0x8000)]);
        let mut dev = VirtioVsock::new();
        let avail = BASE + 0x1000;
        set_ready_queue(&mut dev, &mem, TX_QUEUE, BASE, avail, BASE + 0x2000);
        mem.write_u64(BASE, BASE + 0x4000).unwrap();
        mem.write_u32(BASE + 8, 8).unwrap();
        mem.write_u16(BASE + 12, VIRTQ_DESC_F_NEXT).unwrap();
        mem.write_u16(BASE + 14, 0).unwrap();

        let chain = pop(&mut dev, &mem, TX_QUEUE, avail, 0);

        assert_eq!(VirtioVsock::read_tx(&mem, chain), None);
    }

    // A `next` outside the ring ends the walk. The descriptor one past the ring
    // is a valid readable one carrying a whole header, so a walk past the ring
    // would return a packet.
    #[test]
    fn tx_next_index_outside_the_ring_gives_no_packet() {
        const BASE: u64 = 0x4000_0000;
        let mem = GuestRam::from_ranges(&[(BASE, 0x8000)]);
        let mut dev = VirtioVsock::new();
        let avail = BASE + 0x1000;
        set_ready_queue(&mut dev, &mem, TX_QUEUE, BASE, avail, BASE + 0x2000);
        mem.write_u64(BASE, BASE + 0x4000).unwrap();
        mem.write_u32(BASE + 8, 8).unwrap();
        mem.write_u16(BASE + 12, VIRTQ_DESC_F_NEXT).unwrap();
        mem.write_u16(BASE + 14, 8).unwrap();
        mem.write_u64(BASE + 128, BASE + 0x5000).unwrap();
        mem.write_u32(BASE + 136, HDR_LEN as u32).unwrap();
        mem.write_u16(BASE + 140, 0).unwrap();
        mem.write_u16(BASE + 142, 0).unwrap();

        let chain = pop(&mut dev, &mem, TX_QUEUE, avail, 0);
        assert_eq!(VirtioVsock::read_tx(&mem, chain), None);
        let chain = pop(&mut dev, &mem, TX_QUEUE, avail, 8);
        assert_eq!(
            VirtioVsock::read_tx(&mem, chain),
            None,
            "a head outside the ring"
        );
    }

    /// Regression for the cross-connection injection: connection B is
    /// registered and offered, but the guest never accepted it, so its
    /// bytes must not flow.
    #[test]
    fn rw_for_a_connection_the_guest_never_accepted_is_dropped() {
        let mem = mem_of(0x1000);
        let mut dev = VirtioVsock::new();

        let (a_dev, _a) = UnixStream::pair().unwrap();
        let (b_dev, mut b_peer) = UnixStream::pair().unwrap();
        let port_a = dev.add_connection(a_dev).unwrap();
        let port_b = dev.add_connection(b_dev).unwrap();
        dev.connect(&mem, port_a);
        dev.connect(&mem, port_b);

        // The guest accepts only A, then tries to write into B.
        transmit(&mut dev, &mem, &packet(OP_RESPONSE, port_a, &[]));
        transmit(&mut dev, &mem, &packet(OP_RW, port_b, b"STOLEN"));
        assert!(
            recv(&mut b_peer, 6).is_none(),
            "nothing reached connection B"
        );
    }

    /// The guest cannot mark a connection connected by responding to an offer
    /// that was never made to it.
    #[test]
    fn response_for_an_unoffered_connection_is_dropped() {
        let mem = mem_of(0x1000);
        let mut dev = VirtioVsock::new();

        let (dev_side, mut peer) = UnixStream::pair().unwrap();
        let port = dev.add_connection(dev_side).unwrap(); // registered but
                                                          // never
                                                          // offered
        transmit(&mut dev, &mem, &packet(OP_RESPONSE, port, &[]));
        transmit(&mut dev, &mem, &packet(OP_RW, port, b"STOLEN"));
        assert!(
            recv(&mut peer, 6).is_none(),
            "the forged accept was refused"
        );
    }

    /// Bogus CIDs, the wrong type, or a source port that is not the agent are
    /// all dropped, even on an otherwise live connection.
    #[test]
    fn packets_not_addressed_to_us_are_dropped() {
        let mem = mem_of(0x1000);
        let mut dev = VirtioVsock::new();
        let (dev_side, mut peer) = UnixStream::pair().unwrap();
        let port = dev.add_connection(dev_side).unwrap();
        dev.connect(&mem, port);
        transmit(&mut dev, &mem, &packet(OP_RESPONSE, port, &[]));

        let mut forged = |mutate: fn(&mut Hdr)| {
            let mut h = Hdr {
                src_cid: GUEST_CID,
                dst_cid: HOST_CID,
                src_port: AGENT_PORT,
                dst_port: port,
                len: 6,
                typ: TYPE_STREAM,
                op: OP_RW,
                ..Hdr::default()
            };
            mutate(&mut h);
            let mut p = h.to_bytes().to_vec();
            p.extend_from_slice(b"STOLEN");
            transmit(&mut dev, &mem, &p);
        };
        forged(|h| h.dst_cid = 0xbeef);
        forged(|h| h.src_cid = 0xdead);
        forged(|h| h.typ = 0);
        forged(|h| h.src_port = 9999);
        assert!(
            recv(&mut peer, 6).is_none(),
            "every forged header was dropped"
        );

        // The same packet, unmutated, still works -- the checks are not
        // blanket.
        transmit(&mut dev, &mem, &packet(OP_RW, port, b"STOLEN"));
        assert_eq!(recv(&mut peer, 6).as_deref(), Some(&b"STOLEN"[..]));
    }

    /// A credit request is answered only for a connection the guest accepted.
    ///
    /// The reply is what makes this interesting: it names a host port, so a
    /// guest that got an answer for a port it was never offered would learn
    /// that the port exists. New, Offered and absent ports must therefore all
    /// stay silent, and only a Connected one gets its credit update.
    #[test]
    fn credit_request_answers_only_a_live_connection() {
        let mem = mem_of(0x1000);
        let mut dev = VirtioVsock::new();

        // One connection in each state the guest can observe.
        let (new_dev, _new_peer) = UnixStream::pair().unwrap();
        let new_port = dev.add_connection(new_dev).unwrap(); // registered,
                                                             // never
                                                             // offered
        let (offered_dev, _offered_peer) = UnixStream::pair().unwrap();
        let offered_port = dev.add_connection(offered_dev).unwrap();
        dev.connect(&mem, offered_port); // offered, never accepted
        let (live_dev, _live_peer) = UnixStream::pair().unwrap();
        let live_port = dev.add_connection(live_dev).unwrap();
        dev.connect(&mem, live_port);
        transmit(&mut dev, &mem, &packet(OP_RESPONSE, live_port, &[]));

        // The two offers are pending packets in their own right. Drop them, so
        // whatever is pending after this point came from a credit request.
        dev.muxer.pending.clear();

        let absent_port = live_port + 1000;
        assert!(!dev.muxer.connections.contains_key(&absent_port));
        for port in [new_port, offered_port, absent_port] {
            transmit(&mut dev, &mem, &packet(OP_CREDIT_REQUEST, port, &[]));
        }
        assert!(
            dev.muxer.pending.is_empty(),
            "a credit request was answered for a connection the guest never accepted"
        );

        // The live connection still gets its answer, so the gate is not a
        // blanket refusal.
        transmit(&mut dev, &mem, &packet(OP_CREDIT_REQUEST, live_port, &[]));
        let reply = dev
            .muxer
            .pending
            .pop_front()
            .expect("the connected connection got no credit update");
        let hdr = Hdr::parse(&reply).expect("the reply parses");
        assert_eq!(hdr.op, OP_CREDIT_UPDATE);
        assert_eq!(hdr.src_port, live_port);
        assert_eq!(hdr.dst_port, AGENT_PORT);
        assert_eq!(hdr.buf_alloc, HOST_BUF_ALLOC);
        assert!(dev.muxer.pending.is_empty(), "exactly one reply");
    }

    /// A connection the guest was never offered cannot be torn down by it.
    #[test]
    fn shutdown_of_an_unoffered_connection_is_dropped() {
        let mem = mem_of(0x1000);
        let mut dev = VirtioVsock::new();
        let (dev_side, _peer) = UnixStream::pair().unwrap();
        let port = dev.add_connection(dev_side).unwrap();

        transmit(&mut dev, &mem, &shutdown_from_guest(port, SHUTDOWN_BOTH));
        assert!(
            dev.muxer.connections.contains_key(&port),
            "the connection survived"
        );

        dev.connect(&mem, port);
        transmit(&mut dev, &mem, &shutdown_from_guest(port, SHUTDOWN_BOTH));
        assert!(
            !dev.muxer.connections.contains_key(&port),
            "its own connection closes"
        );
    }

    // The clone stands in for the reader thread's copy of the socket, which
    // must see EOF too.
    #[test]
    fn guest_close_shuts_down_the_host_end() {
        let mem = mem_of(0x1000);
        let mut dev = VirtioVsock::new();
        let (dev_side, mut peer) = UnixStream::pair().unwrap();
        let mut reader = dev_side.try_clone().unwrap();
        for socket in [&peer, &reader] {
            socket
                .set_read_timeout(Some(Duration::from_millis(200)))
                .unwrap();
        }
        let port = dev.add_connection(dev_side).unwrap();
        dev.connect(&mem, port);
        transmit(&mut dev, &mem, &packet(OP_RESPONSE, port, &[]));

        transmit(&mut dev, &mem, &shutdown_from_guest(port, SHUTDOWN_BOTH));
        assert!(!dev.muxer.connections.contains_key(&port));
        for socket in [&mut reader, &mut peer] {
            assert_eq!(socket.read(&mut [0u8; 1]).unwrap(), 0, "the socket saw EOF");
        }
    }

    /// The happy path is intact: offer, accept, relay both ways.
    #[test]
    fn an_accepted_connection_still_relays() {
        let mem = mem_of(0x1000);
        let mut dev = VirtioVsock::new();
        let (dev_side, mut peer) = UnixStream::pair().unwrap();
        let port = dev.add_connection(dev_side).unwrap();

        dev.connect(&mem, port);
        assert_eq!(dev.muxer.connections[&port].state, ConnectionState::Offered);
        transmit(&mut dev, &mem, &packet(OP_RESPONSE, port, &[]));
        assert_eq!(
            dev.muxer.connections[&port].state,
            ConnectionState::Connected
        );

        transmit(&mut dev, &mem, &packet(OP_RW, port, b"hello"));
        assert_eq!(recv(&mut peer, 5).as_deref(), Some(&b"hello"[..]));
        assert_eq!(dev.muxer.connections[&port].fwd_cnt, 5, "credit accounted");
    }

    /// Programs the RX queue with `n` buffers of `size` bytes each, the way a
    /// guest driver publishes receive buffers.
    fn program_rx_buffers(
        dev: &mut VirtioVsock,
        mem: &GuestRam,
        rings: (u64, u64, u64, u64),
        n: u16,
        size: u32,
    ) {
        let (desc, avail, used, data) = rings;
        for i in 0..u64::from(n) {
            let d = desc + i * 16;
            mem.write_u64(d, data + i * u64::from(size)).unwrap();
            mem.write_u32(d + 8, size).unwrap();
            mem.write_u16(d + 12, VIRTQ_DESC_F_WRITE).unwrap();
            mem.write_u16(d + 14, 0).unwrap();
            mem.write_u16(avail + 4 + i * 2, i as u16).unwrap();
        }
        mem.write_u16(avail + 2, n).unwrap(); // avail.idx
        set_ready_queue(dev, mem, RX_QUEUE, desc, avail, used);
    }

    /// Reads back the packet the device wrote into RX buffer `i`, using the
    /// length it reported in used slot `u`.
    fn delivered(mem: &GuestRam, used: u64, u: u64, data: u64, size: u32) -> (Hdr, Vec<u8>) {
        let entry = used + 4 + u * 8;
        let id = u64::from(mem.read_u32(entry).unwrap());
        let written = mem.read_u32(entry + 4).unwrap() as usize;
        let mut buf = vec![0u8; written];
        mem.read(data + id * u64::from(size), &mut buf).unwrap();
        let h = Hdr::parse(&buf).unwrap();
        (h, buf[HDR_LEN..].to_vec())
    }

    // A host write larger than the guest's receive buffer is split across
    // buffers instead of being cut to the first one. The tail used to be
    // dropped with no error anywhere, taking the frame that closes stdin with
    // it, so a guest command waited on a stdin that never ended.
    //
    // The buffers are deliberately smaller than a framed packet. At the
    // guest's usual 44 + 4096 they are exactly as large as one, so nothing
    // would be longer than a buffer and `split_pending` would never run: the
    // test would pass against a device that truncates.
    #[test]
    fn host_data_larger_than_one_rx_buffer_is_split_not_truncated() {
        const BASE: u64 = 0x4000_0000;
        // Under `MAX_RW` + `HDR_LEN`, so every framed packet has to be split.
        const RXBUF: u32 = 2048;
        const PAYLOAD: usize = 5000;
        const BUFFERS: u16 = 8;

        let mem = mem_of(0x8000);
        let mut dev = VirtioVsock::new();
        let (desc, avail, used, data) = (BASE, BASE + 0x200, BASE + 0x400, BASE + 0x1000);
        program_rx_buffers(&mut dev, &mem, (desc, avail, used, data), BUFFERS, RXBUF);

        let (dev_side, _peer) = UnixStream::pair().unwrap();
        let port = dev.add_connection(dev_side).unwrap();
        dev.connect(&mem, port); // REQUEST takes used slot 0
        transmit(&mut dev, &mem, &packet(OP_RESPONSE, port, &[]));

        dev.host_data(&mem, port, &vec![b'x'; PAYLOAD]);

        let completed = mem.read_u16(used + 2).unwrap();
        assert!(
            completed > 3,
            "{PAYLOAD} bytes over {RXBUF}-byte buffers took {completed} \
             completions, so nothing was split"
        );
        let mut carried = Vec::new();
        for slot in 1..u64::from(completed) {
            let (hdr, body) = delivered(&mem, used, slot, data, RXBUF);
            assert_eq!(hdr.op, OP_RW);
            assert_eq!(
                hdr.len as usize,
                body.len(),
                "the header of packet {slot} describes {} bytes but {} landed",
                hdr.len,
                body.len()
            );
            assert!(body.len() <= RXBUF as usize - HDR_LEN);
            carried.extend_from_slice(&body);
        }
        assert_eq!(
            carried.len(),
            PAYLOAD,
            "every byte the host wrote reached the guest"
        );
        assert!(carried.iter().all(|&b| b == b'x'));
    }

    // An RX chain that never clears NEXT is refused. Its segments would repeat
    // one descriptor `q.size()` times.
    #[test]
    fn rx_descriptor_cycle_is_refused() {
        const BASE: u64 = 0x4000_0000;
        let mem = mem_of(0x8000);
        let mut dev = VirtioVsock::new();
        let avail = BASE + 0x1000;
        set_ready_queue(&mut dev, &mem, RX_QUEUE, BASE, avail, BASE + 0x2000);

        // desc[0] -> desc[0], writable and carrying NEXT.
        mem.write_u64(BASE, BASE + 0x4000).unwrap();
        mem.write_u32(BASE + 8, 4140).unwrap();
        mem.write_u16(BASE + 12, VIRTQ_DESC_F_WRITE | VIRTQ_DESC_F_NEXT)
            .unwrap();
        mem.write_u16(BASE + 14, 0).unwrap();
        let chain = pop(&mut dev, &mem, RX_QUEUE, avail, 0);
        assert_eq!(
            VirtioVsock::rx_chain(&mem, chain),
            None,
            "a cycle yields no segments"
        );

        // The same descriptor with NEXT clear is an ordinary one-buffer chain.
        mem.write_u16(BASE + 12, VIRTQ_DESC_F_WRITE).unwrap();
        let chain = pop(&mut dev, &mem, RX_QUEUE, avail, 0);
        assert_eq!(
            VirtioVsock::rx_chain(&mem, chain),
            Some(vec![(BASE + 0x4000, 4140)])
        );
    }

    /// Asserts that a one-descriptor receive buffer goes back empty and the
    /// REQUEST a new connection sends takes the good buffer behind it.
    ///
    /// `first` maps the data address to that descriptor's `(address, length,
    /// flags)`.
    fn assert_rx_buffer_goes_back_empty(first: impl FnOnce(u64) -> (u64, u32, u16)) {
        const BASE: u64 = 0x4000_0000;
        let mem = mem_of(0x8000);
        let mut dev = VirtioVsock::new();
        let (desc, avail, used) = (BASE, BASE + 0x1000, BASE + 0x2000);
        set_ready_queue(&mut dev, &mem, RX_QUEUE, desc, avail, used);
        let (addr, len, flags) = first(BASE + 0x3000);
        mem.write_u64(desc, addr).unwrap();
        mem.write_u32(desc + 8, len).unwrap();
        mem.write_u16(desc + 12, flags).unwrap();
        mem.write_u16(desc + 14, 0).unwrap();
        mem.write_u16(avail + 4, 0).unwrap();
        mem.write_u16(avail + 2, 1).unwrap();
        post_rx_buffer(&mem, desc, avail, 1, BASE + 0x3100);
        let (stream, _peer) = UnixStream::pair().unwrap();
        let port = dev.add_connection(stream).unwrap();

        dev.connect(&mem, port);

        assert_eq!(mem.read_u16(used + 2).unwrap(), 2);
        assert_eq!(mem.read_u32(used + 4).unwrap(), 0, "the malformed head");
        assert_eq!(mem.read_u32(used + 8).unwrap(), 0, "goes back empty");
        assert_eq!(mem.read_u32(used + 12).unwrap(), 1, "the next head");
        assert_eq!(mem.read_u32(used + 16).unwrap(), HDR_LEN as u32);
    }

    // A buffer outside guest RAM cannot take the REQUEST, so it goes back
    // empty and the REQUEST waits for the buffer behind it.
    #[test]
    fn rx_buffer_outside_guest_ram_goes_back_empty() {
        assert_rx_buffer_goes_back_empty(|_| (0x9000_0000, 64, VIRTQ_DESC_F_WRITE));
    }

    // A writable descriptor that points back at itself is malformed.
    #[test]
    fn rx_descriptor_cycle_goes_back_empty() {
        assert_rx_buffer_goes_back_empty(|data| (data, 64, VIRTQ_DESC_F_WRITE | VIRTQ_DESC_F_NEXT));
    }

    // A buffer with no writable descriptor has no room for a packet header, so
    // it can never take a packet.
    #[test]
    fn rx_buffer_without_room_for_a_header_goes_back_empty() {
        assert_rx_buffer_goes_back_empty(|data| (data, 64, 0));
    }

    #[test]
    fn rx_buffer_smaller_than_a_header_goes_back_empty() {
        assert_rx_buffer_goes_back_empty(|data| (data, HDR_LEN as u32 - 1, VIRTQ_DESC_F_WRITE));
    }

    // A buffer with room for a header and nothing else is left for the guest to
    // repost, rather than split into a packet that carries no payload.
    // `split_pending` would take `keep = 0`, deliver an RW header describing an
    // empty payload and push the whole of the original back to the front of the
    // queue, so every buffer the guest posted would be consumed and not one
    // payload byte would move.
    #[test]
    fn buffer_that_holds_only_a_header_carries_no_payload() {
        const BASE: u64 = 0x4000_0000;
        let mem = mem_of(0x8000);
        let mut dev = VirtioVsock::new();
        let (desc, avail, used, data) = (BASE, BASE + 0x200, BASE + 0x400, BASE + 0x1000);
        program_rx_buffers(&mut dev, &mem, (desc, avail, used, data), 4, HDR_LEN as u32);

        let (dev_side, _peer) = UnixStream::pair().unwrap();
        let port = dev.add_connection(dev_side).unwrap();
        dev.connect(&mem, port); // REQUEST is header-only and fits exactly
        transmit(&mut dev, &mem, &packet(OP_RESPONSE, port, &[]));
        assert_eq!(mem.read_u16(used + 2).unwrap(), 1, "the REQUEST landed");

        dev.host_data(&mem, port, b"payload");
        assert_eq!(
            mem.read_u16(used + 2).unwrap(),
            1,
            "no buffer is completed for a packet none of them can carry"
        );
        assert_eq!(
            dev.muxer.pending.len(),
            1,
            "the packet waits for a buffer with room for a payload"
        );
    }

    // A guest that splits the header off into its own descriptor still gets the
    // whole packet: the RX walker follows the chain the way the transmit walker
    // always has.
    #[test]
    fn chained_rx_buffer_receives_the_whole_packet() {
        const BASE: u64 = 0x4000_0000;
        const BODY: usize = 900;

        let mem = mem_of(0x8000);
        let mut dev = VirtioVsock::new();
        let (desc, avail, used, data) = (BASE, BASE + 0x200, BASE + 0x400, BASE + 0x1000);

        // Two chains of two descriptors each: a 44-byte header buffer and a
        // 4096-byte body buffer, as pre-6.4 Linux posts them.
        for i in 0..2u64 {
            let (hd, bd) = (desc + i * 32, desc + i * 32 + 16);
            let base = data + i * 0x2000;
            mem.write_u64(hd, base).unwrap();
            mem.write_u32(hd + 8, HDR_LEN as u32).unwrap();
            mem.write_u16(hd + 12, VIRTQ_DESC_F_WRITE | VIRTQ_DESC_F_NEXT)
                .unwrap();
            mem.write_u16(hd + 14, (i * 2 + 1) as u16).unwrap();
            mem.write_u64(bd, base + HDR_LEN as u64).unwrap();
            mem.write_u32(bd + 8, 4096).unwrap();
            mem.write_u16(bd + 12, 2).unwrap();
            mem.write_u16(bd + 14, 0).unwrap();
            mem.write_u16(avail + 4 + i * 2, (i * 2) as u16).unwrap();
        }
        mem.write_u16(avail + 2, 2).unwrap();
        set_ready_queue(&mut dev, &mem, RX_QUEUE, desc, avail, used);

        let (dev_side, _peer) = UnixStream::pair().unwrap();
        let port = dev.add_connection(dev_side).unwrap();
        dev.connect(&mem, port); // REQUEST takes the first chain
        transmit(&mut dev, &mem, &packet(OP_RESPONSE, port, &[]));
        dev.host_data(&mem, port, &vec![b'y'; BODY]);

        let entry = used + 4 + 8;
        assert_eq!(mem.read_u32(entry).unwrap(), 2, "the second chain was used");
        assert_eq!(
            mem.read_u32(entry + 4).unwrap() as usize,
            HDR_LEN + BODY,
            "header and body both landed"
        );
        let mut buf = vec![0u8; HDR_LEN + BODY];
        mem.read(data + 0x2000, &mut buf).unwrap();
        let h = Hdr::parse(&buf).unwrap();
        assert_eq!((h.op, h.len as usize), (OP_RW, BODY));
        assert!(buf[HDR_LEN..].iter().all(|&b| b == b'y'));
    }

    const BASE: u64 = 0x4000_0000;
    /// A receive buffer the size a Linux guest posts.
    const RXBUF: u32 = (HDR_LEN + MAX_RW) as u32;
    /// The descriptor, avail, used and data addresses `accepted` programs.
    const RINGS: (u64, u64, u64, u64) = (BASE, BASE + 0x200, BASE + 0x400, BASE + 0x1000);

    /// Returns a device with eight `RXBUF` receive buffers posted and one
    /// connection the guest accepted with `buf_alloc` of credit.
    ///
    /// The REQUEST takes used slot 0.
    fn accepted(mem: &GuestRam, buf_alloc: u32) -> (VirtioVsock, u32, UnixStream) {
        let mut dev = VirtioVsock::new();
        program_rx_buffers(&mut dev, mem, RINGS, 8, RXBUF);
        let (dev_side, peer) = UnixStream::pair().unwrap();
        let port = dev.add_connection(dev_side).unwrap();
        dev.connect(mem, port);
        transmit(
            &mut dev,
            mem,
            &credit_packet(OP_RESPONSE, port, buf_alloc, 0),
        );
        (dev, port, peer)
    }

    /// Feeds `port` host bytes 8 KiB at a time, the way the bridge reads them,
    /// and returns the gate `host_data` hands back.
    ///
    /// # Panics
    ///
    /// Panics once more than `HOST_BACKLOG_MAX` went in without a gate.
    fn fill_until_gated(dev: &mut VirtioVsock, mem: &GuestRam, port: u32) -> Arc<HostGate> {
        let mut queued = 0;
        loop {
            assert!(queued < HOST_BACKLOG_MAX, "the backlog has no bound");
            queued += 8192;
            if let Some(gate) = dev.host_data(mem, port, &[0u8; 8192]) {
                return gate;
            }
        }
    }

    /// Returns the headers of the packets in used slots `1..`.
    fn delivered_hdrs(mem: &GuestRam) -> Vec<Hdr> {
        let (_, _, used, data) = RINGS;
        let completed = mem.read_u16(used + 2).unwrap();
        (1..u64::from(completed))
            .map(|slot| delivered(mem, used, slot, data, RXBUF).0)
            .collect()
    }

    /// Returns the packets in used slots `1..` as `(op, payload length)`.
    fn delivered_since_request(mem: &GuestRam) -> Vec<(u16, usize)> {
        let (_, _, used, data) = RINGS;
        let completed = mem.read_u16(used + 2).unwrap();
        (1..u64::from(completed))
            .map(|slot| {
                let (hdr, body) = delivered(mem, used, slot, data, RXBUF);
                (hdr.op, body.len())
            })
            .collect()
    }

    // Every receive buffer points back at itself, and the guest reposts them
    // between the packets of one transmit drain. Each RW packet queues a credit
    // update, and the drain's replies share one fill, so one queue's worth of
    // buffers goes back, not a queue's worth per packet.
    #[test]
    fn malformed_rx_buffers_go_back_at_most_a_queue_per_drain() {
        let mem = mem_of(0x10000);
        let (mut dev, port, mut peer) = accepted(&mem, GUEST_BUF_ALLOC);
        let (desc, avail, used, _) = RINGS;
        for i in 0..8 {
            let descriptor = desc + i * 16;
            mem.write_u16(descriptor + 12, VIRTQ_DESC_F_WRITE | VIRTQ_DESC_F_NEXT)
                .unwrap();
            mem.write_u16(descriptor + 14, i as u16).unwrap();
        }
        let before = mem.read_u16(used + 2).unwrap();
        let repost = || {
            let completed = mem.read_u16(used + 2).unwrap();
            mem.write_u16(avail + 2, completed.wrapping_add(8)).unwrap();
        };

        // The drain handles each packet with the ring reposted before it, and
        // fills the receive queue once at the end.
        for _ in 0..4 {
            repost();
            dev.muxer.handle_packet(&packet(OP_RW, port, b"x"));
        }
        repost();
        dev.fill_rx_buffers(&mem);

        assert_eq!(recv(&mut peer, 4).as_deref(), Some(&b"xxxx"[..]));
        assert_eq!(
            mem.read_u16(used + 2).unwrap().wrapping_sub(before),
            8,
            "one queue's worth went back"
        );
    }

    // The fill at the end of a transmit drain delivers the reply in the same
    // notification.
    #[test]
    fn credit_request_is_answered_in_its_transmit_notification() {
        let mem = mem_of(0x10000);
        let (mut dev, port, _peer) = accepted(&mem, GUEST_BUF_ALLOC);
        let (desc, avail, used, data) =
            (BASE + 0xa000, BASE + 0xa200, BASE + 0xa400, BASE + 0xb000);
        set_ready_queue(&mut dev, &mem, TX_QUEUE, desc, avail, used);
        let request = packet(OP_CREDIT_REQUEST, port, &[]);
        mem.write(data, &request).unwrap();
        mem.write_u64(desc, data).unwrap();
        mem.write_u32(desc + 8, request.len() as u32).unwrap();
        mem.write_u16(avail + 4, 0).unwrap();
        mem.write_u16(avail + 2, 1).unwrap();

        dev.notify(&mem, TX_QUEUE);

        assert_eq!(
            delivered_hdrs(&mem).last().map(|hdr| hdr.op),
            Some(OP_CREDIT_UPDATE)
        );
    }

    // A Linux guest resets a connection whose RW packets overrun its
    // buf_alloc. The guest then sees ENOBUFS and the host EPIPE.
    #[test]
    fn host_data_waits_for_the_guests_credit() {
        let mem = mem_of(0x10000);
        let (mut dev, port, _peer) = accepted(&mem, 8192);

        assert!(dev.host_data(&mem, port, &[b'z'; 12000]).is_none());
        assert_eq!(
            delivered_since_request(&mem),
            [(OP_RW, 4096), (OP_RW, 4096)],
            "only the 8 KiB the guest has room for went out"
        );

        // The guest consumed those 8 KiB.
        transmit(
            &mut dev,
            &mem,
            &credit_packet(OP_CREDIT_UPDATE, port, 8192, 8192),
        );
        assert_eq!(
            delivered_since_request(&mem),
            [(OP_RW, 4096), (OP_RW, 4096), (OP_RW, 12000 - 8192)]
        );
    }

    // Without the gate a guest that grants no credit makes hvi buffer all that
    // the host writes.
    #[test]
    fn full_backlog_closes_the_gate_until_the_guest_takes_bytes() {
        let mem = mem_of(0x10000);
        let (mut dev, port, _peer) = accepted(&mem, 0);

        let gate = fill_until_gated(&mut dev, &mem, port);
        assert!(delivered_since_request(&mem).is_empty());
        let mut polls = 0;
        assert!(
            !gate.wait(|| {
                polls += 1;
                polls < 2
            }),
            "the gate opened without credit"
        );

        transmit(
            &mut dev,
            &mem,
            &credit_packet(OP_CREDIT_UPDATE, port, GUEST_BUF_ALLOC, 0),
        );
        assert!(!delivered_since_request(&mem).is_empty());
        assert!(gate.wait(|| false), "taking backlog left the gate closed");
    }

    // The bridge reader passes a predicate that turns false on a host hangup.
    // Checked only after the first timeout, every 8 KiB the reader drains
    // after the hangup would cost a full `GATE_POLL`.
    #[test]
    fn gate_wait_checks_its_predicate_before_sleeping() {
        let gate = HostGate::default();
        gate.close();
        let start = std::time::Instant::now();
        let mut calls = 0;
        assert!(!gate.wait(|| {
            calls += 1;
            false
        }));
        assert_eq!(calls, 1);
        assert!(start.elapsed() < GATE_POLL, "the wait slept first");
    }

    #[test]
    fn ending_a_connection_opens_its_gate() {
        let mem = mem_of(0x10000);
        let (mut dev, port, _peer) = accepted(&mem, 0);
        let gate = fill_until_gated(&mut dev, &mem, port);

        transmit(&mut dev, &mem, &packet(OP_RST, port, &[]));
        assert!(!dev.muxer.connections.contains_key(&port));
        assert!(gate.wait(|| false), "the reader would wait forever");
    }

    // The host closing its end must not drop the bytes the guest has no credit
    // for yet.
    #[test]
    fn host_close_delivers_the_backlog_before_the_shutdown() {
        let mem = mem_of(0x10000);
        let (mut dev, port, peer) = accepted(&mem, 4096);

        assert!(dev.host_data(&mem, port, &[b'q'; 6000]).is_none());
        drop(peer);
        assert!(
            !dev.record_host_eof(&mem, port),
            "a full close read as half"
        );
        assert!(dev.muxer.connections.contains_key(&port));
        assert_eq!(delivered_since_request(&mem), [(OP_RW, 4096)]);

        transmit(
            &mut dev,
            &mem,
            &credit_packet(OP_CREDIT_UPDATE, port, 4096, 4096),
        );
        assert_eq!(
            delivered_since_request(&mem),
            [(OP_RW, 4096), (OP_RW, 6000 - 4096), (OP_SHUTDOWN, 0)]
        );
        assert_eq!(last_delivered(&mem).flags, SHUTDOWN_BOTH);
        assert!(!dev.muxer.connections.contains_key(&port));
    }

    #[test]
    fn credit_survives_counter_wrap_and_refuses_a_bogus_fwd_cnt() {
        let mut dev = VirtioVsock::new();
        let (dev_side, _peer) = UnixStream::pair().unwrap();
        let port = dev.add_connection(dev_side).unwrap();
        let connection = dev.muxer.connections.get_mut(&port).unwrap();
        connection.peer_buf_alloc = 4096;
        connection.tx_cnt = 10;
        // 16 bytes are in flight across the wrap.
        connection.peer_fwd_cnt = u32::MAX - 5;
        assert_eq!(connection.credit(), 4096 - 16);

        // The guest reports one byte more than it was ever sent.
        connection.peer_fwd_cnt = 11;
        assert_eq!(connection.credit(), 0);
    }

    /// Returns a device with one accepted connection whose host socket is full,
    /// with the socket's peer and the number of bytes that filled it.
    ///
    /// No RX queue is programmed, so what the device queues for the guest
    /// stays in `pending`, which starts out empty.
    fn host_socket_full() -> (VirtioVsock, u32, UnixStream, usize) {
        use std::io::Write;
        let mem = mem_of(0x1000);
        let mut dev = VirtioVsock::new();
        let (dev_side, peer) = UnixStream::pair().unwrap();
        let mut filler = dev_side.try_clone().unwrap();
        let port = dev.add_connection(dev_side).unwrap();
        dev.connect(&mem, port);
        transmit(&mut dev, &mem, &packet(OP_RESPONSE, port, &[]));
        dev.muxer.pending.clear();

        // A blocking socket would hang the fill below, and a vCPU in a send.
        // SAFETY: F_GETFL reads the flags of a descriptor `filler` owns.
        let flags = unsafe { libc::fcntl(std::os::fd::AsRawFd::as_raw_fd(&filler), libc::F_GETFL) };
        assert!(
            flags & libc::O_NONBLOCK != 0,
            "add_connection left the host socket blocking"
        );
        let mut filled = 0;
        loop {
            match filler.write(&[0u8; 4096]) {
                Ok(n) => filled += n,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(e) => panic!("filling the host socket: {e}"),
            }
        }
        (dev, port, peer, filled)
    }

    // The vCPU used to write guest bytes to the host with a blocking write
    // under the device lock. A host client that wrote before it read then
    // stopped the vCPU, and with it the guest.
    #[test]
    fn guest_bytes_wait_for_a_full_host_socket_and_hold_back_credit() {
        let mem = mem_of(0x1000);
        let (mut dev, port, mut peer, filled) = host_socket_full();
        let gate = dev.writer_gate(port).unwrap();
        assert!(!gate.wait(|| false), "the writer gate starts closed");

        transmit(&mut dev, &mem, &packet(OP_RW, port, b"held"));
        assert_eq!(
            dev.muxer.connections[&port].fwd_cnt, 0,
            "credit for bytes not sent"
        );
        assert!(dev.muxer.pending.is_empty(), "a credit update went out");
        assert!(gate.wait(|| false), "the writer was not woken");

        // The host reads what filled its socket, and the writer flushes.
        assert!(recv(&mut peer, filled).is_some());
        assert!(dev.flush_to_host(&mem, port));
        assert_eq!(recv(&mut peer, 4).as_deref(), Some(&b"held"[..]));
        let update = Hdr::parse(&dev.muxer.pending.pop_front().unwrap()).unwrap();
        assert_eq!((update.op, update.fwd_cnt), (OP_CREDIT_UPDATE, 4));
        assert!(!gate.wait(|| false), "the writer gate stayed open");
    }

    #[test]
    fn guest_overrunning_our_credit_is_reset() {
        let mem = mem_of(0x1000);
        let (mut dev, port, _peer, _) = host_socket_full();
        let full = vec![0u8; HOST_BUF_ALLOC as usize];
        transmit(&mut dev, &mem, &packet(OP_RW, port, &full));
        assert!(
            dev.muxer.connections.contains_key(&port),
            "the credit itself was refused"
        );
        assert!(dev.muxer.pending.is_empty());

        transmit(&mut dev, &mem, &packet(OP_RW, port, b"x"));
        assert!(!dev.muxer.connections.contains_key(&port));
        let rst = Hdr::parse(&dev.muxer.pending.pop_front().unwrap()).unwrap();
        assert_eq!((rst.op, rst.src_port), (OP_RST, port));
    }

    #[test]
    fn overrun_reset_carries_the_bytes_the_host_took() {
        let mem = mem_of(0x10000);
        let (mut dev, port, mut peer) = accepted(&mem, GUEST_BUF_ALLOC);
        transmit(&mut dev, &mem, &packet(OP_RW, port, b"abc"));
        assert_eq!(recv(&mut peer, 3).as_deref(), Some(&b"abc"[..]));

        let over = vec![0u8; HOST_BUF_ALLOC as usize + 1];
        transmit(&mut dev, &mem, &packet(OP_RW, port, &over));
        let rst = last_delivered(&mem);
        assert_eq!((rst.op, rst.fwd_cnt), (OP_RST, 3));
    }

    // Guest writes after the host client had gone used to be credited and
    // dropped, so the guest went on writing into nothing. A shutdown of the
    // guest's sends stops that at once. The reset waits for the reader's EOF,
    // since the socket may still hold host bytes.
    #[test]
    fn guest_write_to_a_closed_host_shuts_down_the_guests_sends() {
        let mem = mem_of(0x10000);
        let (mut dev, port, peer) = accepted(&mem, GUEST_BUF_ALLOC);
        drop(peer);

        transmit(&mut dev, &mem, &packet(OP_RW, port, b"late"));
        let hdrs = delivered_hdrs(&mem);
        assert_eq!(
            hdrs.iter()
                .map(|h| (h.op, h.flags, h.fwd_cnt))
                .collect::<Vec<_>>(),
            [(OP_SHUTDOWN, SHUTDOWN_RCV, 4)],
            "the shutdown carries no credit for the dropped bytes"
        );

        // A second failed send changes nothing.
        transmit(&mut dev, &mem, &packet(OP_RW, port, b"more"));
        dev.record_host_eof(&mem, port);
        assert!(!dev.muxer.connections.contains_key(&port));
        assert_eq!(
            delivered_since_request(&mem),
            [(OP_SHUTDOWN, 0), (OP_CREDIT_UPDATE, 0), (OP_RST, 0)]
        );
    }

    // A guest write after a full host close used to reset the connection
    // while host bytes still waited for the guest, which then read a short
    // input and a plain EOF.
    #[test]
    fn guest_write_after_the_host_has_gone_keeps_the_backlog() {
        let mem = mem_of(0x10000);
        let (mut dev, port, peer) = accepted(&mem, 4096);
        assert!(dev.host_data(&mem, port, &[b'q'; 6000]).is_none());
        drop(peer);

        // The guest still advertises its 4 KiB, so the write grants nothing.
        transmit(
            &mut dev,
            &mem,
            &guest_packet(OP_RW, port, (4096, 0), b"echo"),
        );
        dev.record_host_eof(&mem, port);
        assert!(
            dev.muxer.connections.contains_key(&port),
            "the backlog was dropped"
        );

        // The guest consumed the first 4 KiB.
        transmit(
            &mut dev,
            &mem,
            &credit_packet(OP_CREDIT_UPDATE, port, 4096, 4096),
        );
        let got = delivered_since_request(&mem);
        let host_bytes: usize = got
            .iter()
            .filter(|&&(op, _)| op == OP_RW)
            .map(|&(_, n)| n)
            .sum();
        assert_eq!(host_bytes, 6000);
        assert_eq!(got.last(), Some(&(OP_RST, 0)));
        assert!(!dev.muxer.connections.contains_key(&port));
    }

    // A guest that wrote and closed used to lose what the host socket had not
    // taken yet, and the host read a clean EOF.
    #[test]
    fn guest_close_waits_for_the_host_to_take_its_bytes() {
        let mem = mem_of(0x1000);
        let (mut dev, port, mut peer, filled) = host_socket_full();
        transmit(&mut dev, &mem, &packet(OP_RW, port, b"tail"));
        transmit(&mut dev, &mem, &shutdown_from_guest(port, SHUTDOWN_BOTH));
        assert!(
            dev.muxer.connections.contains_key(&port),
            "the guest's tail was dropped"
        );

        assert!(recv(&mut peer, filled).is_some());
        assert!(!dev.flush_to_host(&mem, port), "the writer is still needed");
        assert!(!dev.muxer.connections.contains_key(&port));
        assert_eq!(recv(&mut peer, 4).as_deref(), Some(&b"tail"[..]));
        assert_eq!(peer.read(&mut [0u8; 1]).unwrap(), 0, "the host saw EOF");
    }

    // A host that closed both halves with guest bytes still waiting for it ends
    // both directions. The bytes stay with the bridge writer, whose failed send
    // drops them and the connection.
    #[test]
    fn host_close_leaves_guest_bytes_to_the_writer() {
        let mem = mem_of(0x1000);
        let (mut dev, port, peer, _) = host_socket_full();
        transmit(&mut dev, &mem, &packet(OP_RW, port, b"reply"));
        drop(peer);
        assert!(
            !dev.record_host_eof(&mem, port),
            "a full close read as half"
        );
        let shutdown = Hdr::parse(&dev.muxer.pending.pop_front().unwrap()).unwrap();
        assert_eq!((shutdown.op, shutdown.flags), (OP_SHUTDOWN, SHUTDOWN_BOTH));
        // A Linux guest with nothing left to read answers a full shutdown
        // with OP_RST at once.
        transmit(&mut dev, &mem, &packet(OP_RST, port, &[]));
        assert!(
            dev.muxer.connections.contains_key(&port),
            "the connection went before the writer"
        );

        assert!(!dev.flush_to_host(&mem, port));
        assert!(!dev.muxer.connections.contains_key(&port));
        assert!(
            dev.muxer.pending.is_empty(),
            "a packet went to a guest that reset"
        );
    }

    // A guest that resets after its 8 s close timeout used to take what the
    // host socket had not taken yet with it.
    #[test]
    fn guest_reset_keeps_bytes_the_host_has_not_taken() {
        let mem = mem_of(0x1000);
        let (mut dev, port, mut peer, filled) = host_socket_full();
        transmit(&mut dev, &mem, &packet(OP_RW, port, b"tail"));
        transmit(&mut dev, &mem, &packet(OP_RST, port, &[]));
        assert!(
            dev.muxer.connections.contains_key(&port),
            "the guest's tail was dropped"
        );

        assert!(recv(&mut peer, filled).is_some());
        assert!(!dev.flush_to_host(&mem, port));
        assert_eq!(recv(&mut peer, 4).as_deref(), Some(&b"tail"[..]));
        assert!(
            dev.muxer.pending.is_empty(),
            "a credit update or a reset went back to a guest that reset"
        );
    }

    // Without our reset a Linux guest holds its closed socket for 8 s, then
    // resets it on its own.
    #[test]
    fn guest_close_gets_a_reset_once_its_bytes_are_out() {
        let mem = mem_of(0x10000);
        let (mut dev, port, mut peer) = accepted(&mem, GUEST_BUF_ALLOC);
        transmit(&mut dev, &mem, &packet(OP_RW, port, b"bye"));
        transmit(
            &mut dev,
            &mem,
            &shutdown_from_guest(port, SHUTDOWN_RCV | SHUTDOWN_SEND),
        );
        assert!(!dev.muxer.connections.contains_key(&port));
        assert_eq!(recv(&mut peer, 3).as_deref(), Some(&b"bye"[..]));
        assert_eq!(delivered_since_request(&mem).last(), Some(&(OP_RST, 0)));
    }

    // A guest that shut down only its sends still waits for the reply, and a
    // reset would end it.
    #[test]
    fn guest_half_close_gets_no_reset() {
        let mem = mem_of(0x10000);
        let (mut dev, port, mut peer) = accepted(&mem, GUEST_BUF_ALLOC);
        transmit(&mut dev, &mem, &packet(OP_RW, port, b"req"));
        transmit(&mut dev, &mem, &shutdown_from_guest(port, SHUTDOWN_SEND));
        assert_eq!(recv(&mut peer, 3).as_deref(), Some(&b"req"[..]));
        assert!(
            delivered_since_request(&mem)
                .iter()
                .all(|&(op, _)| op != OP_RST),
            "a half-closed guest was reset"
        );
    }

    #[test]
    fn host_half_close_keeps_guest_bytes_the_host_has_not_taken() {
        let mem = mem_of(0x1000);
        let (mut dev, port, mut peer, filled) = host_socket_full();
        transmit(&mut dev, &mem, &packet(OP_RW, port, b"reply"));
        peer.shutdown(Shutdown::Write).unwrap();
        dev.record_host_eof(&mem, port);
        let shutdown = Hdr::parse(&dev.muxer.pending.pop_front().unwrap()).unwrap();
        assert_eq!((shutdown.op, shutdown.flags), (OP_SHUTDOWN, SHUTDOWN_SEND));
        assert!(
            dev.muxer.connections.contains_key(&port),
            "the guest's reply was dropped"
        );

        assert!(recv(&mut peer, filled).is_some());
        assert!(dev.flush_to_host(&mem, port), "the host still reads");
        assert_eq!(recv(&mut peer, 5).as_deref(), Some(&b"reply"[..]));
        transmit(&mut dev, &mem, &shutdown_from_guest(port, SHUTDOWN_BOTH));
        assert!(!dev.muxer.connections.contains_key(&port));
        assert_eq!(peer.read(&mut [0u8; 1]).unwrap(), 0, "the host saw EOF");
    }

    /// Returns the header of the last packet the device delivered.
    fn last_delivered(mem: &GuestRam) -> Hdr {
        *delivered_hdrs(mem).last().unwrap()
    }

    /// Returns how many `OP_RST` the device delivered after the REQUEST.
    fn resets_delivered(mem: &GuestRam) -> usize {
        delivered_since_request(mem)
            .iter()
            .filter(|&&(op, _)| op == OP_RST)
            .count()
    }

    // A guest `shutdown(SHUT_WR)` used to end both directions. The host could
    // no longer write, and the guest was never told.
    #[test]
    fn guest_shut_wr_keeps_host_bytes_flowing_to_the_guest() {
        let mem = mem_of(0x10000);
        let (mut dev, port, mut peer) = accepted(&mem, GUEST_BUF_ALLOC);
        transmit(&mut dev, &mem, &packet(OP_RW, port, b"req"));
        transmit(&mut dev, &mem, &shutdown_from_guest(port, SHUTDOWN_SEND));
        assert!(
            dev.muxer.connections.contains_key(&port),
            "both directions ended"
        );
        assert_eq!(recv(&mut peer, 3).as_deref(), Some(&b"req"[..]));
        assert_eq!(
            peer.read(&mut [0u8; 1]).unwrap(),
            0,
            "the host did not see EOF"
        );

        // The host writes after the guest's half-close, and the guest gets it.
        peer.write_all(b"answer").unwrap();
        assert!(dev.host_data(&mem, port, b"answer").is_none());
        assert_eq!(
            delivered_since_request(&mem).last(),
            Some(&(OP_RW, 6)),
            "the host bytes did not reach the guest"
        );

        // The host closes too, so the connection ends without a reset.
        drop(peer);
        dev.record_host_eof(&mem, port);
        assert_eq!(last_delivered(&mem).op, OP_SHUTDOWN);
        assert_eq!(last_delivered(&mem).flags, SHUTDOWN_BOTH);
        assert!(!dev.muxer.connections.contains_key(&port));
        assert_eq!(resets_delivered(&mem), 0);
    }

    // A guest that half-closed first still gets every host byte. The write half
    // shuts down only once the host socket has taken the guest's tail.
    #[test]
    fn guest_shut_wr_waits_for_the_host_to_take_the_tail() {
        let mem = mem_of(0x1000);
        let (mut dev, port, mut peer, filled) = host_socket_full();
        transmit(&mut dev, &mem, &packet(OP_RW, port, b"tail"));
        transmit(&mut dev, &mem, &shutdown_from_guest(port, SHUTDOWN_SEND));
        assert!(recv(&mut peer, filled).is_some());
        assert!(dev.flush_to_host(&mem, port));
        assert_eq!(recv(&mut peer, 4).as_deref(), Some(&b"tail"[..]));
        assert_eq!(
            peer.read(&mut [0u8; 1]).unwrap(),
            0,
            "the host did not see EOF"
        );
        assert!(dev.muxer.connections.contains_key(&port));
    }

    // A host `shutdown(SHUT_WR)` used to reach the guest as a shutdown of both
    // directions, so the guest's reply failed with EPIPE.
    #[test]
    fn host_shut_wr_lets_the_guest_reply() {
        let mem = mem_of(0x10000);
        let (mut dev, port, mut peer) = accepted(&mem, GUEST_BUF_ALLOC);
        transmit(&mut dev, &mem, &packet(OP_RW, port, b"hi"));
        assert_eq!(recv(&mut peer, 2).as_deref(), Some(&b"hi"[..]));
        assert!(dev.host_data(&mem, port, b"REQ\n").is_none());
        peer.shutdown(Shutdown::Write).unwrap();
        dev.record_host_eof(&mem, port);
        assert_eq!(
            delivered_since_request(&mem),
            [(OP_CREDIT_UPDATE, 0), (OP_RW, 4), (OP_SHUTDOWN, 0)]
        );
        // The guest takes this header's credit, and a zero would stop the reply
        // below in a real guest.
        let shutdown = last_delivered(&mem);
        assert_eq!((shutdown.flags, shutdown.fwd_cnt), (SHUTDOWN_SEND, 2));
        assert!(
            dev.muxer.connections.contains_key(&port),
            "the host end was dropped"
        );

        transmit(&mut dev, &mem, &packet(OP_RW, port, b"REPLY 4\n"));
        assert_eq!(recv(&mut peer, 8).as_deref(), Some(&b"REPLY 4\n"[..]));

        transmit(&mut dev, &mem, &shutdown_from_guest(port, SHUTDOWN_BOTH));
        assert!(!dev.muxer.connections.contains_key(&port));
        assert_eq!(peer.read(&mut [0u8; 1]).unwrap(), 0, "the host saw EOF");
        assert_eq!(last_delivered(&mem).op, OP_RST, "the guest close waits 8 s");
        assert_eq!(resets_delivered(&mem), 1);
    }

    // Both sides shut down their sends, so neither direction carries more. The
    // guest's socket is still half-open, and only a shutdown of both directions
    // lets Linux release it without a reset.
    #[test]
    fn both_half_closes_end_the_connection_without_a_reset() {
        let mem = mem_of(0x10000);
        let (mut dev, port, mut peer) = accepted(&mem, GUEST_BUF_ALLOC);
        peer.shutdown(Shutdown::Write).unwrap();
        dev.record_host_eof(&mem, port);
        assert_eq!(last_delivered(&mem).flags, SHUTDOWN_SEND);

        transmit(&mut dev, &mem, &packet(OP_RW, port, b"last"));
        transmit(&mut dev, &mem, &shutdown_from_guest(port, SHUTDOWN_SEND));
        assert!(!dev.muxer.connections.contains_key(&port));
        assert_eq!(recv(&mut peer, 4).as_deref(), Some(&b"last"[..]));
        assert_eq!(peer.read(&mut [0u8; 1]).unwrap(), 0, "the host saw EOF");
        let last = last_delivered(&mem);
        assert_eq!((last.op, last.flags), (OP_SHUTDOWN, SHUTDOWN_BOTH));
        assert_eq!(resets_delivered(&mem), 0);
    }

    // A host that half-closed and then went away is found out by the guest's
    // next write. The guest was told only that the host sends nothing more, so
    // it gets the reset then.
    #[test]
    fn host_gone_after_a_half_close_resets_the_guest() {
        let mem = mem_of(0x10000);
        let (mut dev, port, peer) = accepted(&mem, GUEST_BUF_ALLOC);
        peer.shutdown(Shutdown::Write).unwrap();
        dev.record_host_eof(&mem, port);
        assert_eq!(last_delivered(&mem).flags, SHUTDOWN_SEND);

        drop(peer);
        transmit(&mut dev, &mem, &packet(OP_RW, port, b"late"));
        assert_eq!(last_delivered(&mem).op, OP_RST);
        assert!(!dev.muxer.connections.contains_key(&port));
        assert_eq!(resets_delivered(&mem), 1);
    }

    // The bridge gives up a connection when the host will not start its relay
    // threads, which can happen before the guest has answered. The device must
    // drop the connection, or it keeps its descriptor and its place in the
    // bridge's bound. The guest must get a reset for the REQUEST it was sent,
    // whether or not the client is still connected.
    #[test]
    fn connection_given_up_before_the_guest_answers_is_dropped_and_reset() {
        for client_gone in [false, true] {
            let mem = mem_of(0x10000);
            let mut dev = VirtioVsock::new();
            program_rx_buffers(&mut dev, &mem, RINGS, 8, RXBUF);
            let (dev_side, peer) = UnixStream::pair().unwrap();
            let _peer = if client_gone {
                drop(peer);
                None
            } else {
                Some(peer)
            };
            let port = dev.add_connection(dev_side).unwrap();
            dev.connect(&mem, port);

            dev.give_up(&mem, port);
            assert!(
                !dev.has_connection(port),
                "the device kept the connection (client gone: {client_gone})"
            );
            assert_eq!(
                last_delivered(&mem).op,
                OP_RST,
                "client gone: {client_gone}"
            );
            assert_eq!(resets_delivered(&mem), 1, "client gone: {client_gone}");
        }
    }

    // A guest that reads nothing more drops the host's bytes, and its own still
    // reach the host. The bridge reader used to take every host byte and drop
    // it, so the host wrote into nothing at full speed.
    #[test]
    fn guest_shut_rd_drops_host_bytes_and_keeps_writing() {
        let mem = mem_of(0x10000);
        let (mut dev, port, mut peer) = accepted(&mem, 0);
        assert!(dev.host_data(&mem, port, b"unread").is_none());
        transmit(&mut dev, &mem, &shutdown_from_guest(port, SHUTDOWN_RCV));
        assert!(dev.muxer.connections[&port].backlog.is_empty());
        let gate = dev.host_data(&mem, port, b"more");
        assert!(
            gate.is_some_and(|gate| !gate.wait(|| false)),
            "the reader goes on reading host bytes nobody takes"
        );
        assert!(dev.muxer.connections[&port].backlog.is_empty());

        transmit(&mut dev, &mem, &packet(OP_RW, port, b"still"));
        assert_eq!(recv(&mut peer, 5).as_deref(), Some(&b"still"[..]));
    }

    #[test]
    fn guest_rst_after_a_half_close_ends_the_connection() {
        let mem = mem_of(0x10000);
        let (mut dev, port, mut peer) = accepted(&mem, GUEST_BUF_ALLOC);
        transmit(&mut dev, &mem, &shutdown_from_guest(port, SHUTDOWN_SEND));
        assert!(dev.muxer.connections.contains_key(&port));
        transmit(&mut dev, &mem, &packet(OP_RST, port, &[]));
        assert!(!dev.muxer.connections.contains_key(&port));
        assert_eq!(peer.read(&mut [0u8; 1]).unwrap(), 0, "the host saw EOF");
        assert_eq!(resets_delivered(&mem), 0);
    }

    // A gate the reader already waits on, with the backlog full, stays closed
    // too.
    #[test]
    fn guest_shut_rd_keeps_a_waiting_reader_waiting() {
        let mem = mem_of(0x10000);
        let (mut dev, port, _peer) = accepted(&mem, 0);
        let gate = fill_until_gated(&mut dev, &mem, port);
        transmit(&mut dev, &mem, &shutdown_from_guest(port, SHUTDOWN_RCV));
        assert!(dev.muxer.connections[&port].backlog.is_empty());
        assert!(!gate.wait(|| false), "the reader goes on reading");

        // Dropping the connection still lets the reader go.
        transmit(&mut dev, &mem, &shutdown_from_guest(port, SHUTDOWN_SEND));
        assert!(!dev.muxer.connections.contains_key(&port));
        assert!(gate.wait(|| false), "the reader waits forever");
    }

    // A guest that closed while its last bytes still waited for the host kept
    // the reader gate closed. A host that writes before it reads then blocked
    // in its write and never got to those bytes.
    #[test]
    fn guest_close_with_a_tail_keeps_reading_host_bytes() {
        let mem = mem_of(0x1000);
        let (mut dev, port, mut peer, filled) = host_socket_full();
        transmit(&mut dev, &mem, &packet(OP_RW, port, b"tail"));
        transmit(&mut dev, &mem, &shutdown_from_guest(port, SHUTDOWN_BOTH));
        assert!(
            dev.muxer.connections.contains_key(&port),
            "the tail was dropped"
        );
        assert!(
            dev.host_data(&mem, port, b"more").is_none(),
            "the reader stops reading host bytes"
        );
        assert!(dev.muxer.connections[&port].backlog.is_empty());

        assert!(recv(&mut peer, filled).is_some());
        assert!(!dev.flush_to_host(&mem, port), "the connection did not end");
        assert_eq!(recv(&mut peer, 4).as_deref(), Some(&b"tail"[..]));
        assert!(!dev.muxer.connections.contains_key(&port));
    }

    // A reader that waits after a guest `SHUT_RD` goes back to reading once the
    // guest sends nothing more either.
    #[test]
    fn guest_close_after_shut_rd_opens_the_reader_gate() {
        let mem = mem_of(0x1000);
        let (mut dev, port, _peer, _filled) = host_socket_full();
        transmit(&mut dev, &mem, &packet(OP_RW, port, b"tail"));
        transmit(&mut dev, &mem, &shutdown_from_guest(port, SHUTDOWN_RCV));
        let gate = dev.host_data(&mem, port, b"more").unwrap();
        assert!(!gate.wait(|| false), "the reader goes on reading");

        transmit(&mut dev, &mem, &shutdown_from_guest(port, SHUTDOWN_SEND));
        assert!(
            dev.muxer.connections.contains_key(&port),
            "the tail was dropped"
        );
        assert!(gate.wait(|| false), "the reader still waits");
    }

    // macOS refuses a full shutdown once the peer has shut down its write half.
    // A connection dropped then, as on a device reset, left the host with no
    // EOF and the bridge reader in `wait_host_close`.
    #[test]
    fn dropping_a_half_closed_connection_ends_the_host_side() {
        let mem = mem_of(0x10000);
        let (mut dev, port, mut peer) = accepted(&mem, GUEST_BUF_ALLOC);
        let mut reader = dev.muxer.connections[&port].stream.try_clone().unwrap();
        // macOS refuses the timeout on a stream that has been shut down.
        peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        peer.shutdown(Shutdown::Write).unwrap();
        assert_eq!(reader.read(&mut [0u8; 1]).unwrap(), 0);
        assert!(dev.record_host_eof(&mem, port), "the host is half open");

        dev.drop_connections();
        assert!(
            matches!(peer.read(&mut [0u8; 1]), Ok(0)),
            "the host saw no EOF"
        );
        assert!(peer_hung_up(&reader), "the reader would keep waiting");
    }

    // A guest that reads nothing more needs no word of a host half-close. A
    // later full close tells it that the host receives nothing more, so its
    // sends fail.
    #[test]
    fn guest_shut_rd_hears_only_of_a_full_host_close() {
        let mem = mem_of(0x10000);
        let (mut dev, port, peer) = accepted(&mem, GUEST_BUF_ALLOC);
        transmit(&mut dev, &mem, &shutdown_from_guest(port, SHUTDOWN_RCV));
        peer.shutdown(Shutdown::Write).unwrap();
        assert!(dev.record_host_eof(&mem, port), "the host is half open");
        assert!(
            delivered_hdrs(&mem).is_empty(),
            "a needless shutdown went out"
        );

        drop(peer);
        dev.record_host_hung_up(&mem, port);
        let last = last_delivered(&mem);
        assert_eq!((last.op, last.flags), (OP_SHUTDOWN, SHUTDOWN_BOTH));
        assert!(!dev.muxer.connections.contains_key(&port));
        assert_eq!(delivered_hdrs(&mem).len(), 1);
    }

    // A host that half-closed and then closed was not seen while the guest
    // stayed idle. The guest kept the connection, and a later write of its own
    // succeeded into nothing.
    #[test]
    fn host_close_after_a_half_close_reaches_an_idle_guest() {
        let mem = mem_of(0x10000);
        let (mut dev, port, mut peer) = accepted(&mem, GUEST_BUF_ALLOC);
        transmit(&mut dev, &mem, &packet(OP_RW, port, b"hi"));
        assert_eq!(recv(&mut peer, 2).as_deref(), Some(&b"hi"[..]));
        peer.shutdown(Shutdown::Write).unwrap();
        assert!(dev.record_host_eof(&mem, port), "the host is half open");
        assert_eq!(last_delivered(&mem).flags, SHUTDOWN_SEND);

        let source = crate::teardown::StopSource::new().unwrap();
        let stream = dev.muxer.connections[&port].stream.try_clone().unwrap();
        let token = source.token();
        let watcher = std::thread::spawn(move || wait_host_close(&stream, &token));
        std::thread::sleep(HALF_CLOSE_POLL * 2);
        assert!(!watcher.is_finished(), "a half-close read as a close");

        drop(peer);
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while !watcher.is_finished() && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        source.request_stop();
        assert!(watcher.join().unwrap(), "the close was not seen");
        dev.record_host_hung_up(&mem, port);
        let last = last_delivered(&mem);
        assert_eq!(
            (last.op, last.flags, last.fwd_cnt),
            (OP_SHUTDOWN, SHUTDOWN_BOTH, 2)
        );
        assert!(!dev.muxer.connections.contains_key(&port));
        assert_eq!(resets_delivered(&mem), 0);
    }

    #[test]
    fn wait_host_close_ends_on_a_stop() {
        let (ours, _theirs) = UnixStream::pair().unwrap();
        let source = crate::teardown::StopSource::new().unwrap();
        let token = source.token();
        let watcher = std::thread::spawn(move || wait_host_close(&ours, &token));
        source.request_stop();
        assert!(!watcher.join().unwrap());
    }

    // The host closes while the guest still reads its backlog. The shutdown
    // after the last byte says so, rather than leaving it to the watch.
    #[test]
    fn host_close_while_the_backlog_drains_goes_out_with_the_shutdown() {
        let mem = mem_of(0x10000);
        let (mut dev, port, peer) = accepted(&mem, 4096);
        assert!(dev.host_data(&mem, port, &[b'q'; 6000]).is_none());
        peer.shutdown(Shutdown::Write).unwrap();
        assert!(dev.record_host_eof(&mem, port), "the host is half open");
        drop(peer);

        transmit(
            &mut dev,
            &mem,
            &credit_packet(OP_CREDIT_UPDATE, port, 4096, 4096),
        );
        let last = last_delivered(&mem);
        assert_eq!((last.op, last.flags), (OP_SHUTDOWN, SHUTDOWN_BOTH));
        assert!(!dev.muxer.connections.contains_key(&port));
    }

    #[test]
    fn peer_hung_up_tells_a_half_close_from_a_full_close() {
        let (ours, theirs) = UnixStream::pair().unwrap();
        theirs.shutdown(Shutdown::Write).unwrap();
        assert!(!peer_hung_up(&ours), "a half-close read as a full close");
        drop(theirs);
        assert!(peer_hung_up(&ours), "a full close read as a half-close");

        // Once our own write half is shut down, a half-close ends both.
        let (ours, theirs) = UnixStream::pair().unwrap();
        ours.shutdown(Shutdown::Write).unwrap();
        theirs.shutdown(Shutdown::Write).unwrap();
        assert!(peer_hung_up(&ours));

        let (ours, _theirs) = UnixStream::pair().unwrap();
        assert!(!peer_hung_up(&ours), "an open stream read as closed");
    }

    /// Returns an `OP_SHUTDOWN` from the guest agent carrying `flags`.
    fn shutdown_from_guest(port: u32, flags: u32) -> Vec<u8> {
        let mut h = Hdr::parse(&packet(OP_SHUTDOWN, port, &[])).unwrap();
        h.flags = flags;
        h.to_bytes().to_vec()
    }

    #[test]
    fn writer_gate_wait_open_returns_once_opened() {
        let gate = Arc::new(HostGate::new_closed());
        let opener = Arc::clone(&gate);
        let waiter = std::thread::spawn(move || gate.wait_open());
        std::thread::sleep(Duration::from_millis(50));
        assert!(
            !waiter.is_finished(),
            "a closed gate let the writer through"
        );
        opener.open();
        waiter.join().unwrap();
    }

    #[test]
    fn writer_gates_open_as_they_drop() {
        let gate = Arc::new(HostGate::new_closed());
        let gates = WriterGates(vec![Arc::clone(&gate)]);
        let waiter = std::thread::spawn(move || gate.wait_open());
        std::thread::sleep(Duration::from_millis(50));
        assert!(
            !waiter.is_finished(),
            "a closed gate let the writer through"
        );
        drop(gates);
        let deadline = Instant::now() + Duration::from_secs(5);
        while !waiter.is_finished() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(1));
        }
        assert!(waiter.is_finished(), "a dropped list left its gate closed");
        waiter.join().unwrap();
    }

    /// Returns the `(id, len)` of used slot `u`.
    fn used_entry(mem: &GuestRam, used: u64, u: u64) -> (u32, u32) {
        let entry = used + 4 + u * 8;
        (
            mem.read_u32(entry).unwrap(),
            mem.read_u32(entry + 4).unwrap(),
        )
    }

    /// Returns a device with three RX buffers and a connected connection on the
    /// returned port.
    ///
    /// The connection's `OP_REQUEST` takes buffer 0.
    fn connected_with_three_buffers(mem: &GuestRam) -> (VirtioVsock, u32, UnixStream) {
        let mut dev = VirtioVsock::new();
        program_rx_buffers(&mut dev, mem, RINGS, 3, RXBUF);
        let (dev_side, peer) = UnixStream::pair().unwrap();
        let port = dev.add_connection(dev_side).unwrap();
        dev.connect(mem, port);
        dev.muxer.handle_packet(&packet(OP_RESPONSE, port, &[]));
        (dev, port, peer)
    }

    #[test]
    fn rx_buffer_outside_guest_ram_is_returned_and_the_packet_kept() {
        let (desc, _, used, data) = RINGS;
        let mem = mem_of(0x8_0000);
        let (mut dev, port, _peer) = connected_with_three_buffers(&mem);
        // Buffer 1 now points past the end of guest RAM.
        mem.write_u64(desc + 16, BASE + 0x10_0000).unwrap();

        dev.host_data(&mem, port, b"intact");
        assert_eq!(mem.read_u16(used + 2).unwrap(), 3);
        assert_eq!(used_entry(&mem, used, 1), (1, 0), "returned empty");
        let (hdr, body) = delivered(&mem, used, 2, data, RXBUF);
        assert_eq!((hdr.op, hdr.len), (OP_RW, 6));
        assert_eq!(body, b"intact");
        assert!(dev.muxer.pending.is_empty());
    }

    #[test]
    fn packet_waits_while_every_rx_buffer_is_outside_guest_ram() {
        let (desc, avail, used, data) = RINGS;
        let mem = mem_of(0x8_0000);
        let (mut dev, port, _peer) = connected_with_three_buffers(&mem);
        mem.write_u64(desc + 16, BASE + 0x10_0000).unwrap();
        mem.write_u64(desc + 32, BASE + 0x20_0000).unwrap();

        dev.host_data(&mem, port, b"intact");
        assert_eq!(mem.read_u16(used + 2).unwrap(), 3);
        assert_eq!(used_entry(&mem, used, 1), (1, 0));
        assert_eq!(used_entry(&mem, used, 2), (2, 0));
        assert_eq!(dev.muxer.pending.len(), 1, "the packet is still queued");

        // The guest reposts buffer 1 inside guest RAM.
        post_rx_buffer(&mem, desc, avail, 1, data + 0x4000);
        dev.notify(&mem, RX_QUEUE);
        assert_eq!(mem.read_u16(used + 2).unwrap(), 4);
        let (id, len) = used_entry(&mem, used, 3);
        assert_eq!((id, len as usize), (1, HDR_LEN + 6));
        let mut buf = vec![0u8; HDR_LEN + 6];
        mem.read(data + 0x4000, &mut buf).unwrap();
        assert_eq!(Hdr::parse(&buf).unwrap().op, OP_RW);
        assert_eq!(&buf[HDR_LEN..], b"intact");
        assert!(dev.muxer.pending.is_empty());
    }

    // A packet longer than the bad buffer is not cut to its size: the buffer
    // is rejected before anything is popped, so the packet reaches the next
    // good buffer whole.
    #[test]
    fn long_packet_reaches_the_next_buffer_whole() {
        const SMALL: u32 = HDR_LEN as u32 + 16;
        let (desc, _, used, data) = RINGS;
        let mem = mem_of(0x8_0000);
        let mut dev = VirtioVsock::new();
        program_rx_buffers(&mut dev, &mem, RINGS, 3, SMALL);
        let (dev_side, _peer) = UnixStream::pair().unwrap();
        let port = dev.add_connection(dev_side).unwrap();
        dev.connect(&mem, port);
        dev.muxer.handle_packet(&packet(OP_RESPONSE, port, &[]));
        // Buffer 1 has room for 16 bytes but lies outside guest RAM, and
        // buffer 2 holds a whole packet.
        mem.write_u64(desc + 16, BASE + 0x10_0000).unwrap();
        mem.write_u64(desc + 32, data + 0x4000).unwrap();
        mem.write_u32(desc + 40, RXBUF).unwrap();

        let sent: Vec<u8> = (0..40u8).collect();
        dev.host_data(&mem, port, &sent);
        assert_eq!(mem.read_u16(used + 2).unwrap(), 3);
        assert_eq!(used_entry(&mem, used, 1), (1, 0));
        assert_eq!(used_entry(&mem, used, 2), (2, (HDR_LEN + 40) as u32));
        let mut buf = vec![0u8; HDR_LEN + 40];
        mem.read(data + 0x4000, &mut buf).unwrap();
        let hdr = Hdr::parse(&buf).unwrap();
        assert_eq!((hdr.op, hdr.len), (OP_RW, 40), "whole, not head and tail");
        assert_eq!(&buf[HDR_LEN..], &sent[..]);
        assert!(dev.muxer.pending.is_empty());
    }

    // A header-only buffer outside guest RAM goes back empty like any other
    // buffer that cannot be written, and the packets behind it flow. It used
    // to stall the queue through the header-only guard, with nothing logged.
    #[test]
    fn header_only_rx_buffer_outside_guest_ram_goes_back_empty() {
        let (desc, _, used, _) = RINGS;
        let mem = mem_of(0x8_0000);
        let mut dev = VirtioVsock::new();
        program_rx_buffers(&mut dev, &mem, RINGS, 6, RXBUF);
        let (dev_side, _peer) = UnixStream::pair().unwrap();
        let port = dev.add_connection(dev_side).unwrap();
        dev.connect(&mem, port);
        dev.muxer.handle_packet(&packet(OP_RESPONSE, port, &[]));
        // Buffer 4 is the fifth in line: 44 bytes, outside guest RAM.
        mem.write_u64(desc + 4 * 16, BASE + 0x10_0000).unwrap();
        mem.write_u32(desc + 4 * 16 + 8, HDR_LEN as u32).unwrap();

        for _ in 0..4 {
            dev.host_data(&mem, port, b"x");
        }
        assert_eq!(
            mem.read_u16(used + 2).unwrap(),
            6,
            "the queue did not stall"
        );
        assert_eq!(used_entry(&mem, used, 4), (4, 0), "returned empty");
        assert_eq!(used_entry(&mem, used, 5), (5, (HDR_LEN + 1) as u32));
        assert!(dev.muxer.pending.is_empty());
    }

    // The check covers the whole buffer, not just the part a packet reaches.
    // A 2-byte packet fits the 64 bytes in RAM, and the buffer still goes back
    // empty because the segment behind them lies outside guest RAM.
    #[test]
    fn rx_buffer_with_a_bad_segment_the_packet_does_not_reach_goes_back_empty() {
        let (desc, _, used, data) = RINGS;
        let mem = mem_of(0x8_0000);
        let (mut dev, port, _peer) = connected_with_three_buffers(&mem);
        // Buffer 1 chains 64 bytes in RAM to 4 KiB outside it.
        mem.write_u64(desc + 16, data + 0x4000).unwrap();
        mem.write_u32(desc + 24, 64).unwrap();
        mem.write_u16(desc + 28, VIRTQ_DESC_F_WRITE | VIRTQ_DESC_F_NEXT)
            .unwrap();
        mem.write_u16(desc + 30, 3).unwrap();
        mem.write_u64(desc + 48, BASE + 0x10_0000).unwrap();
        mem.write_u32(desc + 56, 4096).unwrap();
        mem.write_u16(desc + 60, VIRTQ_DESC_F_WRITE).unwrap();
        mem.write_u16(desc + 62, 0).unwrap();

        dev.host_data(&mem, port, b"ab");
        assert_eq!(mem.read_u16(used + 2).unwrap(), 3);
        assert_eq!(used_entry(&mem, used, 1), (1, 0), "returned empty");
        let (hdr, body) = delivered(&mem, used, 2, data, RXBUF);
        assert_eq!((hdr.op, hdr.len), (OP_RW, 2));
        assert_eq!(body, b"ab");
        assert!(dev.muxer.pending.is_empty());
    }
}
