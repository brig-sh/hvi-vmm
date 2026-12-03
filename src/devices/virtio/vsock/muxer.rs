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

//! The connections between host clients and the guest's agent.

use std::collections::{HashMap, VecDeque};
use std::io::{Read, Write};
use std::net::Shutdown;
use std::os::fd::{AsFd, AsRawFd, RawFd};
use std::os::unix::net::UnixStream;
use std::time::Instant;

use super::packet::{
    Hdr, AGENT_PORT, GUEST_CID, HDR_LEN, HOST_CID, OP_CREDIT_REQUEST, OP_CREDIT_UPDATE, OP_REQUEST,
    OP_RESPONSE, OP_RST, OP_RW, OP_SHUTDOWN, SHUTDOWN_BOTH, SHUTDOWN_RCV, SHUTDOWN_SEND,
    TYPE_STREAM,
};
use crate::poll::{Interest, Poll};

/// Device to guest: the credit we advertise, so how many guest bytes may wait
/// for the host socket on one connection.
pub(super) const HOST_BUF_ALLOC: u32 = 64 * 1024;
/// Device to guest: the most payload we frame into one RW packet before
/// handing it to `fill_rx`.
///
/// This is `VIRTIO_VSOCK_DEFAULT_RX_BUF_SIZE`, the payload a Linux guest's
/// receive buffer holds, so a packet framed here lands in one of them whole.
/// `fill_rx` still splits, because a guest is free to post something smaller
/// and pre-6.4 guests split the header off into its own descriptor, but it is
/// the fallback rather than the rule.
pub(super) const RX_BUFFER_PAYLOAD: usize = 4096;

/// Host to guest: the backlog size at which the read of a connection's host
/// socket stops.
///
/// A read takes 8 KiB at a time, so a backlog grows past this by at most one
/// read.
pub(super) const HOST_BACKLOG_MAX: usize = 64 * 1024;

/// The most reads of one host socket in a turn of the worker, so one busy
/// connection does not hold the others up.
const READ_BURST: usize = 16;

/// How a read of a host socket ended.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum HostRead {
    /// The socket has no more for now.
    Drained,
    /// The socket may have more: the backlog is full, the guest takes nothing
    /// for now, or the burst is done.
    Stalled,
    /// The host sent its last byte, or the connection is gone.
    Ended,
}

/// Where a connection is in the handshake we drove.
///
/// A real vsock stack demultiplexes by port and tracks connection state in the
/// kernel; this device is the whole stack, so it has to do that itself. The
/// guest may only advance a connection we actually offered it, and only in
/// order.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum ConnectionState {
    /// Registered by the worker; the guest has not been told about it.
    New,
    /// We sent `OP_REQUEST`; waiting for the guest's `OP_RESPONSE`.
    Offered,
    /// The guest accepted. Bytes may flow.
    Connected,
}

/// One exec session: a host Unix stream mapped to a guest vsock stream.
pub(super) struct Connection {
    /// The host stream, in non-blocking mode. Dropping the connection closes
    /// it.
    pub(super) stream: UnixStream,
    /// Where the connection is in the handshake.
    pub(super) state: ConnectionState,
    /// The guest bytes the host socket has taken, which is our `fwd_cnt`.
    pub(super) fwd_cnt: u32,
    /// Guest bytes the host socket has not taken yet.
    pub(super) to_host: VecDeque<u8>,
    /// Host bytes not yet framed for the guest.
    pub(super) backlog: VecDeque<u8>,
    /// Whether a read found EOF, so the host sends nothing more and
    /// `OP_SHUTDOWN` follows the backlog.
    pub(super) host_eof: bool,
    /// Whether the host stream can neither read nor write.
    ///
    /// The guest's `OP_SHUTDOWN` then says that the host receives nothing more
    /// either. A host that shut down only its write half still reads. It is
    /// checked at EOF, before the `OP_SHUTDOWN` that follows the backlog, and
    /// when the poll reports a close while the host is half open.
    pub(super) host_hung_up: bool,
    /// Whether the poll reported that the host closed its end.
    pub(super) host_closed: bool,
    /// Whether a send to the host failed because the host has gone.
    ///
    /// The guest then gets `OP_SHUTDOWN` with only the receive flag, so its
    /// sends fail. Guest bytes already on their way are credited and dropped,
    /// and `OP_RST` takes the place of the `OP_SHUTDOWN` that follows the
    /// backlog.
    pub(super) host_gone: bool,
    /// Whether the host stream's write half was shut down.
    pub(super) host_write_shut: bool,
    /// Whether the guest receives nothing more.
    ///
    /// While the guest still sends, the host socket is not read and the host's
    /// writes back up. Once the guest sends nothing more either, host bytes are
    /// read and dropped, so a host that writes before it reads gets to the
    /// guest's last bytes.
    pub(super) guest_rcv_shut: bool,
    /// Whether the guest sends nothing more, so the host stream's write half
    /// shuts down once `to_host` drains.
    pub(super) guest_send_shut: bool,
    /// Whether the guest closed with `OP_RST`, so nothing more goes to it.
    pub(super) guest_reset: bool,
    /// The `OP_SHUTDOWN` flags the guest has been sent about the host end.
    pub(super) told: u32,
    /// Whether we sent the guest `OP_RST`.
    pub(super) reset_sent: bool,
    /// The guest's receive buffer size, from the last header it sent.
    pub(super) peer_buf_alloc: u32,
    /// The bytes the guest has consumed, from the last header it sent.
    pub(super) peer_fwd_cnt: u32,
    /// The bytes we have framed for the guest.
    pub(super) tx_cnt: u32,
}

impl Drop for Connection {
    // The client reads the end of the stream even while another process holds
    // a copy of the descriptor.
    fn drop(&mut self) {
        if self.stream.shutdown(Shutdown::Both).is_err() {
            let _ = self.stream.shutdown(Shutdown::Write);
            let _ = self.stream.shutdown(Shutdown::Read);
        }
    }
}

impl Connection {
    /// Returns how many more bytes the guest has room for.
    ///
    /// The counters wrap, as in Linux. A `fwd_cnt` ahead of `tx_cnt` makes the
    /// in-flight count wrap to a huge value, so a guest that reports bytes it
    /// was never sent gets no credit.
    pub(super) fn credit(&self) -> u32 {
        let in_flight = self.tx_cnt.wrapping_sub(self.peer_fwd_cnt);
        self.peer_buf_alloc.saturating_sub(in_flight)
    }

    /// Returns whether the guest closed both directions with `OP_SHUTDOWN`.
    ///
    /// It returns `true` after a guest `OP_RST` too, which sets both flags.
    pub(super) fn guest_full_close(&self) -> bool {
        self.guest_rcv_shut && self.guest_send_shut
    }

    /// Returns whether the host sent its last byte and still reads.
    pub(super) fn host_half_open(&self) -> bool {
        self.host_eof && !self.host_hung_up && !self.host_gone
    }

    /// Returns whether host to guest is done, so the guest reads nothing more
    /// or knows that the host sends nothing more.
    pub(super) fn to_guest_done(&self) -> bool {
        self.guest_rcv_shut || self.reset_sent || self.told & SHUTDOWN_SEND != 0
    }

    /// Returns whether guest to host is done, so the host socket has every
    /// guest byte and the guest sends nothing more or knows that the host
    /// receives nothing more.
    pub(super) fn to_host_done(&self) -> bool {
        self.to_host.is_empty()
            && (self.guest_send_shut || self.reset_sent || self.told & SHUTDOWN_RCV != 0)
    }
}

/// The connections between host clients and the guest's agent, and the packets
/// framed for the guest.
///
/// It touches no queue. [`VirtioVsock`](super::VirtioVsock) moves packets
/// between it and the guest's queues.
pub(super) struct Muxer {
    /// Host-to-guest packets waiting for an RX buffer.
    pub(super) pending: VecDeque<Vec<u8>>,
    /// The live connections, keyed by host port.
    pub(super) connections: HashMap<u32, Connection>,
    /// The host port the next connection gets.
    pub(super) next_port: u32,
    /// The port whose backlog `frame_backlog` serves first, so connections
    /// take turns.
    pub(super) next_turn: u32,
}

impl Muxer {
    /// Returns a muxer with no connection.
    pub(super) fn new() -> Self {
        Self {
            pending: VecDeque::new(),
            connections: HashMap::new(),
            next_port: 40000,
            next_turn: 0,
        }
    }

    /// Registers a new host connection.
    ///
    /// Returns the host port assigned to it. The stream goes into non-blocking
    /// mode, so neither a send nor a read waits on the host. `MSG_DONTWAIT`
    /// alone does not make a Unix-socket send non-blocking on macOS.
    ///
    /// # Errors
    ///
    /// Errors if the stream refuses non-blocking mode. The connection is not
    /// registered then.
    pub(super) fn add_connection(&mut self, stream: UnixStream) -> std::io::Result<u32> {
        stream.set_nonblocking(true)?;
        let port = self.next_port;
        self.next_port += 1;
        self.connections.insert(
            port,
            Connection {
                stream,
                state: ConnectionState::New,
                fwd_cnt: 0,
                to_host: VecDeque::new(),
                backlog: VecDeque::new(),
                host_eof: false,
                host_hung_up: false,
                host_closed: false,
                host_gone: false,
                host_write_shut: false,
                guest_rcv_shut: false,
                guest_send_shut: false,
                guest_reset: false,
                told: 0,
                reset_sent: false,
                peer_buf_alloc: 0,
                peer_fwd_cnt: 0,
                tx_cnt: 0,
            },
        );
        Ok(port)
    }

    /// Queues a connection REQUEST to the guest agent for `host_port`.
    pub(super) fn connect(&mut self, host_port: u32) {
        match self.connections.get_mut(&host_port) {
            Some(connection) => connection.state = ConnectionState::Offered,
            None => return, // nothing to offer
        }
        let hdr = Hdr {
            src_cid: HOST_CID,
            dst_cid: GUEST_CID,
            src_port: host_port,
            dst_port: AGENT_PORT,
            typ: TYPE_STREAM,
            op: OP_REQUEST,
            buf_alloc: HOST_BUF_ALLOC,
            ..Hdr::default()
        };
        self.pending.push_back(hdr.to_bytes().to_vec());
    }

    /// Adds host bytes to the backlog of `host_port`, and returns whether it
    /// took them.
    ///
    /// It takes none for a connection that is gone or whose guest receives
    /// nothing more.
    pub(super) fn host_data(&mut self, host_port: u32, data: &[u8]) -> bool {
        match self.connections.get_mut(&host_port) {
            Some(connection) if !connection.guest_rcv_shut => {
                connection.backlog.extend(data);
                true
            }
            _ => false,
        }
    }

    /// Returns whether the host socket of `host_port` should be read now.
    ///
    /// It should not while the backlog is full, while a guest that receives
    /// nothing more still sends to a host that has not closed its end, or once
    /// the host has sent its last byte.
    pub(super) fn wants_host_data(&self, host_port: u32) -> bool {
        let Some(connection) = self.connections.get(&host_port) else {
            return false;
        };
        if connection.host_eof {
            return false;
        }
        if connection.guest_rcv_shut {
            connection.guest_send_shut || connection.host_closed
        } else {
            connection.backlog.len() < HOST_BACKLOG_MAX
        }
    }

    /// Records that the host of `host_port` closed its end.
    ///
    /// A guest that receives nothing more hears of it once the socket is read
    /// to its end, so the read goes on for it. A host that had sent its last
    /// byte already is recorded as
    /// [`record_host_hung_up`](Self::record_host_hung_up) does.
    pub(super) fn record_host_closed(&mut self, host_port: u32) {
        if let Some(connection) = self.connections.get_mut(&host_port) {
            connection.host_closed = true;
        }
        self.record_host_hung_up(host_port);
    }

    /// Reads the host socket of `host_port` into its backlog, without waiting,
    /// until the socket has no more, the backlog is full or [`READ_BURST`]
    /// reads are done.
    ///
    /// At the host's last byte it records the end, as
    /// [`record_host_eof`](Self::record_host_eof) does. A read that fails
    /// counts as that end.
    pub(super) fn read_host(&mut self, host_port: u32, buf: &mut [u8]) -> HostRead {
        for _ in 0..READ_BURST {
            if !self.wants_host_data(host_port) {
                return if self
                    .connections
                    .get(&host_port)
                    .is_some_and(|connection| !connection.host_eof)
                {
                    HostRead::Stalled
                } else {
                    HostRead::Ended
                };
            }
            let read = match self.connections.get(&host_port) {
                Some(connection) => (&connection.stream).read(buf),
                None => return HostRead::Ended,
            };
            match read {
                Ok(0) => {
                    self.record_host_eof(host_port);
                    return HostRead::Ended;
                }
                Ok(n) => {
                    self.host_data(host_port, &buf[..n]);
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => return HostRead::Drained,
                Err(_) => {
                    self.record_host_eof(host_port);
                    return HostRead::Ended;
                }
            }
        }
        HostRead::Stalled
    }

    /// Returns whether a packet is ready for the guest, framing one from a
    /// backlog when none is.
    pub(super) fn has_packet(&mut self) -> bool {
        !self.pending.is_empty() || self.frame_backlog()
    }

    /// Returns the length of the next packet for the guest, or 0 with none.
    pub(super) fn next_packet_len(&self) -> usize {
        self.pending.front().map_or(0, Vec::len)
    }

    /// Takes the next packet for the guest, cut to `cap` bytes when it is
    /// longer. The rest stays first in line.
    ///
    /// # Panics
    ///
    /// Panics with no packet ready.
    pub(super) fn take_packet(&mut self, cap: usize) -> Vec<u8> {
        let packet = self.pending.pop_front().expect("a packet should be ready");
        if packet.len() > cap {
            self.split_pending(packet, cap)
        } else {
            packet
        }
    }

    /// Returns the descriptor of the host stream of `host_port`.
    pub(super) fn stream_fd(&self, host_port: u32) -> Option<RawFd> {
        self.connections
            .get(&host_port)
            .map(|connection| connection.stream.as_raw_fd())
    }

    /// Returns the number of connections.
    pub(super) fn len(&self) -> usize {
        self.connections.len()
    }

    /// Drops every connection and every packet framed for the guest.
    pub(super) fn clear(&mut self) {
        self.pending.clear();
        self.connections.clear();
    }

    /// Records that the host's end was found on the socket of `host_port`.
    ///
    /// Returns whether the connection is there.
    pub(super) fn record_host_eof(&mut self, host_port: u32) -> bool {
        let Some(connection) = self.connections.get_mut(&host_port) else {
            return false;
        };
        connection.host_eof = true;
        connection.host_hung_up = peer_hung_up(&connection.stream);
        self.settle(host_port);
        true
    }

    /// Records that the half-open host of `host_port` has closed its end, and
    /// returns whether there was such a connection.
    pub(super) fn record_host_hung_up(&mut self, host_port: u32) -> bool {
        let Some(connection) = self.connections.get_mut(&host_port) else {
            return false;
        };
        if !connection.host_half_open() {
            return false;
        }
        connection.host_hung_up = true;
        self.settle(host_port);
        true
    }

    /// Ends what is finished of connection `host_port`.
    ///
    /// Once the guest sends nothing more and the host socket has taken every
    /// guest byte, the host stream's write half shuts down. Once the host sends
    /// nothing more and the guest has every host byte, the guest gets
    /// `OP_SHUTDOWN` with the directions the host has ended. When the host has
    /// gone, the guest gets `OP_RST` there instead.
    ///
    /// The connection is dropped once both directions are done, see
    /// [`Connection::to_guest_done`] and [`Connection::to_host_done`]. Neither
    /// direction loses bytes to a close of the other. As the connection is
    /// dropped, a guest that closed both directions with `OP_SHUTDOWN` gets
    /// `OP_RST`. Linux holds such a socket until the peer's reset arrives. A
    /// guest that still holds a half-open socket gets an `OP_SHUTDOWN` for both
    /// directions, and reads what it has left before EOF. The guest never gets
    /// a second `OP_RST`, and none after its own.
    pub(super) fn settle(&mut self, host_port: u32) {
        let Some(connection) = self.connections.get_mut(&host_port) else {
            return;
        };
        if connection.guest_send_shut
            && connection.to_host.is_empty()
            && !connection.host_write_shut
            && !connection.host_gone
        {
            connection.host_write_shut = true;
            let _ = connection.stream.shutdown(Shutdown::Write);
        }
        let guest_open =
            !connection.guest_reset && !connection.reset_sent && !connection.guest_full_close();
        if guest_open
            && connection.host_eof
            && connection.backlog.is_empty()
            && connection.told != SHUTDOWN_BOTH
        {
            if connection.host_gone {
                connection.reset_sent = true;
                let packet = Self::control_packet(host_port, OP_RST, 0, connection.fwd_cnt);
                self.pending.push_back(packet);
            } else {
                // The host may have closed while the guest read the backlog. A
                // guest that receives nothing more hears only of a full close,
                // which the worker's poll reports, so the host stream is not
                // polled here on each of the guest's packets.
                if connection.told == 0 && !connection.host_hung_up && !connection.guest_rcv_shut {
                    connection.host_hung_up = peer_hung_up(&connection.stream);
                }
                // A guest that receives nothing more needs to hear only that
                // the host receives nothing more either.
                let mut flags = if connection.guest_rcv_shut {
                    0
                } else {
                    SHUTDOWN_SEND
                };
                if connection.host_hung_up {
                    flags |= SHUTDOWN_BOTH;
                }
                if flags & !connection.told != 0 {
                    connection.told |= flags;
                    let packet = Self::control_packet(
                        host_port,
                        OP_SHUTDOWN,
                        connection.told,
                        connection.fwd_cnt,
                    );
                    self.pending.push_back(packet);
                }
            }
        }
        if connection.to_guest_done() && connection.to_host_done() {
            if !connection.guest_reset && !connection.reset_sent {
                let packet = if connection.guest_full_close() {
                    Some(Self::control_packet(
                        host_port,
                        OP_RST,
                        0,
                        connection.fwd_cnt,
                    ))
                } else if connection.told != SHUTDOWN_BOTH {
                    Some(Self::control_packet(
                        host_port,
                        OP_SHUTDOWN,
                        SHUTDOWN_BOTH,
                        connection.fwd_cnt,
                    ))
                } else {
                    None
                };
                self.pending.extend(packet);
            }
            self.connections.remove(&host_port);
        }
    }

    /// Records that the host end of `host_port` has gone.
    ///
    /// The guest's bytes for it are credited and dropped, and its sends are
    /// shut down.
    pub(super) fn record_host_gone(&mut self, host_port: u32) {
        let Some(connection) = self.connections.get_mut(&host_port) else {
            return;
        };
        if connection.host_gone {
            return;
        }
        connection.host_gone = true;
        let dropped = connection.to_host.len();
        connection.to_host.clear();
        connection.fwd_cnt = connection.fwd_cnt.wrapping_add(dropped as u32);
        // The `OP_SHUTDOWN` carries the credit for the dropped bytes. Any other
        // guest needs none: it sends nothing more, already knows that the host
        // receives nothing more, or gets the reset `settle` sends right away,
        // which carries the credit too.
        let reset_due = connection.host_eof && connection.backlog.is_empty();
        let guest_sends = !connection.guest_send_shut && !connection.reset_sent;
        if guest_sends && connection.told & SHUTDOWN_RCV == 0 && !reset_due {
            connection.told |= SHUTDOWN_RCV;
            let packet =
                Self::control_packet(host_port, OP_SHUTDOWN, SHUTDOWN_RCV, connection.fwd_cnt);
            self.pending.push_back(packet);
        }
        self.settle(host_port);
    }

    /// Drops connection `host_port` with no word to the guest, which was not
    /// asked for it yet.
    pub(super) fn remove(&mut self, host_port: u32) {
        self.connections.remove(&host_port);
    }

    /// Returns a header-only packet from host port `host_port` to the agent,
    /// with `fwd_cnt` as our credit.
    ///
    /// A Linux guest takes the credit of every header it receives. A stale
    /// `fwd_cnt` on a connection the guest still writes to stops its writes.
    pub(super) fn control_packet(host_port: u32, op: u16, flags: u32, fwd_cnt: u32) -> Vec<u8> {
        let hdr = Hdr {
            src_cid: HOST_CID,
            dst_cid: GUEST_CID,
            src_port: host_port,
            dst_port: AGENT_PORT,
            typ: TYPE_STREAM,
            op,
            flags,
            buf_alloc: HOST_BUF_ALLOC,
            fwd_cnt,
            ..Hdr::default()
        };
        hdr.to_bytes().to_vec()
    }

    /// Sends the guest bytes waiting for the host socket, as many as it takes.
    ///
    /// Returns whether the connection is still there.
    pub(super) fn send_to_host(&mut self, host_port: u32) -> bool {
        let Some(connection) = self.connections.get_mut(&host_port) else {
            return false;
        };
        let mut sent = 0usize;
        let mut gone = false;
        while !connection.to_host.is_empty() {
            match (&connection.stream).write(connection.to_host.as_slices().0) {
                Ok(0) => break,
                Ok(n) => {
                    connection.to_host.drain(..n);
                    sent += n;
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(_) => {
                    gone = true;
                    break;
                }
            }
        }
        if gone {
            self.record_host_gone(host_port);
            return false;
        }
        connection.fwd_cnt = connection.fwd_cnt.wrapping_add(sent as u32);
        // A guest that sends nothing more needs no credit. One that closed has
        // no socket left to take it, and Linux answers with `OP_RST`.
        if sent > 0 && !connection.guest_send_shut {
            let rx = connection.fwd_cnt;
            self.queue_credit_update(host_port, rx);
        }
        self.settle(host_port);
        self.connections.contains_key(&host_port)
    }

    /// Frames one RW packet from a connection's backlog into `pending`, and
    /// returns whether it queued anything.
    ///
    /// Connections take turns, and a packet never exceeds the guest's credit.
    /// A connection whose host end closed gets its `OP_SHUTDOWN` right after
    /// its last byte, see [`Muxer::settle`].
    pub(super) fn frame_backlog(&mut self) -> bool {
        let turn = self.next_turn;
        let Some(port) = self
            .connections
            .iter()
            .filter(|(_, c)| {
                c.state == ConnectionState::Connected && !c.backlog.is_empty() && c.credit() > 0
            })
            .map(|(&port, _)| port)
            .min_by_key(|&port| port.wrapping_sub(turn))
        else {
            return false;
        };
        self.next_turn = port.wrapping_add(1);
        let connection = self.connections.get_mut(&port).unwrap();
        let n = connection
            .backlog
            .len()
            .min(RX_BUFFER_PAYLOAD)
            .min(connection.credit() as usize);
        let hdr = Hdr {
            src_cid: HOST_CID,
            dst_cid: GUEST_CID,
            src_port: port,
            dst_port: AGENT_PORT,
            len: n as u32,
            typ: TYPE_STREAM,
            op: OP_RW,
            buf_alloc: HOST_BUF_ALLOC,
            fwd_cnt: connection.fwd_cnt,
            ..Hdr::default()
        };
        let mut packet = hdr.to_bytes().to_vec();
        // `Vec::extend` copies a `VecDeque` drain one byte at a time.
        let (front, back) = connection.backlog.as_slices();
        let from_front = n.min(front.len());
        packet.extend_from_slice(&front[..from_front]);
        packet.extend_from_slice(&back[..n - from_front]);
        connection.backlog.drain(..n);
        connection.tx_cnt = connection.tx_cnt.wrapping_add(n as u32);
        self.pending.push_back(packet);
        self.settle(port);
        true
    }

    /// Every packet we act on must be a stream packet the guest agent sent to
    /// us. The guest chooses all of these fields, so this is where a forged one
    /// is dropped rather than routed.
    pub(super) fn addressed_to_us(h: &Hdr) -> bool {
        h.typ == TYPE_STREAM && h.dst_cid == HOST_CID && h.src_cid == GUEST_CID
    }

    /// Acts on one guest -> host packet.
    pub(super) fn handle_packet(&mut self, packet: &[u8]) {
        let Some(header) = Hdr::parse(packet) else {
            return;
        };
        if !Self::addressed_to_us(&header) {
            return;
        }
        // Every packet but `OP_REQUEST` addresses an existing connection, and
        // the guest half of one is always the agent. A packet from
        // another source port is not part of a connection we opened.
        // The host port the packet is for.
        let port = header.dst_port;
        if header.op != OP_REQUEST && header.src_port != AGENT_PORT {
            return;
        }
        // Every header the guest sends carries its credit, as in Linux's
        // `virtio_transport_space_update`. A connection the guest was never
        // offered has no credit to update.
        if header.op != OP_REQUEST {
            if let Some(connection) = self
                .connections
                .get_mut(&port)
                .filter(|connection| connection.state != ConnectionState::New)
            {
                connection.peer_buf_alloc = header.buf_alloc;
                connection.peer_fwd_cnt = header.fwd_cnt;
            }
        }
        match header.op {
            OP_RESPONSE => {
                // Only a connection we actually offered may be accepted, and
                // only once. Otherwise the guest could mark any
                // port connected and then write to it.
                if let Some(connection) = self
                    .connections
                    .get_mut(&port)
                    .filter(|connection| connection.state == ConnectionState::Offered)
                {
                    connection.state = ConnectionState::Connected;
                }
            }
            OP_RW => {
                let end = HDR_LEN + (header.len as usize).min(packet.len() - HDR_LEN);
                let body = &packet[HDR_LEN..end];
                enum Relay {
                    Send,
                    Drop(u32),
                    Overrun,
                }
                // Only a completed handshake may carry data, and only within
                // the credit we advertised.
                let relay = match self.connections.get_mut(&port) {
                    Some(connection)
                        if connection.state == ConnectionState::Connected
                            && !connection.guest_send_shut =>
                    {
                        if connection.host_gone {
                            connection.fwd_cnt = connection.fwd_cnt.wrapping_add(body.len() as u32);
                            Relay::Drop(connection.fwd_cnt)
                        } else if connection.to_host.len() + body.len() > HOST_BUF_ALLOC as usize {
                            Relay::Overrun
                        } else {
                            connection.to_host.extend(body);
                            Relay::Send
                        }
                    }
                    _ => return,
                };
                match relay {
                    Relay::Send => {
                        self.send_to_host(port);
                    }
                    Relay::Drop(rx) => self.queue_credit_update(port, rx),
                    Relay::Overrun => {
                        let rx = self
                            .connections
                            .remove(&port)
                            .map_or(0, |connection| connection.fwd_cnt);
                        let rst = Self::control_packet(port, OP_RST, 0, rx);
                        self.pending.push_back(rst);
                    }
                }
            }
            // Only a connection the guest was offered may be torn down by it.
            OP_SHUTDOWN | OP_RST
                if self
                    .connections
                    .get(&port)
                    .is_some_and(|connection| connection.state != ConnectionState::New) =>
            {
                // Each flag ends one direction, and the other keeps flowing.
                // The host still gets the guest bytes waiting for it, after an
                // `OP_RST` too. Linux answers our full shutdown with one.
                if let Some(connection) = self.connections.get_mut(&port) {
                    let flags = if header.op == OP_RST {
                        SHUTDOWN_BOTH
                    } else {
                        header.flags
                    };
                    connection.guest_reset |= header.op == OP_RST;
                    if flags & SHUTDOWN_RCV != 0 {
                        connection.guest_rcv_shut = true;
                        connection.backlog.clear();
                    }
                    if flags & SHUTDOWN_SEND != 0 {
                        connection.guest_send_shut = true;
                    }
                    self.settle(port);
                }
            }
            OP_REQUEST => {
                // Guest-initiated connect: not supported here, so reset it.
                let hdr = Hdr {
                    src_cid: HOST_CID,
                    dst_cid: GUEST_CID,
                    src_port: header.dst_port,
                    dst_port: header.src_port,
                    typ: TYPE_STREAM,
                    op: OP_RST,
                    ..Hdr::default()
                };
                self.pending.push_back(hdr.to_bytes().to_vec());
            }
            OP_CREDIT_REQUEST => {
                // Only answer for a live connection, so credit updates cannot
                // be used to probe which host ports exist.
                if let Some(rx) = self
                    .connections
                    .get(&port)
                    .filter(|connection| connection.state == ConnectionState::Connected)
                    .map(|connection| connection.fwd_cnt)
                {
                    self.queue_credit_update(port, rx);
                }
            }
            // The credit itself was taken above.
            _ => {}
        }
    }

    /// Queues an `OP_CREDIT_UPDATE` for `host_port` that advertises `fwd_cnt`.
    pub(super) fn queue_credit_update(&mut self, host_port: u32, fwd_cnt: u32) {
        let packet = Self::control_packet(host_port, OP_CREDIT_UPDATE, 0, fwd_cnt);
        self.pending.push_back(packet);
    }

    /// Trims `packet` to the `cap` bytes the guest's buffer holds and re-queues
    /// the rest as the next RW packet.
    ///
    /// A stream connection carries bytes, not messages, so cutting one RW
    /// packet into two is invisible to the guest. What it must never see is a
    /// header promising more payload than the buffer received. Only RW packets
    /// carry a payload, so nothing else can outgrow a buffer that holds a
    /// header at all.
    pub(super) fn split_pending(&mut self, packet: Vec<u8>, cap: usize) -> Vec<u8> {
        let keep = cap - HDR_LEN;
        // Every producer of `pending` frames its packet with `Hdr::to_bytes`,
        // and `fill_rx` reaches this only for a packet longer than a buffer
        // that already holds a header, so the parse cannot fail. Saying so
        // here keeps a silent short write from ever standing in for it.
        let mut h = Hdr::parse(&packet).expect("a pending packet always carries a header");
        let mut tail_hdr = h;
        tail_hdr.len = (packet.len() - HDR_LEN - keep) as u32;
        let mut tail = tail_hdr.to_bytes().to_vec();
        tail.extend_from_slice(&packet[HDR_LEN + keep..]);
        self.pending.push_front(tail);

        h.len = keep as u32;
        let mut head = packet;
        head.truncate(HDR_LEN + keep);
        head[..HDR_LEN].copy_from_slice(&h.to_bytes());
        head
    }
}

/// Returns whether `stream` can neither read nor write, which after a read of
/// EOF means that its peer closed both halves of its end.
///
/// A read of EOF does not tell a full close from a half-close. Polled for
/// `POLLIN`, macOS reports `POLLHUP` for a half-close too, and Linux only for a
/// full close. Polled for `POLLOUT` alone, Linux reports `POLLHUP` only once
/// the stream can neither read nor write. macOS reports it then too, and also
/// as soon as our own write half is shut down. After a read of EOF the two mean
/// the same. The poll does not wait.
///
/// A failed poll reads as a half-close. A full close misread that way is found
/// when the worker's poll reports it or by the next send to the host, see
/// [`Muxer::record_host_gone`].
pub(super) fn peer_hung_up(stream: &UnixStream) -> bool {
    let mut poll = Poll::new();
    let token = poll.add(stream.as_fd(), Interest::WRITABLE);
    poll.wait_deadline(Some(Instant::now()))
        .is_ok_and(|ready| ready.is_hung_up(token) || ready.is_error(token))
}

#[cfg(test)]
mod tests {
    use std::io::Write;
    use std::net::Shutdown;
    use std::time::Duration;

    use super::super::packet::*;
    use super::super::worker::{Active, MAX_TX_PACKET, RX_QUEUE, TX_QUEUE};
    use super::*;
    use crate::devices::virtio::mmio::testing::{self, Rings};
    use crate::devices::virtio::{
        DescriptorChain, QUEUE_MAX_SIZE, VIRTQ_DESC_F_NEXT, VIRTQ_DESC_F_WRITE,
    };
    use crate::memory::GuestRam;

    /// A muxer and the queues of an activation, driven as one turn of the
    /// worker drives them: each call changes the muxer and then fills the
    /// receive queue.
    /// Closes `stream` so that its other end sees the close at once.
    ///
    /// A child process that another test starts holds a copy of every
    /// descriptor until it execs, and a plain drop would leave the stream open
    /// in the copy.
    fn close(stream: UnixStream) {
        let _ = stream.shutdown(Shutdown::Both);
    }
    struct Fixture {
        muxer: Muxer,
        active: Active,
    }

    impl Fixture {
        /// Returns a fixture with no connection and no queue.
        fn new() -> Self {
            Self {
                muxer: Muxer::new(),
                active: Active {
                    queues: [None, None, None],
                    interrupt: testing::enabled_interrupt().0,
                    activation: 1,
                    malformed_rx: false,
                },
            }
        }

        fn add_connection(&mut self, stream: UnixStream) -> std::io::Result<u32> {
            self.muxer.add_connection(stream)
        }

        fn connect(&mut self, mem: &GuestRam, port: u32) {
            self.muxer.connect(port);
            self.fill_rx_buffers(mem);
        }

        /// Hands host bytes to the muxer, and returns whether the host socket
        /// should not be read for now.
        fn host_data(&mut self, mem: &GuestRam, port: u32, data: &[u8]) -> bool {
            if self.muxer.host_data(port, data) {
                self.fill_rx_buffers(mem);
            }
            self.muxer.connections.contains_key(&port) && !self.muxer.wants_host_data(port)
        }

        /// Records that the host's end was found on the socket of `port`.
        ///
        /// Returns whether the host is half open.
        fn record_host_eof(&mut self, mem: &GuestRam, port: u32) -> bool {
            self.muxer.record_host_eof(port);
            self.fill_rx_buffers(mem);
            self.muxer
                .connections
                .get(&port)
                .is_some_and(Connection::host_half_open)
        }

        fn record_host_hung_up(&mut self, mem: &GuestRam, port: u32) {
            self.muxer.record_host_hung_up(port);
            self.fill_rx_buffers(mem);
        }

        fn send_to_host(&mut self, mem: &GuestRam, port: u32) -> bool {
            let there = self.muxer.send_to_host(port);
            self.fill_rx_buffers(mem);
            there
        }

        fn fill_rx_buffers(&mut self, mem: &GuestRam) -> bool {
            let mut used = false;
            while self.muxer.has_packet() {
                let delivery = self.active.deliver(mem, &mut self.muxer);
                used |= delivery.used;
                if !delivery.delivered {
                    break;
                }
            }
            used
        }

        /// Drops the queues, the connections and the packets framed for the
        /// guest, as a reset of the device and the worker's next turn do.
        fn reset(&mut self) {
            self.active.queues = [None, None, None];
            self.muxer.clear();
        }

        /// Serves `queue` as the worker does after its notification.
        fn notify(&mut self, mem: &GuestRam, queue: u16) {
            if queue == TX_QUEUE {
                let size = self.active.queues[usize::from(TX_QUEUE)]
                    .as_ref()
                    .map_or(0, |queue| queue.size());
                for _ in 0..size {
                    let Some((packet, _)) = self.active.take_transmitted(mem) else {
                        break;
                    };
                    if let Some(packet) = packet {
                        self.muxer.handle_packet(&packet);
                    }
                }
            }
            self.fill_rx_buffers(mem);
        }
    }

    fn mem_of(len: usize) -> GuestRam {
        GuestRam::from_ranges(&[(0x4000_0000, len)])
    }

    /// Hands `packet` to the muxer of `dev` as the only packet the worker takes
    /// off the transmit queue in a turn, then fills the receive queue.
    fn transmit(dev: &mut Fixture, mem: &GuestRam, packet: &[u8]) {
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
    fn set_ready_queue(
        dev: &mut Fixture,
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
        dev.active.queues[usize::from(index)] =
            Some(testing::ready_queue(QUEUE_MAX_SIZE, rings, mem));
    }

    /// Returns chain `head` as the device pops it, after making it the next
    /// entry of the avail ring at `avail` of queue `index`, which
    /// [`set_ready_queue`] set up.
    fn pop<'r>(
        dev: &mut Fixture,
        mem: &'r GuestRam,
        index: u16,
        avail: u64,
        head: u16,
    ) -> DescriptorChain<'r> {
        let idx = mem.read_u16(avail + 2).unwrap();
        mem.write_u16(avail + 4 + u64::from(idx % 8) * 2, head)
            .unwrap();
        mem.write_u16(avail + 2, idx.wrapping_add(1)).unwrap();
        dev.active.queues[usize::from(index)]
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

    // A packet queued before the reset must not reach the ring the guest
    // programs after it.
    #[test]
    fn reset_drops_the_sessions_and_closes_their_host_ends() {
        const BASE: u64 = 0x4000_0000;
        let mem = mem_of(0x8000);
        let mut dev = Fixture::new();
        set_ready_queue(&mut dev, &mem, RX_QUEUE, BASE, BASE + 0x1000, BASE + 0x2000);
        post_rx_buffer(&mem, BASE, BASE + 0x1000, 0, BASE + 0x3000);

        let (first, mut first_peer) = UnixStream::pair().unwrap();
        let (second, mut second_peer) = UnixStream::pair().unwrap();
        // Timeouts are set before the reset, since macOS refuses the option on
        // a socket whose peer has shut down.
        for socket in [&first_peer, &second_peer] {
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
        for socket in [&mut first_peer, &mut second_peer] {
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
        // macOS refuses the timeout on a socket whose peer has shut down, and a
        // read on that socket does not block.
        let _ = s.set_read_timeout(Some(Duration::from_millis(200)));
        let mut buf = vec![0u8; n];
        s.read_exact(&mut buf).ok().map(|()| buf)
    }

    #[test]
    fn oversized_transmit_chain_is_refused() {
        const BASE: u64 = 0x4000_0000;
        let mem = mem_of(0x20000);
        let mut dev = Fixture::new();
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
        assert_eq!(Active::read_tx(&mem, chain), None);
    }

    // A Linux guest with credit to spare sends 64 KiB of payload in a packet.
    #[test]
    fn full_size_guest_packet_is_carried() {
        const BASE: u64 = 0x4000_0000;
        const PAYLOAD: usize = 64 * 1024;
        let mem = mem_of(0x30000);
        let mut dev = Fixture::new();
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
            Active::read_tx(&mem, chain).map(|p| p.len()),
            Some(HDR_LEN + PAYLOAD)
        );
    }

    // A readable descriptor that points back at itself ends at the queue size
    // and gives no packet. Without the bound, its eight copies would make one.
    #[test]
    fn tx_descriptor_cycle_gives_no_packet() {
        const BASE: u64 = 0x4000_0000;
        let mem = GuestRam::from_ranges(&[(BASE, 0x8000)]);
        let mut dev = Fixture::new();
        let avail = BASE + 0x1000;
        set_ready_queue(&mut dev, &mem, TX_QUEUE, BASE, avail, BASE + 0x2000);
        mem.write_u64(BASE, BASE + 0x4000).unwrap();
        mem.write_u32(BASE + 8, 8).unwrap();
        mem.write_u16(BASE + 12, VIRTQ_DESC_F_NEXT).unwrap();
        mem.write_u16(BASE + 14, 0).unwrap();

        let chain = pop(&mut dev, &mem, TX_QUEUE, avail, 0);

        assert_eq!(Active::read_tx(&mem, chain), None);
    }

    // A `next` outside the ring ends the walk. The descriptor one past the ring
    // is a valid readable one carrying a whole header, so a walk past the ring
    // would return a packet.
    #[test]
    fn tx_next_index_outside_the_ring_gives_no_packet() {
        const BASE: u64 = 0x4000_0000;
        let mem = GuestRam::from_ranges(&[(BASE, 0x8000)]);
        let mut dev = Fixture::new();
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
        assert_eq!(Active::read_tx(&mem, chain), None);
        let chain = pop(&mut dev, &mem, TX_QUEUE, avail, 8);
        assert_eq!(
            Active::read_tx(&mem, chain),
            None,
            "a head outside the ring"
        );
    }

    #[test]
    fn rw_for_a_connection_the_guest_never_accepted_is_dropped() {
        let mem = mem_of(0x1000);
        let mut dev = Fixture::new();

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

    #[test]
    fn response_for_an_unoffered_connection_is_dropped() {
        let mem = mem_of(0x1000);
        let mut dev = Fixture::new();

        let (dev_side, mut peer) = UnixStream::pair().unwrap();
        // Registered but never offered.
        let port = dev.add_connection(dev_side).unwrap();
        transmit(&mut dev, &mem, &packet(OP_RESPONSE, port, &[]));
        transmit(&mut dev, &mem, &packet(OP_RW, port, b"STOLEN"));
        assert!(
            recv(&mut peer, 6).is_none(),
            "the forged accept was refused"
        );
    }

    // A forged header is dropped even on a connection the guest accepted.
    #[test]
    fn packets_not_addressed_to_us_are_dropped() {
        let mem = mem_of(0x1000);
        let mut dev = Fixture::new();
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

        // The same packet unchanged reaches the host, so the checks do not drop
        // everything.
        transmit(&mut dev, &mem, &packet(OP_RW, port, b"STOLEN"));
        assert_eq!(recv(&mut peer, 6).as_deref(), Some(&b"STOLEN"[..]));
    }

    #[test]
    fn credit_request_answers_only_an_accepted_connection() {
        let mem = mem_of(0x1000);
        let mut dev = Fixture::new();

        // One connection in each state the guest can observe.
        let (new_dev, _new_peer) = UnixStream::pair().unwrap();
        // Registered, never offered.
        let new_port = dev.add_connection(new_dev).unwrap();
        let (offered_dev, _offered_peer) = UnixStream::pair().unwrap();
        let offered_port = dev.add_connection(offered_dev).unwrap();
        dev.connect(&mem, offered_port); // offered, never accepted
        let (live_dev, _live_peer) = UnixStream::pair().unwrap();
        let live_port = dev.add_connection(live_dev).unwrap();
        dev.connect(&mem, live_port);
        transmit(&mut dev, &mem, &packet(OP_RESPONSE, live_port, &[]));

        // The two offers wait in `pending` too. Clearing them leaves only what
        // the credit requests queue.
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

        // The accepted connection gets its answer, so the check does not refuse
        // every port.
        transmit(&mut dev, &mem, &packet(OP_CREDIT_REQUEST, live_port, &[]));
        let reply = dev
            .muxer
            .pending
            .pop_front()
            .expect("the connected connection should get a credit update");
        let hdr = Hdr::parse(&reply).expect("the reply should parse");
        assert_eq!(hdr.op, OP_CREDIT_UPDATE);
        assert_eq!(hdr.src_port, live_port);
        assert_eq!(hdr.dst_port, AGENT_PORT);
        assert_eq!(hdr.buf_alloc, HOST_BUF_ALLOC);
        assert!(dev.muxer.pending.is_empty(), "exactly one reply");
    }

    #[test]
    fn shutdown_of_an_unoffered_connection_is_dropped() {
        let mem = mem_of(0x1000);
        let mut dev = Fixture::new();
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

    #[test]
    fn guest_close_closes_the_host_end() {
        let mem = mem_of(0x1000);
        let mut dev = Fixture::new();
        let (dev_side, mut peer) = UnixStream::pair().unwrap();
        peer.set_read_timeout(Some(Duration::from_millis(200)))
            .unwrap();
        let port = dev.add_connection(dev_side).unwrap();
        dev.connect(&mem, port);
        transmit(&mut dev, &mem, &packet(OP_RESPONSE, port, &[]));

        transmit(&mut dev, &mem, &shutdown_from_guest(port, SHUTDOWN_BOTH));
        assert!(!dev.muxer.connections.contains_key(&port));
        assert_eq!(peer.read(&mut [0u8; 1]).unwrap(), 0, "the host saw EOF");
    }

    #[test]
    fn accepted_connection_carries_guest_bytes_to_the_host() {
        let mem = mem_of(0x1000);
        let mut dev = Fixture::new();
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
        dev: &mut Fixture,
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

    /// Returns the header and payload of the packet in used slot `slot`, read
    /// from the buffer that slot names.
    fn delivered(mem: &GuestRam, used: u64, slot: u64, data: u64, size: u32) -> (Hdr, Vec<u8>) {
        let entry = used + 4 + slot * 8;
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
        // Under `RX_BUFFER_PAYLOAD` + `HDR_LEN`, so every framed packet has to
        // be split.
        const RXBUF: u32 = 2048;
        const PAYLOAD: usize = 5000;
        const BUFFERS: u16 = 8;

        let mem = mem_of(0x8000);
        let mut dev = Fixture::new();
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
    // one descriptor as many times as the queue has entries.
    #[test]
    fn rx_descriptor_cycle_is_refused() {
        const BASE: u64 = 0x4000_0000;
        let mem = mem_of(0x8000);
        let mut dev = Fixture::new();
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
            Active::rx_chain(&mem, chain),
            None,
            "a cycle yields no segments"
        );

        // The same descriptor with NEXT clear is an ordinary one-buffer chain.
        mem.write_u16(BASE + 12, VIRTQ_DESC_F_WRITE).unwrap();
        let chain = pop(&mut dev, &mem, RX_QUEUE, avail, 0);
        assert_eq!(
            Active::rx_chain(&mem, chain),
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
        let mut dev = Fixture::new();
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

    #[test]
    fn rx_buffer_outside_guest_ram_goes_back_empty() {
        assert_rx_buffer_goes_back_empty(|_| (0x9000_0000, 64, VIRTQ_DESC_F_WRITE));
    }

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
        let mut dev = Fixture::new();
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
        let mut dev = Fixture::new();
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
    const RXBUF: u32 = (HDR_LEN + RX_BUFFER_PAYLOAD) as u32;
    /// The descriptor, avail, used and data addresses `fixture_with_connection`
    /// programs.
    const RINGS: (u64, u64, u64, u64) = (BASE, BASE + 0x200, BASE + 0x400, BASE + 0x1000);

    /// Returns a fixture with eight `RXBUF` receive buffers posted and one
    /// connection the guest accepted with `buf_alloc` of credit.
    ///
    /// The REQUEST takes used slot 0.
    fn fixture_with_connection(mem: &GuestRam, buf_alloc: u32) -> (Fixture, u32, UnixStream) {
        let mut dev = Fixture::new();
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

    /// Feeds `port` host bytes 8 KiB at a time, the way the worker reads them,
    /// until the muxer wants no more.
    ///
    /// # Panics
    ///
    /// Panics once more than `HOST_BACKLOG_MAX` went in and the muxer still
    /// wants more.
    fn fill_until_stalled(dev: &mut Fixture, mem: &GuestRam, port: u32) {
        let mut queued = 0;
        loop {
            assert!(queued < HOST_BACKLOG_MAX, "the backlog has no bound");
            queued += 8192;
            if dev.host_data(mem, port, &[0u8; 8192]) {
                return;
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
    // between the packets of one transmit drain. The drain fills the receive
    // queue once, so one queue's worth of buffers goes back, not a queue's
    // worth per packet.
    #[test]
    fn malformed_rx_buffers_go_back_at_most_a_queue_per_drain() {
        let mem = mem_of(0x10000);
        let (mut dev, port, mut peer) = fixture_with_connection(&mem, GUEST_BUF_ALLOC);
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
        let (mut dev, port, _peer) = fixture_with_connection(&mem, GUEST_BUF_ALLOC);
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
        let (mut dev, port, _peer) = fixture_with_connection(&mem, 8192);

        assert!(!dev.host_data(&mem, port, &[b'z'; 12000]));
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

    // Without the stop a guest that grants no credit makes hvi buffer all that
    // the host writes.
    #[test]
    fn full_backlog_stops_the_read_until_the_guest_takes_bytes() {
        let mem = mem_of(0x10000);
        let (mut dev, port, _peer) = fixture_with_connection(&mem, 0);

        fill_until_stalled(&mut dev, &mem, port);
        assert!(delivered_since_request(&mem).is_empty());
        assert!(!dev.muxer.wants_host_data(port), "read on without credit");

        transmit(
            &mut dev,
            &mem,
            &credit_packet(OP_CREDIT_UPDATE, port, GUEST_BUF_ALLOC, 0),
        );
        assert!(!delivered_since_request(&mem).is_empty());
        assert!(
            dev.muxer.wants_host_data(port),
            "taking backlog left the read stopped"
        );
    }

    // The host closing its end must not drop the bytes the guest has no credit
    // for yet.
    #[test]
    fn host_close_delivers_the_backlog_before_the_shutdown() {
        let mem = mem_of(0x10000);
        let (mut dev, port, peer) = fixture_with_connection(&mem, 4096);

        assert!(!dev.host_data(&mem, port, &[b'q'; 6000]));
        close(peer);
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
        let mut dev = Fixture::new();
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

    /// Returns a fixture with one accepted connection whose host socket is
    /// full, with the socket's peer and the number of bytes that filled it.
    ///
    /// No RX queue is programmed, so the muxer's control packets stay in
    /// `pending`, which starts out empty.
    fn host_socket_full() -> (Fixture, u32, UnixStream, usize) {
        let mem = mem_of(0x1000);
        let mut dev = Fixture::new();
        let (dev_side, peer) = UnixStream::pair().unwrap();
        let mut filler = dev_side.try_clone().unwrap();
        let port = dev.add_connection(dev_side).unwrap();
        dev.connect(&mem, port);
        transmit(&mut dev, &mem, &packet(OP_RESPONSE, port, &[]));
        dev.muxer.pending.clear();

        // A blocking socket would hang the fill below and the worker's sends.
        // SAFETY: F_GETFL reads the flags of a descriptor `filler` owns.
        let flags = unsafe { libc::fcntl(filler.as_raw_fd(), libc::F_GETFL) };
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

    #[test]
    fn guest_bytes_wait_for_a_full_host_socket_and_hold_back_credit() {
        let mem = mem_of(0x1000);
        let (mut dev, port, mut peer, filled) = host_socket_full();
        assert!(dev.muxer.connections[&port].to_host.is_empty());

        transmit(&mut dev, &mem, &packet(OP_RW, port, b"held"));
        assert_eq!(
            dev.muxer.connections[&port].fwd_cnt, 0,
            "credit for bytes not sent"
        );
        assert!(dev.muxer.pending.is_empty(), "a credit update went out");
        assert_eq!(dev.muxer.connections[&port].to_host, b"held");

        // The host reads what filled its socket, and the next send flushes.
        assert!(recv(&mut peer, filled).is_some());
        assert!(dev.send_to_host(&mem, port));
        assert_eq!(recv(&mut peer, 4).as_deref(), Some(&b"held"[..]));
        let update = Hdr::parse(&dev.muxer.pending.pop_front().unwrap()).unwrap();
        assert_eq!((update.op, update.fwd_cnt), (OP_CREDIT_UPDATE, 4));
        assert!(dev.muxer.connections[&port].to_host.is_empty());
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
        let (mut dev, port, mut peer) = fixture_with_connection(&mem, GUEST_BUF_ALLOC);
        transmit(&mut dev, &mem, &packet(OP_RW, port, b"abc"));
        assert_eq!(recv(&mut peer, 3).as_deref(), Some(&b"abc"[..]));

        let over = vec![0u8; HOST_BUF_ALLOC as usize + 1];
        transmit(&mut dev, &mem, &packet(OP_RW, port, &over));
        let rst = last_delivered(&mem);
        assert_eq!((rst.op, rst.fwd_cnt), (OP_RST, 3));
    }

    // Once the host has gone, the guest's bytes are credited and dropped, and a
    // shutdown of its sends stops its writes at once. The reset waits for the
    // host's EOF, since the socket may still hold host bytes.
    #[test]
    fn guest_write_to_a_closed_host_shuts_down_the_guests_sends() {
        let mem = mem_of(0x10000);
        let (mut dev, port, peer) = fixture_with_connection(&mem, GUEST_BUF_ALLOC);
        close(peer);

        transmit(&mut dev, &mem, &packet(OP_RW, port, b"late"));
        let hdrs = delivered_hdrs(&mem);
        assert_eq!(
            hdrs.iter()
                .map(|h| (h.op, h.flags, h.fwd_cnt))
                .collect::<Vec<_>>(),
            [(OP_SHUTDOWN, SHUTDOWN_RCV, 4)],
            "the shutdown carries no credit for the dropped bytes"
        );

        // A later write is credited and dropped, and the host's EOF brings the
        // reset.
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
        let (mut dev, port, peer) = fixture_with_connection(&mem, 4096);
        assert!(!dev.host_data(&mem, port, &[b'q'; 6000]));
        close(peer);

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
        assert!(
            !dev.send_to_host(&mem, port),
            "the connection outlived the guest's tail"
        );
        assert!(!dev.muxer.connections.contains_key(&port));
        assert_eq!(recv(&mut peer, 4).as_deref(), Some(&b"tail"[..]));
        assert_eq!(peer.read(&mut [0u8; 1]).unwrap(), 0, "the host saw EOF");
    }

    // A host that closed both halves with guest bytes still waiting for it ends
    // both directions. The bytes stay with the connection, whose failed send
    // drops them and the connection.
    #[test]
    fn host_close_leaves_guest_bytes_to_the_next_send() {
        let mem = mem_of(0x1000);
        let (mut dev, port, peer, _) = host_socket_full();
        transmit(&mut dev, &mem, &packet(OP_RW, port, b"reply"));
        close(peer);
        assert!(
            !dev.record_host_eof(&mem, port),
            "a full close read as half"
        );
        let shutdown = Hdr::parse(&dev.muxer.pending.pop_front().unwrap()).unwrap();
        assert_eq!((shutdown.op, shutdown.flags), (OP_SHUTDOWN, SHUTDOWN_BOTH));
        // A Linux guest with nothing left to read answers a full shutdown with
        // `OP_RST` at once.
        transmit(&mut dev, &mem, &packet(OP_RST, port, &[]));
        assert!(
            dev.muxer.connections.contains_key(&port),
            "the connection went before the send"
        );

        assert!(!dev.send_to_host(&mem, port));
        assert!(!dev.muxer.connections.contains_key(&port));
        assert!(
            dev.muxer.pending.is_empty(),
            "a packet went to a guest that reset"
        );
    }

    // A Linux guest resets its closed socket after a timeout, which can come
    // before the host has taken the guest's bytes.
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
        assert!(!dev.send_to_host(&mem, port));
        assert_eq!(recv(&mut peer, 4).as_deref(), Some(&b"tail"[..]));
        assert!(
            dev.muxer.pending.is_empty(),
            "a credit update or a reset went back to a guest that reset"
        );
    }

    // Without our reset a Linux guest holds its closed socket until a timeout,
    // then resets it on its own.
    #[test]
    fn guest_close_gets_a_reset_once_its_bytes_are_out() {
        let mem = mem_of(0x10000);
        let (mut dev, port, mut peer) = fixture_with_connection(&mem, GUEST_BUF_ALLOC);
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
        let (mut dev, port, mut peer) = fixture_with_connection(&mem, GUEST_BUF_ALLOC);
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
        assert!(dev.send_to_host(&mem, port), "the host still reads");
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
        let (mut dev, port, mut peer) = fixture_with_connection(&mem, GUEST_BUF_ALLOC);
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
        assert!(!dev.host_data(&mem, port, b"answer"));
        assert_eq!(
            delivered_since_request(&mem).last(),
            Some(&(OP_RW, 6)),
            "the host bytes did not reach the guest"
        );

        // The host closes too, so the connection ends without a reset.
        close(peer);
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
        assert!(dev.send_to_host(&mem, port));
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
        let (mut dev, port, mut peer) = fixture_with_connection(&mem, GUEST_BUF_ALLOC);
        transmit(&mut dev, &mem, &packet(OP_RW, port, b"hi"));
        assert_eq!(recv(&mut peer, 2).as_deref(), Some(&b"hi"[..]));
        assert!(!dev.host_data(&mem, port, b"REQ\n"));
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
        let (mut dev, port, mut peer) = fixture_with_connection(&mem, GUEST_BUF_ALLOC);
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
        let (mut dev, port, peer) = fixture_with_connection(&mem, GUEST_BUF_ALLOC);
        peer.shutdown(Shutdown::Write).unwrap();
        dev.record_host_eof(&mem, port);
        assert_eq!(last_delivered(&mem).flags, SHUTDOWN_SEND);

        close(peer);
        transmit(&mut dev, &mem, &packet(OP_RW, port, b"late"));
        assert_eq!(last_delivered(&mem).op, OP_RST);
        assert!(!dev.muxer.connections.contains_key(&port));
        assert_eq!(resets_delivered(&mem), 1);
    }

    #[test]
    fn guest_rst_after_a_half_close_ends_the_connection() {
        let mem = mem_of(0x10000);
        let (mut dev, port, mut peer) = fixture_with_connection(&mem, GUEST_BUF_ALLOC);
        transmit(&mut dev, &mem, &shutdown_from_guest(port, SHUTDOWN_SEND));
        assert!(dev.muxer.connections.contains_key(&port));
        transmit(&mut dev, &mem, &packet(OP_RST, port, &[]));
        assert!(!dev.muxer.connections.contains_key(&port));
        assert_eq!(peer.read(&mut [0u8; 1]).unwrap(), 0, "the host saw EOF");
        assert_eq!(resets_delivered(&mem), 0);
    }

    // A read stopped at a full backlog stays stopped too.
    #[test]
    fn guest_shut_rd_keeps_a_stopped_read_stopped() {
        let mem = mem_of(0x10000);
        let (mut dev, port, _peer) = fixture_with_connection(&mem, 0);
        fill_until_stalled(&mut dev, &mem, port);
        transmit(&mut dev, &mem, &shutdown_from_guest(port, SHUTDOWN_RCV));
        assert!(dev.muxer.connections[&port].backlog.is_empty());
        assert!(!dev.muxer.wants_host_data(port), "the read goes on");

        transmit(&mut dev, &mem, &shutdown_from_guest(port, SHUTDOWN_SEND));
        assert!(!dev.muxer.connections.contains_key(&port));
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
            !dev.host_data(&mem, port, b"more"),
            "the read of host bytes stops"
        );
        assert!(dev.muxer.connections[&port].backlog.is_empty());

        assert!(recv(&mut peer, filled).is_some());
        assert!(!dev.send_to_host(&mem, port), "the connection did not end");
        assert_eq!(recv(&mut peer, 4).as_deref(), Some(&b"tail"[..]));
        assert!(!dev.muxer.connections.contains_key(&port));
    }

    // A read stopped after a guest `SHUT_RD` goes on once the guest sends
    // nothing more either.
    #[test]
    fn guest_close_after_shut_rd_resumes_the_read() {
        let mem = mem_of(0x1000);
        let (mut dev, port, _peer, _filled) = host_socket_full();
        transmit(&mut dev, &mem, &packet(OP_RW, port, b"tail"));
        transmit(&mut dev, &mem, &shutdown_from_guest(port, SHUTDOWN_RCV));
        assert!(dev.host_data(&mem, port, b"more"), "the read goes on");

        transmit(&mut dev, &mem, &shutdown_from_guest(port, SHUTDOWN_SEND));
        assert!(
            dev.muxer.connections.contains_key(&port),
            "the tail was dropped"
        );
        assert!(dev.muxer.wants_host_data(port), "the read stays stopped");
    }

    // A connection dropped while the host is half open, as on a device reset,
    // gives the host its EOF.
    #[test]
    fn dropping_a_half_closed_connection_ends_the_host_side() {
        let mem = mem_of(0x10000);
        let (mut dev, port, mut peer) = fixture_with_connection(&mem, GUEST_BUF_ALLOC);
        // macOS refuses the timeout on a stream that has been shut down.
        peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        peer.shutdown(Shutdown::Write).unwrap();
        assert!(dev.record_host_eof(&mem, port), "the host is half open");

        dev.muxer.clear();
        assert!(
            matches!(peer.read(&mut [0u8; 1]), Ok(0)),
            "the host saw no EOF"
        );
    }

    // A guest that reads nothing more needs no word of a host half-close. A
    // later full close tells it that the host receives nothing more, so its
    // sends fail.
    #[test]
    fn guest_shut_rd_hears_only_of_a_full_host_close() {
        let mem = mem_of(0x10000);
        let (mut dev, port, peer) = fixture_with_connection(&mem, GUEST_BUF_ALLOC);
        transmit(&mut dev, &mem, &shutdown_from_guest(port, SHUTDOWN_RCV));
        peer.shutdown(Shutdown::Write).unwrap();
        assert!(dev.record_host_eof(&mem, port), "the host is half open");
        assert!(
            delivered_hdrs(&mem).is_empty(),
            "a needless shutdown went out"
        );

        close(peer);
        dev.record_host_hung_up(&mem, port);
        let last = last_delivered(&mem);
        assert_eq!((last.op, last.flags), (OP_SHUTDOWN, SHUTDOWN_BOTH));
        assert!(!dev.muxer.connections.contains_key(&port));
        assert_eq!(delivered_hdrs(&mem).len(), 1);
    }

    // The host closes while the guest still reads its backlog. The shutdown
    // after the last byte says so, rather than leaving it to the watch.
    #[test]
    fn host_close_while_the_backlog_drains_goes_out_with_the_shutdown() {
        let mem = mem_of(0x10000);
        let (mut dev, port, peer) = fixture_with_connection(&mem, 4096);
        assert!(!dev.host_data(&mem, port, &[b'q'; 6000]));
        peer.shutdown(Shutdown::Write).unwrap();
        assert!(dev.record_host_eof(&mem, port), "the host is half open");
        close(peer);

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
        close(theirs);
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
    fn connected_with_three_buffers(mem: &GuestRam) -> (Fixture, u32, UnixStream) {
        let mut dev = Fixture::new();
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
        let mut dev = Fixture::new();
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
        let mut dev = Fixture::new();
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

    // A connection dropped before the guest was asked for it leaves the guest
    // nothing: a reset would be for a port it never heard of.
    #[test]
    fn connection_removed_before_it_is_offered_sends_no_reset() {
        let (ours, _theirs) = UnixStream::pair().unwrap();
        let mut muxer = Muxer::new();
        let port = muxer.add_connection(ours).unwrap();

        muxer.remove(port);

        assert_eq!(muxer.len(), 0);
        assert!(!muxer.has_packet());
    }
}
