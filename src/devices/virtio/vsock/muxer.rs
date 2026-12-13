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
#[cfg(windows)]
use std::io::Read;
use std::io::{self, Write};
use std::net::Shutdown;
#[cfg(unix)]
use std::os::fd::{AsFd, AsRawFd};
#[cfg(unix)]
use std::time::Instant;

use super::packet::{
    Hdr, AGENT_PORT, GUEST_CID, HDR_LEN, HOST_CID, OP_CREDIT_REQUEST, OP_CREDIT_UPDATE, OP_REQUEST,
    OP_RESPONSE, OP_RST, OP_RW, OP_SHUTDOWN, SHUTDOWN_BOTH, SHUTDOWN_RCV, SHUTDOWN_SEND,
    TYPE_STREAM,
};
#[cfg(unix)]
use crate::poll::{Interest, Poll};
use crate::unix_socket::UnixStream;

/// The credit we advertise to the guest, which is how many guest bytes may wait
/// for the host socket on one connection.
pub(super) const HOST_BUF_ALLOC: u32 = 64 * 1024;
/// The payload a Linux guest's receive buffer holds, which Linux spells
/// `VIRTIO_VSOCK_DEFAULT_RX_BUF_SIZE`.
pub(super) const RX_BUFFER_PAYLOAD: usize = 4096;

/// What a read of a connection's host socket is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ReadMode {
    /// No read: the host sent its last byte, the guest has not accepted the
    /// connection or has no credit left, or it receives nothing more while it
    /// still sends to a host that has not closed.
    Wait,
    /// The guest takes nothing now, and the host sends nothing more. The socket
    /// is peeked for its end, and no byte is taken off it.
    Probe,
    /// The guest takes up to this many bytes.
    Deliver(usize),
    /// The guest receives nothing more, and the bytes are dropped so the host
    /// is read to its end.
    Discard,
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

/// The most resets for the guest's own connection requests that wait for a
/// receive buffer.
///
/// The device refuses each request of the guest with a reset, and nothing else
/// limits how many a guest sends. A request past the bound gets no reset, and
/// the guest's connect ends in its own timeout.
pub(super) const MAX_PENDING_REPLIES: usize = 256;

/// The most control packets that wait for one connection.
///
/// A connection queues its request, at most one credit update, and the packets
/// that tell the guest how it ended.
#[cfg(all(test, unix))]
pub(super) const MAX_PACKETS_PER_CONNECTION: usize = 5;

/// A control packet that waits for a receive buffer.
enum Pending {
    /// A packet of the connection on a host port.
    Packet {
        /// The host port.
        port: u32,
        /// The packet, which is a header.
        header: Hdr,
    },
    /// The reset that answers a connection request of the guest.
    Reply(Vec<u8>),
    /// The credit update of the connection on a host port.
    Credit(u32),
}

/// The host port of a run's first connection.
const FIRST_HOST_PORT: u32 = 40000;

/// The most bytes [`end_stream`] takes off a socket.
const MAX_DISCARD_LEN: usize = 1024 * 1024;

/// What the poll reported of a connection's host end.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum HostEnd {
    /// Nothing: the host may still send and receive.
    Open,
    /// The host sends nothing more.
    Finished,
    /// The host neither sends nor receives, or the stream failed.
    Closed,
}

/// One exec session: a host Unix stream mapped to a guest vsock stream.
pub(super) struct Connection {
    /// The host stream, in non-blocking mode. Dropping the connection closes
    /// it.
    pub(super) stream: UnixStream,
    /// Where the connection is in the handshake.
    pub(super) state: ConnectionState,
    /// Our `fwd_cnt`, the guest bytes the host socket took or that were dropped
    /// for a host that had gone.
    pub(super) fwd_cnt: u32,
    /// Guest bytes the host socket has not taken yet.
    pub(super) to_host: VecDeque<u8>,
    /// Whether the host's end was found on the socket, so the host sends
    /// nothing more.
    pub(super) host_eof: bool,
    /// Whether the host stream can neither read nor write.
    ///
    /// A host that shut down only its write half still reads.
    pub(super) host_hung_up: bool,
    /// What the poll reported of the host's end.
    pub(super) host_end: HostEnd,
    /// Whether a send to the host failed because the host has gone.
    pub(super) host_gone: bool,
    /// Whether the host stream's write half was shut down.
    pub(super) host_write_shut: bool,
    /// Whether the guest receives nothing more.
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
    /// The host bytes sent to the guest.
    pub(super) tx_cnt: u32,
    /// Whether a credit update waits for a receive buffer.
    credit_queued: bool,
}

impl Drop for Connection {
    fn drop(&mut self) {
        end_stream(&self.stream);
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

/// The connections between host clients and the guest's agent, and the control
/// packets framed for the guest.
///
/// It touches no queue, and it reads no host byte for the guest.
pub(super) struct Muxer {
    /// The control packets for the guest that wait for a receive buffer.
    pending: VecDeque<Pending>,
    /// How many of them are [`Pending::Reply`].
    replies: usize,
    /// The live connections, keyed by host port.
    pub(super) connections: HashMap<u32, Connection>,
    /// The host ports of the dropped connections whose packets still wait, with
    /// the number of those packets. Each keeps its place among the connections
    /// until the guest has been sent them.
    departed: HashMap<u32, usize>,
    /// The host port the next connection gets.
    next_port: u32,
}

impl Muxer {
    /// Returns a muxer with no connection.
    pub(super) fn new() -> Self {
        Self {
            pending: VecDeque::new(),
            replies: 0,
            connections: HashMap::new(),
            departed: HashMap::new(),
            next_port: FIRST_HOST_PORT,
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
        if let Err(e) = stream.set_nonblocking(true) {
            end_stream(&stream);
            return Err(e);
        }
        let port = self.allocate_port();
        self.connections.insert(
            port,
            Connection {
                stream,
                state: ConnectionState::New,
                fwd_cnt: 0,
                to_host: VecDeque::new(),
                host_eof: false,
                host_hung_up: false,
                host_end: HostEnd::Open,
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
                credit_queued: false,
            },
        );
        Ok(port)
    }

    /// Returns a host port no connection has.
    ///
    /// The counter starts again at [`FIRST_HOST_PORT`] when it wraps, since the
    /// worker's poll reports a connection by its port and takes the low values
    /// for its other tokens.
    fn allocate_port(&mut self) -> u32 {
        loop {
            let port = self.next_port;
            self.next_port = port.checked_add(1).unwrap_or(FIRST_HOST_PORT);
            if !self.connections.contains_key(&port) {
                return port;
            }
        }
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
        self.pending.push_back(Pending::Packet {
            port: host_port,
            header: hdr,
        });
    }

    /// Returns what a read of the host socket of `host_port` is for now.
    pub(super) fn read_mode(&self, host_port: u32) -> ReadMode {
        let Some(connection) = self.connections.get(&host_port) else {
            return ReadMode::Wait;
        };
        if connection.host_eof {
            return ReadMode::Wait;
        }
        if connection.guest_rcv_shut {
            return if connection.guest_send_shut || connection.host_end == HostEnd::Closed {
                ReadMode::Discard
            } else {
                ReadMode::Wait
            };
        }
        match connection.credit() {
            credit if connection.state == ConnectionState::Connected && credit > 0 => {
                ReadMode::Deliver(credit as usize)
            }
            _ if connection.host_end != HostEnd::Open => ReadMode::Probe,
            _ => ReadMode::Wait,
        }
    }

    /// Returns whether the poll reported that the host of `host_port` sends
    /// nothing more.
    pub(super) fn is_host_finished(&self, host_port: u32) -> bool {
        self.connections
            .get(&host_port)
            .is_some_and(|connection| connection.host_end != HostEnd::Open)
    }

    /// Records that the poll reported that the host of `host_port` sends
    /// nothing more.
    ///
    /// [`read_mode`](Self::read_mode) then returns [`ReadMode::Probe`] while
    /// the guest takes nothing.
    pub(super) fn record_host_finished(&mut self, host_port: u32) {
        if let Some(connection) = self.connections.get_mut(&host_port) {
            if connection.host_end == HostEnd::Open {
                connection.host_end = HostEnd::Finished;
            }
        }
    }

    /// Returns the header of an `OP_RW` packet that carries `len` host bytes of
    /// `host_port` to the guest.
    ///
    /// The bytes count against the guest's credit.
    ///
    /// # Panics
    ///
    /// Panics if the connection is gone.
    pub(super) fn rw_header(&mut self, host_port: u32, len: usize) -> [u8; HDR_LEN] {
        let connection = self
            .connections
            .get_mut(&host_port)
            .expect("the connection a read is for should be there");
        connection.tx_cnt = connection.tx_cnt.wrapping_add(len as u32);
        Hdr {
            src_cid: HOST_CID,
            dst_cid: GUEST_CID,
            src_port: host_port,
            dst_port: AGENT_PORT,
            len: len as u32,
            typ: TYPE_STREAM,
            op: OP_RW,
            buf_alloc: HOST_BUF_ALLOC,
            fwd_cnt: connection.fwd_cnt,
            ..Hdr::default()
        }
        .to_bytes()
    }

    /// Returns the host port and the host stream of each connection.
    #[cfg(windows)]
    pub(super) fn streams(&self) -> impl Iterator<Item = (u32, &UnixStream)> {
        self.connections
            .iter()
            .map(|(&port, connection)| (port, &connection.stream))
    }

    /// Returns the host stream of `host_port`.
    pub(super) fn stream(&self, host_port: u32) -> Option<&UnixStream> {
        self.connections
            .get(&host_port)
            .map(|connection| &connection.stream)
    }

    /// Records that the host of `host_port` closed its end.
    ///
    /// A guest that receives nothing more hears of the close only once the
    /// socket is read to its end, so [`read_mode`](Self::read_mode) then
    /// discards the host's bytes. The close of a host that had already sent its
    /// last byte is recorded by
    /// [`record_host_hung_up`](Self::record_host_hung_up).
    pub(super) fn record_host_closed(&mut self, host_port: u32) {
        if let Some(connection) = self.connections.get_mut(&host_port) {
            connection.host_end = HostEnd::Closed;
        }
        self.record_host_hung_up(host_port);
    }

    /// Returns the number of control packets that wait for the guest.
    #[cfg(all(test, unix))]
    pub(super) fn pending_count(&self) -> usize {
        self.pending.len()
    }

    /// Returns whether a control packet waits for the guest.
    pub(super) fn has_packet(&self) -> bool {
        !self.pending.is_empty()
    }

    /// Takes the next control packet for the guest.
    ///
    /// A packet of a connection that is still there gets the connection's
    /// `fwd_cnt` of this moment, so the counts the guest receives never go
    /// back.
    pub(super) fn take_packet(&mut self) -> Option<Vec<u8>> {
        loop {
            match self.pending.pop_front()? {
                Pending::Packet { port, header } => {
                    if let Some(left) = self.departed.get_mut(&port) {
                        *left -= 1;
                        if *left == 0 {
                            self.departed.remove(&port);
                        }
                    }
                    let fwd_cnt = self
                        .connections
                        .get(&port)
                        .map_or(header.fwd_cnt, |connection| connection.fwd_cnt);
                    return Some(Hdr { fwd_cnt, ..header }.to_bytes().to_vec());
                }
                Pending::Reply(bytes) => {
                    self.replies -= 1;
                    return Some(bytes);
                }
                // The update of a connection that has gone is not sent.
                Pending::Credit(port) => {
                    if let Some(connection) = self.connections.get_mut(&port) {
                        connection.credit_queued = false;
                        return Some(Self::control_packet(
                            port,
                            OP_CREDIT_UPDATE,
                            0,
                            connection.fwd_cnt,
                        ));
                    }
                }
            }
        }
    }

    /// Returns the number of connections.
    #[cfg(all(test, unix))]
    pub(super) fn len(&self) -> usize {
        self.connections.len()
    }

    /// Returns the number of places taken among the connections: the live
    /// ones, and the dropped ones whose packets still wait for the guest.
    pub(super) fn places_taken(&self) -> usize {
        self.connections.len() + self.departed.len()
    }

    /// Drops connection `host_port`, with no word to the guest.
    ///
    /// It keeps its place until the guest has been sent the packets that wait
    /// for it.
    pub(super) fn remove(&mut self, host_port: u32) {
        if self.connections.remove(&host_port).is_none() {
            return;
        }
        let waiting = self
            .pending
            .iter()
            .filter(|pending| matches!(pending, Pending::Packet { port, .. } if *port == host_port))
            .count();
        if waiting > 0 {
            self.departed.insert(host_port, waiting);
        }
    }

    /// Drops every connection and every control packet for the guest.
    pub(super) fn clear(&mut self) {
        self.pending.clear();
        self.replies = 0;
        self.connections.clear();
        self.departed.clear();
    }

    /// Records that the host's end was found on the socket of `host_port`.
    ///
    /// Returns whether the connection is there.
    pub(super) fn record_host_eof(&mut self, host_port: u32) -> bool {
        let Some(connection) = self.connections.get_mut(&host_port) else {
            return false;
        };
        connection.host_eof = true;
        // The poll reports a close once, and it may have reported it before the
        // host's end was found.
        connection.host_hung_up =
            connection.host_end == HostEnd::Closed || peer_hung_up(&connection.stream);
        self.settle(host_port);
        true
    }

    /// Records that the half-open host of `host_port` has closed its end.
    pub(super) fn record_host_hung_up(&mut self, host_port: u32) {
        let Some(connection) = self.connections.get_mut(&host_port) else {
            return;
        };
        if !connection.host_half_open() {
            return;
        }
        connection.host_hung_up = true;
        self.settle(host_port);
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
        if guest_open && connection.host_eof && connection.told != SHUTDOWN_BOTH {
            if connection.host_gone {
                connection.reset_sent = true;
                let header = Self::control_header(host_port, OP_RST, 0, connection.fwd_cnt);
                self.pending.push_back(Pending::Packet {
                    port: host_port,
                    header,
                });
            } else {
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
                    let header = Self::control_header(
                        host_port,
                        OP_SHUTDOWN,
                        connection.told,
                        connection.fwd_cnt,
                    );
                    self.pending.push_back(Pending::Packet {
                        port: host_port,
                        header,
                    });
                }
            }
        }
        if connection.to_guest_done() && connection.to_host_done() {
            if !connection.guest_reset && !connection.reset_sent {
                let packet = if connection.guest_full_close() {
                    Some(Self::control_header(
                        host_port,
                        OP_RST,
                        0,
                        connection.fwd_cnt,
                    ))
                } else if connection.told != SHUTDOWN_BOTH {
                    Some(Self::control_header(
                        host_port,
                        OP_SHUTDOWN,
                        SHUTDOWN_BOTH,
                        connection.fwd_cnt,
                    ))
                } else {
                    None
                };
                self.pending.extend(packet.map(|header| Pending::Packet {
                    port: host_port,
                    header,
                }));
            }
            self.remove(host_port);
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
        // The `OP_SHUTDOWN` carries the credit for the dropped bytes. No other
        // guest needs one: it sends nothing more, already knows that the host
        // receives nothing more, or gets the reset that `settle` sends right
        // away, which carries the credit too.
        let reset_due = connection.host_eof;
        let guest_sends = !connection.guest_send_shut && !connection.reset_sent;
        if guest_sends && connection.told & SHUTDOWN_RCV == 0 && !reset_due {
            connection.told |= SHUTDOWN_RCV;
            let header =
                Self::control_header(host_port, OP_SHUTDOWN, SHUTDOWN_RCV, connection.fwd_cnt);
            self.pending.push_back(Pending::Packet {
                port: host_port,
                header,
            });
        }
        self.settle(host_port);
    }

    /// Returns the header of a packet from host port `host_port` to the agent,
    /// with `fwd_cnt` as our credit.
    ///
    /// A Linux guest takes the credit of every header it receives. A stale
    /// `fwd_cnt` on a connection the guest still writes to stops its writes.
    fn control_header(host_port: u32, op: u16, flags: u32, fwd_cnt: u32) -> Hdr {
        Hdr {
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
        }
    }

    /// Returns a header-only packet, as
    /// [`control_header`](Self::control_header) frames it.
    pub(super) fn control_packet(host_port: u32, op: u16, flags: u32, fwd_cnt: u32) -> Vec<u8> {
        Self::control_header(host_port, op, flags, fwd_cnt)
            .to_bytes()
            .to_vec()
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
            self.queue_credit_update(host_port);
        }
        self.settle(host_port);
        self.connections.contains_key(&host_port)
    }

    /// Returns whether `h` is a stream header from the guest to the host.
    ///
    /// The guest chooses every field, so a header that fails is forged.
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
        // the guest half of one is always the agent. A packet from another
        // source port is not part of a connection we opened.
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
                // Only a connection we offered may be accepted, and only once.
                // Otherwise the guest could mark any port connected and then
                // write to it.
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
                    Drop,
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
                            Relay::Drop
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
                    Relay::Drop => self.queue_credit_update(port),
                    Relay::Overrun => {
                        let fwd_cnt = self
                            .connections
                            .get(&port)
                            .map_or(0, |connection| connection.fwd_cnt);
                        let header = Self::control_header(port, OP_RST, 0, fwd_cnt);
                        self.pending.push_back(Pending::Packet { port, header });
                        self.remove(port);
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
                    }
                    if flags & SHUTDOWN_SEND != 0 {
                        connection.guest_send_shut = true;
                    }
                    self.settle(port);
                }
            }
            OP_REQUEST => {
                // The device refuses every connection request of the guest.
                let hdr = Hdr {
                    src_cid: HOST_CID,
                    dst_cid: GUEST_CID,
                    src_port: header.dst_port,
                    dst_port: header.src_port,
                    typ: TYPE_STREAM,
                    op: OP_RST,
                    ..Hdr::default()
                };
                if self.replies < MAX_PENDING_REPLIES {
                    self.pending
                        .push_back(Pending::Reply(hdr.to_bytes().to_vec()));
                    self.replies += 1;
                }
            }
            // Only a connection the guest accepted is answered, so credit
            // updates cannot be used to probe which host ports exist.
            OP_CREDIT_REQUEST
                if self
                    .connections
                    .get(&port)
                    .is_some_and(|connection| connection.state == ConnectionState::Connected) =>
            {
                self.queue_credit_update(port);
            }
            // The credit itself was taken above.
            _ => {}
        }
    }

    /// Queues an `OP_CREDIT_UPDATE` for `host_port`, unless one waits already.
    ///
    /// The update carries the count of the moment it is taken, so one is
    /// enough.
    pub(super) fn queue_credit_update(&mut self, host_port: u32) {
        let Some(connection) = self.connections.get_mut(&host_port) else {
            return;
        };
        if !std::mem::replace(&mut connection.credit_queued, true) {
            self.pending.push_back(Pending::Credit(host_port));
        }
    }
}

/// Ends `stream`, which is about to close, so that its client reads the end of
/// the stream.
///
/// The stream is shut down in both directions. The client then reads the end
/// even while another process holds a copy of the descriptor, as a child does
/// between its fork and its exec. The bytes nobody read are then taken off the
/// socket: Linux fails the client's next read with `ECONNRESET` when a socket
/// closes with bytes in its receive queue. The read does not wait, and it stops
/// at [`MAX_DISCARD_LEN`], so a client that wrote much does not hold the
/// worker.
#[cfg(unix)]
pub(super) fn end_stream(stream: &UnixStream) {
    if stream.shutdown(Shutdown::Both).is_err() {
        let _ = stream.shutdown(Shutdown::Write);
        let _ = stream.shutdown(Shutdown::Read);
    }
    let mut buffer = [0u8; 16 * 1024];
    let mut taken = 0;
    while taken < MAX_DISCARD_LEN {
        // SAFETY: the buffer is live for its whole length, and `MSG_DONTWAIT`
        // keeps the call from waiting on a stream that is still blocking.
        let read = unsafe {
            libc::recv(
                stream.as_raw_fd(),
                buffer.as_mut_ptr().cast(),
                buffer.len(),
                libc::MSG_DONTWAIT,
            )
        };
        match read {
            n if n > 0 => taken += n as usize,
            0 => break,
            _ if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted => {}
            _ => break,
        }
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
/// A failed poll reads as a half-close.
#[cfg(unix)]
pub(super) fn peer_hung_up(stream: &UnixStream) -> bool {
    let mut poll = Poll::new();
    let token = poll.add(stream.as_fd(), Interest::WRITABLE);
    poll.wait_deadline(Some(Instant::now()))
        .is_ok_and(|ready| ready.is_hung_up(token) || ready.is_error(token))
}

/// Returns whether the host of `stream` has sent its last byte and the socket
/// holds none of them, without taking a byte off the socket.
///
/// A socket that cannot be looked at counts as ended, as a read that fails
/// does.
#[cfg(unix)]
pub(super) fn host_has_ended(stream: &UnixStream) -> bool {
    let mut byte = 0u8;
    // SAFETY: `recv` writes at most 1 byte, into `byte`, which is live.
    let peeked = unsafe {
        libc::recv(
            stream.as_raw_fd(),
            std::ptr::from_mut(&mut byte).cast(),
            1,
            libc::MSG_PEEK | libc::MSG_DONTWAIT,
        )
    };
    match peeked {
        0 => true,
        n if n > 0 => false,
        _ => !matches!(
            io::Error::last_os_error().kind(),
            io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
        ),
    }
}

/// Ends `stream`, which is about to close, as the Unix `end_stream` does.
///
/// A Windows stream is nonblocking from its accept, so a plain read takes the
/// bytes nobody read without waiting.
#[cfg(windows)]
pub(super) fn end_stream(stream: &UnixStream) {
    if stream.shutdown(Shutdown::Both).is_err() {
        let _ = stream.shutdown(Shutdown::Write);
        let _ = stream.shutdown(Shutdown::Read);
    }
    let mut buffer = [0u8; 16 * 1024];
    let mut taken = 0;
    while taken < MAX_DISCARD_LEN {
        match (&*stream).read(&mut buffer) {
            Ok(0) => break,
            Ok(n) => taken += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => break,
        }
    }
}

/// Returns whether `stream` can neither read nor write, which after a read of
/// EOF means that its peer closed both halves of its end.
///
/// `WSAPoll`, asked whether the socket takes a write, reports a hangup then,
/// as a Unix poll does. The poll does not wait, and a failed poll reads as a
/// half-close.
#[cfg(windows)]
pub(super) fn peer_hung_up(stream: &UnixStream) -> bool {
    stream.hung_up()
}

/// Returns whether the host of `stream` has sent its last byte and the socket
/// holds none of them, without taking a byte off the socket.
///
/// A socket that cannot be looked at counts as ended, as a read that fails
/// does.
#[cfg(windows)]
pub(super) fn host_has_ended(stream: &UnixStream) -> bool {
    match stream.peek(&mut [0u8]) {
        Ok(0) => true,
        Ok(_) => false,
        Err(e) => !matches!(
            e.kind(),
            io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
        ),
    }
}

// The tests build connections from Unix socket pairs.
#[cfg(all(test, unix))]
mod tests {
    use std::io::Read;
    use std::net::Shutdown;
    use std::time::Duration;

    use super::super::packet::*;
    use super::super::worker::{Active, Delivery, RxChain, MAX_TX_PACKET, RX_QUEUE, TX_QUEUE};
    use super::*;
    use crate::devices::virtio::mmio::testing::{self, Rings};
    use crate::devices::virtio::{
        DescriptorChain, QUEUE_MAX_SIZE, VIRTQ_DESC_F_NEXT, VIRTQ_DESC_F_WRITE,
    };
    use crate::memory::GuestRam;

    /// Closes `stream` so that its other end sees the close at once.
    ///
    /// A child process that another test starts holds a copy of every
    /// descriptor until it execs, and a plain drop would leave the stream open
    /// in the copy.
    fn close(stream: UnixStream) {
        let _ = stream.shutdown(Shutdown::Both);
    }

    /// A muxer and the queues of an activation.
    ///
    /// A method that changes the muxer then moves its control packets to the
    /// receive queue, as a turn of the worker does. No host socket is read.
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
                let (delivery, buffer_used) = self.active.deliver(mem, &mut self.muxer);
                used |= buffer_used;
                if delivery == Delivery::Refused {
                    break;
                }
            }
            used
        }

        /// Takes at most a queue's worth of packets off `queue`, when it is the
        /// transmit queue, and then fills the receive queue.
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
        while dev.muxer.take_packet().is_some() {}

        let absent_port = live_port + 1000;
        assert!(!dev.muxer.connections.contains_key(&absent_port));
        for port in [new_port, offered_port, absent_port] {
            transmit(&mut dev, &mem, &packet(OP_CREDIT_REQUEST, port, &[]));
        }
        assert!(
            !dev.muxer.has_packet(),
            "a credit request was answered for a connection the guest never accepted"
        );

        // The accepted connection gets its answer, so the check does not refuse
        // every port.
        transmit(&mut dev, &mem, &packet(OP_CREDIT_REQUEST, live_port, &[]));
        let reply = dev
            .muxer
            .take_packet()
            .expect("the connected connection should get a credit update");
        let hdr = Hdr::parse(&reply).expect("the reply should parse");
        assert_eq!(hdr.op, OP_CREDIT_UPDATE);
        assert_eq!(hdr.src_port, live_port);
        assert_eq!(hdr.dst_port, AGENT_PORT);
        assert_eq!(hdr.buf_alloc, HOST_BUF_ALLOC);
        assert!(!dev.muxer.has_packet(), "exactly one reply");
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
            RxChain::new(&mem, chain).map(|chain| chain.segments),
            None,
            "a cycle yields no segments"
        );

        // The same descriptor with NEXT clear is an ordinary one-buffer chain.
        mem.write_u16(BASE + 12, VIRTQ_DESC_F_WRITE).unwrap();
        let chain = pop(&mut dev, &mem, RX_QUEUE, avail, 0);
        assert_eq!(
            RxChain::new(&mem, chain).map(|chain| chain.segments),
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
        while dev.muxer.take_packet().is_some() {}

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
        assert!(!dev.muxer.has_packet(), "a credit update went out");
        assert_eq!(dev.muxer.connections[&port].to_host, b"held");

        // The host reads what filled its socket, and the next send flushes.
        assert!(recv(&mut peer, filled).is_some());
        assert!(dev.send_to_host(&mem, port));
        assert_eq!(recv(&mut peer, 4).as_deref(), Some(&b"held"[..]));
        let update = Hdr::parse(&dev.muxer.take_packet().unwrap()).unwrap();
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
        assert!(!dev.muxer.has_packet());

        transmit(&mut dev, &mem, &packet(OP_RW, port, b"x"));
        assert!(!dev.muxer.connections.contains_key(&port));
        let rst = Hdr::parse(&dev.muxer.take_packet().unwrap()).unwrap();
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
        let shutdown = Hdr::parse(&dev.muxer.take_packet().unwrap()).unwrap();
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
            !dev.muxer.has_packet(),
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
            !dev.muxer.has_packet(),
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
        let shutdown = Hdr::parse(&dev.muxer.take_packet().unwrap()).unwrap();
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

    // The host stream's write half shuts down only once the host socket has
    // taken the guest's tail.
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

    /// Returns a muxer with one connection in `state`, and the socket's peer.
    fn muxer_with(state: ConnectionState) -> (Muxer, u32, UnixStream) {
        let mut muxer = Muxer::new();
        let (ours, peer) = UnixStream::pair().unwrap();
        let port = muxer.add_connection(ours).unwrap();
        let connection = muxer.connections.get_mut(&port).unwrap();
        connection.state = state;
        connection.peer_buf_alloc = GUEST_BUF_ALLOC;
        (muxer, port, peer)
    }

    // Host bytes written before the guest answers stay in the socket.
    #[test]
    fn nothing_is_read_before_the_guest_accepts() {
        for state in [ConnectionState::New, ConnectionState::Offered] {
            let (muxer, port, _peer) = muxer_with(state);
            assert_eq!(muxer.read_mode(port), ReadMode::Wait, "{state:?}");
        }
    }

    // A read takes no more than the guest has room for, so the guest's receive
    // buffer is never overrun.
    #[test]
    fn read_is_bounded_by_the_guests_credit() {
        let (mut muxer, port, _peer) = muxer_with(ConnectionState::Connected);
        assert_eq!(
            muxer.read_mode(port),
            ReadMode::Deliver(GUEST_BUF_ALLOC as usize)
        );

        let _ = muxer.rw_header(port, 1000);
        assert_eq!(
            muxer.read_mode(port),
            ReadMode::Deliver(GUEST_BUF_ALLOC as usize - 1000)
        );

        let _ = muxer.rw_header(port, GUEST_BUF_ALLOC as usize - 1000);
        assert_eq!(muxer.read_mode(port), ReadMode::Wait, "read with no credit");

        // The guest consumed 4096 bytes.
        muxer.handle_packet(&credit_packet(
            OP_CREDIT_UPDATE,
            port,
            GUEST_BUF_ALLOC,
            4096,
        ));
        assert_eq!(muxer.read_mode(port), ReadMode::Deliver(4096));
    }

    #[test]
    fn nothing_is_read_after_the_hosts_last_byte() {
        let (mut muxer, port, _peer) = muxer_with(ConnectionState::Connected);
        muxer.record_host_eof(port);
        assert_eq!(muxer.read_mode(port), ReadMode::Wait);
    }

    #[test]
    fn guest_shut_rd_stops_the_read_until_it_sends_nothing_more() {
        let (mut muxer, port, peer, _filled) = {
            let (dev, port, peer, filled) = host_socket_full();
            (dev.muxer, port, peer, filled)
        };
        muxer.handle_packet(&packet(OP_RW, port, b"tail"));
        muxer.handle_packet(&shutdown_from_guest(port, SHUTDOWN_RCV));
        assert_eq!(muxer.read_mode(port), ReadMode::Wait, "the read goes on");

        muxer.handle_packet(&shutdown_from_guest(port, SHUTDOWN_SEND));
        assert!(
            muxer.connections.contains_key(&port),
            "the tail was dropped"
        );
        assert_eq!(muxer.read_mode(port), ReadMode::Discard);
        close(peer);
    }

    // The read stops for a guest that receives nothing more and still sends. A
    // host that closes then is read to its end, or the guest goes on sending
    // into nothing.
    #[test]
    fn host_close_resumes_the_read_for_a_guest_that_receives_nothing_more() {
        let (mut muxer, port, _peer) = muxer_with(ConnectionState::Connected);
        muxer.handle_packet(&shutdown_from_guest(port, SHUTDOWN_RCV));
        assert_eq!(muxer.read_mode(port), ReadMode::Wait);

        muxer.record_host_closed(port);
        assert_eq!(muxer.read_mode(port), ReadMode::Discard);
    }

    // A child process holds a copy of every descriptor until it execs. A copy
    // of a dropped connection's descriptor does not keep the client from
    // reading the end.
    #[test]
    fn client_reads_the_end_while_a_copy_of_the_descriptor_is_open() {
        let (ours, mut theirs) = UnixStream::pair().unwrap();
        let copy = ours.try_clone().unwrap();
        let mut muxer = Muxer::new();
        let port = muxer.add_connection(ours).unwrap();
        theirs.write_all(b"unread").unwrap();

        muxer.remove(port);

        theirs.set_nonblocking(true).unwrap();
        let mut buffer = [0u8; 16];
        assert_eq!(theirs.read(&mut buffer).unwrap(), 0);
        // With the last copy closed, the bytes nobody read do not turn the end
        // into an error.
        drop(copy);
        assert_eq!(theirs.read(&mut buffer).unwrap(), 0);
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

    // A credit update waits with the host's shutdown behind it, and the host
    // takes more of the guest's bytes before the guest posts a buffer. Each
    // packet carries the count of the moment it is taken, so the shutdown does
    // not take the guest's credit back.
    #[test]
    fn counts_of_waiting_packets_do_not_go_back() {
        let (mut muxer, port, peer) = muxer_with(ConnectionState::Connected);
        muxer.connections.get_mut(&port).unwrap().fwd_cnt = 10;
        muxer.queue_credit_update(port);
        peer.shutdown(Shutdown::Write).unwrap();
        muxer.record_host_eof(port);
        muxer.connections.get_mut(&port).unwrap().fwd_cnt = 30;

        let mut counts = Vec::new();
        while let Some(packet) = muxer.take_packet() {
            let header = Hdr::parse(&packet).unwrap();
            counts.push((header.op, header.fwd_cnt));
        }

        assert_eq!(counts, [(OP_CREDIT_UPDATE, 30), (OP_SHUTDOWN, 30)]);
    }

    // The counter of host ports wraps after 2^32 connections.
    #[test]
    fn host_ports_wrap_to_the_first_port_and_skip_one_in_use() {
        let mut muxer = Muxer::new();
        let first = muxer.next_port;
        let (kept, _peer) = UnixStream::pair().unwrap();
        assert_eq!(muxer.add_connection(kept).unwrap(), first);

        muxer.next_port = u32::MAX;
        let (last, _peer) = UnixStream::pair().unwrap();
        assert_eq!(muxer.add_connection(last).unwrap(), u32::MAX);
        let (wrapped, _peer) = UnixStream::pair().unwrap();
        assert_eq!(muxer.add_connection(wrapped).unwrap(), first + 1);
    }
}
