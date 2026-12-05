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
use std::io::Write;
use std::net::Shutdown;
use std::os::fd::AsFd;
use std::os::unix::net::UnixStream;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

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
pub(super) const MAX_RW: usize = 4096;

/// Host to guest: the backlog size at which the bridge stops reading the host
/// socket for a connection.
///
/// The bridge reads 8 KiB at a time, so a backlog grows past this by at most
/// one read. A host that hung up lifts the limit. It writes nothing more, so
/// the rest of its socket goes into the backlog, bounded by the socket's
/// receive buffer.
pub(super) const HOST_BACKLOG_MAX: usize = 64 * 1024;
/// How often [`HostGate::wait`] checks whether its reader should stop
/// waiting, for a stop or a host hangup.
pub(super) const GATE_POLL: Duration = Duration::from_millis(100);

/// Where a connection is in the handshake we drove.
///
/// A real vsock stack demultiplexes by port and tracks connection state in the
/// kernel; this device is the whole stack, so it has to do that itself. The
/// guest may only advance a connection we actually offered it, and only in
/// order.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum ConnectionState {
    /// Registered by the host bridge; the guest has not been told about it.
    New,
    /// We sent `OP_REQUEST`; waiting for the guest's `OP_RESPONSE`.
    Offered,
    /// The guest accepted. Bytes may flow.
    Connected,
}

/// A wait a bridge thread does without the device lock, which the vCPU needs
/// to move the connection along.
///
/// Each connection has two. The reader's gate closes when the backlog reaches
/// `HOST_BACKLOG_MAX`, and opens when the guest has taken enough of it. It
/// stays closed while the guest receives nothing more but still sends. The
/// writer's gate is open while guest bytes wait for the host socket. Dropping
/// the connection opens both.
#[derive(Default)]
pub struct HostGate {
    /// Whether the thread has to wait.
    pub(super) closed: Mutex<bool>,
    /// The condition a waiting thread sleeps on until the gate opens.
    pub(super) opened: Condvar,
}

impl HostGate {
    pub(super) fn new_closed() -> Self {
        HostGate {
            closed: Mutex::new(true),
            opened: Condvar::new(),
        }
    }

    pub(super) fn close(&self) {
        *self.closed.lock().unwrap() = true;
    }

    pub(super) fn open(&self) {
        let mut closed = self.closed.lock().unwrap();
        if *closed {
            *closed = false;
            self.opened.notify_all();
        }
    }

    /// Blocks until the gate opens, and returns `false` if `running` returns
    /// `false` first.
    ///
    /// `running` is called on entry and then every `GATE_POLL` while the gate
    /// stays closed.
    ///
    /// The bridge readers pass `StopToken::keep_waiting` on their host socket,
    /// which turns `false` on a stop or a host hangup. They ignore the result
    /// and go back to the socket, whose poll tells the two apart. A stop ends
    /// the reader. After a hangup the reader drains what the peer left and
    /// reads EOF.
    pub fn wait(&self, mut running: impl FnMut() -> bool) -> bool {
        loop {
            if !*self.closed.lock().unwrap() {
                return true;
            }
            if !running() {
                return false;
            }
            let closed = self.closed.lock().unwrap();
            if *closed {
                let _ = self.opened.wait_timeout(closed, GATE_POLL);
            }
        }
    }

    /// Blocks until the gate opens, with no timeout.
    ///
    /// The bridge writers wait here. Dropping the connection opens the gate,
    /// and so does the bridge when it stops.
    pub fn wait_open(&self) {
        let mut closed = self.closed.lock().unwrap();
        while *closed {
            closed = self.opened.wait(closed).unwrap();
        }
    }
}

/// One exec session: a host Unix stream mapped to a guest vsock stream.
pub(super) struct Connection {
    /// The host stream, written with guest bytes.
    ///
    /// A clone of it is read elsewhere, so `Drop` shuts the stream down. A
    /// drop alone would leave the clone and the peer open.
    ///
    /// macOS refuses `Shutdown::Both` with ENOTCONN once the peer has shut down
    /// its write half, and then shuts nothing down. `Drop` shuts each half down
    /// on its own then. The write half gives the peer EOF, and a `POLLOUT` poll
    /// on our end reports `POLLHUP`, which ends
    /// [`wait_host_close`](super::wait_host_close).
    pub(super) stream: UnixStream,
    /// Where the connection is in the handshake.
    pub(super) state: ConnectionState,
    /// The guest bytes the host socket has taken, which is our `fwd_cnt`.
    pub(super) fwd_cnt: u32,
    /// Guest bytes the host socket has not taken yet.
    pub(super) to_host: VecDeque<u8>,
    /// Host bytes not yet framed for the guest.
    pub(super) backlog: VecDeque<u8>,
    /// Whether the bridge reader read EOF, so the host sends nothing more and
    /// `OP_SHUTDOWN` follows the backlog.
    pub(super) host_eof: bool,
    /// Whether the host stream can neither read nor write.
    ///
    /// The guest's `OP_SHUTDOWN` then says that the host receives nothing more
    /// either. A host that shut down only its write half still reads. It is
    /// checked at EOF, before the `OP_SHUTDOWN` that follows the backlog, and
    /// by the bridge reader while the host is half open.
    pub(super) host_hung_up: bool,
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
    /// While the guest still sends, the bridge reader waits on a closed gate
    /// and the host's writes back up. Once the guest sends nothing more either,
    /// the reader reads host bytes and drops them, so a host that writes before
    /// it reads gets to the guest's last bytes.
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
    /// The gate the bridge reader waits on while the backlog is full.
    pub(super) reader_gate: Arc<HostGate>,
    /// The gate the bridge writer waits on until `to_host` has bytes.
    pub(super) writer_gate: Arc<HostGate>,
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
    /// Linux holds such a socket until the peer's `OP_RST` arrives, and resets
    /// it on its own only after 8 s. A guest `OP_RST` sets both flags too, so
    /// the callers check `guest_reset` first.
    pub(super) fn guest_full_close(&self) -> bool {
        self.guest_rcv_shut && self.guest_send_shut
    }

    /// Returns whether the host shut down only its write half, so it can still
    /// close its end with no event the device sees.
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

impl Drop for Connection {
    // The bridge threads still waiting on this connection go back to its
    // socket, which is shut down here, and end.
    fn drop(&mut self) {
        if self.stream.shutdown(Shutdown::Both).is_err() {
            let _ = self.stream.shutdown(Shutdown::Write);
            let _ = self.stream.shutdown(Shutdown::Read);
        }
        self.reader_gate.open();
        self.writer_gate.open();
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
                reader_gate: Arc::default(),
                writer_gate: Arc::new(HostGate::new_closed()),
            },
        );
        Ok(port)
    }

    /// Returns whether connection `host_port` is registered.
    pub(super) fn has_connection(&self, host_port: u32) -> bool {
        self.connections.contains_key(&host_port)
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

    /// Returns the gate the reader of `host_port` waits on, closed, when it
    /// should read no more from the host socket for now.
    ///
    /// That is while the backlog is full, and while a guest that receives
    /// nothing more still sends.
    pub(super) fn reader_gate(&mut self, host_port: u32) -> Option<Arc<HostGate>> {
        let connection = self.connections.get(&host_port)?;
        let read_on = if connection.guest_rcv_shut {
            connection.guest_send_shut
        } else {
            connection.backlog.len() < HOST_BACKLOG_MAX
        };
        if read_on {
            return None;
        }
        connection.reader_gate.close();
        Some(Arc::clone(&connection.reader_gate))
    }

    /// Records that the host of `host_port` sends nothing more, and returns
    /// whether the connection is there.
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
                // which `wait_host_close` watches for, so the vCPU does not
                // poll the host stream on each of its packets.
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

    /// Records that the host end of `host_port` has gone, as
    /// [`VirtioVsock::host_gone`](super::VirtioVsock::host_gone) does, without
    /// filling the receive queue.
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
        connection.writer_gate.close();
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

    /// Drops connection `host_port`, queues the guest's `OP_RST` unless one
    /// went either way already, and returns whether the connection was there.
    pub(super) fn give_up(&mut self, host_port: u32) -> bool {
        let Some(connection) = self.connections.remove(&host_port) else {
            return false;
        };
        if !connection.guest_reset && !connection.reset_sent {
            let rst = Self::control_packet(host_port, OP_RST, 0, connection.fwd_cnt);
            self.pending.push_back(rst);
        }
        true
    }

    /// Returns a header-only packet from host port `host_port` to the agent
    /// that advertises `fwd_cnt` as our credit.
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

    /// Sends what the host socket takes of the guest bytes waiting for it,
    /// without filling the receive queue, and returns whether the connection
    /// still needs its bridge writer.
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
        if connection.to_host.is_empty() {
            connection.writer_gate.close();
        } else {
            connection.writer_gate.open();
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
            .min(MAX_RW)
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
        if connection.backlog.len() < HOST_BACKLOG_MAX {
            connection.reader_gate.open();
        }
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
        // Everything below addresses an existing connection, and the guest half
        // of one is always the agent: a packet claiming another source
        // port is not part of a connection we opened.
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
                // Each flag ends one direction, and the other keeps flowing. A
                // guest that reads nothing more gets no more host bytes. While
                // it still sends, the bridge stops reading them. Once it sends
                // nothing more either, the bridge reads and drops them, so a
                // host that writes before it reads is not held in its write
                // while guest bytes wait for it. The host still gets the guest
                // bytes waiting for it, after an `OP_RST` too. Linux answers
                // our full shutdown with one, and ends its own close with one
                // after 8 s.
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
                    if connection.guest_rcv_shut {
                        if connection.guest_send_shut {
                            connection.reader_gate.open();
                        } else {
                            connection.reader_gate.close();
                        }
                    }
                    self.settle(port);
                }
            }
            OP_REQUEST => {
                // Guest-initiated connect: not supported here — reset it.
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
/// by [`wait_host_close`](super::wait_host_close) or by the next send to the
/// host, see [`VirtioVsock::host_gone`](super::VirtioVsock::host_gone).
pub(super) fn peer_hung_up(stream: &UnixStream) -> bool {
    let mut poll = Poll::new();
    let token = poll.add(stream.as_fd(), Interest::WRITABLE);
    poll.wait_deadline(Some(Instant::now()))
        .is_ok_and(|ready| ready.is_hung_up(token) || ready.is_error(token))
}
