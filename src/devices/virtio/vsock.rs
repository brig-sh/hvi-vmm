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

//! virtio-vsock over virtio-mmio, bridged to a host Unix socket — the
//! transport an `exec`-style command needs.
//!
//! The convention this implements: an in-guest agent serves sessions on guest
//! vsock port 1024, and a host-side caller dials a Unix socket that the VMM
//! bridges to that port. This device implements enough virtio-vsock (STREAM)
//! for that: a host `UnixListener` accepts connections, each becomes a vsock
//! stream the device opens to the guest (host CID 2 -> guest CID 3, port 1024),
//! and bytes relay both ways.
//!
//! Host bytes for the guest wait in a per-connection backlog. They go out only
//! while the guest has credit for them, which is its advertised `buf_alloc`
//! minus what we sent and it has not yet consumed (`fwd_cnt`). A Linux guest
//! resets a connection that overruns its receive buffer. A full backlog stops
//! the bridge from reading the host socket (see
//! [`HostGate`]), so a slow guest
//! blocks the host writer and the backlog stays bounded.
//!
//! Guest bytes for the host go out with a non-blocking send, so a vCPU never
//! waits on a host reader. What the socket does not take waits in a
//! per-connection buffer as large as the credit we advertise, and a writer
//! thread sends it once the socket drains. Our `fwd_cnt` counts only the bytes
//! the socket took, so a slow host reader holds back the guest's writes. A
//! guest that overruns that credit gets `OP_RST`. A guest that writes to a host
//! that has gone gets `OP_SHUTDOWN` for its sends, and `OP_RST` after the last
//! host byte.
//!
//! Each direction ends on its own. A guest `OP_SHUTDOWN` that says it sends
//! nothing more shuts the host stream's write half once the host has every
//! guest byte, and host bytes keep flowing to the guest. A host that shuts down
//! only its write half reaches the guest as an `OP_SHUTDOWN` that says the host
//! sends nothing more, and guest bytes keep flowing to the host. The bridge
//! watches such a host stream until it closes for good. A guest that receives
//! nothing more stops the bridge from reading the host socket, so the host's
//! writes back up. The connection is dropped once both directions are done.

use std::collections::{HashMap, VecDeque};
use std::io::{Read, Write};
use std::net::Shutdown;
use std::os::fd::{AsFd, AsRawFd};
use std::os::unix::fs::FileTypeExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::{Arc, Condvar, Mutex, Once};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use crate::devices::virtio::mmio::Interrupt;
use crate::devices::virtio::{
    self, read_config_bytes, DescriptorChain, DeviceState, Queue, QUEUE_MAX_SIZE,
};
use crate::memory::GuestRam;
use crate::teardown::{poll, pollfd, StopToken, HANGUP};
use crate::LOG_PREFIX;

pub const HOST_CID: u64 = 2;
pub const GUEST_CID: u64 = 3;
pub const AGENT_PORT: u32 = 1024;

/// The most host connections the agent bridge relays at once.
///
/// With no bound, a host that opens connections faster than they end takes
/// descriptors and threads that the rest of the VMM needs. Past the bound the
/// bridge accepts a connection and closes it at once.
///
/// An exec is one connection for as long as it runs, so a burst of execs stays
/// far below the bound.
pub(crate) const MAX_HOST_CONNECTIONS: usize = 1023;

/// The descriptors one relayed connection holds until it ends: the host stream
/// the device writes, and a clone for each of its two relay threads.
pub(crate) const DESCRIPTORS_PER_CONNECTION: usize = 3;

/// How long the bridge waits before it accepts again after the host refused it
/// a descriptor or a thread.
const ACCEPT_RETRY: Duration = Duration::from_millis(100);

const RX_QUEUE: u16 = 0; // device -> guest
const TX_QUEUE: u16 = 1; // guest -> device
/// The event queue (index 2) exists in the config but we never post to it.
#[allow(dead_code)]
const EVENT_QUEUE: u16 = 2;

/// virtio_vsock_hdr, 44 bytes, little-endian.
const HDR_LEN: usize = 44;
const TYPE_STREAM: u16 = 1;
const OP_REQUEST: u16 = 1;
const OP_RESPONSE: u16 = 2;
const OP_RST: u16 = 3;
const OP_SHUTDOWN: u16 = 4;
const OP_RW: u16 = 5;
const OP_CREDIT_UPDATE: u16 = 6;
const OP_CREDIT_REQUEST: u16 = 7;
/// `OP_SHUTDOWN` flag: the sender takes no more bytes.
const SHUTDOWN_RCV: u32 = 1;
/// `OP_SHUTDOWN` flag: the sender sends no more bytes.
const SHUTDOWN_SEND: u32 = 2;
/// Both `OP_SHUTDOWN` flags, as a guest `close` sends them.
const SHUTDOWN_BOTH: u32 = SHUTDOWN_RCV | SHUTDOWN_SEND;

/// Device to guest: the credit we advertise, so how many guest bytes may wait
/// for the host socket on one connection.
const OUR_BUF_ALLOC: u32 = 64 * 1024;
/// Device to guest: the most payload we frame into one RW packet before
/// handing it to `fill_rx`.
///
/// This is `VIRTIO_VSOCK_DEFAULT_RX_BUF_SIZE`, the payload a Linux guest's
/// receive buffer holds, so a packet framed here lands in one of them whole.
/// `fill_rx` still splits, because a guest is free to post something smaller
/// and pre-6.4 guests split the header off into its own descriptor, but it is
/// the fallback rather than the rule.
const MAX_RW: usize = 4096;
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
/// Host to guest: the backlog size at which the bridge stops reading the host
/// socket for a connection.
///
/// The bridge reads 8 KiB at a time, so a backlog grows past this by at most
/// one read. A host that hung up lifts the limit. It writes nothing more, so
/// the rest of its socket goes into the backlog, bounded by the socket's
/// receive buffer.
const HOST_BACKLOG_MAX: usize = 64 * 1024;
/// How often [`HostGate::wait`] checks whether its reader should stop
/// waiting, for a stop or a host hangup.
const GATE_POLL: Duration = Duration::from_millis(100);
/// How often [`wait_host_close`] checks whether a host that shut down only its
/// write half has closed its end.
const HALF_CLOSE_POLL: Duration = Duration::from_millis(100);

#[derive(Clone, Copy, Default)]
struct Hdr {
    src_cid: u64,
    dst_cid: u64,
    src_port: u32,
    dst_port: u32,
    len: u32,
    typ: u16,
    op: u16,
    flags: u32,
    buf_alloc: u32,
    fwd_cnt: u32,
}

impl Hdr {
    fn parse(b: &[u8]) -> Option<Hdr> {
        if b.len() < HDR_LEN {
            return None;
        }
        let u64a = |o: usize| u64::from_le_bytes(b[o..o + 8].try_into().unwrap());
        let u32a = |o: usize| u32::from_le_bytes(b[o..o + 4].try_into().unwrap());
        let u16a = |o: usize| u16::from_le_bytes(b[o..o + 2].try_into().unwrap());
        Some(Hdr {
            src_cid: u64a(0),
            dst_cid: u64a(8),
            src_port: u32a(16),
            dst_port: u32a(20),
            len: u32a(24),
            typ: u16a(28),
            op: u16a(30),
            flags: u32a(32),
            buf_alloc: u32a(36),
            fwd_cnt: u32a(40),
        })
    }
    fn to_bytes(self) -> [u8; HDR_LEN] {
        let mut b = [0u8; HDR_LEN];
        b[0..8].copy_from_slice(&self.src_cid.to_le_bytes());
        b[8..16].copy_from_slice(&self.dst_cid.to_le_bytes());
        b[16..20].copy_from_slice(&self.src_port.to_le_bytes());
        b[20..24].copy_from_slice(&self.dst_port.to_le_bytes());
        b[24..28].copy_from_slice(&self.len.to_le_bytes());
        b[28..30].copy_from_slice(&self.typ.to_le_bytes());
        b[30..32].copy_from_slice(&self.op.to_le_bytes());
        b[32..36].copy_from_slice(&self.flags.to_le_bytes());
        b[36..40].copy_from_slice(&self.buf_alloc.to_le_bytes());
        b[40..44].copy_from_slice(&self.fwd_cnt.to_le_bytes());
        b
    }
}

/// Where a session is in the handshake we drove.
///
/// A real vsock stack demultiplexes by port and tracks connection state in the
/// kernel; this device is the whole stack, so it has to do that itself. The
/// guest may only advance a session we actually offered it, and only in order.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum ConnState {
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
    closed: Mutex<bool>,
    /// The condition a waiting thread sleeps on until the gate opens.
    opened: Condvar,
}

impl HostGate {
    fn new_closed() -> Self {
        HostGate {
            closed: Mutex::new(true),
            opened: Condvar::new(),
        }
    }

    fn close(&self) {
        *self.closed.lock().unwrap() = true;
    }

    fn open(&self) {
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

/// The gates of a [`VsockBridge`]'s writers, which open when the list drops.
///
/// The bridge holds the list while it accepts connections, so its writers wake
/// whether the bridge returns or unwinds. It unwinds when a panic has poisoned
/// the device lock.
struct WriterGates(Vec<Arc<HostGate>>);

impl Drop for WriterGates {
    fn drop(&mut self) {
        for gate in &self.0 {
            gate.open();
        }
    }
}

/// One exec session: a host Unix stream mapped to a guest vsock stream.
struct Conn {
    /// The host stream, written with guest bytes.
    ///
    /// A clone of it is read elsewhere, so `Drop` shuts the stream down. A
    /// drop alone would leave the clone and the peer open.
    ///
    /// macOS refuses `Shutdown::Both` with ENOTCONN once the peer has shut down
    /// its write half, and then shuts nothing down. `Drop` shuts each half down
    /// on its own then. The write half gives the peer EOF, and a `POLLOUT` poll
    /// on our end reports `POLLHUP`, which ends [`wait_host_close`].
    stream: UnixStream,
    /// Where the session is in the handshake.
    state: ConnState,
    /// The guest bytes the host socket has taken, which is our `fwd_cnt`.
    rx_cnt: u32,
    /// Guest bytes the host socket has not taken yet.
    to_host: VecDeque<u8>,
    /// Host bytes not yet framed for the guest.
    backlog: VecDeque<u8>,
    /// Whether the bridge reader read EOF, so the host sends nothing more and
    /// `OP_SHUTDOWN` follows the backlog.
    host_eof: bool,
    /// Whether the host stream can neither read nor write.
    ///
    /// The guest's `OP_SHUTDOWN` then says that the host receives nothing more
    /// either. A host that shut down only its write half still reads. It is
    /// checked at EOF, before the `OP_SHUTDOWN` that follows the backlog, and
    /// by the bridge reader while the host is half open.
    host_hung_up: bool,
    /// Whether a send to the host failed because the host has gone.
    ///
    /// The guest then gets `OP_SHUTDOWN` with only the receive flag, so its
    /// sends fail. Guest bytes already on their way are credited and dropped,
    /// and `OP_RST` takes the place of the `OP_SHUTDOWN` that follows the
    /// backlog.
    host_gone: bool,
    /// Whether the host stream's write half was shut down.
    host_write_shut: bool,
    /// Whether the guest receives nothing more.
    ///
    /// While the guest still sends, the bridge reader waits on a closed gate
    /// and the host's writes back up. Once the guest sends nothing more either,
    /// the reader reads host bytes and drops them, so a host that writes before
    /// it reads gets to the guest's last bytes.
    guest_rcv_shut: bool,
    /// Whether the guest sends nothing more, so the host stream's write half
    /// shuts down once `to_host` drains.
    guest_send_shut: bool,
    /// Whether the guest closed with `OP_RST`, so nothing more goes to it.
    guest_reset: bool,
    /// The `OP_SHUTDOWN` flags the guest has been sent about the host end.
    told: u32,
    /// Whether we sent the guest `OP_RST`.
    reset_sent: bool,
    /// The guest's receive buffer size, from the last header it sent.
    peer_buf_alloc: u32,
    /// The bytes the guest has consumed, from the last header it sent.
    peer_fwd_cnt: u32,
    /// The bytes we have framed for the guest.
    tx_cnt: u32,
    /// The gate the bridge reader waits on while the backlog is full.
    reader_gate: Arc<HostGate>,
    /// The gate the bridge writer waits on until `to_host` has bytes.
    writer_gate: Arc<HostGate>,
}

impl Conn {
    /// Returns how many more bytes the guest has room for.
    ///
    /// The counters wrap, as in Linux. A `fwd_cnt` ahead of `tx_cnt` makes the
    /// in-flight count wrap to a huge value, so a guest that reports bytes it
    /// was never sent gets no credit.
    fn credit(&self) -> u32 {
        let in_flight = self.tx_cnt.wrapping_sub(self.peer_fwd_cnt);
        self.peer_buf_alloc.saturating_sub(in_flight)
    }

    /// Returns whether the guest closed both directions with `OP_SHUTDOWN`.
    ///
    /// Linux holds such a socket until the peer's `OP_RST` arrives, and resets
    /// it on its own only after 8 s. A guest `OP_RST` sets both flags too, so
    /// the callers check `guest_reset` first.
    fn guest_full_close(&self) -> bool {
        self.guest_rcv_shut && self.guest_send_shut
    }

    /// Returns whether the host shut down only its write half, so it can still
    /// close its end with no event the device sees.
    fn host_half_open(&self) -> bool {
        self.host_eof && !self.host_hung_up && !self.host_gone
    }

    /// Returns whether host to guest is done, so the guest reads nothing more
    /// or knows that the host sends nothing more.
    fn to_guest_done(&self) -> bool {
        self.guest_rcv_shut || self.reset_sent || self.told & SHUTDOWN_SEND != 0
    }

    /// Returns whether guest to host is done, so the host socket has every
    /// guest byte and the guest sends nothing more or knows that the host
    /// receives nothing more.
    fn to_host_done(&self) -> bool {
        self.to_host.is_empty()
            && (self.guest_send_shut || self.reset_sent || self.told & SHUTDOWN_RCV != 0)
    }
}

impl Drop for Conn {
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

/// A virtio-vsock device bridged to a host Unix socket.
pub struct VirtioVsock {
    /// The RX, TX and event queues, in that order, each `None` before
    /// activation, after reset, or when the driver did not make it ready.
    queues: [Option<Queue>; 3],
    /// The activation state, with the interrupt once active.
    state: DeviceState,
    /// Host-to-guest packets waiting for an RX buffer.
    pending: VecDeque<Vec<u8>>,
    /// The live connections, keyed by host port.
    conns: HashMap<u32, Conn>,
    /// The host port the next connection gets.
    next_port: u32,
    /// The port whose backlog `frame_backlog` serves first, so connections
    /// take turns.
    next_turn: u32,
    /// Whether a malformed receive buffer was reported, so only the first is.
    malformed_rx_reported: bool,
}

impl VirtioVsock {
    #[must_use]
    pub fn new() -> Self {
        VirtioVsock {
            queues: [None, None, None],
            state: DeviceState::Inactive,
            pending: VecDeque::new(),
            conns: HashMap::new(),
            next_port: 40000,
            next_turn: 0,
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
    pub fn add_conn(&mut self, stream: UnixStream) -> std::io::Result<u32> {
        stream.set_nonblocking(true)?;
        let port = self.next_port;
        self.next_port += 1;
        self.conns.insert(
            port,
            Conn {
                stream,
                state: ConnState::New,
                rx_cnt: 0,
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

    /// Drops every connection, which ends their bridge threads.
    ///
    /// The bridge calls it once it stops accepting. Each drop shuts the host
    /// stream down and opens both gates.
    pub fn drop_conns(&mut self) {
        self.conns.clear();
    }

    /// Queues a connection REQUEST to the guest agent and delivers it.
    pub fn connect(&mut self, mem: &GuestRam, host_port: u32) {
        match self.conns.get_mut(&host_port) {
            Some(conn) => conn.state = ConnState::Offered,
            None => return, // nothing to offer
        }
        let hdr = Hdr {
            src_cid: HOST_CID,
            dst_cid: GUEST_CID,
            src_port: host_port,
            dst_port: AGENT_PORT,
            typ: TYPE_STREAM,
            op: OP_REQUEST,
            buf_alloc: OUR_BUF_ALLOC,
            ..Hdr::default()
        };
        self.pending.push_back(hdr.to_bytes().to_vec());
        self.fill_rx(mem);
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
        let conn = self.conns.get_mut(&host_port)?;
        if conn.guest_rcv_shut {
            if conn.guest_send_shut {
                return None;
            }
            conn.reader_gate.close();
            return Some(Arc::clone(&conn.reader_gate));
        }
        conn.backlog.extend(data);
        self.fill_rx(mem);
        let conn = self.conns.get(&host_port)?;
        if conn.backlog.len() < HOST_BACKLOG_MAX {
            return None;
        }
        conn.reader_gate.close();
        Some(Arc::clone(&conn.reader_gate))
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
    /// [`wait_host_close`] and calls [`VirtioVsock::host_hung_up`].
    pub fn host_eof(&mut self, mem: &GuestRam, host_port: u32) -> bool {
        let Some(conn) = self.conns.get_mut(&host_port) else {
            return false;
        };
        conn.host_eof = true;
        conn.host_hung_up = peer_hung_up(&conn.stream);
        self.settle(host_port);
        self.fill_rx(mem);
        self.conns.get(&host_port).is_some_and(Conn::host_half_open)
    }

    /// Records that a host that shut down only its write half has closed its
    /// end.
    ///
    /// The guest then learns that the host receives nothing more, as after a
    /// full close, so a guest that sends nothing does not hold the connection
    /// open for a client that has gone.
    pub fn host_hung_up(&mut self, mem: &GuestRam, host_port: u32) {
        let Some(conn) = self.conns.get_mut(&host_port) else {
            return;
        };
        if !conn.host_half_open() {
            return;
        }
        conn.host_hung_up = true;
        self.settle(host_port);
        self.fill_rx(mem);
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
    /// [`Conn::to_guest_done`] and [`Conn::to_host_done`]. Neither direction
    /// loses bytes to a close of the other. The guest then gets `OP_RST` if it
    /// closed both directions with `OP_SHUTDOWN`. Linux holds such a socket
    /// until the peer's reset arrives. A guest that still holds a half-open
    /// socket gets an `OP_SHUTDOWN` for both directions, and reads what it has
    /// left before EOF. The guest never gets a second `OP_RST`, and none after
    /// its own.
    fn settle(&mut self, host_port: u32) {
        let Some(conn) = self.conns.get_mut(&host_port) else {
            return;
        };
        if conn.guest_send_shut
            && conn.to_host.is_empty()
            && !conn.host_write_shut
            && !conn.host_gone
        {
            conn.host_write_shut = true;
            let _ = conn.stream.shutdown(Shutdown::Write);
        }
        let guest_open = !conn.guest_reset && !conn.reset_sent && !conn.guest_full_close();
        if guest_open && conn.host_eof && conn.backlog.is_empty() && conn.told != SHUTDOWN_BOTH {
            if conn.host_gone {
                conn.reset_sent = true;
                let pkt = Self::control_pkt(host_port, OP_RST, 0, conn.rx_cnt);
                self.pending.push_back(pkt);
            } else {
                // The host may have closed while the guest read the backlog. A
                // guest that receives nothing more hears only of a full close,
                // which `wait_host_close` watches for, so the vCPU does not
                // poll the host stream on each of its packets.
                if conn.told == 0 && !conn.host_hung_up && !conn.guest_rcv_shut {
                    conn.host_hung_up = peer_hung_up(&conn.stream);
                }
                // A guest that receives nothing more needs to hear only that
                // the host receives nothing more either.
                let mut flags = if conn.guest_rcv_shut {
                    0
                } else {
                    SHUTDOWN_SEND
                };
                if conn.host_hung_up {
                    flags |= SHUTDOWN_BOTH;
                }
                if flags & !conn.told != 0 {
                    conn.told |= flags;
                    let pkt = Self::control_pkt(host_port, OP_SHUTDOWN, conn.told, conn.rx_cnt);
                    self.pending.push_back(pkt);
                }
            }
        }
        if conn.to_guest_done() && conn.to_host_done() {
            if !conn.guest_reset && !conn.reset_sent {
                let pkt = if conn.guest_full_close() {
                    Some(Self::control_pkt(host_port, OP_RST, 0, conn.rx_cnt))
                } else if conn.told != SHUTDOWN_BOTH {
                    Some(Self::control_pkt(
                        host_port,
                        OP_SHUTDOWN,
                        SHUTDOWN_BOTH,
                        conn.rx_cnt,
                    ))
                } else {
                    None
                };
                self.pending.extend(pkt);
            }
            self.conns.remove(&host_port);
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
        self.record_host_gone(host_port);
        self.fill_rx(mem);
    }

    /// Records that the host end of `host_port` has gone, as
    /// [`host_gone`](Self::host_gone) does, without filling the receive queue.
    fn record_host_gone(&mut self, host_port: u32) {
        let Some(conn) = self.conns.get_mut(&host_port) else {
            return;
        };
        if conn.host_gone {
            return;
        }
        conn.host_gone = true;
        let dropped = conn.to_host.len();
        conn.to_host.clear();
        conn.writer_gate.close();
        conn.rx_cnt = conn.rx_cnt.wrapping_add(dropped as u32);
        // The `OP_SHUTDOWN` carries the credit for the dropped bytes. Any other
        // guest needs none: it sends nothing more, already knows that the host
        // receives nothing more, or gets the reset `settle` sends right away,
        // which carries the credit too.
        let reset_due = conn.host_eof && conn.backlog.is_empty();
        let guest_sends = !conn.guest_send_shut && !conn.reset_sent;
        if guest_sends && conn.told & SHUTDOWN_RCV == 0 && !reset_due {
            conn.told |= SHUTDOWN_RCV;
            let pkt = Self::control_pkt(host_port, OP_SHUTDOWN, SHUTDOWN_RCV, conn.rx_cnt);
            self.pending.push_back(pkt);
        }
        self.settle(host_port);
    }

    /// Gives up connection `host_port` after the host refused to start its
    /// relay threads.
    ///
    /// The connection is dropped, and the guest gets `OP_RST` unless a reset
    /// was already sent or the guest reset the connection itself. No host bytes
    /// were relayed on it, so the guest has none to read first.
    fn give_up(&mut self, mem: &GuestRam, host_port: u32) {
        let Some(conn) = self.conns.remove(&host_port) else {
            return;
        };
        if !conn.guest_reset && !conn.reset_sent {
            let rst = Self::control_pkt(host_port, OP_RST, 0, conn.rx_cnt);
            self.pending.push_back(rst);
        }
        self.fill_rx(mem);
    }

    /// Returns a header-only packet from host port `host_port` to the agent
    /// that advertises `fwd_cnt` as our credit.
    ///
    /// A Linux guest takes the credit of every header it receives. A stale
    /// `fwd_cnt` on a connection the guest still writes to stops its writes.
    fn control_pkt(host_port: u32, op: u16, flags: u32, fwd_cnt: u32) -> Vec<u8> {
        let hdr = Hdr {
            src_cid: HOST_CID,
            dst_cid: GUEST_CID,
            src_port: host_port,
            dst_port: AGENT_PORT,
            typ: TYPE_STREAM,
            op,
            flags,
            buf_alloc: OUR_BUF_ALLOC,
            fwd_cnt,
            ..Hdr::default()
        };
        hdr.to_bytes().to_vec()
    }

    /// Returns the writer gate of `host_port`, or `None` when there is no such
    /// connection.
    ///
    /// The gate is open while guest bytes wait for the host socket. A bridge
    /// writer waits on it, then for the socket to take bytes, then calls
    /// [`VirtioVsock::flush_to_host`].
    #[must_use]
    pub fn writer_gate(&self, host_port: u32) -> Option<Arc<HostGate>> {
        self.conns
            .get(&host_port)
            .map(|c| Arc::clone(&c.writer_gate))
    }

    /// Returns whether connection `host_port` is still registered, so the
    /// device still holds its host stream.
    #[must_use]
    pub(crate) fn has_connection(&self, host_port: u32) -> bool {
        self.conns.contains_key(&host_port)
    }

    /// Sends what the host socket takes of the guest bytes waiting for it, and
    /// returns whether the connection still needs its bridge writer.
    ///
    /// The send never blocks. The bytes the socket took go back to the guest
    /// as credit. A send that fails for any reason but a full socket means the
    /// host has gone, see [`VirtioVsock::host_gone`].
    pub fn flush_to_host(&mut self, mem: &GuestRam, host_port: u32) -> bool {
        let needs_writer = self.send_to_host(host_port);
        self.fill_rx(mem);
        needs_writer
    }

    /// Sends what the host socket takes of the guest bytes waiting for it,
    /// without filling the receive queue, and returns whether the connection
    /// still needs its bridge writer.
    fn send_to_host(&mut self, host_port: u32) -> bool {
        let Some(conn) = self.conns.get_mut(&host_port) else {
            return false;
        };
        let mut sent = 0usize;
        let mut gone = false;
        while !conn.to_host.is_empty() {
            match (&conn.stream).write(conn.to_host.as_slices().0) {
                Ok(0) => break,
                Ok(n) => {
                    conn.to_host.drain(..n);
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
        if conn.to_host.is_empty() {
            conn.writer_gate.close();
        } else {
            conn.writer_gate.open();
        }
        conn.rx_cnt = conn.rx_cnt.wrapping_add(sent as u32);
        // A guest that sends nothing more needs no credit. One that closed has
        // no socket left to take it, and Linux answers with `OP_RST`.
        if sent > 0 && !conn.guest_send_shut {
            let rx = conn.rx_cnt;
            self.enqueue_credit(host_port, rx);
        }
        self.settle(host_port);
        self.conns.contains_key(&host_port)
    }

    /// Frames one RW packet from a connection's backlog into `pending`, and
    /// returns whether it queued anything.
    ///
    /// Connections take turns, and a packet never exceeds the guest's credit.
    /// A connection whose host end closed gets its `OP_SHUTDOWN` right after
    /// its last byte, see [`VirtioVsock::settle`].
    fn frame_backlog(&mut self) -> bool {
        let turn = self.next_turn;
        let Some(port) = self
            .conns
            .iter()
            .filter(|(_, c)| {
                c.state == ConnState::Connected && !c.backlog.is_empty() && c.credit() > 0
            })
            .map(|(&port, _)| port)
            .min_by_key(|&port| port.wrapping_sub(turn))
        else {
            return false;
        };
        self.next_turn = port.wrapping_add(1);
        let conn = self.conns.get_mut(&port).unwrap();
        let n = conn.backlog.len().min(MAX_RW).min(conn.credit() as usize);
        let hdr = Hdr {
            src_cid: HOST_CID,
            dst_cid: GUEST_CID,
            src_port: port,
            dst_port: AGENT_PORT,
            len: n as u32,
            typ: TYPE_STREAM,
            op: OP_RW,
            buf_alloc: OUR_BUF_ALLOC,
            fwd_cnt: conn.rx_cnt,
            ..Hdr::default()
        };
        let mut pkt = hdr.to_bytes().to_vec();
        // `Vec::extend` copies a `VecDeque` drain one byte at a time.
        let (front, back) = conn.backlog.as_slices();
        let from_front = n.min(front.len());
        pkt.extend_from_slice(&front[..from_front]);
        pkt.extend_from_slice(&back[..n - from_front]);
        conn.backlog.drain(..n);
        conn.tx_cnt = conn.tx_cnt.wrapping_add(n as u32);
        if conn.backlog.len() < HOST_BACKLOG_MAX {
            conn.reader_gate.open();
        }
        self.pending.push_back(pkt);
        self.settle(port);
        true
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
            if let Some(pkt) = Self::read_tx(mem, chain) {
                self.handle_pkt(&pkt);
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

    /// Every packet we act on must be a stream packet the guest agent sent to
    /// us. The guest chooses all of these fields, so this is where a forged one
    /// is dropped rather than routed.
    fn addressed_to_us(h: &Hdr) -> bool {
        h.typ == TYPE_STREAM && h.dst_cid == HOST_CID && h.src_cid == GUEST_CID
    }

    /// Acts on one guest -> host packet.
    fn handle_pkt(&mut self, pkt: &[u8]) {
        let Some(h) = Hdr::parse(pkt) else {
            return;
        };
        if !Self::addressed_to_us(&h) {
            return;
        }
        // Everything below addresses an existing session, and the guest half of
        // one is always the agent: a packet claiming another source port is not
        // part of a session we opened.
        let port = h.dst_port; // our (host) local port
        if h.op != OP_REQUEST && h.src_port != AGENT_PORT {
            return;
        }
        // Every header the guest sends carries its credit, as in Linux's
        // `virtio_transport_space_update`. A session the guest was never
        // offered has no credit to update.
        if h.op != OP_REQUEST {
            if let Some(c) = self
                .conns
                .get_mut(&port)
                .filter(|c| c.state != ConnState::New)
            {
                c.peer_buf_alloc = h.buf_alloc;
                c.peer_fwd_cnt = h.fwd_cnt;
            }
        }
        match h.op {
            OP_RESPONSE => {
                // Only a session we actually offered may be accepted, and only
                // once. Otherwise the guest could mark any port connected and
                // then write to it.
                if let Some(c) = self
                    .conns
                    .get_mut(&port)
                    .filter(|c| c.state == ConnState::Offered)
                {
                    c.state = ConnState::Connected;
                }
            }
            OP_RW => {
                let end = HDR_LEN + (h.len as usize).min(pkt.len() - HDR_LEN);
                let body = &pkt[HDR_LEN..end];
                enum Relay {
                    Send,
                    Drop(u32),
                    Overrun,
                }
                // Only a completed handshake may carry data, and only within
                // the credit we advertised.
                let relay = match self.conns.get_mut(&port) {
                    Some(c) if c.state == ConnState::Connected && !c.guest_send_shut => {
                        if c.host_gone {
                            c.rx_cnt = c.rx_cnt.wrapping_add(body.len() as u32);
                            Relay::Drop(c.rx_cnt)
                        } else if c.to_host.len() + body.len() > OUR_BUF_ALLOC as usize {
                            Relay::Overrun
                        } else {
                            c.to_host.extend(body);
                            Relay::Send
                        }
                    }
                    _ => return,
                };
                match relay {
                    Relay::Send => {
                        self.send_to_host(port);
                    }
                    Relay::Drop(rx) => self.enqueue_credit(port, rx),
                    Relay::Overrun => {
                        let rx = self.conns.remove(&port).map_or(0, |c| c.rx_cnt);
                        let rst = Self::control_pkt(port, OP_RST, 0, rx);
                        self.pending.push_back(rst);
                    }
                }
            }
            // Only a session the guest was offered may be torn down by it. The
            // guard is equivalent to testing inside the arm, since the fallback
            // arm does nothing.
            OP_SHUTDOWN | OP_RST
                if self
                    .conns
                    .get(&port)
                    .is_some_and(|c| c.state != ConnState::New) =>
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
                if let Some(c) = self.conns.get_mut(&port) {
                    let flags = if h.op == OP_RST {
                        SHUTDOWN_BOTH
                    } else {
                        h.flags
                    };
                    c.guest_reset |= h.op == OP_RST;
                    if flags & SHUTDOWN_RCV != 0 {
                        c.guest_rcv_shut = true;
                        c.backlog.clear();
                    }
                    if flags & SHUTDOWN_SEND != 0 {
                        c.guest_send_shut = true;
                    }
                    if c.guest_rcv_shut {
                        if c.guest_send_shut {
                            c.reader_gate.open();
                        } else {
                            c.reader_gate.close();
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
                    src_port: h.dst_port,
                    dst_port: h.src_port,
                    typ: TYPE_STREAM,
                    op: OP_RST,
                    ..Hdr::default()
                };
                self.pending.push_back(hdr.to_bytes().to_vec());
            }
            OP_CREDIT_REQUEST => {
                // Only answer for a live session, so credit updates cannot be
                // used to probe which host ports exist.
                if let Some(rx) = self
                    .conns
                    .get(&port)
                    .filter(|c| c.state == ConnState::Connected)
                    .map(|c| c.rx_cnt)
                {
                    self.enqueue_credit(port, rx);
                }
            }
            // The credit itself was taken above.
            _ => {}
        }
    }

    /// Queues an `OP_CREDIT_UPDATE` for `host_port` that advertises `fwd_cnt`.
    fn enqueue_credit(&mut self, host_port: u32, fwd_cnt: u32) {
        let pkt = Self::control_pkt(host_port, OP_CREDIT_UPDATE, 0, fwd_cnt);
        self.pending.push_back(pkt);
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

    /// Trims `pkt` to the `cap` bytes the guest's buffer holds and re-queues
    /// the rest as the next RW packet.
    ///
    /// A stream connection carries bytes, not messages, so cutting one RW
    /// packet into two is invisible to the guest. What it must never see is a
    /// header promising more payload than the buffer received. Only RW packets
    /// carry a payload, so nothing else can outgrow a buffer that holds a
    /// header at all.
    fn split_pending(&mut self, pkt: Vec<u8>, cap: usize) -> Vec<u8> {
        let keep = cap - HDR_LEN;
        // Every producer of `pending` frames its packet with `Hdr::to_bytes`,
        // and `fill_rx` reaches this only for a packet longer than a buffer
        // that already holds a header, so the parse cannot fail. Saying so
        // here keeps a silent short write from ever standing in for it.
        let mut h = Hdr::parse(&pkt).expect("a pending packet always carries a header");
        let mut tail_hdr = h;
        tail_hdr.len = (pkt.len() - HDR_LEN - keep) as u32;
        let mut tail = tail_hdr.to_bytes().to_vec();
        tail.extend_from_slice(&pkt[HDR_LEN + keep..]);
        self.pending.push_front(tail);

        h.len = keep as u32;
        let mut head = pkt;
        head.truncate(HDR_LEN + keep);
        head[..HDR_LEN].copy_from_slice(&h.to_bytes());
        head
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
            if self.pending.is_empty() && !self.frame_backlog() {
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
            let waiting = self.pending.front().map_or(0, Vec::len);
            // A buffer that holds exactly a header cannot carry a payload:
            // splitting there would hand the guest a zero-payload RW packet and
            // push the whole of the original back, consuming every buffer it
            // posts without moving a byte. As in `net::inject_rx`, such a head
            // blocks the packets behind it; leave the queue alone rather than
            // complete it with a partial packet.
            if waiting > cap && cap == HDR_LEN {
                rx.undo_pop();
                return filled;
            }
            let pkt = self.pending.pop_front().unwrap();
            let pkt = if pkt.len() > cap {
                self.split_pending(pkt, cap)
            } else {
                pkt
            };
            let mut off = 0usize;
            for (addr, len) in segs {
                if off == pkt.len() {
                    break;
                }
                let n = (pkt.len() - off).min(len as usize);
                // `rx_chain` checked every segment with the same lookup, so a
                // failure here is a bug in that check, not a guest's buffer.
                mem.write(addr, &pkt[off..off + n])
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

    // Every session is dropped with the queues, since the guest agent that
    // initializes the device again has never seen their `OP_REQUEST`.
    fn reset(&mut self) {
        self.queues = [None, None, None];
        self.state = DeviceState::Inactive;
        self.pending.clear();
        self.conns.clear();
    }
}

/// The agent bridge, which relays the connections on the host's agent socket to
/// the vsock device.
///
/// Each connection accepted on the socket is opened to the guest agent (host
/// CID 2 to guest CID 3, port 1024) and relayed both ways. A reader thread per
/// connection hands the host's bytes to the device, and a writer thread sends
/// the guest's bytes the vCPU could not.
pub(crate) struct VsockBridge {
    /// The agent socket, non-blocking.
    listener: UnixListener,
    /// The device the connections are relayed to.
    dev: Arc<Mutex<VirtioVsock>>,
    /// Guest RAM, which the device's queues are in.
    mem: Arc<GuestRam>,
    /// The most connections relayed at once, [`MAX_HOST_CONNECTIONS`] or fewer
    /// in a test.
    bound: usize,
}

/// The guest's agent device and the bridge that serves its host socket.
pub(crate) struct Agent {
    /// The device.
    pub(crate) device: Arc<Mutex<VirtioVsock>>,
    /// The bridge, bound to the host socket.
    pub(crate) bridge: VsockBridge,
}

/// Opens the agent device and binds its host socket at `path`, or returns
/// `None` when there is no agent socket.
///
/// # Errors
///
/// Errors if the socket cannot be bound.
pub(crate) fn open(path: Option<&str>, ram: &Arc<GuestRam>) -> std::io::Result<Option<Agent>> {
    let Some(path) = path else {
        return Ok(None);
    };
    let device = Arc::new(Mutex::new(VirtioVsock::new()));
    let bridge = VsockBridge::bind(path, Arc::clone(&device), Arc::clone(ram))?;
    static RAISED: Once = Once::new();
    RAISED.call_once(|| {
        let needed = MAX_HOST_CONNECTIONS * DESCRIPTORS_PER_CONNECTION;
        if let Err(e) = raise_open_file_limit_by(needed) {
            eprintln!(
                "{LOG_PREFIX} virtio-vsock: could not raise the open-file limit by {needed} \
                 ({e}); the host may refuse a connection before the agent bridge reaches \
                 {MAX_HOST_CONNECTIONS}"
            );
        }
    });
    eprintln!(
        "{LOG_PREFIX} virtio-vsock: agent bridge on {path} (guest cid {GUEST_CID}, port {AGENT_PORT})"
    );
    Ok(Some(Agent { device, bridge }))
}

/// The descriptors the rest of the process has run on at the least: the soft
/// limit macOS gives a process started outside a terminal.
const DESCRIPTORS_BESIDE_BRIDGE: libc::rlim_t = 256;

/// Raises the soft open-file limit by `needed`, or as far as the hard limit
/// allows.
///
/// A shell on Linux starts a process with a soft limit of 1024, and macOS
/// starts one outside a terminal with 256. Each is fewer descriptors than the
/// bridge holds at its bound, so the host would refuse the bridge a descriptor
/// before it reached the bound, and refuse the rest of the VMM with it. The
/// bridge's descriptors are added to the limit in force, so the bridge takes
/// none of the room the process had.
///
/// # Errors
///
/// Errors if the limit that results is less than `needed` and
/// [`DESCRIPTORS_BESIDE_BRIDGE`] together. A limit that could not rise, or not
/// all the way, is enough while it holds both.
fn raise_open_file_limit_by(needed: usize) -> std::io::Result<()> {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: getrlimit writes into a struct we own and fully initialized.
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    let needed = libc::rlim_t::try_from(needed).unwrap_or(libc::rlim_t::MAX);
    let soft = limit.rlim_cur;
    limit.rlim_cur = soft.saturating_add(needed).min(limit.rlim_max);
    let mut cause = std::io::Error::other(format!("the hard limit is {}", limit.rlim_max));
    // SAFETY: setrlimit reads a struct we own and fully initialized.
    if limit.rlim_cur > soft && unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &limit) } != 0 {
        cause = std::io::Error::last_os_error();
        limit.rlim_cur = soft;
    }
    if limit.rlim_cur < needed.saturating_add(DESCRIPTORS_BESIDE_BRIDGE) {
        return Err(cause);
    }
    Ok(())
}

/// Logs that the bridge closed a connection it could not relay, once for each
/// run of such failures.
fn log_relay_failure(failures: &mut LogOnce, e: &std::io::Error) {
    if failures.mark() {
        stderrln!("{LOG_PREFIX} vsock bridge: closing a connection that cannot be relayed ({e})");
    }
}

/// The logging state of one kind of failure, which is logged once at the start
/// of each run of it.
#[derive(Default)]
struct LogOnce {
    logged: bool,
}

impl LogOnce {
    /// Returns whether a failure starts a run and so is the one to log.
    ///
    /// It marks the failure, so the next call returns `false` until
    /// [`clear`](Self::clear) ends the run.
    fn mark(&mut self) -> bool {
        !std::mem::replace(&mut self.logged, true)
    }

    /// Ends the run, so the next failure of this kind is logged again.
    fn clear(&mut self) {
        self.logged = false;
    }
}

/// One connection the bridge relays, and the threads that relay it.
struct Relay {
    /// The connection's host port in the device.
    port: u32,
    /// The connection's relay threads.
    ///
    /// The writer sends the host the guest's bytes and the reader hands the
    /// device the host's bytes. Each holds a clone of the host stream, and
    /// drops it before it is finished.
    threads: Vec<JoinHandle<()>>,
}

impl Relay {
    /// Starts the connection's writer and reader threads, writing to `writer`
    /// as `gate` allows and reading from `reader`.
    ///
    /// # Errors
    ///
    /// Errors if the host does not start a thread. A thread that did start
    /// stays in `threads`.
    fn spawn_threads(
        &mut self,
        dev: &Arc<Mutex<VirtioVsock>>,
        mem: &Arc<GuestRam>,
        stop: &StopToken,
        writer: UnixStream,
        gate: Arc<HostGate>,
        reader: UnixStream,
    ) -> std::io::Result<()> {
        let writer = VsockBridge::spawn_writer(dev, mem, stop, self.port, writer, gate)?;
        self.threads.push(writer);
        let reader = VsockBridge::spawn_reader(dev, mem, stop, self.port, reader)?;
        self.threads.push(reader);
        Ok(())
    }

    /// Returns whether any of the connection's descriptors is still open.
    ///
    /// `device` holds the host stream while it has the connection, and each
    /// relay thread holds a clone while it runs. Either can end before the
    /// other. The bridge counts the connection against its bound until all of
    /// these descriptors are closed.
    fn is_live(&self, device: &VirtioVsock) -> bool {
        self.threads.iter().any(|thread| !thread.is_finished()) || device.has_connection(self.port)
    }
}

impl VsockBridge {
    /// Binds the agent socket at `path` for `dev`, first removing a stale
    /// socket a previous run left, which would make `bind` fail with
    /// `EADDRINUSE`.
    ///
    /// Any other file at `path` stays, and the bind fails on it.
    ///
    /// The listener is non-blocking, so the accept loop can poll it beside the
    /// stop token and then accept without blocking. It must be bound before the
    /// sandbox goes in, since the seccomp filters and the Seatbelt profile
    /// allow accepting on a listener already held but not creating one.
    ///
    /// # Errors
    ///
    /// Errors if the socket cannot be bound.
    // The host-path ban in clippy.toml is aimed at the virtio-fs device, where
    // every component of a path comes from the guest. This path is the
    // operator's.
    #[allow(clippy::disallowed_methods)]
    pub(crate) fn bind(
        path: &str,
        dev: Arc<Mutex<VirtioVsock>>,
        mem: Arc<GuestRam>,
    ) -> std::io::Result<Self> {
        if std::fs::symlink_metadata(path).is_ok_and(|meta| meta.file_type().is_socket()) {
            let _ = std::fs::remove_file(path);
        }
        let listener = UnixListener::bind(path).map_err(|e| {
            std::io::Error::new(e.kind(), format!("cannot bind Unix socket {path}: {e}"))
        })?;
        listener.set_nonblocking(true)?;
        Ok(Self {
            listener,
            dev,
            mem,
            bound: MAX_HOST_CONNECTIONS,
        })
    }

    /// Accepts and relays agent connections until `stop` is requested.
    ///
    /// The per-connection threads poll the same token, and this thread joins
    /// the ones still running before it returns. On Linux they inherit the
    /// seccomp filter of the thread that runs this.
    pub(crate) fn run(self, stop: &StopToken) {
        let Self {
            listener,
            dev,
            mem,
            bound,
        } = self;
        let mut relays: Vec<Relay> = Vec::new();
        let mut gates = WriterGates(Vec::new());
        let mut accept_failures = LogOnce::default();
        let mut bound_refusals = LogOnce::default();
        let mut relay_failures = LogOnce::default();
        loop {
            match stop.wait(listener.as_fd()) {
                Ok(true) => {}
                Ok(false) => break,
                Err(e) => {
                    stderrln!("{LOG_PREFIX} vsock bridge: {e}; no longer accepting");
                    break;
                }
            }
            let stream = match listener.accept() {
                Ok((stream, _)) => stream,
                // Nothing is queued, or the client has gone already.
                Err(e) if is_nothing_queued(&e) => continue,
                Err(e) => {
                    // The host is out of descriptors, most likely. The client
                    // stays queued, so the wait above returns at once, and
                    // without a pause this thread would spin until the host has
                    // a descriptor to give.
                    if accept_failures.mark() {
                        stderrln!(
                            "{LOG_PREFIX} vsock bridge: cannot accept a connection ({e}); \
                             trying again until the host allows it"
                        );
                    }
                    // A stop ends the pause. So does an error, which the wait
                    // above then reports.
                    if matches!(stop.sleep(ACCEPT_RETRY), Ok(false)) {
                        break;
                    }
                    continue;
                }
            };
            accept_failures.clear();
            {
                let device = dev.lock().unwrap();
                relays.retain(|relay| relay.is_live(&device));
            }
            if relays.len() >= bound {
                if bound_refusals.mark() {
                    stderrln!(
                        "{LOG_PREFIX} vsock bridge: {bound} connections are open; closing new ones until one ends"
                    );
                }
                drop(stream);
                continue;
            }
            bound_refusals.clear();
            let clones = stream
                .try_clone()
                .and_then(|reader| Ok((reader, stream.try_clone()?)));
            let (reader, writer) = match clones {
                Ok(clones) => clones,
                Err(e) => {
                    log_relay_failure(&mut relay_failures, &e);
                    continue;
                }
            };
            // Register the connection and send the guest agent a REQUEST.
            let (port, writer_gate) = {
                let mut device = dev.lock().unwrap();
                let Ok(port) = device.add_conn(stream) else {
                    continue;
                };
                device.connect(&mem, port);
                (port, device.writer_gate(port))
            };
            let Some(writer_gate) = writer_gate else {
                continue;
            };
            // A gate only this list holds belongs to a connection that is gone.
            gates.0.retain(|gate| Arc::strong_count(gate) > 1);
            gates.0.push(Arc::clone(&writer_gate));
            let mut relay = Relay {
                port,
                threads: Vec::with_capacity(2),
            };
            match relay.spawn_threads(&dev, &mem, stop, writer, writer_gate, reader) {
                Ok(()) => relay_failures.clear(),
                Err(e) => {
                    log_relay_failure(&mut relay_failures, &e);
                    // The guest gets a reset, and the device drops the
                    // connection, which ends a relay thread that did start.
                    dev.lock().unwrap().give_up(&mem, port);
                }
            }
            // The relay counts against the bound even when a thread did not
            // start, until the descriptors it holds are closed.
            relays.push(relay);
        }
        // Dropping the connections shuts their sockets down and opens their
        // gates, so every reader and writer ends.
        drop(gates);
        dev.lock().unwrap().drop_conns();
        for thread in relays.into_iter().flat_map(|relay| relay.threads) {
            let _ = thread.join();
        }
    }

    /// Spawns the thread that sends connection `port` the guest's bytes the
    /// vCPU could not. It waits for the socket to take them, without the device
    /// lock.
    ///
    /// # Errors
    ///
    /// Errors if the host does not start the thread.
    fn spawn_writer(
        dev: &Arc<Mutex<VirtioVsock>>,
        mem: &Arc<GuestRam>,
        stop: &StopToken,
        port: u32,
        writer: UnixStream,
        gate: Arc<HostGate>,
    ) -> std::io::Result<JoinHandle<()>> {
        let (dev, mem, stop) = (Arc::clone(dev), Arc::clone(mem), stop.clone());
        std::thread::Builder::new().spawn(move || loop {
            gate.wait_open();
            match stop.wait_writable(writer.as_fd()) {
                Ok(true) => {}
                Ok(false) => break,
                Err(e) => {
                    stderrln!("{LOG_PREFIX} vsock bridge: {e}; guest bytes dropped");
                    dev.lock().unwrap().host_gone(&mem, port);
                    break;
                }
            }
            if !dev.lock().unwrap().flush_to_host(&mem, port) {
                break;
            }
        })
    }

    /// Spawns the thread that hands connection `port`'s bytes from the host to
    /// the device.
    ///
    /// # Errors
    ///
    /// Errors if the host does not start the thread.
    fn spawn_reader(
        dev: &Arc<Mutex<VirtioVsock>>,
        mem: &Arc<GuestRam>,
        stop: &StopToken,
        port: u32,
        mut reader: UnixStream,
    ) -> std::io::Result<JoinHandle<()>> {
        let (dev, mem, stop) = (Arc::clone(dev), Arc::clone(mem), stop.clone());
        std::thread::Builder::new().spawn(move || {
            let mut buf = [0u8; 8192];
            loop {
                match stop.wait(reader.as_fd()) {
                    Ok(true) => {}
                    // A stop ends the reader like a peer EOF. `drop_conns`
                    // after the accept loop releases the connection.
                    Ok(false) => break,
                    Err(e) => {
                        stderrln!("{LOG_PREFIX} vsock bridge: {e}; connection closed");
                        break;
                    }
                }
                // `add_conn` makes the socket non-blocking, so a read can find
                // nothing even after the poll.
                let n = match reader.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => n,
                    Err(e) if retry_read(&e) => continue,
                    Err(_) => break,
                };
                let gate = dev.lock().unwrap().host_data(&mem, port, &buf[..n]);
                // `HostGate::wait` says why its result is not needed.
                if let Some(gate) = gate {
                    gate.wait(|| stop.keep_waiting(reader.as_fd()));
                }
            }
            let half_open = dev.lock().unwrap().host_eof(&mem, port);
            // A host that shut down only its write half can still close, and an
            // idle guest would not find out.
            if half_open && wait_host_close(&reader, &stop) {
                dev.lock().unwrap().host_hung_up(&mem, port);
            }
        })
    }
}

/// Returns whether an accept that failed with `e` left no connection queued:
/// none was waiting, or the client closed before it was accepted.
fn is_nothing_queued(e: &std::io::Error) -> bool {
    retry_read(e) || e.kind() == std::io::ErrorKind::ConnectionAborted
}

/// Returns whether a bridge read that failed with `e` should poll again.
///
/// The host socket is non-blocking, so a read after a poll that reported it
/// readable can still find nothing.
#[must_use]
pub fn retry_read(e: &std::io::Error) -> bool {
    matches!(
        e.kind(),
        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
    )
}

/// Returns whether `stream` can neither read nor write, which after a read of
/// EOF means that its peer closed both halves of its end.
///
/// A read of EOF does not tell a full close from a half-close. Polled for
/// `POLLIN`, macOS reports `POLLHUP` for a half-close too, and Linux only for a
/// full close. Polled for `POLLOUT` alone, Linux reports `POLLHUP` only once
/// the stream can neither read nor write. macOS reports it then too, and also
/// as soon as our own write half is shut down. The callers ask only after EOF,
/// where both mean the same. The poll does not wait.
///
/// A failed poll reads as a half-close. A full close misread that way is found
/// by [`wait_host_close`] or by the next send to the host, see
/// [`VirtioVsock::host_gone`].
fn peer_hung_up(stream: &UnixStream) -> bool {
    let mut fds = [pollfd(stream.as_raw_fd())];
    fds[0].events = libc::POLLOUT;
    poll(&mut fds, Some(Instant::now())).is_ok() && fds[0].revents & HANGUP != 0
}

/// Blocks until the host end of `stream`, which shut down only its write half,
/// can neither read nor write, and returns `false` if `stop` is requested
/// first.
///
/// After a half-close nothing else watches the host stream. The bridge reader
/// has read EOF, and an idle guest sends nothing that could fail. On macOS a
/// later close raises no event a poll can wait for, so this checks every
/// `HALF_CLOSE_POLL`. A connection the device dropped reads as closed too.
pub fn wait_host_close(stream: &UnixStream, stop: &StopToken) -> bool {
    loop {
        if !matches!(stop.sleep(HALF_CLOSE_POLL), Ok(true)) {
            return false;
        }
        if peer_hung_up(stream) {
            return true;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hdr_roundtrip() {
        let h = Hdr {
            src_cid: HOST_CID,
            dst_cid: GUEST_CID,
            src_port: 40000,
            dst_port: AGENT_PORT,
            len: 7,
            typ: TYPE_STREAM,
            op: OP_RW,
            buf_alloc: OUR_BUF_ALLOC,
            fwd_cnt: 3,
            flags: 0,
        };
        let p = Hdr::parse(&h.to_bytes()).unwrap();
        assert_eq!(p.dst_port, AGENT_PORT);
        assert_eq!(p.op, OP_RW);
        assert_eq!(p.len, 7);
        assert_eq!(p.buf_alloc, OUR_BUF_ALLOC);
    }

    #[test]
    fn no_agent_socket_opens_nothing() {
        let ram = Arc::new(GuestRam::from_ranges(&[(0x4000_0000, 0x1000)]));
        assert!(open(None, &ram).unwrap().is_none());
    }

    // The test removes the socket it bound; see clippy.toml.
    #[allow(clippy::disallowed_methods)]
    #[test]
    fn agent_socket_accepts_once_opened() {
        let ram = Arc::new(GuestRam::from_ranges(&[(0x4000_0000, 0x1000)]));
        let path = std::env::temp_dir().join(format!("hvi-agent-{}", std::process::id()));
        let path = path.to_str().expect("a UTF-8 temporary path");
        let agent = open(Some(path), &ram).unwrap().expect("an agent");
        let connected = UnixStream::connect(path);
        let _ = std::fs::remove_file(path);
        connected.expect("the bound socket");
        drop(agent);
    }

    #[test]
    fn silences_unused_ops() {
        // Keep the event constant referenced. The credit-request one is
        // exercised for real by `credit_request_answers_only_a_live_session`.
        assert_eq!(EVENT_QUEUE, 2);
    }

    /// Returns the result of binding the agent socket at `path`.
    fn bind_at(path: &std::path::Path) -> std::io::Result<VsockBridge> {
        let ram = Arc::new(GuestRam::from_ranges(&[(0x4000_0000, 0x1000)]));
        let dev = Arc::new(Mutex::new(VirtioVsock::new()));
        VsockBridge::bind(path.to_str().expect("a UTF-8 temporary path"), dev, ram)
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
        bound.expect("the stale socket replaced");
    }

    /// Returns whether the bridge closed `conn` before `deadline`.
    ///
    /// A connection the bridge relays to a guest that has not answered carries
    /// nothing, so it stays unreadable. The socket is polled, not read with a
    /// timeout, because macOS refuses to set a timeout on a socket whose peer
    /// has closed it.
    fn bridge_closed(conn: &mut UnixStream, deadline: Instant) -> bool {
        let mut fds = [pollfd(conn.as_raw_fd())];
        poll(&mut fds, Some(deadline)).unwrap();
        fds[0].revents != 0 && matches!(conn.read(&mut [0u8; 1]), Ok(0))
    }

    // Every connection holds descriptors and threads until it ends, out of what
    // the rest of the VMM draws on too. A client that opens connections faster
    // than they end must not exhaust the descriptor table.
    #[allow(clippy::disallowed_methods)]
    #[test]
    fn bridge_closes_connections_past_its_bound() {
        const BOUND: usize = 4;
        let path = std::env::temp_dir().join(format!("hvi-agent-bound-{}", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let mut bridge = bind_at(&path).unwrap();
        bridge.bound = BOUND;
        let stop = crate::teardown::StopSource::new().unwrap();
        let token = stop.token();
        let running = std::thread::spawn(move || bridge.run(&token));
        let connect = || UnixStream::connect(&path).unwrap();

        let mut open: Vec<UnixStream> = (0..BOUND).map(|_| connect()).collect();
        let mut past = connect();
        assert!(
            bridge_closed(&mut past, Instant::now() + Duration::from_secs(10)),
            "a connection past the bound was kept"
        );
        // The bridge accepts in order, so it had taken every earlier one by
        // then, and a short wait shows that it kept them.
        for (i, conn) in open.iter_mut().enumerate() {
            assert!(
                !bridge_closed(conn, Instant::now() + Duration::from_millis(50)),
                "connection {i}, within the bound, was closed"
            );
        }

        // One ends, and once its descriptors are closed its place is free.
        drop(open.pop());
        let deadline = Instant::now() + Duration::from_secs(10);
        let kept = loop {
            let mut next = connect();
            if !bridge_closed(&mut next, Instant::now() + Duration::from_millis(200)) {
                break next;
            }
            assert!(
                Instant::now() < deadline,
                "the place of a closed connection was never freed"
            );
        };

        stop.request_stop();
        running.join().unwrap();
        let _ = std::fs::remove_file(&path);
        drop(kept);
    }

    // The bridge's descriptors at its bound are more than the soft limit a
    // process starts with on Linux or macOS, so the bridge adds them to it.
    #[test]
    fn open_file_limit_rises_by_what_the_bridge_holds() {
        let limit = || {
            let mut limit = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            // SAFETY: getrlimit writes into a struct we own and fully
            // initialized.
            assert_eq!(
                unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) },
                0
            );
            limit
        };
        let before = limit();
        let raised = raise_open_file_limit_by(8);
        let wanted = before.rlim_cur.saturating_add(8);
        // Another test may have raised the limit in between, so it is at least
        // what this raise asked for.
        let after = limit().rlim_cur;
        assert!(after >= wanted.min(before.rlim_max));
        // A limit the hard limit cut short is refused only when it cannot hold
        // the bridge's descriptors beside the rest of the process's.
        assert_eq!(raised.is_ok(), after >= 8 + DESCRIPTORS_BESIDE_BRIDGE);
    }
}

#[cfg(test)]
mod session_tests {
    use super::*;
    use crate::devices::virtio::Device as _;
    use std::io::Read;
    use std::time::{Duration, Instant};

    use crate::devices::virtio::mmio::testing::{self, Rings};
    use crate::devices::virtio::{VIRTQ_DESC_F_NEXT, VIRTQ_DESC_F_WRITE};

    fn mem_of(len: usize) -> GuestRam {
        GuestRam::from_ranges(&[(0x4000_0000, len)])
    }

    /// Hands `pkt` to `dev` as the only packet of a transmit drain: handles it,
    /// then fills the receive queue as the end of the drain does.
    fn transmit(dev: &mut VirtioVsock, mem: &GuestRam, pkt: &[u8]) {
        dev.handle_pkt(pkt);
        dev.fill_rx_buffers(mem);
    }

    /// The receive buffer a Linux guest advertises by default.
    const GUEST_BUF_ALLOC: u32 = 256 * 1024;

    /// Returns a well-formed packet from the guest agent to host port
    /// `dst_port`, advertising `GUEST_BUF_ALLOC` and nothing consumed.
    fn pkt(op: u16, dst_port: u32, body: &[u8]) -> Vec<u8> {
        guest_pkt(op, dst_port, (GUEST_BUF_ALLOC, 0), body)
    }

    /// Returns a header-only packet from the guest agent advertising
    /// `buf_alloc` and `fwd_cnt`.
    fn credit_pkt(op: u16, dst_port: u32, buf_alloc: u32, fwd_cnt: u32) -> Vec<u8> {
        guest_pkt(op, dst_port, (buf_alloc, fwd_cnt), &[])
    }

    /// Returns a packet from the guest agent to host port `dst_port` that
    /// carries `body` and advertises `credit` as `(buf_alloc, fwd_cnt)`.
    fn guest_pkt(op: u16, dst_port: u32, credit: (u32, u32), body: &[u8]) -> Vec<u8> {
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
        let first_port = dev.add_conn(first).unwrap();
        dev.connect(&mem, first_port);
        assert_eq!(
            mem.read_u16(BASE + 0x2000 + 2).unwrap(),
            1,
            "the first REQUEST took the one RX buffer"
        );
        // No buffer is left, so this REQUEST waits in `pending`.
        let second_port = dev.add_conn(second).unwrap();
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

        let full = pkt(OP_RW, 40000, &vec![0xa5u8; PAYLOAD]);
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

    /// Regression for the cross-session injection: session B is registered and
    /// offered, but the guest never accepted it, so its bytes must not flow.
    #[test]
    fn rw_for_a_session_the_guest_never_accepted_is_dropped() {
        let mem = mem_of(0x1000);
        let mut dev = VirtioVsock::new();

        let (a_dev, _a) = UnixStream::pair().unwrap();
        let (b_dev, mut b_peer) = UnixStream::pair().unwrap();
        let port_a = dev.add_conn(a_dev).unwrap();
        let port_b = dev.add_conn(b_dev).unwrap();
        dev.connect(&mem, port_a);
        dev.connect(&mem, port_b);

        // The guest accepts only A, then tries to write into B.
        transmit(&mut dev, &mem, &pkt(OP_RESPONSE, port_a, &[]));
        transmit(&mut dev, &mem, &pkt(OP_RW, port_b, b"STOLEN"));
        assert!(recv(&mut b_peer, 6).is_none(), "nothing reached session B");
    }

    /// The guest cannot mark a session connected by responding to an offer that
    /// was never made to it.
    #[test]
    fn response_for_an_unoffered_session_is_dropped() {
        let mem = mem_of(0x1000);
        let mut dev = VirtioVsock::new();

        let (dev_side, mut peer) = UnixStream::pair().unwrap();
        let port = dev.add_conn(dev_side).unwrap(); // registered but never
                                                    // offered
        transmit(&mut dev, &mem, &pkt(OP_RESPONSE, port, &[]));
        transmit(&mut dev, &mem, &pkt(OP_RW, port, b"STOLEN"));
        assert!(
            recv(&mut peer, 6).is_none(),
            "the forged accept was refused"
        );
    }

    /// Bogus CIDs, the wrong type, or a source port that is not the agent are
    /// all dropped, even on an otherwise live session.
    #[test]
    fn packets_not_addressed_to_us_are_dropped() {
        let mem = mem_of(0x1000);
        let mut dev = VirtioVsock::new();
        let (dev_side, mut peer) = UnixStream::pair().unwrap();
        let port = dev.add_conn(dev_side).unwrap();
        dev.connect(&mem, port);
        transmit(&mut dev, &mem, &pkt(OP_RESPONSE, port, &[]));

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
        transmit(&mut dev, &mem, &pkt(OP_RW, port, b"STOLEN"));
        assert_eq!(recv(&mut peer, 6).as_deref(), Some(&b"STOLEN"[..]));
    }

    /// A credit request is answered only for a session the guest accepted.
    ///
    /// The reply is what makes this interesting: it names a host port, so a
    /// guest that got an answer for a port it was never offered would learn
    /// that the port exists. New, Offered and absent ports must therefore all
    /// stay silent, and only a Connected one gets its credit update.
    #[test]
    fn credit_request_answers_only_a_live_session() {
        let mem = mem_of(0x1000);
        let mut dev = VirtioVsock::new();

        // One session in each state the guest can observe.
        let (new_dev, _new_peer) = UnixStream::pair().unwrap();
        let new_port = dev.add_conn(new_dev).unwrap(); // registered, never
                                                       // offered
        let (offered_dev, _offered_peer) = UnixStream::pair().unwrap();
        let offered_port = dev.add_conn(offered_dev).unwrap();
        dev.connect(&mem, offered_port); // offered, never accepted
        let (live_dev, _live_peer) = UnixStream::pair().unwrap();
        let live_port = dev.add_conn(live_dev).unwrap();
        dev.connect(&mem, live_port);
        transmit(&mut dev, &mem, &pkt(OP_RESPONSE, live_port, &[]));

        // The two offers are pending packets in their own right. Drop them, so
        // whatever is pending after this point came from a credit request.
        dev.pending.clear();

        let absent_port = live_port + 1000;
        assert!(!dev.conns.contains_key(&absent_port));
        for port in [new_port, offered_port, absent_port] {
            transmit(&mut dev, &mem, &pkt(OP_CREDIT_REQUEST, port, &[]));
        }
        assert!(
            dev.pending.is_empty(),
            "a credit request was answered for a session the guest never accepted"
        );

        // The live session still gets its answer, so the gate is not a blanket
        // refusal.
        transmit(&mut dev, &mem, &pkt(OP_CREDIT_REQUEST, live_port, &[]));
        let reply = dev
            .pending
            .pop_front()
            .expect("the connected session got no credit update");
        let hdr = Hdr::parse(&reply).expect("the reply parses");
        assert_eq!(hdr.op, OP_CREDIT_UPDATE);
        assert_eq!(hdr.src_port, live_port);
        assert_eq!(hdr.dst_port, AGENT_PORT);
        assert_eq!(hdr.buf_alloc, OUR_BUF_ALLOC);
        assert!(dev.pending.is_empty(), "exactly one reply");
    }

    /// A session the guest was never offered cannot be torn down by it.
    #[test]
    fn shutdown_of_an_unoffered_session_is_dropped() {
        let mem = mem_of(0x1000);
        let mut dev = VirtioVsock::new();
        let (dev_side, _peer) = UnixStream::pair().unwrap();
        let port = dev.add_conn(dev_side).unwrap();

        transmit(&mut dev, &mem, &shutdown_from_guest(port, SHUTDOWN_BOTH));
        assert!(dev.conns.contains_key(&port), "the session survived");

        dev.connect(&mem, port);
        transmit(&mut dev, &mem, &shutdown_from_guest(port, SHUTDOWN_BOTH));
        assert!(!dev.conns.contains_key(&port), "its own session closes");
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
        let port = dev.add_conn(dev_side).unwrap();
        dev.connect(&mem, port);
        transmit(&mut dev, &mem, &pkt(OP_RESPONSE, port, &[]));

        transmit(&mut dev, &mem, &shutdown_from_guest(port, SHUTDOWN_BOTH));
        assert!(!dev.conns.contains_key(&port));
        for socket in [&mut reader, &mut peer] {
            assert_eq!(socket.read(&mut [0u8; 1]).unwrap(), 0, "the socket saw EOF");
        }
    }

    /// The happy path is intact: offer, accept, relay both ways.
    #[test]
    fn an_accepted_session_still_relays() {
        let mem = mem_of(0x1000);
        let mut dev = VirtioVsock::new();
        let (dev_side, mut peer) = UnixStream::pair().unwrap();
        let port = dev.add_conn(dev_side).unwrap();

        dev.connect(&mem, port);
        assert_eq!(dev.conns[&port].state, ConnState::Offered);
        transmit(&mut dev, &mem, &pkt(OP_RESPONSE, port, &[]));
        assert_eq!(dev.conns[&port].state, ConnState::Connected);

        transmit(&mut dev, &mem, &pkt(OP_RW, port, b"hello"));
        assert_eq!(recv(&mut peer, 5).as_deref(), Some(&b"hello"[..]));
        assert_eq!(dev.conns[&port].rx_cnt, 5, "credit accounted");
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
        let port = dev.add_conn(dev_side).unwrap();
        dev.connect(&mem, port); // REQUEST takes used slot 0
        transmit(&mut dev, &mem, &pkt(OP_RESPONSE, port, &[]));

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
    /// REQUEST a new session sends takes the good buffer behind it.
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
        let port = dev.add_conn(stream).unwrap();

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
        let port = dev.add_conn(dev_side).unwrap();
        dev.connect(&mem, port); // REQUEST is header-only and fits exactly
        transmit(&mut dev, &mem, &pkt(OP_RESPONSE, port, &[]));
        assert_eq!(mem.read_u16(used + 2).unwrap(), 1, "the REQUEST landed");

        dev.host_data(&mem, port, b"payload");
        assert_eq!(
            mem.read_u16(used + 2).unwrap(),
            1,
            "no buffer is completed for a packet none of them can carry"
        );
        assert_eq!(
            dev.pending.len(),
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
        let port = dev.add_conn(dev_side).unwrap();
        dev.connect(&mem, port); // REQUEST takes the first chain
        transmit(&mut dev, &mem, &pkt(OP_RESPONSE, port, &[]));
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
    /// session the guest accepted with `buf_alloc` of credit.
    ///
    /// The REQUEST takes used slot 0.
    fn accepted(mem: &GuestRam, buf_alloc: u32) -> (VirtioVsock, u32, UnixStream) {
        let mut dev = VirtioVsock::new();
        program_rx_buffers(&mut dev, mem, RINGS, 8, RXBUF);
        let (dev_side, peer) = UnixStream::pair().unwrap();
        let port = dev.add_conn(dev_side).unwrap();
        dev.connect(mem, port);
        transmit(&mut dev, mem, &credit_pkt(OP_RESPONSE, port, buf_alloc, 0));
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
            dev.handle_pkt(&pkt(OP_RW, port, b"x"));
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
        let (desc, avail, used, packet) =
            (BASE + 0xa000, BASE + 0xa200, BASE + 0xa400, BASE + 0xb000);
        set_ready_queue(&mut dev, &mem, TX_QUEUE, desc, avail, used);
        let request = pkt(OP_CREDIT_REQUEST, port, &[]);
        mem.write(packet, &request).unwrap();
        mem.write_u64(desc, packet).unwrap();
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
            &credit_pkt(OP_CREDIT_UPDATE, port, 8192, 8192),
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
            &credit_pkt(OP_CREDIT_UPDATE, port, GUEST_BUF_ALLOC, 0),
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
    fn ending_a_session_opens_its_gate() {
        let mem = mem_of(0x10000);
        let (mut dev, port, _peer) = accepted(&mem, 0);
        let gate = fill_until_gated(&mut dev, &mem, port);

        transmit(&mut dev, &mem, &pkt(OP_RST, port, &[]));
        assert!(!dev.conns.contains_key(&port));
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
        assert!(!dev.host_eof(&mem, port), "a full close read as half");
        assert!(dev.conns.contains_key(&port));
        assert_eq!(delivered_since_request(&mem), [(OP_RW, 4096)]);

        transmit(
            &mut dev,
            &mem,
            &credit_pkt(OP_CREDIT_UPDATE, port, 4096, 4096),
        );
        assert_eq!(
            delivered_since_request(&mem),
            [(OP_RW, 4096), (OP_RW, 6000 - 4096), (OP_SHUTDOWN, 0)]
        );
        assert_eq!(last_delivered(&mem).flags, SHUTDOWN_BOTH);
        assert!(!dev.conns.contains_key(&port));
    }

    #[test]
    fn credit_survives_counter_wrap_and_refuses_a_bogus_fwd_cnt() {
        let mut dev = VirtioVsock::new();
        let (dev_side, _peer) = UnixStream::pair().unwrap();
        let port = dev.add_conn(dev_side).unwrap();
        let conn = dev.conns.get_mut(&port).unwrap();
        conn.peer_buf_alloc = 4096;
        conn.tx_cnt = 10;
        conn.peer_fwd_cnt = u32::MAX - 5; // 16 bytes in flight across the wrap
        assert_eq!(conn.credit(), 4096 - 16);

        // The guest reports one byte more than it was ever sent.
        conn.peer_fwd_cnt = 11;
        assert_eq!(conn.credit(), 0);
    }

    /// Returns a device with one accepted session whose host socket is full,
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
        let port = dev.add_conn(dev_side).unwrap();
        dev.connect(&mem, port);
        transmit(&mut dev, &mem, &pkt(OP_RESPONSE, port, &[]));
        dev.pending.clear();

        // A blocking socket would hang the fill below, and a vCPU in a send.
        // SAFETY: F_GETFL reads the flags of a descriptor `filler` owns.
        let flags = unsafe { libc::fcntl(std::os::fd::AsRawFd::as_raw_fd(&filler), libc::F_GETFL) };
        assert!(
            flags & libc::O_NONBLOCK != 0,
            "add_conn left the host socket blocking"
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

        transmit(&mut dev, &mem, &pkt(OP_RW, port, b"held"));
        assert_eq!(dev.conns[&port].rx_cnt, 0, "credit for bytes not sent");
        assert!(dev.pending.is_empty(), "a credit update went out");
        assert!(gate.wait(|| false), "the writer was not woken");

        // The host reads what filled its socket, and the writer flushes.
        assert!(recv(&mut peer, filled).is_some());
        assert!(dev.flush_to_host(&mem, port));
        assert_eq!(recv(&mut peer, 4).as_deref(), Some(&b"held"[..]));
        let update = Hdr::parse(&dev.pending.pop_front().unwrap()).unwrap();
        assert_eq!((update.op, update.fwd_cnt), (OP_CREDIT_UPDATE, 4));
        assert!(!gate.wait(|| false), "the writer gate stayed open");
    }

    #[test]
    fn guest_overrunning_our_credit_is_reset() {
        let mem = mem_of(0x1000);
        let (mut dev, port, _peer, _) = host_socket_full();
        let full = vec![0u8; OUR_BUF_ALLOC as usize];
        transmit(&mut dev, &mem, &pkt(OP_RW, port, &full));
        assert!(
            dev.conns.contains_key(&port),
            "the credit itself was refused"
        );
        assert!(dev.pending.is_empty());

        transmit(&mut dev, &mem, &pkt(OP_RW, port, b"x"));
        assert!(!dev.conns.contains_key(&port));
        let rst = Hdr::parse(&dev.pending.pop_front().unwrap()).unwrap();
        assert_eq!((rst.op, rst.src_port), (OP_RST, port));
    }

    #[test]
    fn overrun_reset_carries_the_bytes_the_host_took() {
        let mem = mem_of(0x10000);
        let (mut dev, port, mut peer) = accepted(&mem, GUEST_BUF_ALLOC);
        transmit(&mut dev, &mem, &pkt(OP_RW, port, b"abc"));
        assert_eq!(recv(&mut peer, 3).as_deref(), Some(&b"abc"[..]));

        let over = vec![0u8; OUR_BUF_ALLOC as usize + 1];
        transmit(&mut dev, &mem, &pkt(OP_RW, port, &over));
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

        transmit(&mut dev, &mem, &pkt(OP_RW, port, b"late"));
        let hdrs = delivered_hdrs(&mem);
        assert_eq!(
            hdrs.iter()
                .map(|h| (h.op, h.flags, h.fwd_cnt))
                .collect::<Vec<_>>(),
            [(OP_SHUTDOWN, SHUTDOWN_RCV, 4)],
            "the shutdown carries no credit for the dropped bytes"
        );

        // A second failed send changes nothing.
        transmit(&mut dev, &mem, &pkt(OP_RW, port, b"more"));
        dev.host_eof(&mem, port);
        assert!(!dev.conns.contains_key(&port));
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
        transmit(&mut dev, &mem, &guest_pkt(OP_RW, port, (4096, 0), b"echo"));
        dev.host_eof(&mem, port);
        assert!(dev.conns.contains_key(&port), "the backlog was dropped");

        // The guest consumed the first 4 KiB.
        transmit(
            &mut dev,
            &mem,
            &credit_pkt(OP_CREDIT_UPDATE, port, 4096, 4096),
        );
        let got = delivered_since_request(&mem);
        let host_bytes: usize = got
            .iter()
            .filter(|&&(op, _)| op == OP_RW)
            .map(|&(_, n)| n)
            .sum();
        assert_eq!(host_bytes, 6000);
        assert_eq!(got.last(), Some(&(OP_RST, 0)));
        assert!(!dev.conns.contains_key(&port));
    }

    // A guest that wrote and closed used to lose what the host socket had not
    // taken yet, and the host read a clean EOF.
    #[test]
    fn guest_close_waits_for_the_host_to_take_its_bytes() {
        let mem = mem_of(0x1000);
        let (mut dev, port, mut peer, filled) = host_socket_full();
        transmit(&mut dev, &mem, &pkt(OP_RW, port, b"tail"));
        transmit(&mut dev, &mem, &shutdown_from_guest(port, SHUTDOWN_BOTH));
        assert!(
            dev.conns.contains_key(&port),
            "the guest's tail was dropped"
        );

        assert!(recv(&mut peer, filled).is_some());
        assert!(!dev.flush_to_host(&mem, port), "the writer is still needed");
        assert!(!dev.conns.contains_key(&port));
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
        transmit(&mut dev, &mem, &pkt(OP_RW, port, b"reply"));
        drop(peer);
        assert!(!dev.host_eof(&mem, port), "a full close read as half");
        let shutdown = Hdr::parse(&dev.pending.pop_front().unwrap()).unwrap();
        assert_eq!((shutdown.op, shutdown.flags), (OP_SHUTDOWN, SHUTDOWN_BOTH));
        // A Linux guest with nothing left to read answers a full shutdown
        // with OP_RST at once.
        transmit(&mut dev, &mem, &pkt(OP_RST, port, &[]));
        assert!(
            dev.conns.contains_key(&port),
            "the connection went before the writer"
        );

        assert!(!dev.flush_to_host(&mem, port));
        assert!(!dev.conns.contains_key(&port));
        assert!(
            dev.pending.is_empty(),
            "a packet went to a guest that reset"
        );
    }

    // A guest that resets after its 8 s close timeout used to take what the
    // host socket had not taken yet with it.
    #[test]
    fn guest_reset_keeps_bytes_the_host_has_not_taken() {
        let mem = mem_of(0x1000);
        let (mut dev, port, mut peer, filled) = host_socket_full();
        transmit(&mut dev, &mem, &pkt(OP_RW, port, b"tail"));
        transmit(&mut dev, &mem, &pkt(OP_RST, port, &[]));
        assert!(
            dev.conns.contains_key(&port),
            "the guest's tail was dropped"
        );

        assert!(recv(&mut peer, filled).is_some());
        assert!(!dev.flush_to_host(&mem, port));
        assert_eq!(recv(&mut peer, 4).as_deref(), Some(&b"tail"[..]));
        assert!(
            dev.pending.is_empty(),
            "a credit update or a reset went back to a guest that reset"
        );
    }

    // Without our reset a Linux guest holds its closed socket for 8 s, then
    // resets it on its own.
    #[test]
    fn guest_close_gets_a_reset_once_its_bytes_are_out() {
        let mem = mem_of(0x10000);
        let (mut dev, port, mut peer) = accepted(&mem, GUEST_BUF_ALLOC);
        transmit(&mut dev, &mem, &pkt(OP_RW, port, b"bye"));
        transmit(
            &mut dev,
            &mem,
            &shutdown_from_guest(port, SHUTDOWN_RCV | SHUTDOWN_SEND),
        );
        assert!(!dev.conns.contains_key(&port));
        assert_eq!(recv(&mut peer, 3).as_deref(), Some(&b"bye"[..]));
        assert_eq!(delivered_since_request(&mem).last(), Some(&(OP_RST, 0)));
    }

    // A guest that shut down only its sends still waits for the reply, and a
    // reset would end it.
    #[test]
    fn guest_half_close_gets_no_reset() {
        let mem = mem_of(0x10000);
        let (mut dev, port, mut peer) = accepted(&mem, GUEST_BUF_ALLOC);
        transmit(&mut dev, &mem, &pkt(OP_RW, port, b"req"));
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
        transmit(&mut dev, &mem, &pkt(OP_RW, port, b"reply"));
        peer.shutdown(Shutdown::Write).unwrap();
        dev.host_eof(&mem, port);
        let shutdown = Hdr::parse(&dev.pending.pop_front().unwrap()).unwrap();
        assert_eq!((shutdown.op, shutdown.flags), (OP_SHUTDOWN, SHUTDOWN_SEND));
        assert!(
            dev.conns.contains_key(&port),
            "the guest's reply was dropped"
        );

        assert!(recv(&mut peer, filled).is_some());
        assert!(dev.flush_to_host(&mem, port), "the host still reads");
        assert_eq!(recv(&mut peer, 5).as_deref(), Some(&b"reply"[..]));
        transmit(&mut dev, &mem, &shutdown_from_guest(port, SHUTDOWN_BOTH));
        assert!(!dev.conns.contains_key(&port));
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
        transmit(&mut dev, &mem, &pkt(OP_RW, port, b"req"));
        transmit(&mut dev, &mem, &shutdown_from_guest(port, SHUTDOWN_SEND));
        assert!(dev.conns.contains_key(&port), "both directions ended");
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
        dev.host_eof(&mem, port);
        assert_eq!(last_delivered(&mem).op, OP_SHUTDOWN);
        assert_eq!(last_delivered(&mem).flags, SHUTDOWN_BOTH);
        assert!(!dev.conns.contains_key(&port));
        assert_eq!(resets_delivered(&mem), 0);
    }

    // A guest that half-closed first still gets every host byte. The write half
    // shuts down only once the host socket has taken the guest's tail.
    #[test]
    fn guest_shut_wr_waits_for_the_host_to_take_the_tail() {
        let mem = mem_of(0x1000);
        let (mut dev, port, mut peer, filled) = host_socket_full();
        transmit(&mut dev, &mem, &pkt(OP_RW, port, b"tail"));
        transmit(&mut dev, &mem, &shutdown_from_guest(port, SHUTDOWN_SEND));
        assert!(recv(&mut peer, filled).is_some());
        assert!(dev.flush_to_host(&mem, port));
        assert_eq!(recv(&mut peer, 4).as_deref(), Some(&b"tail"[..]));
        assert_eq!(
            peer.read(&mut [0u8; 1]).unwrap(),
            0,
            "the host did not see EOF"
        );
        assert!(dev.conns.contains_key(&port));
    }

    // A host `shutdown(SHUT_WR)` used to reach the guest as a shutdown of both
    // directions, so the guest's reply failed with EPIPE.
    #[test]
    fn host_shut_wr_lets_the_guest_reply() {
        let mem = mem_of(0x10000);
        let (mut dev, port, mut peer) = accepted(&mem, GUEST_BUF_ALLOC);
        transmit(&mut dev, &mem, &pkt(OP_RW, port, b"hi"));
        assert_eq!(recv(&mut peer, 2).as_deref(), Some(&b"hi"[..]));
        assert!(dev.host_data(&mem, port, b"REQ\n").is_none());
        peer.shutdown(Shutdown::Write).unwrap();
        dev.host_eof(&mem, port);
        assert_eq!(
            delivered_since_request(&mem),
            [(OP_CREDIT_UPDATE, 0), (OP_RW, 4), (OP_SHUTDOWN, 0)]
        );
        // The guest takes this header's credit, and a zero would stop the reply
        // below in a real guest.
        let shutdown = last_delivered(&mem);
        assert_eq!((shutdown.flags, shutdown.fwd_cnt), (SHUTDOWN_SEND, 2));
        assert!(dev.conns.contains_key(&port), "the host end was dropped");

        transmit(&mut dev, &mem, &pkt(OP_RW, port, b"REPLY 4\n"));
        assert_eq!(recv(&mut peer, 8).as_deref(), Some(&b"REPLY 4\n"[..]));

        transmit(&mut dev, &mem, &shutdown_from_guest(port, SHUTDOWN_BOTH));
        assert!(!dev.conns.contains_key(&port));
        assert_eq!(peer.read(&mut [0u8; 1]).unwrap(), 0, "the host saw EOF");
        assert_eq!(last_delivered(&mem).op, OP_RST, "the guest close waits 8 s");
        assert_eq!(resets_delivered(&mem), 1);
    }

    // Both sides shut down their sends, so neither direction carries more. The
    // guest's socket is still half-open, and only a shutdown of both directions
    // lets Linux release it without a reset.
    #[test]
    fn both_half_closes_end_the_session_without_a_reset() {
        let mem = mem_of(0x10000);
        let (mut dev, port, mut peer) = accepted(&mem, GUEST_BUF_ALLOC);
        peer.shutdown(Shutdown::Write).unwrap();
        dev.host_eof(&mem, port);
        assert_eq!(last_delivered(&mem).flags, SHUTDOWN_SEND);

        transmit(&mut dev, &mem, &pkt(OP_RW, port, b"last"));
        transmit(&mut dev, &mem, &shutdown_from_guest(port, SHUTDOWN_SEND));
        assert!(!dev.conns.contains_key(&port));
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
        dev.host_eof(&mem, port);
        assert_eq!(last_delivered(&mem).flags, SHUTDOWN_SEND);

        drop(peer);
        transmit(&mut dev, &mem, &pkt(OP_RW, port, b"late"));
        assert_eq!(last_delivered(&mem).op, OP_RST);
        assert!(!dev.conns.contains_key(&port));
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
            let port = dev.add_conn(dev_side).unwrap();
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
        assert!(dev.conns[&port].backlog.is_empty());
        let gate = dev.host_data(&mem, port, b"more");
        assert!(
            gate.is_some_and(|gate| !gate.wait(|| false)),
            "the reader goes on reading host bytes nobody takes"
        );
        assert!(dev.conns[&port].backlog.is_empty());

        transmit(&mut dev, &mem, &pkt(OP_RW, port, b"still"));
        assert_eq!(recv(&mut peer, 5).as_deref(), Some(&b"still"[..]));
    }

    #[test]
    fn guest_rst_after_a_half_close_ends_the_session() {
        let mem = mem_of(0x10000);
        let (mut dev, port, mut peer) = accepted(&mem, GUEST_BUF_ALLOC);
        transmit(&mut dev, &mem, &shutdown_from_guest(port, SHUTDOWN_SEND));
        assert!(dev.conns.contains_key(&port));
        transmit(&mut dev, &mem, &pkt(OP_RST, port, &[]));
        assert!(!dev.conns.contains_key(&port));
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
        assert!(dev.conns[&port].backlog.is_empty());
        assert!(!gate.wait(|| false), "the reader goes on reading");

        // Dropping the connection still lets the reader go.
        transmit(&mut dev, &mem, &shutdown_from_guest(port, SHUTDOWN_SEND));
        assert!(!dev.conns.contains_key(&port));
        assert!(gate.wait(|| false), "the reader waits forever");
    }

    // A guest that closed while its last bytes still waited for the host kept
    // the reader gate closed. A host that writes before it reads then blocked
    // in its write and never got to those bytes.
    #[test]
    fn guest_close_with_a_tail_keeps_reading_host_bytes() {
        let mem = mem_of(0x1000);
        let (mut dev, port, mut peer, filled) = host_socket_full();
        transmit(&mut dev, &mem, &pkt(OP_RW, port, b"tail"));
        transmit(&mut dev, &mem, &shutdown_from_guest(port, SHUTDOWN_BOTH));
        assert!(dev.conns.contains_key(&port), "the tail was dropped");
        assert!(
            dev.host_data(&mem, port, b"more").is_none(),
            "the reader stops reading host bytes"
        );
        assert!(dev.conns[&port].backlog.is_empty());

        assert!(recv(&mut peer, filled).is_some());
        assert!(!dev.flush_to_host(&mem, port), "the connection did not end");
        assert_eq!(recv(&mut peer, 4).as_deref(), Some(&b"tail"[..]));
        assert!(!dev.conns.contains_key(&port));
    }

    // A reader that waits after a guest `SHUT_RD` goes back to reading once the
    // guest sends nothing more either.
    #[test]
    fn guest_close_after_shut_rd_opens_the_reader_gate() {
        let mem = mem_of(0x1000);
        let (mut dev, port, _peer, _filled) = host_socket_full();
        transmit(&mut dev, &mem, &pkt(OP_RW, port, b"tail"));
        transmit(&mut dev, &mem, &shutdown_from_guest(port, SHUTDOWN_RCV));
        let gate = dev.host_data(&mem, port, b"more").unwrap();
        assert!(!gate.wait(|| false), "the reader goes on reading");

        transmit(&mut dev, &mem, &shutdown_from_guest(port, SHUTDOWN_SEND));
        assert!(dev.conns.contains_key(&port), "the tail was dropped");
        assert!(gate.wait(|| false), "the reader still waits");
    }

    // macOS refuses a full shutdown once the peer has shut down its write half.
    // A connection dropped then, as on a device reset, left the host with no
    // EOF and the bridge reader in `wait_host_close`.
    #[test]
    fn dropping_a_half_closed_connection_ends_the_host_side() {
        let mem = mem_of(0x10000);
        let (mut dev, port, mut peer) = accepted(&mem, GUEST_BUF_ALLOC);
        let mut reader = dev.conns[&port].stream.try_clone().unwrap();
        // macOS refuses the timeout on a stream that has been shut down.
        peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        peer.shutdown(Shutdown::Write).unwrap();
        assert_eq!(reader.read(&mut [0u8; 1]).unwrap(), 0);
        assert!(dev.host_eof(&mem, port), "the host is half open");

        dev.drop_conns();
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
        assert!(dev.host_eof(&mem, port), "the host is half open");
        assert!(
            delivered_hdrs(&mem).is_empty(),
            "a needless shutdown went out"
        );

        drop(peer);
        dev.host_hung_up(&mem, port);
        let last = last_delivered(&mem);
        assert_eq!((last.op, last.flags), (OP_SHUTDOWN, SHUTDOWN_BOTH));
        assert!(!dev.conns.contains_key(&port));
        assert_eq!(delivered_hdrs(&mem).len(), 1);
    }

    // A host that half-closed and then closed was not seen while the guest
    // stayed idle. The guest kept the connection, and a later write of its own
    // succeeded into nothing.
    #[test]
    fn host_close_after_a_half_close_reaches_an_idle_guest() {
        let mem = mem_of(0x10000);
        let (mut dev, port, mut peer) = accepted(&mem, GUEST_BUF_ALLOC);
        transmit(&mut dev, &mem, &pkt(OP_RW, port, b"hi"));
        assert_eq!(recv(&mut peer, 2).as_deref(), Some(&b"hi"[..]));
        peer.shutdown(Shutdown::Write).unwrap();
        assert!(dev.host_eof(&mem, port), "the host is half open");
        assert_eq!(last_delivered(&mem).flags, SHUTDOWN_SEND);

        let source = crate::teardown::StopSource::new().unwrap();
        let stream = dev.conns[&port].stream.try_clone().unwrap();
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
        dev.host_hung_up(&mem, port);
        let last = last_delivered(&mem);
        assert_eq!(
            (last.op, last.flags, last.fwd_cnt),
            (OP_SHUTDOWN, SHUTDOWN_BOTH, 2)
        );
        assert!(!dev.conns.contains_key(&port));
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
        assert!(dev.host_eof(&mem, port), "the host is half open");
        drop(peer);

        transmit(
            &mut dev,
            &mem,
            &credit_pkt(OP_CREDIT_UPDATE, port, 4096, 4096),
        );
        let last = last_delivered(&mem);
        assert_eq!((last.op, last.flags), (OP_SHUTDOWN, SHUTDOWN_BOTH));
        assert!(!dev.conns.contains_key(&port));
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
        let mut h = Hdr::parse(&pkt(OP_SHUTDOWN, port, &[])).unwrap();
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

    /// Returns a device with three RX buffers and a connected session on the
    /// returned port.
    ///
    /// The session's `OP_REQUEST` takes buffer 0.
    fn connected_with_three_buffers(mem: &GuestRam) -> (VirtioVsock, u32, UnixStream) {
        let mut dev = VirtioVsock::new();
        program_rx_buffers(&mut dev, mem, RINGS, 3, RXBUF);
        let (dev_side, peer) = UnixStream::pair().unwrap();
        let port = dev.add_conn(dev_side).unwrap();
        dev.connect(mem, port);
        dev.handle_pkt(&pkt(OP_RESPONSE, port, &[]));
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
        assert!(dev.pending.is_empty());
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
        assert_eq!(dev.pending.len(), 1, "the packet is still queued");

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
        assert!(dev.pending.is_empty());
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
        let port = dev.add_conn(dev_side).unwrap();
        dev.connect(&mem, port);
        dev.handle_pkt(&pkt(OP_RESPONSE, port, &[]));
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
        assert!(dev.pending.is_empty());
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
        let port = dev.add_conn(dev_side).unwrap();
        dev.connect(&mem, port);
        dev.handle_pkt(&pkt(OP_RESPONSE, port, &[]));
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
        assert!(dev.pending.is_empty());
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
        assert!(dev.pending.is_empty());
    }
}
