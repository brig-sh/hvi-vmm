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

//! The agent bridge, which relays host connections to the vsock device.

use std::io::Read;
use std::os::fd::AsFd;
use std::os::unix::fs::FileTypeExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::{Arc, Mutex, Once};
use std::thread::JoinHandle;
use std::time::Duration;

use super::device::VirtioVsock;
use super::muxer::{peer_hung_up, HostGate};
use super::packet::{AGENT_PORT, GUEST_CID};
use crate::memory::GuestRam;
use crate::teardown::StopToken;
use crate::LOG_PREFIX;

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
const DESCRIPTORS_PER_CONNECTION: usize = 3;

/// The descriptors the bridge holds at its bound.
pub(crate) const BRIDGE_DESCRIPTORS: usize = MAX_HOST_CONNECTIONS * DESCRIPTORS_PER_CONNECTION;

/// How long the bridge waits before it accepts again after the host refused it
/// a descriptor or a thread.
const ACCEPT_RETRY: Duration = Duration::from_millis(100);

/// How often [`wait_host_close`] checks whether a host that shut down only its
/// write half has closed its end.
pub(super) const HALF_CLOSE_POLL: Duration = Duration::from_millis(100);

/// The gates of a [`VsockBridge`]'s writers, which open when the list drops.
///
/// The bridge holds the list while it accepts connections, so its writers wake
/// whether the bridge returns or unwinds. It unwinds when a panic has poisoned
/// the device lock.
pub(super) struct WriterGates(pub(super) Vec<Arc<HostGate>>);

impl Drop for WriterGates {
    fn drop(&mut self) {
        for gate in &self.0 {
            gate.open();
        }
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
    // The soft limit a process starts with can be lower than what the bridge
    // holds at its bound. The host would then refuse the bridge a descriptor
    // before it reached the bound, and refuse the rest of the VMM too. The
    // bridge's descriptors are therefore added to the limit in force, as far as
    // it can rise.
    RAISED.call_once(|| {
        let needed = BRIDGE_DESCRIPTORS;
        if let Err(e) = crate::limits::reserve_open_files(needed) {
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
                let Ok(port) = device.add_connection(stream) else {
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
        dev.lock().unwrap().drop_connections();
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
                    // A stop ends the reader like a peer EOF. `drop_connections`
                    // after the accept loop releases the connection.
                    Ok(false) => break,
                    Err(e) => {
                        stderrln!("{LOG_PREFIX} vsock bridge: {e}; connection closed");
                        break;
                    }
                }
                // `add_connection` makes the socket non-blocking, so a read can
                // find nothing even after the poll.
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
            let half_open = dev.lock().unwrap().record_host_eof(&mem, port);
            // A host that shut down only its write half can still close, and an
            // idle guest would not find out.
            if half_open && wait_host_close(&reader, &stop) {
                dev.lock().unwrap().record_host_hung_up(&mem, port);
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
    use std::time::Instant;

    use super::*;
    use crate::poll::{Interest, Poll};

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

    /// Returns whether the bridge closed `connection` before `deadline`.
    ///
    /// A connection the bridge relays to a guest that has not answered carries
    /// nothing, so it stays unreadable. The socket is polled, not read with a
    /// timeout, because macOS refuses to set a timeout on a socket whose peer
    /// has closed it.
    fn bridge_closed(connection: &mut UnixStream, deadline: Instant) -> bool {
        let mut poll = Poll::new();
        let token = poll.add(connection.as_fd(), Interest::READABLE);
        let ready = poll.wait_deadline(Some(deadline)).unwrap();
        (ready.is_readable(token) || ready.is_error(token))
            && matches!(connection.read(&mut [0u8; 1]), Ok(0))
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
        for (i, connection) in open.iter_mut().enumerate() {
            assert!(
                !bridge_closed(connection, Instant::now() + Duration::from_millis(50)),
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
}
