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

//! The NIC's worker thread, and the state it shares with the device.

use std::io;
use std::ops::Range;
use std::os::fd::AsFd;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Instant;

use serde::Serialize;

use super::backend::{Backend, Incoming, Written};
use super::device::{MAX_FRAME_LEN, NET_HDR_LEN, RX_QUEUE, TX_QUEUE};
use super::dhcp::Lease;
use super::flow;
use crate::devices::virtio::mmio::Interrupt;
use crate::devices::virtio::{worker, Queue};
use crate::events::Ledger;
use crate::io_threads::HostWork;
use crate::memory::GuestRam;
use crate::plugin::IoSink;
use crate::poll::{Interest, Poll};
use crate::sandbox::Thread;
use crate::teardown::StopToken;
use crate::LOG_PREFIX;

/// The most frames one receive pass takes from the backend before the worker
/// checks for a stop and serves the transmit queue again.
const RECEIVE_BURST: usize = 256;

/// The state the NIC's device and its worker share.
pub(super) type Shared = worker::Shared<Active>;

/// The queues of an activated device, and the interrupt they raise.
pub(super) struct Active {
    /// The receive and the transmit queue, in that order, each `None` when the
    /// driver did not make it ready.
    pub(super) queues: [Option<Queue>; 2],
    /// The interrupt a used buffer and a change of the link's status raise.
    pub(super) interrupt: Arc<Interrupt>,
    /// Which activation of the device this is, counted from one.
    pub(super) activation: u64,
    /// Whether each queue's notifications are off, in queue order.
    pub(super) quiet: [bool; 2],
    /// Whether the worker holds a frame of this activation that the backend
    /// has not taken whole.
    pub(super) frame_held: bool,
    /// The guest's DHCP lease on a gateway or a tap, which the flow records
    /// are checked against. It starts empty with each activation, so a reset
    /// clears it.
    pub(super) lease: Lease,
}

impl Active {
    /// Turns the notifications of queue `index`, whose rings are in `ram`, off.
    fn silence(&mut self, index: u16, ram: &GuestRam) {
        let index = usize::from(index);
        if let Some(queue) = self.queues[index].as_mut() {
            if !self.quiet[index] {
                queue.disable_notification(ram);
                self.quiet[index] = true;
            }
        }
    }

    /// Turns the notifications of queue `index`, whose rings are in `ram`, on,
    /// and returns whether the queue has a chain all the same.
    ///
    /// The notifications of a queue that has one are off again.
    fn rearm(&mut self, index: u16, ram: &GuestRam) -> bool {
        let index = usize::from(index);
        let Some(queue) = self.queues[index].as_mut() else {
            return false;
        };
        let waiting = queue.enable_notification(ram);
        if waiting {
            queue.disable_notification(ram);
        }
        self.quiet[index] = waiting;
        waiting
    }

    /// Returns whether the transmit queue in `ram` has a chain the worker has
    /// not taken.
    fn has_frames(&self, ram: &GuestRam) -> bool {
        self.queues[usize::from(TX_QUEUE)]
            .as_ref()
            .is_some_and(|queue| !queue.is_empty(ram))
    }

    /// Writes `frame`, behind a virtio-net header with `num_buffers` 1, into a
    /// buffer of the receive queue and puts the buffer on the used ring.
    ///
    /// Returns what became of the frame, whether a buffer went on the used
    /// ring, and whether one of them was malformed.
    ///
    /// A malformed buffer, one whose chain is incomplete, has a segment outside
    /// guest RAM or has less writable room than the header, goes back to the
    /// guest empty, and the frame goes to the next buffer. Once a queue's worth
    /// of them has gone back for the frame, the frame is dropped.
    ///
    /// `num_buffers` is 1, so a frame that does not fit the buffer cannot go on
    /// in the next one. The frame is dropped and the buffer stays at the front
    /// of the ring, so a buffer too small for any frame holds back those behind
    /// it. Linux and Unikraft post buffers of one size.
    fn deliver(&mut self, ram: &GuestRam, frame: &[u8]) -> (Delivery, bool, bool) {
        let Some(queue) = self.queues[usize::from(RX_QUEUE)].as_mut() else {
            return (Delivery::Refused, false, false);
        };
        let mut malformed = 0;
        let mut reported = false;
        let mut header = [0u8; NET_HDR_LEN];
        header[10] = 1;
        let total = NET_HDR_LEN + frame.len();
        let mut returned = false;
        while malformed < queue.size() {
            let Some(mut chain) = queue.pop(ram) else {
                return (Delivery::Refused, returned, reported);
            };
            let head = chain.head_index();
            // The header and the frame are spread over the writable chain:
            // Unikraft posts them as two descriptors.
            let mut written = 0;
            let mut room = 0;
            let mut fault = false;
            for descriptor in chain.by_ref() {
                if !descriptor.is_write_only() {
                    continue;
                }
                let mut addr = descriptor.addr().0;
                let mut space = descriptor.len() as usize;
                room += space;
                while space > 0 && written < total && !fault {
                    let part = if written < NET_HDR_LEN {
                        &header[written..]
                    } else {
                        &frame[written - NET_HDR_LEN..]
                    };
                    let len = part.len().min(space);
                    fault = ram.write(addr, &part[..len]).is_err();
                    // An address the guest chose can be at the top of the
                    // range.
                    addr = addr.wrapping_add(len as u64);
                    space -= len;
                    written += len;
                }
                if fault {
                    break;
                }
            }
            if fault || !chain.is_complete() || room < NET_HDR_LEN {
                malformed += 1;
                if queue.add_used(ram, head, 0) {
                    returned = true;
                    reported = true;
                }
                continue;
            }
            if written < total {
                queue.undo_pop();
                return (Delivery::Dropped, returned, reported);
            }
            if queue.add_used(ram, head, total as u32) {
                return (Delivery::Delivered, true, reported);
            }
            return (Delivery::Dropped, returned, reported);
        }
        (Delivery::Dropped, returned, reported)
    }
}

impl Shared {
    /// Waits up to [`worker::LAST_PASS_TIMEOUT`] for the worker to finish the
    /// frame it holds and to take the frames the transmit queue in `ram` holds,
    /// so a guest's last frames before a reset or the vCPUs' stop are sent when
    /// the backend has room for them in that time.
    pub(super) fn wait_for_last_transmit(&self, ram: &GuestRam) {
        self.wait_for_last_pass(
            |active| active.frame_held || active.has_frames(ram),
            worker::LAST_PASS_TIMEOUT,
        );
    }
}

/// The rest of a frame the backend had no room for.
struct HeldFrame {
    /// The bytes of the worker's transmit buffer still to write.
    bytes: Range<usize>,
    /// Whether the backend took a part of the frame already.
    started: bool,
    /// The activation the frame was taken in.
    activation: u64,
}

/// What became of a frame offered to the receive queue.
enum Delivery {
    /// A buffer took it.
    Delivered,
    /// No buffer could take it, and it is dropped.
    Dropped,
    /// The queue has no buffer. The frame stays with the backend.
    Refused,
}

/// The payload of a `vmm.net_lost` record.
#[derive(Serialize)]
struct NetLostRecord {
    /// The kind of backend that was lost, `gateway` or `tap`.
    backend: &'static str,
    /// The error that lost it, or `None` when its peer closed it.
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

/// The thread that serves the NIC's queues and its backend.
///
/// It never takes the transport's device lock. It ends the sink's batch and
/// writes what it captured to the ledger after each turn.
pub(crate) struct Worker {
    /// What carries the frames.
    backend: Backend,
    /// The guest's MAC, the client whose DHCP lease the worker follows.
    mac: [u8; 6],
    /// The guest RAM the queues and the buffers are in.
    ram: Arc<GuestRam>,
    /// The ledger the flows are recorded in.
    ledger: Arc<Ledger>,
    /// The state the worker shares with the device.
    shared: Arc<Shared>,
    /// The buffer the transmit chain in progress is read into, its virtio-net
    /// header and then its frame.
    transmit_buffer: Box<[u8]>,
    /// The bytes of `transmit_buffer` the backend has no room for yet.
    held: Option<HeldFrame>,
    /// Whether the last receive pass ended because the backend had no frame, so
    /// the next one starts when the backend is readable.
    drained: bool,
    /// Whether the backend may have a frame the worker has not read, false only
    /// when the last wait found it not readable.
    unread: bool,
    /// Whether a malformed receive buffer was reported, so only the first is.
    malformed_reported: bool,
    /// The number of the last pass this turn serves, when one is pending.
    last_pass: Option<u64>,
    /// Whether the last wait found an error on the backend's descriptor.
    failed: bool,
    /// Whether the link is up, which the guest reads from config space.
    link_up: Arc<AtomicBool>,
    /// The record of the backend's loss, until the turn that lost it ends.
    loss: Option<NetLostRecord>,
}

impl Worker {
    /// Returns the worker that serves the queues of `shared` in `ram` over
    /// `backend` and records each flow in `ledger`, for the guest whose MAC is
    /// `mac`.
    ///
    /// It takes the link behind `link_up` down when it loses the backend.
    pub(super) fn new(
        backend: Backend,
        mac: [u8; 6],
        ram: &Arc<GuestRam>,
        ledger: &Arc<Ledger>,
        shared: &Arc<Shared>,
        link_up: &Arc<AtomicBool>,
    ) -> Self {
        Self {
            backend,
            mac,
            ram: Arc::clone(ram),
            ledger: Arc::clone(ledger),
            shared: Arc::clone(shared),
            transmit_buffer: vec![0u8; NET_HDR_LEN + MAX_FRAME_LEN].into_boxed_slice(),
            held: None,
            drained: false,
            unread: true,
            malformed_reported: false,
            last_pass: None,
            failed: false,
            link_up: Arc::clone(link_up),
            loss: None,
        }
    }

    /// Queues the worker's thread in `host`, under the `net` filter, with its
    /// hooks for the vCPUs' stop.
    pub(crate) fn queue_thread(self, host: &mut HostWork) {
        self.queue_vcpu_stop(host);
        let mut worker = self;
        host.spawn("virtio-net", Thread::Net, move |stop| worker.run(&stop));
    }

    /// Queues in `host` the hooks for the vCPUs' stop.
    fn queue_vcpu_stop(&self, host: &mut HostWork) {
        self.shared
            .queue_last_pass_wait(host, &self.ram, Shared::wait_for_last_transmit);
        self.shared.queue_vcpu_stop(host, &self.ledger);
    }

    /// Serves the queues and the backend until the I/O threads' stop.
    ///
    /// # Panics
    ///
    /// Panics if the wait fails, since the device would no longer be served.
    fn run(&mut self, stop: &StopToken) {
        let mut more = false;
        while self.wait(stop, more) {
            // A last pass is asked for before the turn that serves it begins.
            self.last_pass = self.shared.pending_last_pass();
            more = self.serve();
        }
    }

    /// Ends the wait for the last pass this turn serves.
    fn end_last_pass(&mut self) {
        if let Some(pass) = self.last_pass.take() {
            self.shared.end_last_pass(pass);
        }
    }

    /// Blocks until a queue's wake is signaled, the backend is ready for the
    /// worker's [`interest`](Self::interest), or `stop` is requested.
    ///
    /// Returns `false` on the stop. With `more` set it does not block, since
    /// the last turn left work.
    fn wait(&mut self, stop: &StopToken, more: bool) -> bool {
        let mut poll = Poll::with_stop(stop);
        let wakes = [RX_QUEUE, TX_QUEUE]
            .map(|queue| poll.add(self.shared.wake(queue).as_fd(), Interest::READABLE));
        let backend = match (self.backend.as_fd(), self.interest()) {
            (Some(fd), Some(interest)) => Some(poll.add(fd, interest)),
            _ => None,
        };
        let ready = poll
            .wait_deadline(more.then(Instant::now))
            .unwrap_or_else(|e| panic!("waiting for the NIC's queues and backend: {e}"));
        if ready.is_stop_requested() {
            return false;
        }
        self.failed = backend.is_some_and(|token| ready.is_error(token));
        // Only a wait that asked whether the backend is readable can clear
        // `unread`. The read of a backend with an error returns the error.
        self.unread = match backend {
            Some(token) if self.drained => ready.is_readable(token) || self.failed,
            _ => true,
        };
        // A wake is cleared before its queue is served, so a notification that
        // comes during the turn wakes the worker again.
        for (queue, wake) in [RX_QUEUE, TX_QUEUE].into_iter().zip(wakes) {
            if ready.is_readable(wake) {
                self.shared.wake(queue).clear();
            }
        }
        true
    }

    /// Returns what the worker waits for on its backend, or `None` when it
    /// waits for a queue's wake alone.
    ///
    /// Readable is asked for only after a receive pass that found the backend
    /// empty, and writable only while a frame is held. `poll(2)` reports a
    /// ready descriptor on every call, so asking for more would end each wait
    /// at once with nothing to do.
    fn interest(&self) -> Option<Interest> {
        match (self.drained, self.held.is_some()) {
            (false, false) => None,
            (true, false) => Some(Interest::READABLE),
            (false, true) => Some(Interest::WRITABLE),
            (true, true) => Some(Interest::READABLE | Interest::WRITABLE),
        }
    }

    /// Serves what the queues and the backend have, without waiting.
    ///
    /// Returns whether it left work that needs no wake.
    ///
    /// It finishes a held frame first, then transmits, then receives. It then
    /// ends the sink's batch and writes the pending records to the ledger, in
    /// that order, so a reader that waits on the sink does not also wait for
    /// the ledger.
    ///
    /// It does not read a backend that the wait found empty, as on a turn that
    /// a transmit notification alone woke.
    ///
    /// It serves nothing once the ledger is closed, which a failed run does
    /// with the worker still running, and then waits for nothing of the
    /// backend. It checks again before each frame it sends and before the
    /// receive pass, so the frames that reach the backend with no record are at
    /// most those of the transmit pass of the turn in progress at the close.
    fn serve(&mut self) -> bool {
        if self.ledger.is_closed() {
            if self.held.take().is_some() {
                if let Some(active) = self.shared.lock().active.as_mut() {
                    active.frame_held = false;
                }
            }
            self.drained = false;
            self.end_last_pass();
            return false;
        }
        let mut fed = None;
        self.resume();
        let more_to_send = self.held.is_none() && self.transmit(&mut fed);
        let held = self.held.is_some();
        if held {
            // A frame held since before a reset meets a queue whose
            // notifications are on.
            if let Some(active) = self.shared.lock().active.as_mut() {
                active.silence(TX_QUEUE, &self.ram);
            }
        }
        // A reset or the vCPUs' stop waits for the transmit pass alone. A held
        // frame puts that pass off, so the wait goes on until the backend has
        // taken the frame or the wait's time is up.
        if !held {
            self.end_last_pass();
        }
        let more_to_take = self.unread && !self.ledger.is_closed() && self.receive(&mut fed);
        if let Some(sink) = fed {
            sink.on_batch_end();
        }
        self.shared.record_pending(&self.ledger);
        // `poll(2)` reports an error on every call, so a backend the turn still
        // waits for would end each wait at once.
        if self.failed && self.interest().is_some() {
            self.lose(Some(&io::Error::other("its descriptor reports an error")));
        }
        // The record of a loss follows the turn's `net` records.
        self.record_loss();
        // The transmit queue's notifications are off while a frame is held, so
        // the loss of the backend that held one leaves the queue to the next
        // turn.
        let unheld = held && self.held.is_none();
        more_to_send || more_to_take || unheld
    }

    /// Writes the rest of a held frame, when the backend has room.
    ///
    /// A frame the backend took a part of is finished whatever became of the
    /// device since, so the gateway's stream stays framed. A frame it took none
    /// of is discarded once the device was reset.
    fn resume(&mut self) {
        let Some(held) = self.held.take() else {
            return;
        };
        if !held.started {
            let mut state = self.shared.lock();
            let current = state.active.as_mut().map(|active| active.activation);
            if current != Some(held.activation) {
                return;
            }
        }
        self.write(held.bytes, held.started, held.activation);
    }

    /// Writes `bytes` of the transmit buffer to the backend, and holds what it
    /// has no room for.
    fn write(&mut self, bytes: Range<usize>, started: bool, activation: u64) {
        match self.backend.write(&self.transmit_buffer[bytes.clone()]) {
            Written::All => {}
            Written::Part(written) => {
                self.held = Some(HeldFrame {
                    bytes: bytes.start + written..bytes.end,
                    started: started || written > 0,
                    activation,
                });
            }
            Written::Lost(e) => self.lose(Some(&e)),
        }
    }

    /// Sets whether the link is up.
    ///
    /// A change raises a configuration change notification for the driver of an
    /// activated device. The status is stored before the activation is looked
    /// for, so an activation that begins meanwhile reads the new one.
    fn set_link_up(&self, up: bool) {
        if self.link_up.swap(up, Ordering::AcqRel) == up {
            return;
        }
        let interrupt = self
            .shared
            .lock()
            .active
            .as_ref()
            .map(|active| Arc::clone(&active.interrupt));
        if let Some(interrupt) = interrupt {
            interrupt.signal_config_change();
        }
    }

    /// Adds the record of the backend's loss to the ledger, when one is
    /// pending.
    ///
    /// It does not wait for the ledger's writer, and the record is never
    /// dropped for a full buffer.
    fn record_loss(&mut self) {
        if let Some(record) = self.loss.take() {
            // The error says that the writer has not written the record yet, or
            // that the ledger is closed and takes none.
            let _ = self.ledger.batch_until(Instant::now(), |batch| {
                batch.emit_payload("vmm", "vmm.net_lost", &record);
            });
        }
    }

    /// Drops a backend that is gone.
    ///
    /// It prints a line on stderr, takes the link down and keeps the record of
    /// the loss for [`record_loss`](Self::record_loss). The worker goes on: it
    /// takes the guest's frames, records them and drops them.
    fn lose(&mut self, cause: Option<&io::Error>) {
        let name = self.backend.name();
        // A write sees a peer's close as one of these errors, where a read
        // returns no bytes.
        let closed = |e: &io::Error| {
            matches!(
                e.kind(),
                io::ErrorKind::BrokenPipe | io::ErrorKind::ConnectionReset
            )
        };
        let cause = cause.filter(|e| !closed(e));
        match cause {
            Some(e) => stderrln!("{LOG_PREFIX} virtio-net: {name}: {e}; frames are dropped"),
            None => stderrln!("{LOG_PREFIX} virtio-net: {name} closed; frames are dropped"),
        }
        if let Some(backend) = self.backend.kind() {
            self.loss = Some(NetLostRecord {
                backend,
                error: cause.map(ToString::to_string),
            });
        }
        self.backend = Backend::Lost;
        self.set_link_up(false);
        self.held = None;
        self.drained = false;
        self.failed = false;
    }

    /// Takes frames off the transmit queue and sends each, until the queue is
    /// empty, the backend has no room, or a queue's worth is sent.
    ///
    /// Returns whether it left chains for the next turn, at a queue's worth
    /// with the queue not empty or at a new activation.
    ///
    /// Each frame is copied out of guest RAM and its chain put on the used ring
    /// under the lock. The sink, the flow record and the backend then get the
    /// copy with no lock held, in that order, so a frame's record is taken
    /// before the frame is sent. The queue's notifications are off during the
    /// pass, and stay off while a frame is held or a burst left chains for the
    /// next turn.
    fn transmit(&mut self, fed: &mut Option<Arc<dyn IoSink>>) -> bool {
        let mut events = Vec::new();
        let mut pass = None;
        let mut used = false;
        let mut left = None;
        let more = loop {
            let mut state = self.shared.lock();
            state.events.append(&mut events);
            let sink = state.sink.clone();
            let Some(active) = state.active.as_mut() else {
                break false;
            };
            let activation = active.activation;
            // The lock was released around the last frame's calls. A pass
            // serves one activation: a new one is left to the next turn, with
            // neither the interrupt nor the budget of this pass.
            if *pass.get_or_insert(activation) != activation {
                break true;
            }
            let Some(size) = active.queues[usize::from(TX_QUEUE)]
                .as_ref()
                .map(|queue| queue.size())
            else {
                break false;
            };
            if self.ledger.is_closed() || self.held.is_some() {
                break false;
            }
            if left == Some(0) {
                // A burst that leaves the queue empty ends as a pass that ran
                // out of chains does, with the notifications on.
                break active.has_frames(&self.ram) || active.rearm(TX_QUEUE, &self.ram);
            }
            // An empty queue whose notifications are on needs nothing.
            let quiet = active.quiet[usize::from(TX_QUEUE)];
            if left.is_none() && !quiet && !active.has_frames(&self.ram) {
                break false;
            }
            active.silence(TX_QUEUE, &self.ram);
            let left = left.get_or_insert(size);
            let chain = active.queues[usize::from(TX_QUEUE)]
                .as_mut()
                .and_then(|queue| queue.pop(&self.ram));
            let Some(chain) = chain else {
                if active.rearm(TX_QUEUE, &self.ram) {
                    continue;
                }
                break false;
            };
            *left -= 1;
            let head = chain.head_index();
            let len = chain.read_into(&self.ram, &mut self.transmit_buffer);
            if let Some(queue) = active.queues[usize::from(TX_QUEUE)].as_mut() {
                used |= queue.add_used(&self.ram, head, 0);
            }
            // A chain that is incomplete, longer than the buffer or no longer
            // than its header holds no frame.
            let len = len.filter(|len| *len > NET_HDR_LEN);
            // The frame's record is checked against the lease the guest held
            // when it sent the frame, so a RELEASE, which is sent from the
            // leased address, is recorded before the lease goes.
            let leased = active.lease.addr;
            if let Some(len) = len {
                active
                    .lease
                    .follow_client(&self.transmit_buffer[NET_HDR_LEN..len], self.mac);
            }
            drop(state);

            let Some(len) = len else {
                continue;
            };
            let frame = &self.transmit_buffer[NET_HDR_LEN..len];
            if let Some(sink) = sink {
                sink.on_net(frame, true);
                fed.get_or_insert(sink);
            }
            if !self.backend.answer(frame, &mut events, activation) {
                events.extend(flow::observe(frame, leased));
            }
            let bytes = self.backend.prepend_header(&mut self.transmit_buffer, len);
            self.write(bytes, false, activation);
        };
        let mut state = self.shared.lock();
        state.events.append(&mut events);
        if let Some(active) = state.active.as_mut() {
            // The frames the pass took are with the backend, apart from one the
            // worker holds. A reset or the vCPUs' stop waits for that one.
            active.frame_held = self
                .held
                .as_ref()
                .is_some_and(|held| held.activation == active.activation);
            // The interrupt is for the activation whose chains went back.
            if used && Some(active.activation) == pass {
                active.interrupt.signal_used_buffer();
            }
        }
        more
    }

    /// Hands the backend's frames to the receive queue, until the backend has
    /// none, the queue has no buffer, or a burst is taken.
    ///
    /// Returns whether it stopped at a burst with more to take.
    ///
    /// The backend is read, and a frame it holds is offered, only while the
    /// queue has a buffer. What the guest cannot take yet stays with the
    /// backend or the host. The sink gets a frame once a buffer took it.
    fn receive(&mut self, fed: &mut Option<Arc<dyn IoSink>>) -> bool {
        self.drained = false;
        let mut used = None;
        let mut more = false;
        for taken in 0.. {
            if !self.await_buffer() {
                break;
            }
            if taken == RECEIVE_BURST {
                more = true;
                break;
            }
            let reply_to = self.backend.reply_activation();
            let frame = match self.backend.incoming() {
                Incoming::Frame(frame) => frame,
                Incoming::Empty => {
                    self.drained = true;
                    break;
                }
                Incoming::Lost(cause) => {
                    self.lose(cause.as_ref());
                    break;
                }
            };
            let mut state = self.shared.lock();
            let sink = state.sink.clone();
            let Some(active) = state.active.as_mut() else {
                break;
            };
            if reply_to.is_some_and(|activation| activation != active.activation) {
                // The built-in stack answered a frame of an activation that a
                // reset has ended since.
                drop(state);
                self.backend.consume_incoming();
                continue;
            }
            let (delivery, returned, malformed) = active.deliver(&self.ram, frame);
            if returned {
                used = Some(active.activation);
            }
            // Only a reply a buffer took answers the guest. A buffer that went
            // back empty as malformed carried none.
            if matches!(delivery, Delivery::Delivered) {
                active.lease.follow_delivered(frame, self.mac);
            }
            drop(state);
            if malformed && !std::mem::replace(&mut self.malformed_reported, true) {
                stderrln!(
                    "{LOG_PREFIX} virtio-net: a receive buffer is malformed or outside guest RAM; \
                     it goes back to the guest empty, and later ones are not reported"
                );
            }
            match delivery {
                Delivery::Delivered => {
                    if let Some(sink) = sink {
                        sink.on_net(frame, false);
                        fed.get_or_insert(sink);
                    }
                    self.backend.consume_incoming();
                }
                Delivery::Dropped => self.backend.consume_incoming(),
                // The queue had only malformed buffers left, and they went
                // back. The next `await_buffer` call turns its notifications on.
                Delivery::Refused => {}
            }
        }
        if let Some(activation) = used {
            let mut state = self.shared.lock();
            if let Some(active) = state.active.as_mut() {
                if active.activation == activation {
                    active.interrupt.signal_used_buffer();
                }
            }
        }
        more
    }

    /// Returns whether the receive queue has a buffer.
    ///
    /// The queue's notifications are off while it has one. When it has none
    /// they are turned on and the ring is read again, so the driver's next
    /// buffer wakes the worker.
    fn await_buffer(&mut self) -> bool {
        let mut state = self.shared.lock();
        let Some(active) = state.active.as_mut() else {
            return false;
        };
        let Some(queue) = active.queues[usize::from(RX_QUEUE)].as_mut() else {
            return false;
        };
        if queue.is_empty(&self.ram) {
            // An empty queue whose notifications are on needs nothing.
            return active.quiet[usize::from(RX_QUEUE)] && active.rearm(RX_QUEUE, &self.ram);
        }
        active.silence(RX_QUEUE, &self.ram);
        true
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::net::Ipv4Addr;
    use std::os::unix::net::UnixStream;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::mpsc;
    use std::time::Duration;

    use virtio_bindings::virtio_mmio::VIRTIO_MMIO_INT_CONFIG;

    use super::super::device::{VirtioNet, S_LINK_UP};
    use super::super::dhcp::{
        DHCP_ACK, DHCP_DISCOVER, DHCP_NAK, DHCP_OFFER, DHCP_RELEASE, DHCP_REQUEST,
    };
    use super::super::gateway::testing::framed;
    use super::super::packet::{eth_frame, ipv4_packet, udp_datagram, ETH_IPV4, IP_UDP};
    use super::super::stub::testing::bootp_discover;
    use super::super::stub::{GUEST_IP, GUEST_MAC, OUR_MAC};
    use super::*;
    use crate::devices::virtio::mmio::testing::{self, CountingTrigger, Driver, Rings};
    use crate::devices::virtio::mmio::{INTERRUPT_ACK, INTERRUPT_STATUS};
    use crate::devices::virtio::{
        Device as _, QUEUE_MAX_SIZE, VIRTQ_DESC_F_NEXT, VIRTQ_DESC_F_WRITE,
    };
    use crate::events::CapturedEvent;
    use crate::teardown::StopSource;

    /// Where guest RAM starts.
    const BASE: u64 = 0x4000_0000;
    /// The number of entries in each ring.
    const SIZE: u16 = 8;
    /// How far the rings and buffers of a fixture's second activation are from
    /// those of its first.
    const ACTIVATION_STRIDE: u64 = 0x10_0000;
    /// The size of a receive buffer's slot.
    const RECEIVE_SLOT: u64 = 0x1000;
    /// The size of a transmit frame's slot.
    const TRANSMIT_SLOT: u64 = 0x1_0000;

    /// A device with its worker, and the guest's side of both: RAM with a
    /// receive and a transmit queue of [`SIZE`] entries each.
    struct Fixture {
        ram: Arc<GuestRam>,
        net: VirtioNet,
        worker: Worker,
        /// The trigger of the current activation's interrupt.
        trigger: Arc<CountingTrigger>,
        /// Where the current activation's rings and buffers start.
        base: u64,
        /// The receive buffers posted in this activation.
        posted: u16,
        /// The transmit chains made available in this activation.
        sent: u16,
        /// The receive queue's used entries `take_received` has returned.
        taken: u16,
    }

    /// A ledger that writes to a file, which is removed when the value is
    /// dropped.
    struct LedgerFile {
        ledger: Arc<Ledger>,
        path: PathBuf,
    }

    // The host-path ban in clippy.toml is aimed at the virtio-fs device, where
    // every component of a path comes from the guest. The file here is one a
    // test names.
    #[allow(clippy::disallowed_methods)]
    impl LedgerFile {
        /// Returns a ledger that writes to a new file, named after `name` and
        /// this process.
        fn new(name: &str) -> Self {
            let path =
                std::env::temp_dir().join(format!("hvi-net-{name}-{}.ndjson", std::process::id()));
            // A failed run can leave the file of an earlier process behind.
            let _ = std::fs::remove_file(&path);
            let ledger = Arc::new(Ledger::new(path.to_str(), "net-test").unwrap());
            Self { ledger, path }
        }

        /// Closes the ledger and returns the records in its file.
        fn into_records(self) -> Vec<serde_json::Value> {
            self.ledger
                .close_with(Instant::now() + Duration::from_secs(5), |_| {})
                .unwrap();
            let text = std::fs::read_to_string(&self.path).unwrap();
            text.lines()
                .map(|line| serde_json::from_str(line).unwrap())
                .collect()
        }
    }

    #[allow(clippy::disallowed_methods)]
    impl Drop for LedgerFile {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.path);
        }
    }

    /// Activates `net` with empty queues whose rings are at `base` in `ram`.
    ///
    /// Returns the trigger of the activation's interrupt.
    fn activate(net: &mut VirtioNet, ram: &Arc<GuestRam>, base: u64) -> Arc<CountingTrigger> {
        for ring in [0x1000, 0x2000, 0x4000, 0x5000] {
            ram.write_u32(base + ring, 0).unwrap();
        }
        let rings = |at| Rings {
            size: u32::from(SIZE),
            desc_table: at,
            avail_ring: at + 0x1000,
            used_ring: at + 0x2000,
        };
        let queues = [base, base + 0x3000]
            .map(|at| Some(testing::ready_queue(QUEUE_MAX_SIZE, rings(at), ram)))
            .into();
        let (interrupt, trigger) = testing::enabled_interrupt();
        net.activate(ram, 0, queues, interrupt).unwrap();
        trigger
    }

    impl Fixture {
        /// Swaps the worker's ledger for one that writes to a new file, which a
        /// test can close and read.
        ///
        /// Returns the new ledger with its file.
        fn file_ledger(&mut self, name: &str) -> LedgerFile {
            let file = LedgerFile::new(name);
            self.worker.ledger = Arc::clone(&file.ledger);
            file
        }

        /// Returns a fixture whose device the driver has activated.
        fn new(net: VirtioNet) -> Self {
            let mut fixture = Self::new_parked(net);
            fixture.activate(BASE);
            fixture
        }

        /// Returns a fixture whose device the driver has not activated.
        fn new_parked(mut net: VirtioNet) -> Self {
            let ram = Arc::new(GuestRam::from_ranges(&[(
                BASE,
                2 * ACTIVATION_STRIDE as usize,
            )]));
            let ledger = Arc::new(Ledger::new(None, "net-test").unwrap());
            let worker = net.take_worker(&ram, &ledger).unwrap();
            Self {
                ram,
                net,
                worker,
                trigger: Arc::default(),
                base: BASE,
                posted: 0,
                sent: 0,
                taken: 0,
            }
        }

        /// Activates the device with empty queues whose rings are at `base`.
        fn activate(&mut self, base: u64) {
            self.trigger = activate(&mut self.net, &self.ram, base);
            self.base = base;
            (self.posted, self.sent, self.taken) = (0, 0, 0);
        }

        /// Writes descriptor `index` of the table at `table`.
        fn describe(&self, table: u64, index: u16, addr: u64, len: u32, flags: u16, next: u16) {
            let at = table + u64::from(index) * 16;
            self.ram.write_u64(at, addr).unwrap();
            self.ram.write_u32(at + 8, len).unwrap();
            self.ram.write_u16(at + 12, flags).unwrap();
            self.ram.write_u16(at + 14, next).unwrap();
        }

        /// Makes chain `head` the `count`th available entry of the ring at
        /// `avail`.
        fn publish(&self, avail: u64, count: u16, head: u16) {
            self.ram
                .write_u16(avail + 4 + u64::from(count % SIZE) * 2, head)
                .unwrap();
            self.ram
                .write_u16(avail + 2, count.wrapping_add(1))
                .unwrap();
        }

        /// Returns where receive buffer `slot` is.
        fn buffer(&self, slot: u16) -> u64 {
            self.base + 0x8000 + u64::from(slot) * RECEIVE_SLOT
        }

        /// Posts a receive buffer of one writable descriptor of `len` bytes.
        fn post(&mut self, len: u32) {
            let slot = self.posted % SIZE;
            self.describe(
                self.base,
                slot,
                self.buffer(slot),
                len,
                VIRTQ_DESC_F_WRITE,
                0,
            );
            self.publish(self.base + 0x1000, self.posted, slot);
            self.posted += 1;
        }

        /// Makes `frame` available on the transmit queue, behind `header`.
        fn send_with_header(&mut self, header: &[u8; NET_HDR_LEN], frame: &[u8]) {
            let slot = self.sent % SIZE;
            let at = self.base + 0x1_0000 + u64::from(slot) * TRANSMIT_SLOT;
            self.ram.write(at, header).unwrap();
            self.ram.write(at + NET_HDR_LEN as u64, frame).unwrap();
            let len = (NET_HDR_LEN + frame.len()) as u32;
            self.describe(self.base + 0x3000, slot, at, len, 0, 0);
            self.publish(self.base + 0x4000, self.sent, slot);
            self.sent += 1;
        }

        /// Makes `frame` available on the transmit queue, behind a header of
        /// zeros.
        fn send(&mut self, frame: &[u8]) {
            self.send_with_header(&[0; NET_HDR_LEN], frame);
        }

        /// Returns the used index of the queue whose rings are `rings` past the
        /// activation's base.
        fn used(&self, rings: u64) -> u16 {
            self.ram.read_u16(self.base + rings + 0x2000 + 2).unwrap()
        }

        /// Returns the number of transmit chains the device gave back.
        fn transmit_used(&self) -> u16 {
            self.used(0x3000)
        }

        /// Returns whether the device counts a frame as held.
        fn frame_held(&self) -> bool {
            let state = self.worker.shared.lock();
            state.active.as_ref().unwrap().frame_held
        }

        /// Returns whether the device asked the driver not to notify the queue
        /// whose rings are `rings` past the activation's base.
        fn is_quiet(&self, rings: u64) -> bool {
            self.ram.read_u16(self.base + rings + 0x2000).unwrap() & 1 != 0
        }

        /// Returns what the guest received since the last call: the bytes
        /// behind the header of each used buffer, in order, and an empty `Vec`
        /// for a buffer that came back empty.
        fn take_received(&mut self) -> Vec<Vec<u8>> {
            let mut frames = Vec::new();
            while self.taken != self.used(0) {
                let entry = self.base + 0x2000 + 4 + u64::from(self.taken % SIZE) * 8;
                let mut fields = [0u8; 8];
                self.ram.read(entry, &mut fields).unwrap();
                let head = u32::from_le_bytes(fields[..4].try_into().unwrap()) as u16;
                let len = u32::from_le_bytes(fields[4..].try_into().unwrap()) as usize;
                let mut bytes = vec![0u8; len];
                self.ram.read(self.buffer(head), &mut bytes).unwrap();
                if len > 0 {
                    assert_eq!(bytes[10..NET_HDR_LEN], [1, 0], "num_buffers is 1");
                    bytes.drain(..NET_HDR_LEN);
                }
                frames.push(bytes);
                self.taken += 1;
            }
            frames
        }
    }

    /// Returns a fixture on a gateway, and the gateway's end of the socket.
    fn on_gateway() -> (Fixture, UnixStream) {
        let (ours, theirs) = UnixStream::pair().unwrap();
        (Fixture::new(VirtioNet::with_gateway(ours).unwrap()), theirs)
    }

    /// Adds what the gateway's end holds to `stream`, without waiting.
    fn pull(theirs: &mut UnixStream, stream: &mut Vec<u8>) {
        theirs.set_nonblocking(true).unwrap();
        let mut buf = vec![0u8; 1 << 16];
        while let Ok(n) = theirs.read(&mut buf) {
            if n == 0 {
                break;
            }
            stream.extend_from_slice(&buf[..n]);
        }
    }

    /// Returns the frames of `stream`, which holds whole frames only.
    fn split_frames(mut stream: &[u8]) -> Vec<Vec<u8>> {
        let mut frames = Vec::new();
        while let Some(len) = stream.first_chunk::<4>() {
            let len = u32::from_be_bytes(*len) as usize;
            assert!(stream.len() >= 4 + len, "the stream ends inside a frame");
            frames.push(stream[4..4 + len].to_vec());
            stream = &stream[4 + len..];
        }
        assert!(stream.is_empty(), "the stream ends inside a length");
        frames
    }

    /// Returns the frames the gateway's end holds, without waiting.
    fn pull_frames(theirs: &mut UnixStream) -> Vec<Vec<u8>> {
        let mut stream = Vec::new();
        pull(theirs, &mut stream);
        split_frames(&stream)
    }

    /// Returns a UDP frame from the guest to 1.2.3.4:9999 that carries
    /// `payload`.
    fn egress(payload: &[u8]) -> Vec<u8> {
        let udp = udp_datagram(1234, 9999, payload);
        let ip = ipv4_packet(GUEST_IP, Ipv4Addr::new(1, 2, 3, 4), IP_UDP, &udp);
        eth_frame(OUR_MAC, GUEST_MAC, ETH_IPV4, &ip)
    }

    /// Returns how many frames of `len` bytes the device takes, one a turn,
    /// before the worker holds one.
    fn fill(fixture: &mut Fixture, len: usize) -> u16 {
        for count in 1..=1000 {
            fixture.send(&vec![count as u8; len]);
            fixture.worker.serve();
            if fixture.worker.held.is_some() {
                return count;
            }
        }
        panic!("the socket never filled");
    }

    /// A sink that counts the frames it is fed and the batches that end.
    #[derive(Default)]
    struct CountingSink {
        frames: AtomicUsize,
        batches: AtomicUsize,
    }

    impl IoSink for CountingSink {
        fn on_block(&self, _sector: u64, _length: u64, _disk_id: u64, _write: bool) {}

        fn on_net(&self, _frame: &[u8], _egress: bool) {
            self.frames.fetch_add(1, Ordering::SeqCst);
        }

        fn on_batch_end(&self) {
            self.batches.fetch_add(1, Ordering::SeqCst);
        }
    }

    // The guest's header never reaches the gateway.
    #[test]
    fn frame_reaches_the_gateway_behind_its_length_and_is_recorded() {
        let (mut fixture, mut theirs) = on_gateway();
        let frame = egress(b"payload");
        fixture.send_with_header(&[0xa5; NET_HDR_LEN], &frame);

        let mut fed = None;
        assert!(!fixture.worker.transmit(&mut fed));

        let mut got = vec![0u8; 4 + frame.len()];
        theirs.read_exact(&mut got).unwrap();
        assert_eq!(got, framed(&[&frame]));
        assert_eq!(fixture.transmit_used(), 1);
        assert_eq!(fixture.trigger.count(), 1, "the used buffer was signaled");
        let state = fixture.worker.shared.lock();
        assert!(matches!(
            state.events.as_slice(),
            [CapturedEvent::NetFlow { proto: IP_UDP, dst, dst_port: 9999, .. }]
                if *dst == Ipv4Addr::new(1, 2, 3, 4)
        ));
    }

    // The guest sends a queue's worth of frames, which is one burst, and no
    // more. The pass that ends on the burst leaves the queue empty, so it asks
    // for the notification that the guest's next frame needs to wake the
    // worker.
    #[test]
    fn transmit_burst_that_empties_the_queue_asks_for_a_notification() {
        let (mut fixture, mut theirs) = on_gateway();
        for count in 0..SIZE {
            fixture.send(&[count as u8; 60]);
        }

        assert!(!fixture.worker.serve(), "nothing is left to send");

        assert_eq!(pull_frames(&mut theirs).len(), usize::from(SIZE));
        assert_eq!(fixture.transmit_used(), SIZE);
        assert!(!fixture.is_quiet(0x3000), "the next frame notifies");
    }

    // The turn that cannot write returns with one frame held.
    #[test]
    fn gateway_that_never_reads_holds_one_frame_and_takes_no_more() {
        let (mut fixture, _theirs) = on_gateway();
        let taken = fill(&mut fixture, 60_000);
        assert_eq!(
            fixture.transmit_used(),
            taken,
            "the held frame's chain went back"
        );
        assert!(
            fixture.is_quiet(0x3000),
            "notifications stay off while it holds"
        );

        fixture.send(&[7; 64]);
        fixture.send(&[8; 64]);
        assert!(!fixture.worker.serve());

        assert_eq!(
            fixture.transmit_used(),
            taken,
            "no frame was taken behind the held one"
        );
        assert!(fixture.worker.held.is_some());
    }

    // Every frame arrives whole and in the order the guest sent it.
    #[test]
    fn held_frame_is_finished_first_once_the_gateway_reads() {
        let (mut fixture, mut theirs) = on_gateway();
        let taken = fill(&mut fixture, 60_000);
        assert!(fixture.frame_held(), "the held frame is not counted");
        fixture.send(&[0xee; 64]);
        let mut stream = Vec::new();
        for _ in 0..1000 {
            pull(&mut theirs, &mut stream);
            fixture.worker.serve();
            if fixture.worker.held.is_none() && fixture.transmit_used() == taken + 1 {
                break;
            }
        }
        pull(&mut theirs, &mut stream);
        let frames = split_frames(&stream);
        assert!(
            !fixture.frame_held(),
            "a frame the gateway took still counts as held"
        );

        let expected: Vec<Vec<u8>> = (1..=taken)
            .map(|count| vec![count as u8; 60_000])
            .chain([vec![0xee; 64]])
            .collect();
        assert_eq!(frames.len(), expected.len());
        assert!(frames == expected, "a frame is cut or out of order");
    }

    // A frame the gateway took a part of is finished after a reset, so the
    // stream stays framed for the frames of the next activation.
    #[test]
    fn frame_sent_in_part_is_finished_across_a_reset() {
        let (mut fixture, mut theirs) = on_gateway();
        let taken = fill(&mut fixture, 60_000);
        assert!(
            fixture.worker.held.as_ref().unwrap().started,
            "the socket took a part of the last frame"
        );

        // No worker runs, so the reset's wait for the held frame runs out.
        fixture.net.reset();
        fixture.activate(BASE + ACTIVATION_STRIDE);
        let mut stream = Vec::new();
        for _ in 0..1000 {
            pull(&mut theirs, &mut stream);
            fixture.worker.serve();
            if fixture.worker.held.is_none() {
                break;
            }
        }
        fixture.send(&[0xee; 64]);
        fixture.worker.serve();
        pull(&mut theirs, &mut stream);
        let frames = split_frames(&stream);

        assert!(fixture.worker.held.is_none());
        assert_eq!(frames.len(), usize::from(taken) + 1);
        assert_eq!(frames[usize::from(taken) - 1], vec![taken as u8; 60_000]);
        assert_eq!(frames[usize::from(taken)], vec![0xee; 64]);
    }

    // The new activation's transmit queue starts with its notifications on, and
    // the frame held since before the reset turns them off.
    #[test]
    fn frame_held_across_a_reset_keeps_the_transmit_queue_quiet() {
        let (mut fixture, _theirs) = on_gateway();
        fill(&mut fixture, 60_000);
        assert!(fixture.worker.held.as_ref().unwrap().started);

        // No worker runs, so the reset's wait for the held frame runs out.
        fixture.net.reset();
        fixture.activate(BASE + ACTIVATION_STRIDE);
        assert!(!fixture.is_quiet(0x3000));
        fixture.worker.serve();

        assert!(fixture.worker.held.is_some());
        assert!(
            fixture.is_quiet(0x3000),
            "no notification while a frame is held"
        );
    }

    #[test]
    fn delivery_goes_on_while_a_frame_is_held() {
        let (mut fixture, mut theirs) = on_gateway();
        fill(&mut fixture, 60_000);
        theirs.write_all(&framed(&[b"for the guest"])).unwrap();
        fixture.post(2048);

        fixture.worker.serve();

        assert_eq!(fixture.take_received(), [b"for the guest".to_vec()]);
        assert!(fixture.worker.held.is_some());
    }

    // The gateway has three frames and the guest one buffer. The worker
    // delivers one, asks for a notification, and delivers the rest when the
    // guest posts buffers.
    #[test]
    fn receive_stops_at_an_empty_ring_and_resumes_when_it_is_refilled() {
        let (mut fixture, mut theirs) = on_gateway();
        for frame in [&b"one"[..], b"two", b"three"] {
            theirs.write_all(&framed(&[frame])).unwrap();
        }
        fixture.post(2048);

        assert!(!fixture.worker.serve());

        assert_eq!(fixture.take_received(), [b"one".to_vec()]);
        assert!(!fixture.is_quiet(0), "the next buffer notifies");
        assert_eq!(fixture.worker.interest(), None, "nothing to read for");

        fixture.post(2048);
        fixture.post(2048);
        assert!(!fixture.worker.serve());

        assert_eq!(
            fixture.take_received(),
            [b"two".to_vec(), b"three".to_vec()]
        );
    }

    // The receive queue's notifications are off while the worker waits.
    #[test]
    fn worker_with_a_buffer_and_no_frame_waits_for_the_backend() {
        let (mut fixture, _theirs) = on_gateway();
        fixture.post(2048);

        assert!(!fixture.worker.serve());

        assert_eq!(fixture.worker.interest(), Some(Interest::READABLE));
        assert!(fixture.is_quiet(0));
    }

    #[test]
    fn worker_waits_for_room_while_it_holds_and_for_frames_while_it_can_deliver() {
        let (mut fixture, _theirs) = on_gateway();
        fill(&mut fixture, 60_000);
        assert_eq!(
            fixture.worker.interest(),
            Some(Interest::WRITABLE),
            "no buffer"
        );

        fixture.post(2048);
        fixture.worker.serve();

        assert_eq!(
            fixture.worker.interest(),
            Some(Interest::READABLE | Interest::WRITABLE)
        );
    }

    // The device is parked before the driver activates it and after a reset.
    #[test]
    fn parked_device_leaves_its_frames_with_the_gateway() {
        let (ours, mut theirs) = UnixStream::pair().unwrap();
        let mut fixture = Fixture::new_parked(VirtioNet::with_gateway(ours).unwrap());
        theirs.write_all(&framed(&[b"early"])).unwrap();

        assert!(!fixture.worker.serve());
        assert!(!fixture.worker.backend.has_incoming(), "nothing was read");
        assert_eq!(fixture.worker.interest(), None);

        fixture.activate(BASE);
        fixture.post(2048);
        fixture.worker.serve();
        assert_eq!(fixture.take_received(), [b"early".to_vec()]);

        fixture.net.reset();
        theirs.write_all(&framed(&[b"late"])).unwrap();
        assert!(!fixture.worker.serve());
        assert!(!fixture.worker.backend.has_incoming(), "nothing was read");
        assert_eq!(fixture.worker.interest(), None);
    }

    // FAILED takes the queues back: a chain the driver made available before it
    // is not served.
    #[test]
    fn driver_that_failed_has_no_queue_served() {
        let (mut fixture, mut theirs) = on_gateway();
        fixture.send(&egress(b"before"));
        fixture.net.driver_failed();

        assert!(!fixture.worker.serve());

        assert_eq!(fixture.transmit_used(), 0);
        assert!(pull_frames(&mut theirs).is_empty());
    }

    /// A sink that blocks in its first `on_net` until the test lets it go.
    struct GatedSink {
        entered: mpsc::SyncSender<()>,
        release: std::sync::Mutex<mpsc::Receiver<()>>,
        calls: AtomicUsize,
    }

    impl IoSink for GatedSink {
        fn on_block(&self, _sector: u64, _length: u64, _disk_id: u64, _write: bool) {}

        fn on_net(&self, _frame: &[u8], _egress: bool) {
            if self.calls.fetch_add(1, Ordering::SeqCst) == 0 {
                self.entered.send(()).unwrap();
                self.release.lock().unwrap().recv().unwrap();
            }
        }

        fn on_batch_end(&self) {}
    }

    // The guest resets the device and activates it again while the worker is in
    // the sink with no lock held. The frame the worker took in the first
    // activation is still sent, but nothing of it reaches the second
    // activation's rings or interrupt. The second activation is then served as
    // any other.
    #[test]
    fn reset_and_new_activation_during_a_sink_call_get_nothing_of_the_old_one() {
        let (mut fixture, mut theirs) = on_gateway();
        let (entered, has_entered) = mpsc::sync_channel(1);
        let (release, released) = mpsc::channel();
        fixture.net.set_io_sink(Arc::new(GatedSink {
            entered,
            release: std::sync::Mutex::new(released),
            calls: AtomicUsize::new(0),
        }));
        fixture.send(&egress(b"first activation"));
        let old = Arc::clone(&fixture.trigger);

        let Fixture {
            worker, net, ram, ..
        } = &mut fixture;
        let new = std::thread::scope(|scope| {
            let turn = scope.spawn(|| worker.serve());
            has_entered.recv().unwrap();
            net.reset();
            assert_eq!(
                ram.read_u16(BASE + 0x5000 + 2).unwrap(),
                1,
                "used before the sink"
            );
            let new = activate(net, ram, BASE + ACTIVATION_STRIDE);
            release.send(()).unwrap();
            assert!(turn.join().unwrap(), "the new activation is left a turn");
            new
        });
        assert_eq!(old.count(), 0, "the reset device raised no interrupt");
        (fixture.trigger, fixture.base, fixture.sent) = (new, BASE + ACTIVATION_STRIDE, 0);
        assert_eq!(
            fixture.transmit_used(),
            0,
            "the new queue has no used entry"
        );
        assert_eq!(
            fixture.trigger.count(),
            0,
            "the new interrupt was not raised"
        );
        assert!(!fixture.is_quiet(0x3000), "the new queue notifies");

        fixture.worker.serve();
        assert_eq!(fixture.transmit_used(), 0);
        assert_eq!(fixture.trigger.count(), 0);

        fixture.send(&egress(b"second activation"));
        fixture.worker.serve();
        assert_eq!(fixture.transmit_used(), 1);
        assert_eq!(fixture.trigger.count(), 1);
        let frames = pull_frames(&mut theirs);
        assert_eq!(
            frames,
            [egress(b"first activation"), egress(b"second activation")],
            "a frame the guest sent is sent on, whatever became of its device"
        );
    }

    /// A sink that closes a ledger in its first `on_net`, as a failed run does
    /// while the worker is between two frames.
    struct ClosingSink {
        ledger: Arc<Ledger>,
        calls: AtomicUsize,
    }

    impl IoSink for ClosingSink {
        fn on_block(&self, _sector: u64, _length: u64, _disk_id: u64, _write: bool) {}

        fn on_net(&self, _frame: &[u8], _egress: bool) {
            if self.calls.fetch_add(1, Ordering::SeqCst) == 0 {
                self.ledger
                    .close_with(Instant::now() + std::time::Duration::from_secs(5), |_| {})
                    .unwrap();
            }
        }

        fn on_batch_end(&self) {}
    }

    // A failed run closes the ledger while the worker is in a pass. The worker
    // still sends the frame it had taken, and takes no other, since the ledger
    // would hold no record of it. The turn ends there, and the frame the
    // gateway has for the guest stays with the gateway.
    #[test]
    fn turn_ends_at_the_frame_the_ledger_closed_under() {
        let (mut fixture, mut theirs) = on_gateway();
        let file = fixture.file_ledger("closing");
        fixture.net.set_io_sink(Arc::new(ClosingSink {
            ledger: Arc::clone(&file.ledger),
            calls: AtomicUsize::new(0),
        }));
        for count in 0..3 {
            fixture.send(&[count; 60]);
        }
        theirs.write_all(&framed(&[b"for the guest"])).unwrap();
        fixture.post(2048);

        assert!(!fixture.worker.serve());

        assert_eq!(pull_frames(&mut theirs), [vec![0; 60]]);
        assert_eq!(fixture.transmit_used(), 1);
        assert_eq!(fixture.trigger.count(), 1, "the chain it took was signaled");
        assert!(fixture.take_received().is_empty());
    }

    // The wait asked whether the gateway is readable and it was not: a transmit
    // notification alone ended it. The turn sends the guest's frame and does
    // not read the gateway. The next wait finds the gateway readable, and that
    // turn reads it.
    #[test]
    fn turn_that_a_transmit_notification_woke_does_not_read_the_backend() {
        let (mut fixture, mut theirs) = on_gateway();
        fixture.post(2048);
        fixture.worker.serve();
        assert_eq!(fixture.worker.interest(), Some(Interest::READABLE));
        theirs.write_all(&framed(&[b"unread"])).unwrap();
        fixture.send(&egress(b"sent"));

        fixture.worker.unread = false;
        fixture.worker.serve();
        assert_eq!(pull_frames(&mut theirs), [egress(b"sent")]);
        assert!(
            fixture.take_received().is_empty(),
            "the gateway was not read"
        );
        assert_eq!(fixture.worker.interest(), Some(Interest::READABLE));

        fixture.worker.unread = true;
        fixture.worker.serve();
        assert_eq!(fixture.take_received(), [b"unread".to_vec()]);
    }

    // A vCPU acknowledges the interrupt through the transport while the worker
    // delivers frames. The vCPU handles each trigger in the order Linux's
    // driver does: it reads the status, acknowledges what it read, then drains
    // the used ring and reposts each buffer it drained. A completed buffer that
    // no trigger followed would stop both: the vCPU waits for a trigger and the
    // worker for a free buffer.
    #[test]
    fn guest_keeps_receiving_while_acknowledgments_race_deliveries() {
        use std::sync::atomic::{AtomicBool, AtomicU32};
        use std::time::Duration;

        const N: u64 = 256;
        let ram = Arc::new(GuestRam::from_ranges(&[(BASE, 0x10_0000)]));
        let (desc, avail, used) = (BASE, BASE + 0x1000, BASE + 0x2000);
        let (ours, mut theirs) = UnixStream::pair().unwrap();
        theirs.set_nonblocking(true).unwrap();
        let mut net = VirtioNet::with_gateway(ours).unwrap();
        let ledger = Arc::new(Ledger::new(None, "net-test").unwrap());
        let mut worker = net.take_worker(&ram, &ledger).unwrap();
        let driver = Driver::new(net, &ram);
        let rings = |at| Rings {
            size: N as u32,
            desc_table: at,
            avail_ring: at + 0x1000,
            used_ring: at + 0x2000,
        };
        driver.start(&[rings(BASE), rings(BASE + 0x9_0000)]);
        for i in 0..N {
            let d = desc + i * 16;
            ram.write_u64(d, BASE + 0x4000 + i * 0x800).unwrap();
            ram.write_u32(d + 8, 0x800).unwrap();
            ram.write_u16(d + 12, VIRTQ_DESC_F_WRITE).unwrap();
            ram.write_u16(d + 14, 0).unwrap();
            ram.write_u16(avail + 4 + i * 2, i as u16).unwrap();
        }
        ram.write_u16(avail + 2, N as u16).unwrap();

        let frame = framed(&[&[0x5a; 60]]);
        let done = AtomicBool::new(false);
        let drained = AtomicU32::new(0);
        let (mut seen, mut quiet) = (0, 0);
        std::thread::scope(|scope| {
            scope.spawn(|| {
                while !done.load(Ordering::SeqCst) {
                    // A full socket refuses the write. Each round writes
                    // another frame.
                    let _ = theirs.write(&frame);
                    worker.serve();
                }
            });
            scope.spawn(|| {
                let (mut handled, mut used_seen) = (0, 0u16);
                while !done.load(Ordering::SeqCst) {
                    let triggers = driver.trigger.count();
                    if triggers == handled {
                        continue;
                    }
                    handled = triggers;
                    let status = driver.read(INTERRUPT_STATUS);
                    driver.write(INTERRUPT_ACK, status);
                    let used_now = ram.read_u16(used + 2).unwrap();
                    let completed = used_now.wrapping_sub(used_seen);
                    used_seen = used_now;
                    let idx = ram.read_u16(avail + 2).unwrap();
                    ram.write_u16(avail + 2, idx.wrapping_add(completed))
                        .unwrap();
                    drained.fetch_add(u32::from(completed), Ordering::SeqCst);
                }
            });
            let start = Instant::now();
            while drained.load(Ordering::SeqCst) < 20_000
                && start.elapsed() < Duration::from_secs(5)
            {
                std::thread::sleep(Duration::from_millis(10));
                let now = drained.load(Ordering::SeqCst);
                quiet = if now == seen { quiet + 1 } else { 0 };
                seen = now;
                if quiet >= 20 {
                    break;
                }
            }
            done.store(true, Ordering::SeqCst);
        });
        assert!(
            quiet < 20,
            "progress stopped after {} drained buffers: {} triggers over an interrupt status of {}",
            drained.load(Ordering::SeqCst),
            driver.trigger.count(),
            driver.read(INTERRUPT_STATUS)
        );
    }

    // The ledger closes while the worker holds a frame for a gateway with no
    // room. The worker drops the frame and waits for nothing of the gateway,
    // which would otherwise end every wait once it had room.
    #[test]
    fn closed_ledger_ends_the_wait_for_room() {
        let (mut fixture, _theirs) = on_gateway();
        let file = fixture.file_ledger("held");
        fill(&mut fixture, 60_000);
        assert_eq!(fixture.worker.interest(), Some(Interest::WRITABLE));
        file.ledger
            .close_with(Instant::now() + std::time::Duration::from_secs(5), |_| {})
            .unwrap();

        assert!(!fixture.worker.serve());

        assert!(fixture.worker.held.is_none());
        assert!(!fixture.frame_held());
        assert_eq!(fixture.worker.interest(), None);
    }

    // The guest posts two receive buffers that are outside its RAM and no
    // other. The frame finds the queue empty behind them and stays with the
    // backend, and the queue's notifications are on, so the good buffer the
    // guest posts next wakes the worker.
    #[test]
    fn frame_left_behind_malformed_buffers_asks_for_a_notification() {
        let (mut fixture, mut theirs) = on_gateway();
        for slot in 0..2 {
            let outside = fixture.buffer(slot) + 0x1000_0000;
            fixture.describe(fixture.base, slot, outside, 2048, VIRTQ_DESC_F_WRITE, 0);
            fixture.publish(fixture.base + 0x1000, slot, slot);
        }
        fixture.posted = 2;
        let frame = [0x5a; 60];
        theirs.write_all(&framed(&[&frame])).unwrap();

        fixture.worker.serve();
        assert_eq!(
            fixture.take_received(),
            [Vec::<u8>::new(), Vec::new()],
            "both went back empty"
        );
        assert!(!fixture.is_quiet(0), "the next buffer notifies");

        fixture.post(2048);
        fixture.worker.serve();
        assert_eq!(fixture.take_received(), [frame.to_vec()]);
    }

    // The guest asks for an address with no receive buffer posted, so the OFFER
    // is parked. A reset ends that activation, and the next one's first buffer
    // gets none of the replies to the one before it.
    #[test]
    fn stub_reply_parked_at_a_reset_does_not_reach_the_next_activation() {
        let mut fixture = Fixture::new(VirtioNet::new().unwrap());
        let udp = udp_datagram(68, 67, &bootp_discover(GUEST_MAC));
        let ip = ipv4_packet(Ipv4Addr::UNSPECIFIED, Ipv4Addr::BROADCAST, IP_UDP, &udp);
        fixture.send(&eth_frame([0xff; 6], GUEST_MAC, ETH_IPV4, &ip));
        fixture.worker.serve();
        assert!(fixture.worker.backend.has_incoming(), "the OFFER is parked");

        fixture.net.reset();
        fixture.activate(BASE + ACTIVATION_STRIDE);
        fixture.post(2048);
        fixture.worker.serve();

        assert!(fixture.take_received().is_empty());
        assert!(!fixture.worker.backend.has_incoming());
    }

    /// The DHCP server behind the gateway, and the address it leases.
    const SERVER_IP: Ipv4Addr = Ipv4Addr::new(10, 87, 0, 1);
    const LEASED: Ipv4Addr = Ipv4Addr::new(10, 87, 0, 2);
    /// A client behind the guest, in a nested VM or a container.
    const OTHER_MAC: [u8; 6] = [0x02, 0, 0, 0, 0, 0x99];

    /// Returns a DHCP message of type `msg_type` for transaction `xid` from the
    /// client `mac`, sent from `src` to the server.
    fn client_dhcp(mac: [u8; 6], msg_type: u8, xid: [u8; 4], src: Ipv4Addr) -> Vec<u8> {
        let mut bootp = bootp_discover(mac);
        bootp[4..8].copy_from_slice(&xid);
        bootp[242] = msg_type;
        let udp = udp_datagram(68, 67, &bootp);
        let dst = if src.is_unspecified() {
            Ipv4Addr::BROADCAST
        } else {
            SERVER_IP
        };
        let ip = ipv4_packet(src, dst, IP_UDP, &udp);
        eth_frame(OUR_MAC, mac, ETH_IPV4, &ip)
    }

    /// Returns a DHCP reply of type `msg_type` for transaction `xid` to the
    /// client `mac`, leasing `yiaddr`.
    fn server_dhcp(mac: [u8; 6], msg_type: u8, xid: [u8; 4], yiaddr: Ipv4Addr) -> Vec<u8> {
        let mut bootp = bootp_discover(mac);
        bootp[0] = 2; // op = reply
        bootp[4..8].copy_from_slice(&xid);
        bootp[16..20].copy_from_slice(&yiaddr.octets());
        bootp[242] = msg_type;
        let udp = udp_datagram(67, 68, &bootp);
        let ip = ipv4_packet(SERVER_IP, Ipv4Addr::BROADCAST, IP_UDP, &udp);
        eth_frame(mac, OUR_MAC, ETH_IPV4, &ip)
    }

    /// Returns the source and the lease flag of each flow record the worker
    /// took since the last call.
    fn take_flows(fixture: &Fixture) -> Vec<(Ipv4Addr, Option<bool>)> {
        let mut state = fixture.worker.shared.lock();
        state
            .events
            .drain(..)
            .filter_map(|event| match event {
                CapturedEvent::NetFlow {
                    src, src_leased, ..
                } => Some((src, src_leased)),
                _ => None,
            })
            .collect()
    }

    /// Transmits `frame` and returns the records of the pass.
    fn transmit_one(fixture: &mut Fixture, frame: &[u8]) -> Vec<(Ipv4Addr, Option<bool>)> {
        fixture.send(frame);
        assert!(!fixture.worker.transmit(&mut None));
        take_flows(fixture)
    }

    /// Returns the ledger's lease flag for one UDP frame the guest sends from
    /// `src`.
    fn lease_flag(fixture: &mut Fixture, src: Ipv4Addr) -> Option<bool> {
        let udp = udp_datagram(1234, 9999, b"x");
        let ip = ipv4_packet(src, Ipv4Addr::new(1, 2, 3, 4), IP_UDP, &udp);
        match transmit_one(fixture, &eth_frame(OUR_MAC, GUEST_MAC, ETH_IPV4, &ip)).as_slice() {
            [(got, flag)] => {
                assert_eq!(*got, src, "the record keeps the source on the wire");
                *flag
            }
            flows => panic!("expected one flow record, got {flows:?}"),
        }
    }

    /// Has the gateway send `frame` to the guest, behind a receive buffer
    /// posted for it, and returns what the guest received.
    fn from_gateway(fixture: &mut Fixture, theirs: &mut UnixStream, frame: &[u8]) -> Vec<Vec<u8>> {
        fixture.post(2048);
        theirs.write_all(&framed(&[frame])).unwrap();
        fixture.worker.receive(&mut None);
        fixture.take_received()
    }

    /// Returns the transaction the worker holds open for the guest.
    fn open_xid(fixture: &Fixture) -> Option<[u8; 4]> {
        let state = fixture.worker.shared.lock();
        state.active.as_ref().unwrap().lease.xid
    }

    /// Runs the guest's REQUEST for `xid` and the server's ACK of it through
    /// the gateway.
    fn lease_through(fixture: &mut Fixture, theirs: &mut UnixStream, xid: [u8; 4]) {
        let unspecified = Ipv4Addr::UNSPECIFIED;
        transmit_one(
            fixture,
            &client_dhcp(GUEST_MAC, DHCP_REQUEST, xid, unspecified),
        );
        let ack = server_dhcp(GUEST_MAC, DHCP_ACK, xid, LEASED);
        assert_eq!(from_gateway(fixture, theirs, &ack), [ack]);
    }

    // On a gateway the lease is the one the ACK the guest received carried.
    // An ACK for another MAC or another transaction, and an OFFER, lease
    // nothing.
    #[test]
    fn relayed_flow_is_checked_against_the_lease_delivered_to_the_guest() {
        let (mut fixture, mut theirs) = on_gateway();
        let xid = [0xaa, 0xbb, 0xcc, 0xdd];
        assert_eq!(lease_flag(&mut fixture, LEASED), None, "no lease seen");

        // An ACK before the guest asked for a lease is not a lease.
        let ack = server_dhcp(GUEST_MAC, DHCP_ACK, xid, LEASED);
        from_gateway(&mut fixture, &mut theirs, &ack);
        assert_eq!(lease_flag(&mut fixture, LEASED), None, "unsolicited ACK");

        let unspecified = Ipv4Addr::UNSPECIFIED;
        let request = client_dhcp(GUEST_MAC, DHCP_REQUEST, xid, unspecified);
        assert_eq!(
            transmit_one(&mut fixture, &request),
            [(unspecified, None)],
            "the REQUEST from 0.0.0.0 has no lease flag"
        );

        for reply in [
            server_dhcp(GUEST_MAC, DHCP_ACK, [1, 2, 3, 4], LEASED),
            server_dhcp(OTHER_MAC, DHCP_ACK, xid, LEASED),
            server_dhcp(GUEST_MAC, DHCP_OFFER, xid, LEASED),
        ] {
            assert_eq!(from_gateway(&mut fixture, &mut theirs, &reply), [reply]);
            assert_eq!(lease_flag(&mut fixture, LEASED), None, "still no lease");
        }

        from_gateway(&mut fixture, &mut theirs, &ack);
        assert_eq!(lease_flag(&mut fixture, LEASED), Some(true));
        assert_eq!(
            lease_flag(&mut fixture, Ipv4Addr::new(10, 87, 0, 3)),
            Some(false)
        );

        // The transaction is answered: a second ACK for the same xid, from a
        // host that saw it broadcast, does not move the lease.
        let late = server_dhcp(GUEST_MAC, DHCP_ACK, xid, Ipv4Addr::new(10, 87, 0, 66));
        from_gateway(&mut fixture, &mut theirs, &late);
        assert_eq!(lease_flag(&mut fixture, LEASED), Some(true), "late ACK");
    }

    // The guest's only buffer is too small for the ACK, so the ACK is dropped
    // and never reaches the guest. The transaction stays open for the ACK that
    // answers the retransmission.
    #[test]
    fn dropped_ack_leases_nothing() {
        let (mut fixture, mut theirs) = on_gateway();
        let xid = [1, 1, 1, 1];
        let request = client_dhcp(GUEST_MAC, DHCP_REQUEST, xid, Ipv4Addr::UNSPECIFIED);
        transmit_one(&mut fixture, &request);
        fixture.post(64);
        let ack = server_dhcp(GUEST_MAC, DHCP_ACK, xid, LEASED);
        theirs.write_all(&framed(&[&ack])).unwrap();
        fixture.worker.receive(&mut None);
        assert!(fixture.take_received().is_empty(), "the ACK did not fit");
        assert_eq!(lease_flag(&mut fixture, LEASED), None, "dropped ACK");
        assert_eq!(open_xid(&fixture), Some(xid), "the xid is kept");

        // The buffer stays at the front of the ring. The guest makes it large
        // enough for the ACK that answers its retransmission.
        let slot = 0;
        let buffer = fixture.buffer(slot);
        fixture.describe(fixture.base, slot, buffer, 2048, VIRTQ_DESC_F_WRITE, 0);
        theirs.write_all(&framed(&[&ack])).unwrap();
        fixture.worker.receive(&mut None);
        assert_eq!(fixture.take_received(), [ack]);
        assert_eq!(lease_flag(&mut fixture, LEASED), Some(true));
    }

    // The only buffer posted is too small for the virtio-net header, so it goes
    // back to the guest empty and carries no ACK. The ACK waits with the
    // gateway for the next buffer, and leases once that buffer takes it.
    #[test]
    fn malformed_buffer_that_went_back_empty_leases_nothing() {
        let (mut fixture, mut theirs) = on_gateway();
        let xid = [8, 8, 8, 8];
        let request = client_dhcp(GUEST_MAC, DHCP_REQUEST, xid, Ipv4Addr::UNSPECIFIED);
        transmit_one(&mut fixture, &request);
        fixture.post(NET_HDR_LEN as u32 - 1);
        let ack = server_dhcp(GUEST_MAC, DHCP_ACK, xid, LEASED);
        theirs.write_all(&framed(&[&ack])).unwrap();
        fixture.worker.receive(&mut None);
        assert_eq!(
            fixture.take_received(),
            [Vec::<u8>::new()],
            "went back empty"
        );
        assert_eq!(lease_flag(&mut fixture, LEASED), None, "no ACK reached it");
        assert_eq!(open_xid(&fixture), Some(xid), "the xid is kept");

        fixture.post(2048);
        fixture.worker.receive(&mut None);
        assert_eq!(fixture.take_received(), [ack]);
        assert_eq!(lease_flag(&mut fixture, LEASED), Some(true));
    }

    #[test]
    fn nak_that_answers_the_guests_request_clears_the_lease() {
        let (mut fixture, mut theirs) = on_gateway();
        let xid = [2, 2, 2, 2];
        lease_through(&mut fixture, &mut theirs, xid);
        assert_eq!(lease_flag(&mut fixture, LEASED), Some(true));

        // A NAK for the answered transaction, or for another, changes nothing.
        let unspecified = Ipv4Addr::UNSPECIFIED;
        let nak = server_dhcp(GUEST_MAC, DHCP_NAK, xid, unspecified);
        from_gateway(&mut fixture, &mut theirs, &nak);
        assert_eq!(lease_flag(&mut fixture, LEASED), Some(true), "late NAK");

        // The guest renews from its address and the server refuses.
        let renew = [3, 3, 3, 3];
        transmit_one(
            &mut fixture,
            &client_dhcp(GUEST_MAC, DHCP_REQUEST, renew, LEASED),
        );
        let stray = server_dhcp(GUEST_MAC, DHCP_NAK, [9, 9, 9, 9], unspecified);
        from_gateway(&mut fixture, &mut theirs, &stray);
        assert_eq!(lease_flag(&mut fixture, LEASED), Some(true), "wrong xid");
        let nak = server_dhcp(GUEST_MAC, DHCP_NAK, renew, unspecified);
        from_gateway(&mut fixture, &mut theirs, &nak);
        assert_eq!(lease_flag(&mut fixture, LEASED), None, "NAKed");
    }

    #[test]
    fn release_the_guest_sends_clears_the_lease() {
        let (mut fixture, mut theirs) = on_gateway();
        let xid = [4, 4, 4, 4];
        lease_through(&mut fixture, &mut theirs, xid);

        // A RELEASE from another client behind the guest is not the guest's.
        transmit_one(
            &mut fixture,
            &client_dhcp(OTHER_MAC, DHCP_RELEASE, xid, LEASED),
        );
        assert_eq!(lease_flag(&mut fixture, LEASED), Some(true));

        // The RELEASE itself is sent from the leased address.
        assert_eq!(
            transmit_one(
                &mut fixture,
                &client_dhcp(GUEST_MAC, DHCP_RELEASE, xid, LEASED)
            ),
            [(LEASED, Some(true))],
            "the RELEASE's record"
        );
        assert_eq!(lease_flag(&mut fixture, LEASED), None, "released");
    }

    // The driver resets the device, and its next activation starts with no
    // lease and no open transaction.
    #[test]
    fn device_reset_clears_the_lease() {
        let (mut fixture, mut theirs) = on_gateway();
        lease_through(&mut fixture, &mut theirs, [5, 5, 5, 5]);
        assert_eq!(lease_flag(&mut fixture, LEASED), Some(true));
        let renew = [6, 6, 6, 6];
        transmit_one(
            &mut fixture,
            &client_dhcp(GUEST_MAC, DHCP_REQUEST, renew, LEASED),
        );

        fixture.net.reset();
        fixture.activate(BASE + ACTIVATION_STRIDE);
        assert_eq!(
            open_xid(&fixture),
            None,
            "the open transaction is forgotten"
        );
        assert_eq!(lease_flag(&mut fixture, LEASED), None, "after a reset");
    }

    // A client behind the guest shares the NIC. Its DISCOVER carries its own
    // chaddr and must not take the slot of the guest's open transaction.
    #[test]
    fn request_from_another_client_leaves_the_guests_transaction_open() {
        let (mut fixture, mut theirs) = on_gateway();
        let xid = [6, 6, 6, 6];
        let unspecified = Ipv4Addr::UNSPECIFIED;
        transmit_one(
            &mut fixture,
            &client_dhcp(GUEST_MAC, DHCP_REQUEST, xid, unspecified),
        );
        transmit_one(
            &mut fixture,
            &client_dhcp(OTHER_MAC, DHCP_DISCOVER, [7, 7, 7, 7], unspecified),
        );
        let ack = server_dhcp(GUEST_MAC, DHCP_ACK, xid, LEASED);
        from_gateway(&mut fixture, &mut theirs, &ack);
        assert_eq!(lease_flag(&mut fixture, LEASED), Some(true));
    }

    // The worker waits for no backend after the loss.
    #[test]
    fn lost_gateway_has_its_frames_taken_recorded_and_dropped() {
        let (mut fixture, theirs) = on_gateway();
        fixture.post(2048);
        drop(theirs);

        fixture.worker.serve();
        assert!(matches!(fixture.worker.backend, Backend::Lost));
        assert_eq!(fixture.worker.interest(), None);

        fixture.send(&egress(b"into the void"));
        let mut fed = None;
        fixture.worker.transmit(&mut fed);
        assert_eq!(fixture.transmit_used(), 1, "the frame was taken");
        assert_eq!(fixture.worker.shared.lock().events.len(), 1, "and recorded");
    }

    /// Returns the link status the config space of `net` reads.
    fn link_status(net: &VirtioNet) -> u16 {
        let mut status = [0; 2];
        net.read_config(6, &mut status);
        u16::from_le_bytes(status)
    }

    #[test]
    fn lost_gateway_takes_the_link_down_and_notifies_the_driver_once() {
        let (mut fixture, theirs) = on_gateway();
        fixture.post(2048);
        assert_eq!(link_status(&fixture.net), S_LINK_UP);
        drop(theirs);

        fixture.worker.serve();
        assert_eq!(link_status(&fixture.net), 0);
        let interrupt = Arc::clone(
            &fixture
                .worker
                .shared
                .lock()
                .active
                .as_ref()
                .unwrap()
                .interrupt,
        );
        assert_eq!(interrupt.config_generation(), 1);
        assert_eq!(
            fixture.trigger.count(),
            1,
            "nothing else raised the interrupt"
        );
    }

    // The link stays down across a reset. A driver that kept the status it read
    // before the reset, as Linux does over a suspend, is told at the
    // activation.
    #[test]
    fn activation_after_the_loss_notifies_the_driver_of_the_link_down() {
        let (mut fixture, theirs) = on_gateway();
        fixture.post(2048);
        assert_eq!(link_status(&fixture.net), S_LINK_UP);
        drop(theirs);
        fixture.worker.serve();

        fixture.net.reset();
        fixture.activate(BASE + ACTIVATION_STRIDE);

        assert_eq!(link_status(&fixture.net), 0);
        let interrupt = Arc::clone(
            &fixture
                .worker
                .shared
                .lock()
                .active
                .as_ref()
                .unwrap()
                .interrupt,
        );
        assert_eq!(interrupt.config_generation(), 1);
        assert_eq!(fixture.trigger.count(), 1);
    }

    // The transport turns the interrupt off at a reset and on again before it
    // activates the device, so the activation's notification is raised.
    #[test]
    fn driver_that_binds_after_the_loss_gets_the_configuration_change() {
        let ram = Arc::new(GuestRam::from_ranges(&[(BASE, 0x10_0000)]));
        let (ours, theirs) = UnixStream::pair().unwrap();
        let mut net = VirtioNet::with_gateway(ours).unwrap();
        let ledger = Arc::new(Ledger::new(None, "net-test").unwrap());
        let mut worker = net.take_worker(&ram, &ledger).unwrap();
        let driver = Driver::new(net, &ram);
        let rings = |at| Rings {
            size: u32::from(SIZE),
            desc_table: at,
            avail_ring: at + 0x1000,
            used_ring: at + 0x2000,
        };
        let queues = [rings(BASE), rings(BASE + 0x3000)];
        driver.start(&queues);
        // The worker reads the gateway once the guest has a receive buffer.
        ram.write_u64(BASE, BASE + 0x8000).unwrap();
        ram.write_u32(BASE + 8, 2048).unwrap();
        ram.write_u16(BASE + 12, VIRTQ_DESC_F_WRITE).unwrap();
        ram.write_u16(BASE + 0x1000 + 2, 1).unwrap();
        drop(theirs);
        worker.serve();
        assert_eq!(
            driver.read(INTERRUPT_STATUS) & VIRTIO_MMIO_INT_CONFIG,
            VIRTIO_MMIO_INT_CONFIG
        );

        driver.reset();
        assert_eq!(driver.read(INTERRUPT_STATUS), 0);
        driver.start(&queues);
        assert_eq!(
            driver.read(INTERRUPT_STATUS) & VIRTIO_MMIO_INT_CONFIG,
            VIRTIO_MMIO_INT_CONFIG
        );
    }

    #[test]
    fn activation_with_the_link_up_notifies_no_driver() {
        let (fixture, _theirs) = on_gateway();
        let interrupt = Arc::clone(
            &fixture
                .worker
                .shared
                .lock()
                .active
                .as_ref()
                .unwrap()
                .interrupt,
        );
        assert_eq!(interrupt.config_generation(), 0);
        assert_eq!(fixture.trigger.count(), 0);
    }

    // The frame is taken and recorded in the turn whose write finds the gateway
    // gone, so its record precedes the loss's. A peer that closed is no error.
    #[test]
    fn loss_is_recorded_once_after_the_records_of_its_turn() {
        let (mut fixture, theirs) = on_gateway();
        let file = fixture.file_ledger("lost");
        drop(theirs);
        fixture.send(&egress(b"into the void"));

        fixture.worker.serve();
        fixture.send(&egress(b"and again"));
        fixture.worker.serve();

        let records = file.into_records();
        let sources: Vec<&str> = records
            .iter()
            .map(|record| record["source"].as_str().unwrap())
            .collect();
        assert_eq!(sources, ["net", "vmm.net_lost", "net"]);
        assert_eq!(records[1]["provenance"], "vmm");
        assert_eq!(
            records[1]["payload"],
            serde_json::json!({ "backend": "gateway" })
        );
    }

    // The gateway reads again, so the held frame is written and the queue is
    // empty. The transmit queue's notifications, off while the frame was held,
    // are on again for the guest's next frame.
    #[test]
    fn held_frame_once_written_leaves_the_transmit_queue_notifying() {
        let (mut fixture, mut theirs) = on_gateway();
        fill(&mut fixture, 60_000);
        assert!(
            fixture.is_quiet(0x3000),
            "no notification while a frame is held"
        );

        let mut stream = Vec::new();
        let mut more = true;
        for _ in 0..1000 {
            pull(&mut theirs, &mut stream);
            more = fixture.worker.serve();
            if fixture.worker.held.is_none() {
                break;
            }
        }

        assert!(fixture.worker.held.is_none());
        assert!(!more, "the turn that wrote the frame left no work");
        assert!(!fixture.is_quiet(0x3000), "the next frame notifies");
    }

    // The driver left the flag that asks for no notification in a ring it hands
    // over.
    #[test]
    fn activation_turns_the_queues_notifications_on() {
        let mut fixture = Fixture::new(VirtioNet::new().unwrap());
        let base = BASE + ACTIVATION_STRIDE;
        fixture.net.reset();
        for used in [0x2000, 0x5000] {
            fixture.ram.write_u16(base + used, 1).unwrap();
        }
        let rings = |at| Rings {
            size: u32::from(SIZE),
            desc_table: at,
            avail_ring: at + 0x1000,
            used_ring: at + 0x2000,
        };
        let queues = [base, base + 0x3000]
            .map(|at| {
                Some(testing::ready_queue(
                    QUEUE_MAX_SIZE,
                    rings(at),
                    &fixture.ram,
                ))
            })
            .into();
        let (interrupt, _) = testing::enabled_interrupt();

        fixture
            .net
            .activate(&fixture.ram, 0, queues, interrupt)
            .unwrap();

        fixture.base = base;
        assert!(!fixture.is_quiet(0), "a receive buffer notifies");
        assert!(!fixture.is_quiet(0x3000), "a frame notifies");
    }

    // The gateway stops reading, so a frame is held and the transmit queue's
    // notifications are off. It then sends a length no frame has, which the
    // receive pass takes for the loss of the gateway. The guest's next frame is
    // still taken.
    #[test]
    fn gateway_lost_by_the_receive_pass_leaves_no_frame_untaken() {
        let (mut fixture, mut theirs) = on_gateway();
        let taken = fill(&mut fixture, 60_000);
        fixture.post(2048);
        let length = MAX_FRAME_LEN as u32 + 1;
        theirs.write_all(&length.to_be_bytes()).unwrap();

        let more = fixture.worker.serve();
        assert!(matches!(fixture.worker.backend, Backend::Lost));
        assert!(fixture.worker.held.is_none());
        assert!(more, "the next turn serves the transmit queue");

        fixture.send(&egress(b"after the loss"));
        assert!(!fixture.worker.serve());
        assert_eq!(fixture.transmit_used(), taken + 1);
        assert!(!fixture.is_quiet(0x3000), "the next frame notifies");
    }

    // The worker drops the held frame and takes the guest's next frames.
    #[test]
    fn held_frame_is_dropped_when_the_gateway_is_lost() {
        let (mut fixture, theirs) = on_gateway();
        let taken = fill(&mut fixture, 60_000);
        drop(theirs);

        fixture.worker.serve();
        assert!(fixture.worker.held.is_none());
        assert!(matches!(fixture.worker.backend, Backend::Lost));

        fixture.send(&[9; 64]);
        fixture.worker.serve();
        assert_eq!(fixture.transmit_used(), taken + 1);
    }

    // The gateway announces a frame longer than the device carries. The rest of
    // the stream cannot be parsed, so the gateway is lost, and the record of
    // the loss carries the error.
    #[test]
    fn oversized_frame_from_the_gateway_loses_it() {
        let (mut fixture, mut theirs) = on_gateway();
        let file = fixture.file_ledger("oversized");
        fixture.post(2048);
        theirs
            .write_all(&(MAX_FRAME_LEN as u32 + 1).to_be_bytes())
            .unwrap();

        fixture.worker.serve();

        assert!(matches!(fixture.worker.backend, Backend::Lost));
        assert!(fixture.take_received().is_empty());
        let records = file.into_records();
        assert_eq!(records.len(), 1, "{records:?}");
        assert_eq!(records[0]["source"], "vmm.net_lost");
        let announced = MAX_FRAME_LEN + 1;
        let error = format!("gateway frame of {announced} bytes exceeds {MAX_FRAME_LEN}");
        assert_eq!(
            records[0]["payload"],
            serde_json::json!({ "backend": "gateway", "error": error })
        );
    }

    // The built-in stack answers the DISCOVER in the turn that takes it, so the
    // frame and its reply feed the sink in one batch. The reply is addressed to
    // the MAC the device was given.
    #[test]
    fn stub_reply_reaches_the_guest_in_the_turn_of_its_request() {
        let mac = [0x52, 0x54, 0x00, 0xaa, 0xbb, 0xcc];
        let mut net = VirtioNet::new().unwrap();
        net.set_mac(mac);
        let sink = Arc::new(CountingSink::default());
        net.set_io_sink(Arc::clone(&sink) as Arc<dyn IoSink>);
        let mut fixture = Fixture::new(net);
        let udp = udp_datagram(68, 67, &bootp_discover(mac));
        let ip = ipv4_packet(Ipv4Addr::UNSPECIFIED, Ipv4Addr::BROADCAST, IP_UDP, &udp);
        fixture.send(&eth_frame([0xff; 6], mac, ETH_IPV4, &ip));
        fixture.post(2048);

        assert!(!fixture.worker.serve());

        let received = fixture.take_received();
        assert_eq!(received.len(), 1, "the OFFER");
        assert_eq!(received[0][..6], mac, "addressed to the guest's MAC");
        assert_eq!(
            sink.frames.load(Ordering::SeqCst),
            2,
            "the DISCOVER and the OFFER"
        );
        assert_eq!(sink.batches.load(Ordering::SeqCst), 1);
    }

    // The guest has no receive buffer when the stack answers. The reply waits
    // for one, and the sink is fed it once the guest has it.
    #[test]
    fn stub_reply_waits_for_a_receive_buffer() {
        let net = VirtioNet::new().unwrap();
        let sink = Arc::new(CountingSink::default());
        net.set_io_sink(Arc::clone(&sink) as Arc<dyn IoSink>);
        let mut fixture = Fixture::new(net);
        let udp = udp_datagram(68, 67, &bootp_discover(GUEST_MAC));
        let ip = ipv4_packet(Ipv4Addr::UNSPECIFIED, Ipv4Addr::BROADCAST, IP_UDP, &udp);
        fixture.send(&eth_frame([0xff; 6], GUEST_MAC, ETH_IPV4, &ip));

        fixture.worker.serve();
        assert!(fixture.take_received().is_empty());
        assert_eq!(sink.frames.load(Ordering::SeqCst), 1, "the DISCOVER alone");

        fixture.post(2048);
        fixture.worker.serve();
        assert_eq!(fixture.take_received().len(), 1, "the OFFER");
        assert_eq!(sink.frames.load(Ordering::SeqCst), 2);
    }

    // A chain whose readable descriptor points back at itself ends at the
    // queue's size, one longer than the device carries is refused before it is
    // read, and one no longer than the header carries no frame. Each chain goes
    // back and nothing is sent.
    #[test]
    fn transmit_chain_that_is_no_frame_goes_back_and_sends_nothing() {
        let (mut fixture, mut theirs) = on_gateway();
        let at = fixture.base + 0x1_0000;
        let table = fixture.base + 0x3000;
        fixture.describe(table, 0, at, (NET_HDR_LEN + 4) as u32, VIRTQ_DESC_F_NEXT, 0);
        fixture.publish(fixture.base + 0x4000, 0, 0);
        let oversized = (NET_HDR_LEN + MAX_FRAME_LEN + 1) as u32;
        fixture.describe(table, 1, at, oversized, 0, 0);
        fixture.publish(fixture.base + 0x4000, 1, 1);
        fixture.describe(table, 2, at, NET_HDR_LEN as u32, 0, 0);
        fixture.publish(fixture.base + 0x4000, 2, 2);

        fixture.worker.serve();

        assert_eq!(fixture.transmit_used(), 3, "each chain went back");
        assert!(pull_frames(&mut theirs).is_empty());
        assert!(fixture.worker.shared.lock().events.is_empty());
    }

    /// Asserts that a one-descriptor receive buffer goes back empty and the
    /// frame takes the good buffer behind it.
    ///
    /// `first` maps the buffer's address to that descriptor's `(address,
    /// length, flags)`.
    fn assert_receive_buffer_goes_back_empty(first: impl FnOnce(u64) -> (u64, u32, u16)) {
        let (mut fixture, mut theirs) = on_gateway();
        let (addr, len, flags) = first(fixture.buffer(0));
        fixture.describe(fixture.base, 0, addr, len, flags, 0);
        fixture.publish(fixture.base + 0x1000, 0, 0);
        fixture.posted = 1;
        fixture.post(2048);
        let frame = [0x5a; 60];
        theirs.write_all(&framed(&[&frame])).unwrap();

        fixture.worker.serve();

        assert_eq!(fixture.take_received(), [vec![], frame.to_vec()]);
        assert_eq!(fixture.trigger.count(), 1);
    }

    #[test]
    fn receive_descriptor_cycle_goes_back_empty() {
        assert_receive_buffer_goes_back_empty(|buffer| {
            (buffer, 2048, VIRTQ_DESC_F_WRITE | VIRTQ_DESC_F_NEXT)
        });
    }

    // A buffer with no writable descriptor has no room for the virtio-net
    // header, so it can never take a frame.
    #[test]
    fn receive_buffer_without_room_for_a_header_goes_back_empty() {
        assert_receive_buffer_goes_back_empty(|buffer| (buffer, 2048, 0));
    }

    #[test]
    fn receive_buffer_smaller_than_a_header_goes_back_empty() {
        assert_receive_buffer_goes_back_empty(|buffer| {
            (buffer, NET_HDR_LEN as u32 - 1, VIRTQ_DESC_F_WRITE)
        });
    }

    #[test]
    fn receive_buffer_outside_guest_ram_goes_back_empty() {
        assert_receive_buffer_goes_back_empty(|buffer| {
            (buffer + 0x1000_0000, 2048, VIRTQ_DESC_F_WRITE)
        });
    }

    // Every receive buffer points back at itself. A frame gives back a queue's
    // worth of them and is dropped.
    #[test]
    fn malformed_receive_buffers_go_back_at_most_a_queue_per_frame() {
        let (mut fixture, mut theirs) = on_gateway();
        for slot in 0..SIZE {
            let flags = VIRTQ_DESC_F_WRITE | VIRTQ_DESC_F_NEXT;
            fixture.describe(fixture.base, slot, fixture.buffer(0), 2048, flags, slot);
            fixture.publish(fixture.base + 0x1000, slot, slot);
        }
        for _ in 0..4 {
            theirs.write_all(&framed(&[&[0x5a; 60]])).unwrap();
        }

        fixture.worker.serve();

        assert_eq!(fixture.used(0), SIZE, "one queue's worth went back");
        assert!(fixture.take_received().iter().all(Vec::is_empty));
    }

    // The gateway has more frames than one receive pass takes, each too long
    // for the guest's one buffer, so each is dropped and the buffer stays. The
    // frames are short, so all of them fit in the socket's buffer.
    #[test]
    fn receive_pass_ends_at_a_burst_and_leaves_the_rest_to_the_next_turn() {
        let (mut fixture, mut theirs) = on_gateway();
        fixture.post(NET_HDR_LEN as u32 + 4);
        for _ in 0..RECEIVE_BURST + 1 {
            theirs.write_all(&framed(&[&[0x5a; 8]])).unwrap();
        }

        assert!(fixture.worker.serve(), "a frame is left at the gateway");
        assert!(!fixture.worker.serve(), "the next turn takes it");
        assert!(fixture.take_received().is_empty());
    }

    // The chain's second descriptor is one the queue does not have.
    #[test]
    fn transmit_chain_that_leaves_the_table_gives_no_frame() {
        let (mut fixture, mut theirs) = on_gateway();
        let at = fixture.base + 0x1_0000;
        fixture.describe(
            fixture.base + 0x3000,
            0,
            at,
            64,
            VIRTQ_DESC_F_NEXT,
            SIZE + 1,
        );
        fixture.publish(fixture.base + 0x4000, fixture.sent, 0);
        fixture.sent += 1;

        fixture.worker.serve();

        assert_eq!(fixture.transmit_used(), 1, "the chain went back");
        assert!(pull_frames(&mut theirs).is_empty());
    }

    // Unikraft posts the virtio-net header and the frame as two descriptors
    // where Linux posts one buffer. The used length covers both.
    #[test]
    fn frame_fills_a_buffer_split_into_header_and_frame() {
        let (mut fixture, mut theirs) = on_gateway();
        let flags = VIRTQ_DESC_F_WRITE | VIRTQ_DESC_F_NEXT;
        fixture.describe(
            fixture.base,
            0,
            fixture.buffer(0),
            NET_HDR_LEN as u32,
            flags,
            1,
        );
        fixture.describe(
            fixture.base,
            1,
            fixture.buffer(1),
            2048,
            VIRTQ_DESC_F_WRITE,
            0,
        );
        fixture.publish(fixture.base + 0x1000, 0, 0);
        let frame = egress(b"a reply the guest must see");
        theirs.write_all(&framed(&[&frame])).unwrap();

        fixture.worker.serve();

        assert_eq!(fixture.used(0), 1);
        let mut len = [0u8; 4];
        fixture
            .ram
            .read(fixture.base + 0x2000 + 8, &mut len)
            .unwrap();
        assert_eq!(u32::from_le_bytes(len) as usize, NET_HDR_LEN + frame.len());
        let mut got = vec![0u8; frame.len()];
        fixture.ram.read(fixture.buffer(1), &mut got).unwrap();
        assert_eq!(got, frame, "the frame, whole, in the second descriptor");
    }

    // `num_buffers` is 1, so a frame that does not fit cannot go on in the next
    // buffer. The next frame that fits takes the buffer.
    #[test]
    fn frame_that_does_not_fit_is_dropped_and_the_buffer_stays_posted() {
        let (mut fixture, mut theirs) = on_gateway();
        fixture.post(NET_HDR_LEN as u32 + 16);
        theirs.write_all(&framed(&[&[0x5a; 60]])).unwrap();
        theirs.write_all(&framed(&[b"small"])).unwrap();

        fixture.worker.serve();

        assert_eq!(fixture.take_received(), [b"small".to_vec()]);
    }

    #[test]
    fn delivered_frame_feeds_the_sink_and_ends_its_batch() {
        let (fixture, mut theirs) = on_gateway();
        let sink = Arc::new(CountingSink::default());
        fixture
            .net
            .set_io_sink(Arc::clone(&sink) as Arc<dyn IoSink>);
        let mut fixture = fixture;
        theirs.write_all(&framed(&[b"frame"])).unwrap();

        fixture.worker.serve();
        assert_eq!(sink.frames.load(Ordering::SeqCst), 0, "no buffer took it");

        fixture.post(2048);
        fixture.worker.serve();
        assert_eq!(sink.frames.load(Ordering::SeqCst), 1);
        assert_eq!(sink.batches.load(Ordering::SeqCst), 1);
    }

    // The worker's thread serves the queue at activation, waits, serves a queue
    // the driver notifies, and ends on the stop. The second frame is on the
    // ring only once the pass that sent the first has ended, so only the
    // notification can have served it.
    #[test]
    fn notified_queue_is_served_and_the_stop_ends_the_worker() {
        let (mut fixture, mut theirs) = on_gateway();
        let timeout = std::time::Duration::from_secs(10);
        theirs.set_read_timeout(Some(timeout)).unwrap();
        let source = StopSource::new().unwrap();
        let stop = source.token();
        let (first, second) = (egress(b"at activation"), egress(b"notified"));
        fixture.send(&first);
        fixture.send(&second);
        let (avail, used) = (fixture.base + 0x4000, fixture.base + 0x5000);
        fixture.ram.write_u16(avail + 2, 1).unwrap();
        let shared = Arc::clone(&fixture.worker.shared);

        let Fixture {
            worker, net, ram, ..
        } = &mut fixture;
        std::thread::scope(|scope| {
            scope.spawn(|| worker.run(&stop));
            let mut got = vec![0u8; 4 + first.len()];
            theirs.read_exact(&mut got).unwrap();
            assert_eq!(got, framed(&[&first]));
            wait_for_pass_end(&shared, ram, used);

            ram.write_u16(avail + 2, 2).unwrap();
            net.notify(ram, TX_QUEUE);
            let mut got = vec![0u8; 4 + second.len()];
            theirs.read_exact(&mut got).unwrap();
            assert_eq!(got, framed(&[&second]));

            source.request_stop();
        });
    }

    /// Returns once the transmit pass in progress has ended, for a queue whose
    /// used ring is at `used` in `ram`.
    ///
    /// A pass takes no other chain once it finds the queue empty. It finds that
    /// under the lock, with the queue's notifications on again. They are also
    /// on before the first pass, so the caller has seen a frame of the pass.
    ///
    /// # Panics
    ///
    /// Panics if the pass has not ended after ten seconds.
    fn wait_for_pass_end(shared: &Shared, ram: &GuestRam, used: u64) {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let state = shared.lock();
            if ram.read_u16(used).unwrap() & 1 == 0 {
                break;
            }
            drop(state);
            assert!(Instant::now() < deadline, "the transmit pass did not end");
            std::thread::yield_now();
        }
    }

    /// Asserts that the frame a guest makes available with no notification is
    /// sent by the time `end` returns.
    ///
    /// `end` is called with the device and with the hooks the worker queued for
    /// the vCPUs' stop.
    fn assert_last_frame_is_sent_by(end: impl FnOnce(&mut VirtioNet, &HostWork)) {
        let (mut fixture, mut theirs) = on_gateway();
        let timeout = std::time::Duration::from_secs(10);
        theirs.set_read_timeout(Some(timeout)).unwrap();
        let source = StopSource::new().unwrap();
        let stop = source.token();
        let (first, last) = (egress(b"served"), egress(b"left behind"));
        fixture.send(&first);
        fixture.send(&last);
        let (avail, used) = (fixture.base + 0x4000, fixture.base + 0x5000);
        fixture.ram.write_u16(avail + 2, 1).unwrap();
        let shared = Arc::clone(&fixture.worker.shared);
        let mut host = HostWork::default();
        fixture.worker.queue_vcpu_stop(&mut host);

        let Fixture {
            worker, net, ram, ..
        } = &mut fixture;
        std::thread::scope(|scope| {
            scope.spawn(|| worker.run(&stop));
            let mut got = vec![0u8; 4 + first.len()];
            theirs.read_exact(&mut got).unwrap();
            assert_eq!(got, framed(&[&first]));
            // No wake is pending after the pass that sent the first frame, so
            // only `end` can have the second frame sent.
            wait_for_pass_end(&shared, ram, used);

            ram.write_u16(avail + 2, 2).unwrap();
            end(net, &host);
            // The read does not wait, and the worker is stopped before the
            // check, so a frame that was not sent fails the test and does not
            // hang it.
            theirs.set_nonblocking(true).unwrap();
            let mut got = vec![0u8; 4 + last.len()];
            let read = theirs.read_exact(&mut got);
            source.request_stop();
            assert!(read.is_ok(), "the frame was not sent in time");
            assert_eq!(got, framed(&[&last]));
        });
    }

    // A guest that powers off right behind its last frame resets the device
    // before the worker has taken that frame.
    #[test]
    fn reset_waits_for_the_frame_the_guest_sent_before_it() {
        assert_last_frame_is_sent_by(|net, _| net.reset());
    }

    #[test]
    fn vcpu_stop_waits_for_the_frame_the_guest_sent_before_it() {
        assert_last_frame_is_sent_by(|_, host| host.run_vcpu_stops());
    }

    /// Waits until a reset or the vCPUs' stop waits for the worker's last pass,
    /// for at most a second.
    fn await_last_pass(shared: &Shared) {
        let deadline = Instant::now() + std::time::Duration::from_secs(1);
        while shared.pending_last_pass().is_none() && Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
    }

    // A guest sends more than the gateway's socket holds and resets the device
    // right behind it. The worker holds a frame then, and the frames behind it
    // are still on the queue. A gateway that reads again within the wait gets
    // them all.
    #[test]
    fn reset_waits_for_a_held_frame_and_the_frames_behind_it() {
        let (mut fixture, mut theirs) = on_gateway();
        let taken = fill(&mut fixture, 60_000);
        let last = egress(b"behind the held frame");
        fixture.send(&last);
        let source = StopSource::new().unwrap();
        let stop = source.token();
        let shared = Arc::clone(&fixture.worker.shared);

        let Fixture { worker, net, .. } = &mut fixture;
        let stream = std::thread::scope(|scope| {
            scope.spawn(|| worker.run(&stop));
            // The gateway reads again once the reset waits, and until nothing
            // has come for a while.
            let gateway = scope.spawn(move || {
                await_last_pass(&shared);
                theirs.set_nonblocking(false).unwrap();
                theirs
                    .set_read_timeout(Some(std::time::Duration::from_millis(500)))
                    .unwrap();
                let mut stream = Vec::new();
                let mut buf = vec![0u8; 1 << 16];
                while let Ok(n) = theirs.read(&mut buf) {
                    if n == 0 {
                        break;
                    }
                    stream.extend_from_slice(&buf[..n]);
                }
                stream
            });
            net.reset();
            let stream = gateway.join().unwrap();
            source.request_stop();
            stream
        });

        let frames = split_frames(&stream);
        assert_eq!(
            frames.len(),
            usize::from(taken) + 1,
            "the frame behind the held one was dropped"
        );
        assert_eq!(frames.last(), Some(&last));
    }

    #[cfg(target_os = "linux")]
    mod tap {
        use std::fs::File;
        use std::os::fd::{AsRawFd, OwnedFd};
        use std::os::unix::net::UnixDatagram;

        use super::*;

        /// Returns a fixture on a datagram pair that stands in for the tap, and
        /// the host's end.
        ///
        /// One read returns one frame, and the device's end is non-blocking as
        /// `tap::open` makes it. The host's end is non-blocking too. The
        /// device's end has a send buffer of `queue` bytes, so a write fails
        /// once that much is unread at the host's end.
        fn on_tap(queue: libc::c_int) -> (Fixture, UnixDatagram) {
            let (host, device) = UnixDatagram::pair().unwrap();
            device.set_nonblocking(true).unwrap();
            host.set_nonblocking(true).unwrap();
            // SAFETY: a socket this test owns, with a live `c_int` and its
            // size.
            let set = unsafe {
                libc::setsockopt(
                    device.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_SNDBUF,
                    std::ptr::addr_of!(queue).cast(),
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                )
            };
            assert_eq!(set, 0, "SO_SNDBUF");
            let tap = File::from(OwnedFd::from(device));
            (Fixture::new(VirtioNet::with_tap(tap).unwrap()), host)
        }

        // The host's end is gone, so the tap refuses a frame for a reason other
        // than room. The worker drops the frame and keeps the tap: it holds
        // nothing, and it takes the next frame as it took this one.
        #[test]
        fn tap_that_refuses_a_frame_has_it_dropped_and_is_kept() {
            let (mut fixture, host) = on_tap(1 << 20);
            drop(host);

            for sent in 1..=2 {
                fixture.send(&egress(b"refused"));
                fixture.worker.serve();
                assert_eq!(fixture.transmit_used(), sent);
                assert!(fixture.worker.held.is_none());
                assert!(matches!(fixture.worker.backend, Backend::Tap { .. }));
            }
        }

        // The device offers no offload, and the header the guest puts before a
        // frame never reaches the tap: the tap gets the all-zero header that
        // asks the host's kernel for no checksum and no segmentation.
        #[test]
        fn guest_header_never_reaches_the_tap() {
            let (mut fixture, host) = on_tap(1 << 20);
            let frame = egress(b"payload");
            // Every field is set: the flags, the segmentation type, lengths and
            // size, and the checksum's start and offset.
            let header = [0xa5; NET_HDR_LEN];
            fixture.send_with_header(&header, &frame);

            let mut fed = None;
            fixture.worker.transmit(&mut fed);

            let mut got = [0u8; 2048];
            let len = host.recv(&mut got).unwrap();
            assert_eq!(got[..NET_HDR_LEN], [0; NET_HDR_LEN], "a header of zeros");
            assert_eq!(got[NET_HDR_LEN..len], frame[..], "the frame, whole");
            assert_eq!(
                fixture.worker.shared.lock().events.len(),
                1,
                "the flow is recorded"
            );
        }

        // A tap write that would block leaves the frame with the worker, which
        // sends it whole and before any other once the write goes through. The
        // datagram socket that stands in for the tap refuses a write when
        // nothing reads it. A tap's own queue takes a frame or drops it.
        #[test]
        fn tap_write_that_would_block_holds_the_frame() {
            let (mut fixture, host) = on_tap(8192);
            let taken = fill(&mut fixture, 1514);
            assert!(!fixture.worker.held.as_ref().unwrap().started);
            fixture.send(&[0xee; 64]);

            let mut frames = Vec::new();
            let mut buf = [0u8; 2048];
            for _ in 0..1000 {
                while let Ok(len) = host.recv(&mut buf) {
                    frames.push(buf[NET_HDR_LEN..len].to_vec());
                }
                fixture.worker.serve();
                if fixture.worker.held.is_none() && fixture.transmit_used() == taken + 1 {
                    break;
                }
            }
            while let Ok(len) = host.recv(&mut buf) {
                frames.push(buf[NET_HDR_LEN..len].to_vec());
            }

            assert_eq!(frames.len(), usize::from(taken) + 1);
            assert_eq!(frames[usize::from(taken) - 1], vec![taken as u8; 1514]);
            assert_eq!(frames[usize::from(taken)], vec![0xee; 64]);
        }

        // With nothing behind it on the queue, the held frame alone keeps the
        // reset waiting, and a backend that takes it in time gets it.
        #[test]
        fn reset_waits_for_a_held_frame_alone() {
            let (mut fixture, host) = on_tap(8192);
            let taken = fill(&mut fixture, 1514);
            assert!(!fixture.worker.held.as_ref().unwrap().started);
            let source = StopSource::new().unwrap();
            let stop = source.token();
            let shared = Arc::clone(&fixture.worker.shared);

            let Fixture { worker, net, .. } = &mut fixture;
            let received = std::thread::scope(|scope| {
                scope.spawn(|| worker.run(&stop));
                // The host reads once the reset waits, and for a while after.
                let reader = scope.spawn(|| {
                    await_last_pass(&shared);
                    let deadline = Instant::now() + std::time::Duration::from_millis(300);
                    let mut buf = [0u8; 2048];
                    let mut received = 0;
                    while Instant::now() < deadline {
                        match host.recv(&mut buf) {
                            Ok(_) => received += 1,
                            Err(_) => std::thread::sleep(std::time::Duration::from_millis(1)),
                        }
                    }
                    received
                });
                net.reset();
                let received = reader.join().unwrap();
                source.request_stop();
                received
            });
            assert_eq!(received, usize::from(taken), "the held frame was dropped");
        }

        // A frame the tap took nothing of is discarded after a reset, since the
        // activation that sent it has ended.
        #[test]
        fn frame_not_started_is_discarded_by_a_reset() {
            let (mut fixture, host) = on_tap(8192);
            let taken = fill(&mut fixture, 1514);
            // No worker runs, so the reset's wait for the held frame runs out.
            fixture.net.reset();
            let mut buf = [0u8; 2048];
            let mut before = 0;
            while host.recv(&mut buf).is_ok() {
                before += 1;
            }

            fixture.worker.serve();

            assert_eq!(before, usize::from(taken) - 1);
            assert!(fixture.worker.held.is_none());
            assert!(host.recv(&mut buf).is_err(), "the held frame was not sent");
        }

        // A read of the header alone carries no frame.
        #[test]
        fn tap_frames_reach_the_guest_without_their_headers() {
            let (mut fixture, host) = on_tap(1 << 20);
            host.send(&[0xff; NET_HDR_LEN]).unwrap();
            for frame in [&b"first"[..], b"second"] {
                let mut datagram = vec![0xff; NET_HDR_LEN];
                datagram.extend_from_slice(frame);
                host.send(&datagram).unwrap();
            }
            fixture.post(2048);
            fixture.post(2048);

            fixture.worker.serve();

            assert_eq!(
                fixture.take_received(),
                [b"first".to_vec(), b"second".to_vec()]
            );
        }

        // The tap is read only while the guest has a buffer, so its queue keeps
        // what the guest cannot take.
        #[test]
        fn tap_is_not_read_without_a_receive_buffer() {
            let (mut fixture, host) = on_tap(1 << 20);
            let mut datagram = vec![0u8; NET_HDR_LEN];
            datagram.extend_from_slice(b"waiting");
            host.send(&datagram).unwrap();

            fixture.worker.serve();
            assert!(!fixture.worker.backend.has_incoming(), "nothing was read");

            fixture.post(2048);
            fixture.worker.serve();
            assert_eq!(fixture.take_received(), [b"waiting".to_vec()]);
        }
    }
}
