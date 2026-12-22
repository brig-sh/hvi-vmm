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

//! The vhost-user connection of one export, and the thread that sends its
//! messages.

use std::io;
use std::os::fd::{AsFd, AsRawFd};
use std::sync::mpsc::{self, Receiver, Sender, TryRecvError};
use std::sync::{Arc, Condvar, Mutex};

use vhost::vhost_user::message::VhostUserVirtioFeatures;
use vhost::vhost_user::{Frontend, VhostUserFrontend};
use vhost::{VhostBackend, VhostUserMemoryRegionInfo, VringConfigData};
use vmm_sys_util::eventfd::EventFd;

use crate::devices::virtio::wake::WorkerWake;
use crate::poll::{Interest, Poll};
use crate::teardown::StopToken;
use crate::LOG_PREFIX;

/// Shuts `socket` down in both directions.
///
/// Shutting the socket down makes the daemon exit, and returns a vhost-user
/// read that is blocked on it. The descriptor stays open, so its holder sees
/// its messages fail, and no file opened later can take the descriptor's
/// number.
pub(super) fn shutdown(socket: &impl AsRawFd) {
    // SAFETY: the call reads and writes no memory.
    unsafe {
        libc::shutdown(socket.as_raw_fd(), libc::SHUT_RDWR);
    }
}

/// The vhost-user connection to the daemon, and whether it can carry another
/// message.
struct Peer {
    /// The frontend end of the vhost-user protocol.
    frontend: Frontend,
    /// Whether a message failed on the socket.
    ///
    /// Such a failure can leave a message half sent or a reply unread, so the
    /// daemon would read the next message out of step. Nothing is sent once
    /// this is set, and a device reset does not clear it.
    broken: bool,
}

impl Peer {
    /// Sends one message through `send` and returns its reply, or returns an
    /// error without sending when the connection is broken.
    ///
    /// A failure that breaks the connection also shuts the socket down.
    ///
    /// `request` names the message in the error.
    fn send<T>(
        &mut self,
        request: &str,
        send: impl FnOnce(&mut Frontend) -> vhost::Result<T>,
    ) -> io::Result<T> {
        if self.broken {
            return Err(io::Error::other(format!(
                "{request} not sent: an earlier message failed on the connection"
            )));
        }
        send(&mut self.frontend).map_err(|e| {
            if is_fatal(&e) {
                self.broken = true;
                // A reset cannot take the rings back over a broken connection,
                // and the daemon would keep serving them. With the socket shut
                // down, the daemon exits.
                shutdown(&self.frontend);
            }
            io::Error::other(format!("{request}: {e}"))
        })
    }
}

/// Returns whether `e` came from the socket, which is every failure except an
/// argument the frontend refused before sending anything.
fn is_fatal(e: &vhost::Error) -> bool {
    use vhost::vhost_user::Error as Protocol;
    !matches!(
        e,
        vhost::Error::VhostUserProtocol(
            Protocol::InvalidParam | Protocol::InactiveFeature(_) | Protocol::InactiveOperation(_)
        )
    )
}

/// What a handover sends the daemon.
pub(super) struct Handover {
    /// The features the driver accepted.
    pub(super) driver_features: u64,
    /// The memory table that describes guest RAM, region by region, or the
    /// error of a region with no address in this process.
    pub(super) regions: io::Result<Vec<VhostUserMemoryRegionInfo>>,
    /// The rings of each queue, the hiprio queue first.
    ///
    /// A queue that is not ready has `None`, and one whose rings have no
    /// address in this process has the error.
    pub(super) rings: Vec<Option<io::Result<VringConfigData>>>,
}

/// What the device asks of its connection.
pub(super) enum Request {
    /// The handover of the rings to the daemon.
    Handover(Handover),
    /// The return of every ring from the daemon, for a device reset.
    Reset,
}

/// The answer to one request, which its sender waits for.
#[derive(Default)]
struct Reply {
    /// The answer, once there is one.
    answer: Mutex<Option<io::Result<()>>>,
    /// The condition `answer` is waited on.
    answered: Condvar,
}

impl Reply {
    /// Stores `answer` and wakes the sender.
    fn set(&self, answer: io::Result<()>) {
        *self.answer.lock().unwrap() = Some(answer);
        self.answered.notify_all();
    }

    /// Waits for the answer and returns it.
    fn wait(&self) -> io::Result<()> {
        let mut answer = self.answer.lock().unwrap();
        loop {
            if let Some(answer) = answer.take() {
                return answer;
            }
            answer = self.answered.wait(answer).unwrap();
        }
    }
}

/// A request on its way to the connection's thread, with where its answer goes.
struct QueuedRequest {
    /// The request, until the thread takes it.
    request: Option<Request>,
    /// Where the answer goes.
    reply: Arc<Reply>,
    /// Whether the thread has answered.
    answered: bool,
}

// A request that is dropped unanswered, queued or taken, belongs to a thread
// that has ended or panicked, and its sender would wait with no end.
impl Drop for QueuedRequest {
    fn drop(&mut self) {
        if !self.answered {
            self.reply.set(Err(disconnected()));
        }
    }
}

/// Returns the error of a request that the connection's thread does not
/// answer.
fn disconnected() -> io::Error {
    io::Error::other("the connection's thread has stopped")
}

/// The device's end of its connection, which sends the thread its requests.
pub(super) struct Requests {
    /// The queue the thread takes requests from.
    queue: Sender<QueuedRequest>,
    /// The wake of the thread.
    ///
    /// It is declared after `queue`, so the queue is closed before the last
    /// wake. The thread then finds the queue closed and ends.
    wake: WakeOnDrop,
}

/// A thread's wake that is signaled once more when it is dropped.
struct WakeOnDrop(Arc<WorkerWake>);

impl Drop for WakeOnDrop {
    fn drop(&mut self) {
        self.0.signal();
    }
}

impl Requests {
    /// Sends `request` to the connection's thread and waits for its answer.
    ///
    /// # Errors
    ///
    /// Errors with the request's failure, or if the thread has ended.
    pub(super) fn call(&self, request: Request) -> io::Result<()> {
        let reply = Arc::new(Reply::default());
        let queued = QueuedRequest {
            request: Some(request),
            reply: Arc::clone(&reply),
            answered: false,
        };
        self.queue.send(queued).map_err(|_| disconnected())?;
        self.wake.0.signal();
        reply.wait()
    }
}

/// The vhost-user connection to the daemon of one export, and the rings the
/// daemon holds.
///
/// A message waits on the daemon until it answers. A daemon that stops
/// answering holds the thread in [`serve`](Self::serve) until the socket is
/// shut down.
pub(super) struct Connection {
    /// The mount tag, for log lines.
    tag: String,
    /// The connection to the daemon.
    peer: Peer,
    /// Whether the daemon was sent each queue, the hiprio queue first.
    ///
    /// A queue counts as sent from its first message on, including one whose
    /// handover failed partway.
    handed_over: Vec<bool>,
    /// Whether the peer offered `VHOST_USER_F_PROTOCOL_FEATURES`.
    protocol_features_offered: bool,
    /// The eventfd per queue that a queue notification writes for the daemon.
    kick: Arc<[EventFd]>,
    /// The eventfd per queue the daemon writes once it has used a buffer.
    call: Arc<[EventFd]>,
    /// The queue of the device's requests.
    requests: Receiver<QueuedRequest>,
    /// The wake a request signals.
    wake: Arc<WorkerWake>,
}

impl Connection {
    /// Returns the connection over `frontend`, whose handshake is done, for the
    /// device with the mount tag `tag`, and the device's end of it.
    ///
    /// # Errors
    ///
    /// Errors if the thread's wake cannot be created.
    pub(super) fn new(
        frontend: Frontend,
        tag: &str,
        protocol_features_offered: bool,
        kick: Arc<[EventFd]>,
        call: Arc<[EventFd]>,
    ) -> io::Result<(Self, Requests)> {
        let (queue, requests) = mpsc::channel();
        let wake = Arc::new(WorkerWake::new()?);
        let sender = Requests {
            queue,
            wake: WakeOnDrop(Arc::clone(&wake)),
        };
        let connection = Self {
            tag: tag.to_string(),
            peer: Peer {
                frontend,
                broken: false,
            },
            handed_over: vec![false; kick.len()],
            protocol_features_offered,
            kick,
            call,
            requests,
            wake,
        };
        Ok((connection, sender))
    }

    /// Answers the device's requests until `stop` is requested or the device is
    /// dropped.
    ///
    /// A request that is waiting when the thread ends is answered with an
    /// error.
    pub(super) fn serve(mut self, stop: &StopToken) {
        loop {
            let mut poll = Poll::with_stop(stop);
            poll.add(self.wake.as_fd(), Interest::READABLE);
            match poll.wait() {
                Ok(ready) if ready.is_stop_requested() => return,
                Ok(_) => {}
                Err(e) => {
                    // A reset that the thread does not run takes no ring back,
                    // and the daemon would keep serving them. With the socket
                    // shut down, the daemon exits.
                    shutdown(&self.peer.frontend);
                    stderrln!(
                        "{LOG_PREFIX} virtio-fs {}: waiting for a request: {e}; the export has \
                         ended",
                        self.tag
                    );
                    return;
                }
            }
            self.wake.clear();
            loop {
                match self.requests.try_recv() {
                    Ok(mut queued) => {
                        let request = queued
                            .request
                            .take()
                            .expect("a queued request should hold its request");
                        queued.reply.set(self.answer(request));
                        queued.answered = true;
                    }
                    Err(TryRecvError::Empty) => break,
                    Err(TryRecvError::Disconnected) => return,
                }
            }
        }
    }

    /// Runs `request` and returns its answer.
    fn answer(&mut self, request: Request) -> io::Result<()> {
        match request {
            Request::Handover(handover) => self.hand_over(handover),
            Request::Reset => {
                self.stop_rings();
                self.handed_over.fill(false);
                Ok(())
            }
        }
    }

    /// Takes every ring back from the daemon.
    ///
    /// `SET_VRING_ENABLE(false)` stops it serving, and `GET_VRING_BASE` is what
    /// the protocol defines as the point the backend stops using a ring. Both
    /// are best-effort, and a reset goes ahead whatever the daemon answers, so
    /// the guest can initialize the device again. A broken connection is sent
    /// neither; see [`Peer::broken`].
    fn stop_rings(&mut self) {
        for index in 0..self.handed_over.len() {
            if self.peer.broken {
                return;
            }
            if !self.handed_over[index] {
                continue;
            }
            if self.protocol_features_offered {
                let off = self
                    .peer
                    .send("SET_VRING_ENABLE off", |f| f.set_vring_enable(index, false));
                if let Err(e) = off {
                    stderrln!("{LOG_PREFIX} virtio-fs {}: {e}", self.tag);
                }
            }
            if let Err(e) = self
                .peer
                .send("GET_VRING_BASE", |f| f.get_vring_base(index))
            {
                stderrln!("{LOG_PREFIX} virtio-fs {}: {e}", self.tag);
            }
        }
    }

    /// Hands the features the driver accepted, guest RAM and the ready queues
    /// of `handover` to the daemon.
    ///
    /// Each ready queue has a size and aligned rings in guest RAM, which
    /// [`QueueConfig::set_ready`](crate::devices::virtio::QueueConfig::set_ready)
    /// checks. A queue that is not ready is left disabled, which the guest sees
    /// as a queue that does not answer.
    ///
    /// It returns `Ok` once the daemon has read every message it was sent.
    fn hand_over(&mut self, handover: Handover) -> io::Result<()> {
        let Handover {
            driver_features,
            regions,
            rings,
        } = handover;
        let mut features = driver_features;
        if self.protocol_features_offered {
            features |= VhostUserVirtioFeatures::PROTOCOL_FEATURES.bits();
        }
        self.peer
            .send("SET_FEATURES", |f| f.set_features(features))?;

        let regions = regions?;
        self.peer
            .send("SET_MEM_TABLE", |f| f.set_mem_table(&regions))?;

        for (index, ring) in rings.into_iter().enumerate() {
            let Some(ring) = ring else {
                stderrln!(
                    "{LOG_PREFIX} virtio-fs {}: queue {index} is not ready; leaving it disabled",
                    self.tag
                );
                continue;
            };
            // The daemon is sent each ring's address in this process, which its
            // memory table maps.
            let config = ring?;
            self.handed_over[index] = true;
            self.peer.send("SET_VRING_NUM", |f| {
                f.set_vring_num(index, config.queue_size)
            })?;
            self.peer
                .send("SET_VRING_ADDR", |f| f.set_vring_addr(index, &config))?;
            self.peer
                .send("SET_VRING_BASE", |f| f.set_vring_base(index, 0))?;
            self.peer.send("SET_VRING_CALL", |f| {
                f.set_vring_call(index, &self.call[index])
            })?;
            self.peer.send("SET_VRING_KICK", |f| {
                f.set_vring_kick(index, &self.kick[index])
            })?;
        }

        // Once VHOST_USER_F_PROTOCOL_FEATURES is negotiated, a ring starts
        // disabled and SET_VRING_ENABLE turns it on. Without it, the daemon
        // starts serving on SET_VRING_KICK.
        if self.protocol_features_offered {
            for index in 0..self.handed_over.len() {
                if !self.handed_over[index] {
                    continue;
                }
                self.peer
                    .send("SET_VRING_ENABLE", |f| f.set_vring_enable(index, true))?;
            }
        }
        // None of the messages above has a reply, so without a wait the driver
        // can notify a ring before the daemon has read them. A daemon drops a
        // notification it reads on a ring it has not enabled. Without protocol
        // features a ring is enabled before SET_VRING_KICK starts it, and a
        // daemon that watches notifications before it marks the ring ready can
        // lose one that is already pending. The daemon answers its requests in
        // order, so the reply to GET_FEATURES says it has read them all.
        self.peer.send("GET_FEATURES", |f| f.get_features())?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // The thread takes a request off the queue before it runs it. One that is
    // dropped between the two has no other answer.
    #[test]
    fn request_dropped_after_the_thread_took_it_is_answered() {
        let reply = Arc::new(Reply::default());
        drop(QueuedRequest {
            request: None,
            reply: Arc::clone(&reply),
            answered: false,
        });
        let answer = reply.answer.lock().unwrap().take();
        assert!(matches!(answer, Some(Err(_))), "the sender got no error");
    }
}
