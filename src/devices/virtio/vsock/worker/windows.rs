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

//! The vsock worker's wait on Windows.
//!
//! The Unix worker waits on a mio poll, which reports each socket's readiness
//! as edges. Here the listener and every connection set one event, which the
//! worker waits on beside the stop and the queues' wakes, and the
//! `unix_socket::Watch` behind it reads the same edges off Winsock's network
//! events. The worker turns them into its port lists as the Unix wait turns
//! mio's.

use std::io;
use std::os::windows::io::AsHandle;

use super::{Worker, EVENT_QUEUE, RX_QUEUE, TX_QUEUE};
use crate::teardown::StopToken;
use crate::unix_socket::UnixStream;
use crate::win32::wait_any;

impl Worker {
    /// Serves the queues and the connections until the I/O threads' stop, then
    /// drops every connection.
    ///
    /// # Panics
    ///
    /// Panics if the wait fails, since the device would no longer be served.
    pub(super) fn run(&mut self, stop: &StopToken) {
        let mut more = false;
        while self.wait(stop, more) {
            more = self.serve();
        }
        self.finish();
    }

    /// Waits for the stop, a queue's wake or a socket's network event, as long
    /// as [`timeout`](Self::timeout) and the watch allow, and notes what it
    /// finds.
    ///
    /// Returns `false` at the I/O threads' stop.
    ///
    /// # Panics
    ///
    /// Panics if the wait fails, since the device would no longer be served.
    pub(super) fn wait(&mut self, stop: &StopToken, more: bool) -> bool {
        let timeout = match (self.timeout(more), self.watch.timeout()) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        let wakes = [RX_QUEUE, TX_QUEUE, EVENT_QUEUE].map(|queue| self.shared.wake(queue));
        let handles = [
            stop.as_handle(),
            wakes[0].as_handle(),
            wakes[1].as_handle(),
            wakes[2].as_handle(),
            self.watch.as_handle(),
        ];
        if let Err(e) = wait_any(&handles, timeout) {
            panic!("waiting for the vsock queues and connections: {e}");
        }
        if stop.is_stopped() {
            return false;
        }
        // Every queue is served on each turn, so the wakes are cleared before
        // it, and a notification that comes during the turn wakes the worker
        // again.
        for wake in wakes {
            wake.clear();
        }
        let (accepting, found) = self.watch.take(
            &self.listener,
            self.muxer
                .streams()
                .map(|(port, stream)| (port as usize, stream)),
        );
        self.accepting |= accepting;
        for (port, readiness) in found {
            let port = port as u32;
            if readiness.readable || readiness.read_closed || readiness.error {
                self.readable_ports.push(port);
            }
            if readiness.writable {
                self.writable_ports.push(port);
            }
            if readiness.read_closed {
                self.finished_ports.push(port);
            }
            if readiness.write_closed || readiness.error {
                self.closed_ports.push(port);
            }
        }
        true
    }

    /// Registers `stream` with the muxer, adds it to the watch, and queues the
    /// REQUEST to the guest's agent.
    ///
    /// The watch reports the stream readable at its next look, so bytes or a
    /// close the host sent before the stream was added are read, as mio
    /// reports a socket that is ready when it is registered.
    ///
    /// # Errors
    ///
    /// Errors if Winsock refuses the selection. The connection is closed then.
    pub(super) fn relay(&mut self, stream: UnixStream) -> io::Result<()> {
        let port = self.muxer.add_connection(stream)?;
        let stream = self
            .muxer
            .stream(port)
            .expect("a connection just added should be there");
        if let Err(e) = self.watch.add(stream, port as usize) {
            self.muxer.remove(port);
            return Err(e);
        }
        self.muxer.connect(port);
        Ok(())
    }
}
