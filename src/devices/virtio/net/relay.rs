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

//! The relay threads that deliver the host's frames to the device.

#[cfg(target_os = "linux")]
use std::fs::File;
use std::io;
use std::ops::ControlFlow;
use std::os::unix::net::UnixStream;
use std::sync::Arc;

use super::device::MAX_FRAME_LEN;
use super::gateway::{try_recv, GatewayFrames};
#[cfg(target_os = "linux")]
use crate::devices::virtio::tap;
use crate::plugin::IoSink;

/// Reads a relay makes after one wakeup before it checks for a stop again.
///
/// Bounds how long a stop request waits under continuous traffic.
pub(super) const DRAIN_BURST: usize = 256;

/// Runs `drain` over one burst of a relay and returns its result.
///
/// `drain` hands each frame to `deliver`, which returns the sink the frame fed.
/// Once `drain` returns, whatever ended the burst, the batch of the first sink
/// fed in the burst ends.
pub(super) fn relay_burst(
    deliver: &mut impl FnMut(&[u8]) -> Option<Arc<dyn IoSink>>,
    drain: impl FnOnce(&mut dyn FnMut(&[u8])) -> io::Result<ControlFlow<()>>,
) -> io::Result<ControlFlow<()>> {
    let mut fed = None;
    let drained = drain(&mut |frame| {
        let sink = deliver(frame);
        if fed.is_none() {
            fed = sink;
        }
    });
    if let Some(sink) = fed {
        sink.on_batch_end();
    }
    drained
}

/// One relay from the gateway socket to the guest, run on the reader thread.
///
/// The relay owns the socket's read side, the frame parser and the receive
/// buffer for as long as it runs.
pub(crate) struct GatewayRelay {
    reader: UnixStream,
    frames: GatewayFrames,
    buf: Vec<u8>,
}

impl GatewayRelay {
    /// Creates a relay over `reader`, the read side of the gateway socket.
    #[must_use]
    pub(crate) fn new(reader: UnixStream) -> Self {
        Self {
            reader,
            frames: GatewayFrames::default(),
            buf: vec![0u8; MAX_FRAME_LEN],
        }
    }

    /// Relays frames to `deliver` until the gateway closes or the stop is
    /// requested.
    ///
    /// After each wakeup it receives what the socket holds without blocking and
    /// hands every complete frame to `deliver`. At most [`DRAIN_BURST`]
    /// receives run per wakeup, so a stop request is seen between bursts
    /// however long the traffic lasts. `deliver` returns the sink a frame fed,
    /// for [`relay_burst`] to end its batch. The socket is shut down as the
    /// relay ends, whatever ended it, so the device's next write fails instead
    /// of blocking on a peer nobody reads anymore. macOS refuses the shutdown
    /// once the peer has half-closed, so a gateway that stops sending but keeps
    /// the socket open still accepts the device's writes there until its buffer
    /// fills.
    ///
    /// # Errors
    ///
    /// Errors when the gateway sends a frame above [`MAX_FRAME_LEN`] or the
    /// socket fails. A gateway that closes the connection ends the relay with
    /// `Ok(())`.
    pub(crate) fn run(
        &mut self,
        stop: &crate::teardown::StopToken,
        mut deliver: impl FnMut(&[u8]) -> Option<Arc<dyn IoSink>>,
    ) -> io::Result<()> {
        use std::os::fd::AsFd;
        let relayed = loop {
            match stop.wait(self.reader.as_fd()) {
                Ok(true) => {}
                Ok(false) => break Ok(()),
                Err(e) => break Err(e),
            }
            match relay_burst(&mut deliver, |deliver| self.drain_burst(deliver)) {
                Ok(ControlFlow::Continue(())) => {}
                Ok(ControlFlow::Break(())) => break Ok(()),
                Err(e) => break Err(e),
            }
        };
        let _ = self.reader.shutdown(std::net::Shutdown::Both);
        relayed
    }

    /// Receives up to [`DRAIN_BURST`] times and hands every complete frame to
    /// `deliver`.
    ///
    /// Returns `Break` when the gateway has closed the connection.
    ///
    /// # Errors
    ///
    /// Errors when the gateway sends a frame above [`MAX_FRAME_LEN`] or the
    /// socket fails.
    fn drain_burst(&mut self, mut deliver: impl FnMut(&[u8])) -> io::Result<ControlFlow<()>> {
        for _ in 0..DRAIN_BURST {
            match try_recv(&self.reader, &mut self.buf) {
                Ok(0) => return Ok(ControlFlow::Break(())),
                Ok(n) => self.frames.push(&self.buf[..n]),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) => return Err(e),
            }
            while let Some(frame) = self.frames.next_frame()? {
                deliver(frame);
            }
        }
        Ok(ControlFlow::Continue(()))
    }
}

/// One relay from the tap to the guest, run on the reader thread.
///
/// One `read` returns exactly one frame, preceded by the `virtio_net_hdr` the
/// tap was created with, which [`tap::strip_vnet_hdr`] drops before delivery.
/// The read buffer is [`MAX_FRAME_LEN`] bytes, so the tap accepts `NET_HDR_LEN`
/// bytes less than the gateway.
#[cfg(target_os = "linux")]
pub(crate) struct TapRelay {
    reader: File,
    buf: Vec<u8>,
}

#[cfg(target_os = "linux")]
impl TapRelay {
    /// Creates a relay over `reader`, a non-blocking clone of the tap.
    #[must_use]
    pub(crate) fn new(reader: File) -> Self {
        Self {
            reader,
            buf: vec![0u8; MAX_FRAME_LEN],
        }
    }

    /// Relays frames to `deliver` until the tap is gone or the stop is
    /// requested.
    ///
    /// After each wakeup it reads until the queue is empty or until it has read
    /// [`DRAIN_BURST`] frames, so a burst costs one `poll` and a stop request
    /// is still seen while frames keep arriving. `deliver` returns the sink a
    /// frame fed, for [`relay_burst`] to end its batch.
    ///
    /// # Errors
    ///
    /// Errors when a read fails with anything but `WouldBlock`. A read of zero
    /// bytes means the tap is gone and ends the relay with `Ok(())`.
    pub(crate) fn run(
        &mut self,
        stop: &crate::teardown::StopToken,
        mut deliver: impl FnMut(&[u8]) -> Option<Arc<dyn IoSink>>,
    ) -> io::Result<()> {
        use std::os::fd::AsFd;
        loop {
            if !stop.wait(self.reader.as_fd())? {
                return Ok(());
            }
            if relay_burst(&mut deliver, |deliver| self.drain_burst(deliver))?.is_break() {
                return Ok(());
            }
        }
    }

    /// Reads up to [`DRAIN_BURST`] frames and hands each to `deliver`.
    ///
    /// Returns `Break` when the tap is gone.
    ///
    /// # Errors
    ///
    /// Errors when a read fails with anything but `WouldBlock`.
    fn drain_burst(&mut self, mut deliver: impl FnMut(&[u8])) -> io::Result<ControlFlow<()>> {
        use std::io::Read;
        for _ in 0..DRAIN_BURST {
            let n = match self.reader.read(&mut self.buf) {
                Ok(0) => return Ok(ControlFlow::Break(())),
                Ok(n) => n,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) => return Err(e),
            };
            if let Some(frame) = tap::strip_vnet_hdr(&self.buf, n) {
                deliver(frame);
            }
        }
        Ok(ControlFlow::Continue(()))
    }
}
