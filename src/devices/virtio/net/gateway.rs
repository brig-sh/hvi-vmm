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

//! The framing of the gateway's stream.

use std::io;
use std::os::unix::net::UnixStream;

use super::device::MAX_FRAME_LEN;

/// The size of the length prefix on each frame of the gateway stream, a
/// big-endian `u32`.
pub(super) const FRAME_LEN_PREFIX: usize = std::mem::size_of::<u32>();

/// The frames of the gateway stream, reassembled from whatever each receive
/// returns.
///
/// The stream carries each frame as a 4-byte big-endian length followed by the
/// frame, as [`VirtioNet::relay_to_gateway`] writes it. A zero length is a
/// keepalive and is skipped.
///
/// [`VirtioNet::relay_to_gateway`]: super::VirtioNet::relay_to_gateway
#[derive(Default)]
pub(super) struct GatewayFrames {
    buf: Vec<u8>,
    /// Offset of the first byte not yet consumed.
    start: usize,
}

impl GatewayFrames {
    /// Appends bytes read from the stream.
    pub(super) fn push(&mut self, bytes: &[u8]) {
        // Compacting once the consumed part reaches half the buffer keeps it
        // bounded without copying the pending bytes on every push.
        if self.start >= self.buf.len() - self.start {
            self.buf.drain(..self.start);
            self.start = 0;
        }
        self.buf.extend_from_slice(bytes);
    }

    /// Returns the next complete frame, or `None` until more bytes arrive.
    ///
    /// A length above [`MAX_FRAME_LEN`] leaves the rest of the stream
    /// unparsable, so parsing ends on it.
    ///
    /// # Errors
    ///
    /// Errors when a length exceeds [`MAX_FRAME_LEN`].
    pub(super) fn next_frame(&mut self) -> io::Result<Option<&[u8]>> {
        loop {
            let pending = &self.buf[self.start..];
            let Some(len) = pending.get(..FRAME_LEN_PREFIX) else {
                return Ok(None);
            };
            let len = u32::from_be_bytes([len[0], len[1], len[2], len[3]]) as usize;
            if len == 0 {
                self.start += FRAME_LEN_PREFIX;
                continue;
            }
            if len > MAX_FRAME_LEN {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("gateway frame of {len} bytes exceeds {MAX_FRAME_LEN}"),
                ));
            }
            if pending.len() < FRAME_LEN_PREFIX + len {
                return Ok(None);
            }
            let frame = self.start + FRAME_LEN_PREFIX..self.start + FRAME_LEN_PREFIX + len;
            self.start += FRAME_LEN_PREFIX + len;
            return Ok(Some(&self.buf[frame]));
        }
    }
}

/// Receives what the socket holds without blocking, whichever mode the socket
/// is in.
///
/// The gateway socket stays blocking, because the device's writes must not
/// split a frame, so this call passes `MSG_DONTWAIT` per receive.
///
/// # Errors
///
/// Errors with `WouldBlock` when nothing is queued, and otherwise as `recv`
/// does.
pub(super) fn try_recv(stream: &UnixStream, buf: &mut [u8]) -> io::Result<usize> {
    use std::os::fd::AsRawFd;
    // SAFETY: a live socket and a buffer of the stated length.
    let n = unsafe {
        libc::recv(
            stream.as_raw_fd(),
            buf.as_mut_ptr().cast(),
            buf.len(),
            libc::MSG_DONTWAIT,
        )
    };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(n as usize)
}
