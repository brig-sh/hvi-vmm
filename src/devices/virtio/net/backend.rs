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

//! What carries a NIC's frames between its worker and the host.

use std::collections::VecDeque;
#[cfg(target_os = "linux")]
use std::fs::File;
#[cfg(target_os = "linux")]
use std::io::Read;
use std::io::{self, Write};
use std::ops::Range;

#[cfg(target_os = "linux")]
use super::device::MAX_FRAME_LEN;
use super::device::NET_HDR_LEN;
use super::gateway::{self, FRAME_LEN_PREFIX};
use super::stub;
use crate::events::CapturedEvent;
use crate::poll::{AsSource, Source};
use crate::unix_socket::UnixStream;
#[cfg(target_os = "linux")]
use crate::LOG_PREFIX;

/// The most replies the built-in stack keeps for a guest with no receive buffer
/// posted, a queue's worth.
const REPLY_BACKLOG: usize = crate::devices::virtio::QUEUE_MAX_SIZE as usize;

/// What carries the frames of one NIC.
pub(super) enum Backend {
    /// The built-in stack, with the replies the guest has not taken yet.
    Stub {
        /// The stack.
        stack: stub::Stack,
        /// The replies, oldest first.
        replies: VecDeque<Vec<u8>>,
        /// The activation whose frames the replies answer.
        activation: u64,
    },
    /// A gvisor-tap-vsock gateway, over a stream socket in non-blocking mode.
    Gateway {
        /// The socket.
        stream: UnixStream,
        /// The name the socket has in a log line.
        socket: String,
        /// The stream's bytes the guest has not taken yet.
        frames: gateway::Frames,
    },
    /// A tap device, in non-blocking mode.
    #[cfg(target_os = "linux")]
    Tap {
        /// The device.
        file: File,
        /// The frame a read returned, behind the tap's header.
        frame: Box<[u8]>,
        /// The length of what `frame` holds, or `None` once the guest took it.
        len: Option<usize>,
        /// Whether a failed write was reported, so only the first is.
        write_reported: bool,
    },
    /// A gateway or a tap that is gone. Frames for it are dropped, and it has
    /// none for the guest.
    Lost,
}

/// What became of the bytes a [`Backend::write`] was given.
pub(super) enum Written {
    /// The backend took them all, or dropped the frame.
    All,
    /// The backend took this many, and has no room for the rest.
    Part(usize),
    /// The backend is gone.
    Lost(io::Error),
}

/// The next frame a backend has for the guest.
pub(super) enum Incoming<'a> {
    /// A frame, with no header before it.
    Frame(&'a [u8]),
    /// No frame for now.
    Empty,
    /// The backend is gone: the host closed it, or reading it failed.
    Lost(Option<io::Error>),
}

impl Backend {
    /// Returns the backend that answers with the built-in stack.
    pub(super) fn stub(stack: stub::Stack) -> Self {
        Self::Stub {
            stack,
            replies: VecDeque::new(),
            activation: 0,
        }
    }

    /// Returns the backend that carries frames to and from the gateway behind
    /// `stream`, a socket in non-blocking mode that log lines call `socket`.
    pub(super) fn gateway(stream: UnixStream, socket: String) -> Self {
        Self::Gateway {
            stream,
            socket,
            frames: gateway::Frames::default(),
        }
    }

    /// Returns the backend that carries frames to and from the tap `file`,
    /// which `tap::open` opened in non-blocking mode.
    #[cfg(target_os = "linux")]
    pub(super) fn tap(file: File) -> Self {
        Self::Tap {
            file,
            frame: vec![0u8; NET_HDR_LEN + MAX_FRAME_LEN].into_boxed_slice(),
            len: None,
            write_reported: false,
        }
    }

    /// Returns the descriptor a wait for the backend polls, or `None` when the
    /// backend has none.
    pub(super) fn as_source(&self) -> Option<Source<'_>> {
        match self {
            Self::Gateway { stream, .. } => Some(stream.as_source()),
            #[cfg(target_os = "linux")]
            Self::Tap { file, .. } => Some(file.as_source()),
            Self::Stub { .. } | Self::Lost => None,
        }
    }

    /// Returns the bytes of `buf` to write for the frame it holds, after
    /// writing the backend's own header before the frame.
    ///
    /// `buf` holds a transmit chain's `len` bytes: the guest's virtio-net
    /// header, then the frame. The backend's header replaces the guest's, so a
    /// guest's header never reaches the host. The gateway's header is the
    /// frame's length, in the last four bytes of the guest's header. A tap's is
    /// the all-zero header, which asks for no offload.
    pub(super) fn prepend_header(&self, buf: &mut [u8], len: usize) -> Range<usize> {
        match self {
            Self::Gateway { .. } => {
                let start = NET_HDR_LEN - FRAME_LEN_PREFIX;
                let frame_len = (len - NET_HDR_LEN) as u32;
                buf[start..NET_HDR_LEN].copy_from_slice(&frame_len.to_be_bytes());
                start..len
            }
            #[cfg(target_os = "linux")]
            Self::Tap { .. } => {
                buf[..NET_HDR_LEN].fill(0);
                0..len
            }
            Self::Stub { .. } | Self::Lost => len..len,
        }
    }

    /// Writes `bytes` to the host without waiting for room.
    ///
    /// The gateway's stream takes what fits. A tap takes a frame whole or not
    /// at all. A tap write that would block takes none of it. A detached tap is
    /// reported as lost. A frame a tap refuses for another reason is dropped
    /// with a line on stderr, the first time.
    pub(super) fn write(&mut self, bytes: &[u8]) -> Written {
        match self {
            Self::Gateway { stream, .. } => {
                let mut written = 0;
                while written < bytes.len() {
                    match stream.write(&bytes[written..]) {
                        Ok(0) => return Written::Lost(io::ErrorKind::WriteZero.into()),
                        Ok(n) => written += n,
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                            return Written::Part(written);
                        }
                        Err(e) => return Written::Lost(e),
                    }
                }
                Written::All
            }
            #[cfg(target_os = "linux")]
            Self::Tap {
                file,
                write_reported,
                ..
            } => loop {
                match file.write(bytes) {
                    Ok(_) => return Written::All,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Written::Part(0),
                    // The tap is detached, as when its interface is deleted.
                    // The detach wakes the worker's wait with an error, so the
                    // wait usually finds the loss before a write gets here.
                    Err(e) if e.raw_os_error() == Some(libc::EBADFD) => return Written::Lost(e),
                    Err(e) => {
                        // The tap's interface is down (`EIO`), the kernel could
                        // not allocate the frame, or it rejected the frame's
                        // header.
                        if !*write_reported {
                            *write_reported = true;
                            stderrln!(
                                "{LOG_PREFIX} virtio-net: writing to the tap: {e}; frames are dropped"
                            );
                        }
                        return Written::All;
                    }
                }
            },
            Self::Stub { .. } | Self::Lost => Written::All,
        }
    }

    /// Returns whether the backend is the built-in stack, which answers
    /// `frame`, a frame the guest sent in `activation`.
    ///
    /// The stack adds the flow the frame shows to `events`, and keeps its
    /// replies up to [`REPLY_BACKLOG`]. Another backend leaves `events` as it
    /// is.
    pub(super) fn answer(
        &mut self,
        frame: &[u8],
        events: &mut Vec<CapturedEvent>,
        activation: u64,
    ) -> bool {
        let Self::Stub {
            stack,
            replies,
            activation: answered,
        } = self
        else {
            return false;
        };
        // The replies of an ended activation reach no guest.
        if *answered != activation {
            replies.clear();
            *answered = activation;
        }
        for reply in stack.handle_frame(frame, events) {
            if replies.len() < REPLY_BACKLOG {
                replies.push_back(reply);
            }
        }
        true
    }

    /// Returns the activation whose frame the next [`incoming`](Self::incoming)
    /// frame answers, or `None` when that frame is not a reply of the built-in
    /// stack.
    pub(super) fn reply_activation(&self) -> Option<u64> {
        match self {
            Self::Stub {
                replies,
                activation,
                ..
            } => (!replies.is_empty()).then_some(*activation),
            _ => None,
        }
    }

    /// Returns whether [`incoming`](Self::incoming) has a frame without reading
    /// the host.
    #[cfg(test)]
    pub(super) fn has_incoming(&self) -> bool {
        match self {
            Self::Stub { replies, .. } => !replies.is_empty(),
            Self::Gateway { frames, .. } => frames.has_frame(),
            #[cfg(target_os = "linux")]
            Self::Tap { len, .. } => len.is_some(),
            Self::Lost => false,
        }
    }

    /// Returns the next frame for the guest, which stays the next one until
    /// [`consume_incoming`](Self::consume_incoming).
    ///
    /// It reads the host, without waiting, when it holds no frame.
    pub(super) fn incoming(&mut self) -> Incoming<'_> {
        match self {
            Self::Stub { replies, .. } => match replies.front() {
                Some(reply) => Incoming::Frame(reply),
                None => Incoming::Empty,
            },
            Self::Gateway { stream, frames, .. } => {
                while !frames.has_frame() {
                    match frames.fill(stream) {
                        Ok(0) => return Incoming::Lost(None),
                        Ok(_) => {}
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Incoming::Empty,
                        Err(e) => return Incoming::Lost(Some(e)),
                    }
                }
                match frames.frame() {
                    Ok(Some(frame)) => Incoming::Frame(frame),
                    Ok(None) => Incoming::Empty,
                    Err(e) => Incoming::Lost(Some(e)),
                }
            }
            #[cfg(target_os = "linux")]
            Self::Tap {
                file, frame, len, ..
            } => {
                while len.is_none() {
                    match file.read(frame) {
                        Ok(0) => return Incoming::Lost(None),
                        // A read no longer than the tap's header carries no
                        // frame.
                        Ok(n) if n > NET_HDR_LEN => *len = Some(n),
                        Ok(_) => {}
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Incoming::Empty,
                        Err(e) => return Incoming::Lost(Some(e)),
                    }
                }
                Incoming::Frame(&frame[NET_HDR_LEN..len.unwrap_or(NET_HDR_LEN)])
            }
            Self::Lost => Incoming::Empty,
        }
    }

    /// Drops the frame [`incoming`](Self::incoming) returned last.
    pub(super) fn consume_incoming(&mut self) {
        match self {
            Self::Stub { replies, .. } => {
                replies.pop_front();
            }
            Self::Gateway { frames, .. } => frames.consume_frame(),
            #[cfg(target_os = "linux")]
            Self::Tap { len, .. } => *len = None,
            Self::Lost => {}
        }
    }

    /// Returns the backend's kind, `gateway` or `tap`, or `None` for the
    /// built-in stack and for a lost backend.
    pub(super) fn kind(&self) -> Option<&'static str> {
        match self {
            Self::Gateway { .. } => Some("gateway"),
            #[cfg(target_os = "linux")]
            Self::Tap { .. } => Some("tap"),
            Self::Stub { .. } | Self::Lost => None,
        }
    }

    /// Returns the name the backend has in the line about its loss.
    pub(super) fn name(&self) -> String {
        match self {
            Self::Gateway { socket, .. } => format!("the gateway at {socket}"),
            #[cfg(target_os = "linux")]
            Self::Tap { .. } => "the tap".to_string(),
            Self::Stub { .. } | Self::Lost => "the network".to_string(),
        }
    }
}
#[cfg(test)]
mod tests {
    use super::super::packet::{eth_frame, ipv4_packet, ETH_IPV4, IP_ICMP};
    use super::super::stub::{GUEST_IP, GUEST_MAC, GW_IP, OUR_MAC};
    use super::*;

    /// Returns an echo request from the guest to the stack's gateway.
    fn echo(sequence: u16) -> Vec<u8> {
        let mut echo = vec![8, 0, 0, 0, 0, 1];
        echo.extend_from_slice(&sequence.to_be_bytes());
        let ip = ipv4_packet(GUEST_IP, GW_IP, IP_ICMP, &echo);
        eth_frame(OUR_MAC, GUEST_MAC, ETH_IPV4, &ip)
    }

    // A guest that posts no receive buffer cannot make the stack keep more than
    // a queue's worth of replies: those past it are dropped, and the oldest are
    // the ones kept.
    #[test]
    fn stub_keeps_a_queue_s_worth_of_replies() {
        let mut backend = Backend::stub(stub::Stack::new(GUEST_MAC, false));
        let mut events = Vec::new();
        for sequence in 0..REPLY_BACKLOG as u16 + 10 {
            backend.answer(&echo(sequence), &mut events, 1);
        }

        let mut sequences = Vec::new();
        while let Incoming::Frame(reply) = backend.incoming() {
            // The Ethernet (14) and IPv4 (20) headers, the echo's type, code,
            // checksum and identifier (6), then its sequence.
            sequences.push(u16::from_be_bytes([reply[40], reply[41]]));
            backend.consume_incoming();
        }
        let kept: Vec<u16> = (0..REPLY_BACKLOG as u16).collect();
        assert_eq!(sequences, kept);
        assert_eq!(events.len(), REPLY_BACKLOG + 10, "every echo is recorded");
    }

    // A reset ended the activation whose replies fill the backlog.
    #[test]
    fn stub_replies_of_an_ended_activation_make_room_for_the_next() {
        let mut backend = Backend::stub(stub::Stack::new(GUEST_MAC, false));
        let mut events = Vec::new();
        for sequence in 0..REPLY_BACKLOG as u16 {
            backend.answer(&echo(sequence), &mut events, 1);
        }

        backend.answer(&echo(7), &mut events, 2);

        assert_eq!(backend.reply_activation(), Some(2));
        backend.consume_incoming();
        assert!(!backend.has_incoming());
    }
}
