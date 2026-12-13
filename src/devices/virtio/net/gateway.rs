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

use std::io::{self, Read};
use std::ops::Range;

use super::device::MAX_FRAME_LEN;
use crate::unix_socket::UnixStream;

/// The size of the length prefix on each frame of the gateway stream, a
/// big-endian `u32`.
pub(super) const FRAME_LEN_PREFIX: usize = std::mem::size_of::<u32>();

/// The bytes read from the gateway's stream that the guest has not taken, and
/// the frames in them.
///
/// The stream carries each frame as a 4-byte big-endian length followed by the
/// frame. A zero length is a keepalive and is skipped. [`frame`](Self::frame)
/// borrows the frame from the buffer, so taking one copies nothing.
pub(super) struct Frames {
    /// The stream's bytes. It has room for two of the largest frames, so one
    /// read takes many frames of an ordinary size.
    buf: Box<[u8]>,
    /// The offset of the first byte the guest has not taken.
    start: usize,
    /// The offset past the last byte read.
    end: usize,
}

impl Default for Frames {
    fn default() -> Self {
        Self {
            buf: vec![0u8; 2 * (FRAME_LEN_PREFIX + MAX_FRAME_LEN)].into_boxed_slice(),
            start: 0,
            end: 0,
        }
    }
}

impl Frames {
    /// Reads what `stream` holds into the room left, returning the number of
    /// bytes read.
    ///
    /// The room is never empty while [`has_frame`](Self::has_frame) is false,
    /// so zero means the gateway closed the stream.
    ///
    /// # Errors
    ///
    /// Errors as the read does, with `WouldBlock` when the stream holds
    /// nothing.
    pub(super) fn fill(&mut self, mut stream: &UnixStream) -> io::Result<usize> {
        self.start = self.skip_keepalives();
        if self.start == self.end {
            self.start = 0;
            self.end = 0;
        } else if self.buf.len() - self.end < FRAME_LEN_PREFIX + MAX_FRAME_LEN {
            // The bytes move to the front once the room behind them is less
            // than the largest frame and its length.
            self.buf.copy_within(self.start..self.end, 0);
            self.end -= self.start;
            self.start = 0;
        }
        let read = stream.read(&mut self.buf[self.end..])?;
        self.end += read;
        Ok(read)
    }

    /// Returns whether [`frame`](Self::frame) returns a frame or an error
    /// without more of the stream being read.
    pub(super) fn has_frame(&self) -> bool {
        !matches!(self.range(), Ok(None))
    }

    /// Returns the next frame, or `None` until more of the stream is read.
    ///
    /// The frame stays the next one until
    /// [`consume_frame`](Self::consume_frame).
    ///
    /// # Errors
    ///
    /// Errors when a length exceeds [`MAX_FRAME_LEN`], which leaves the rest of
    /// the stream unparsable.
    pub(super) fn frame(&self) -> io::Result<Option<&[u8]>> {
        Ok(self.range()?.map(|range| &self.buf[range]))
    }

    /// Drops the frame [`frame`](Self::frame) returned last.
    pub(super) fn consume_frame(&mut self) {
        if let Ok(Some(range)) = self.range() {
            self.start = range.end;
        }
    }

    /// Returns the offset of the first byte past the keepalives at the front.
    fn skip_keepalives(&self) -> usize {
        let mut at = self.start;
        while self.buf[at..self.end].starts_with(&[0; FRAME_LEN_PREFIX]) {
            at += FRAME_LEN_PREFIX;
        }
        at
    }

    /// Returns where the next frame is in the buffer, or `None` when the bytes
    /// read so far do not hold one whole.
    ///
    /// # Errors
    ///
    /// Errors when a length exceeds [`MAX_FRAME_LEN`].
    fn range(&self) -> io::Result<Option<Range<usize>>> {
        let at = self.skip_keepalives();
        let Some(len) = self.buf[at..self.end].first_chunk::<FRAME_LEN_PREFIX>() else {
            return Ok(None);
        };
        let len = u32::from_be_bytes(*len) as usize;
        if len > MAX_FRAME_LEN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("gateway frame of {len} bytes exceeds {MAX_FRAME_LEN}"),
            ));
        }
        let frame = at + FRAME_LEN_PREFIX..at + FRAME_LEN_PREFIX + len;
        Ok((frame.end <= self.end).then_some(frame))
    }
}

/// The gateway's framing, for the tests in the module's other files.
// Those tests are Unix-only.
#[cfg(all(test, unix))]
pub(super) mod testing {
    /// Returns `frames` as the gateway's stream carries them.
    pub(in crate::devices::virtio::net) fn framed(frames: &[&[u8]]) -> Vec<u8> {
        let mut bytes = Vec::new();
        for frame in frames {
            bytes.extend_from_slice(&(frame.len() as u32).to_be_bytes());
            bytes.extend_from_slice(frame);
        }
        bytes
    }
}

// The tests build the stream from a Unix socket pair.
#[cfg(all(test, unix))]
mod tests {
    use super::testing::framed;
    use std::io::Write;

    use super::*;

    /// Returns the frames `frames` holds, taking each.
    fn drain(frames: &mut Frames) -> Vec<Vec<u8>> {
        let mut got = Vec::new();
        while let Some(frame) = frames.frame().expect("well formed") {
            got.push(frame.to_vec());
            frames.consume_frame();
        }
        got
    }

    #[test]
    fn frames_reassemble_across_reads() {
        let (mut theirs, ours) = UnixStream::pair().expect("pair");
        ours.set_nonblocking(true).expect("non-blocking");
        let mut frames = Frames::default();
        let mut got = Vec::new();
        for chunk in framed(&[b"first", b"second frame"]).chunks(3) {
            theirs.write_all(chunk).expect("write");
            frames.fill(&ours).expect("fill");
            got.append(&mut drain(&mut frames));
        }
        assert_eq!(got, vec![b"first".to_vec(), b"second frame".to_vec()]);
        assert!(!frames.has_frame());
    }

    #[test]
    fn keepalives_are_skipped() {
        let (mut theirs, ours) = UnixStream::pair().expect("pair");
        let mut stream = vec![0, 0, 0, 0];
        stream.extend_from_slice(&framed(&[b"after"]));
        stream.extend_from_slice(&[0, 0, 0, 0]);
        theirs.write_all(&stream).expect("write");
        let mut frames = Frames::default();
        frames.fill(&ours).expect("fill");
        assert_eq!(drain(&mut frames), vec![b"after".to_vec()]);
        assert!(!frames.has_frame(), "a keepalive is no frame");
    }

    #[test]
    fn oversized_length_is_refused() {
        let (mut theirs, ours) = UnixStream::pair().expect("pair");
        theirs
            .write_all(&(MAX_FRAME_LEN as u32 + 1).to_be_bytes())
            .expect("write");
        let mut frames = Frames::default();
        frames.fill(&ours).expect("fill");
        assert!(
            frames.has_frame(),
            "the refusal needs no more of the stream"
        );
        assert!(frames.frame().is_err());
    }

    // The buffer has room for two of the largest frames. The stream sends a
    // short third frame behind them, part of it before the first two are taken.
    #[test]
    fn largest_frames_fit_and_the_bytes_behind_them_are_kept() {
        let (mut theirs, ours) = UnixStream::pair().expect("pair");
        ours.set_nonblocking(true).expect("non-blocking");
        theirs.set_nonblocking(true).expect("non-blocking");
        let large = vec![0x5a; MAX_FRAME_LEN];
        let stream = framed(&[&large, &large, b"tail"]);
        let mut sent = 0;
        let mut frames = Frames::default();
        let mut got = Vec::new();
        while got.len() < 3 {
            if sent < stream.len() {
                match theirs.write(&stream[sent..]) {
                    Ok(n) => sent += n,
                    Err(e) => assert_eq!(e.kind(), io::ErrorKind::WouldBlock),
                }
            }
            if !frames.has_frame() {
                match frames.fill(&ours) {
                    Ok(read) => assert!(read > 0, "the buffer always has room"),
                    Err(e) => assert_eq!(e.kind(), io::ErrorKind::WouldBlock),
                }
            }
            got.append(&mut drain(&mut frames));
        }
        assert_eq!(got, vec![large.clone(), large, b"tail".to_vec()]);
    }

    #[test]
    fn empty_stream_fills_nothing_without_blocking() {
        let (_theirs, ours) = UnixStream::pair().expect("pair");
        ours.set_nonblocking(true).expect("non-blocking");
        let mut frames = Frames::default();
        assert_eq!(
            frames.fill(&ours).expect_err("nothing queued").kind(),
            io::ErrorKind::WouldBlock
        );
    }
}
