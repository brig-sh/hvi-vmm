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

//! The wait on Windows: `WaitForMultipleObjects` over handles that stay
//! signaled, and `WSAPoll` for the sockets among them.

use std::io;
use std::os::windows::io::{AsHandle, AsRawHandle, BorrowedHandle};
use std::time::Instant;

use windows_sys::Win32::Networking::WinSock::{
    POLLERR, POLLHUP, POLLNVAL, POLLRDNORM, POLLWRNORM, SOCKET, WSAPOLLFD,
};

use super::{AsSource, Token, CAPACITY};
use crate::teardown::StopToken;
use crate::unix_socket::wsa_poll;
use crate::win32::{until, wait_any, Event};

/// The bit of an entry that is signaled, or has data or a hangup to read.
const READ: u8 = 1 << 0;
/// The bit of an entry that takes a write.
const WRITE: u8 = 1 << 1;
/// The bit of an entry whose peer hung up.
const HANGUP: u8 = 1 << 2;
/// The bit of an entry that reported an error or is not open.
const ERROR: u8 = 1 << 3;

/// What a thread waits for on a handle.
///
/// Interests combine with `|`. A handle is ready while it is signaled, whatever
/// the interest.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Interest(pub(super) u8);

impl Interest {
    /// The handle is signaled, or has data or a hangup to read.
    pub(crate) const READABLE: Self = Self(READ);
    /// The handle takes a write.
    pub(crate) const WRITABLE: Self = Self(WRITE);
}

/// What a [`Poll`] waits on on Windows.
#[derive(Clone, Copy)]
pub(crate) enum Source<'a> {
    /// A handle that stays signaled until it is reset, such as a manual-reset
    /// event. An auto-reset event does not do: the wait that finds it signaled
    /// resets it, and the poll would not report it.
    Handle(BorrowedHandle<'a>),
    /// A Winsock socket, by the event its network events are selected for.
    /// The socket is open for as long as the event's borrow lasts.
    Socket {
        /// The socket.
        socket: SOCKET,
        /// The event its network events set.
        event: &'a Event,
    },
}

/// The stop's event is set by the request and stays set.
impl AsSource for StopToken {
    fn as_source(&self) -> Source<'_> {
        Source::Handle(self.as_handle())
    }
}

/// The handles one wait covers.
///
/// A handle is added once.
pub(crate) struct Poll<'a> {
    /// The handles the wait takes, of which the first `len` are in use.
    handles: [Option<BorrowedHandle<'a>>; CAPACITY],
    /// For each entry that is a socket, the socket, the `WSAPoll` events its
    /// interest asks for, and the event its network events set.
    sockets: [Option<(SOCKET, i16, &'a Event)>; CAPACITY],
    /// The number of entries in use.
    len: usize,
    /// The entry of the stop of the run, when the poll has one.
    stop: Option<Token>,
}

impl<'a> Poll<'a> {
    /// Returns a poll with no handle.
    pub(crate) fn new() -> Self {
        Self {
            handles: [None; CAPACITY],
            sockets: [None; CAPACITY],
            len: 0,
            stop: None,
        }
    }

    /// Returns a poll whose wait also ends when `stop` is requested.
    pub(crate) fn with_stop(stop: &'a StopToken) -> Self {
        let mut poll = Self::new();
        poll.stop = Some(poll.add(stop.as_source(), Interest::READABLE));
        poll
    }

    /// Adds `source`, to wait for `interest` on it.
    ///
    /// # Panics
    ///
    /// Panics if the poll is full or already holds `source`.
    pub(crate) fn add(&mut self, source: Source<'a>, interest: Interest) -> Token {
        let (handle, socket) = match source {
            Source::Handle(handle) => (handle, None),
            Source::Socket { socket, event } => {
                let mut events = 0;
                if interest.0 & READ != 0 {
                    events |= POLLRDNORM;
                }
                if interest.0 & WRITE != 0 {
                    events |= POLLWRNORM;
                }
                (event.as_handle(), Some((socket, events, event)))
            }
        };
        assert!(
            self.len < CAPACITY,
            "a poll should have room for another descriptor"
        );
        assert!(
            self.handles[..self.len]
                .iter()
                .flatten()
                .all(|held| held.as_raw_handle() != handle.as_raw_handle()),
            "a descriptor should be added to a poll once"
        );
        self.handles[self.len] = Some(handle);
        self.sockets[self.len] = socket;
        self.len += 1;
        Token(self.len - 1)
    }

    /// Blocks until a handle is ready or the stop is requested, until
    /// `deadline` at the latest, with no limit when `deadline` is `None`.
    ///
    /// # Errors
    ///
    /// Errors if the wait or `WSAPoll` fails.
    pub(crate) fn wait_deadline(self, deadline: Option<Instant>) -> io::Result<Ready> {
        let handles: Vec<BorrowedHandle<'_>> =
            self.handles[..self.len].iter().flatten().copied().collect();
        loop {
            // Each socket's event is reset before the look, so a network
            // event recorded from now on sets it again and ends the wait.
            for (_, _, event) in self.sockets[..self.len].iter().flatten() {
                event.reset();
            }
            let ready = self.probe()?;
            let left = until(deadline);
            if ready.revents.iter().any(|&found| found != 0) || left.is_some_and(|l| l.is_zero()) {
                return Ok(ready);
            }
            if handles.is_empty() {
                std::thread::sleep(left.unwrap_or(std::time::Duration::MAX));
                continue;
            }
            // A handle that ended the wait, or a timeout short of the
            // deadline, is found by the next probe.
            wait_any(&handles, left)?;
        }
    }

    /// Returns what each entry reports now, without waiting.
    ///
    /// A handle whose state cannot be read is reported as an error.
    ///
    /// # Errors
    ///
    /// Errors if `WSAPoll` fails.
    fn probe(&self) -> io::Result<Ready> {
        let mut revents = [0; CAPACITY];
        let mut fds = [WSAPOLLFD {
            fd: 0,
            events: 0,
            revents: 0,
        }; CAPACITY];
        let mut entries = [0; CAPACITY];
        let mut count = 0;
        for (index, (handle, socket)) in self.handles[..self.len]
            .iter()
            .flatten()
            .zip(&self.sockets[..self.len])
            .enumerate()
        {
            if let Some((socket, events, _)) = *socket {
                fds[count] = WSAPOLLFD {
                    fd: socket,
                    events,
                    revents: 0,
                };
                entries[count] = index;
                count += 1;
                continue;
            }
            // A wait of no time does not reset a handle that stays signaled.
            revents[index] = match wait_any(&[*handle], Some(std::time::Duration::ZERO)) {
                Ok(Some(_)) => READ,
                Ok(None) => 0,
                Err(_) => ERROR,
            };
        }
        wsa_poll(&mut fds[..count])?;
        for (fd, &index) in fds[..count].iter().zip(&entries[..count]) {
            let mut found = 0;
            if fd.revents & POLLRDNORM != 0 {
                found |= READ;
            }
            if fd.revents & POLLWRNORM != 0 {
                found |= WRITE;
            }
            if fd.revents & POLLHUP != 0 {
                found |= HANGUP;
            }
            if fd.revents & (POLLERR | POLLNVAL) != 0 {
                found |= ERROR;
            }
            revents[index] = found;
        }
        Ok(Ready {
            revents,
            stop: self.stop,
        })
    }
}

/// What a wait found on each handle of its [`Poll`].
pub(crate) struct Ready {
    /// What the wait found on each entry, as `READ`, `WRITE`, `HANGUP` and
    /// `ERROR` bits.
    revents: [u8; CAPACITY],
    /// The entry of the stop of the run, when the poll had one.
    stop: Option<Token>,
}

impl Ready {
    /// Returns whether the stop of the run is requested.
    pub(crate) fn is_stop_requested(&self) -> bool {
        self.stop.is_some_and(|stop| self.revents[stop.0] != 0)
    }

    /// Returns whether the handle of `token` is signaled, or the socket of
    /// `token` has data or a hangup to read.
    pub(crate) fn is_readable(&self, token: Token) -> bool {
        self.revents[token.0] & (READ | HANGUP) != 0
    }

    /// Returns whether the handle of `token` reported an error or is not open.
    pub(crate) fn is_error(&self, token: Token) -> bool {
        self.revents[token.0] & ERROR != 0
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write;
    use std::time::Duration;

    use super::*;
    use crate::teardown::StopSource;
    use crate::unix_socket::testing::connected_pair;

    // The twins of the Unix tests, over events and AF_UNIX sockets.

    #[test]
    fn stop_is_reported_beside_a_signaled_handle() {
        let source = StopSource::new().unwrap();
        let stop = source.token();
        let signaled = StopSource::new().unwrap();
        signaled.request_stop();
        let signaled = signaled.token();

        let mut poll = Poll::with_stop(&stop);
        let incoming = poll.add(signaled.as_source(), Interest::READABLE);
        let ready = poll.wait_deadline(None).unwrap();
        assert!(!ready.is_stop_requested());
        assert!(ready.is_readable(incoming));

        source.request_stop();
        let mut poll = Poll::with_stop(&stop);
        let incoming = poll.add(signaled.as_source(), Interest::READABLE);
        let ready = poll.wait_deadline(None).unwrap();
        assert!(ready.is_stop_requested());
        assert!(ready.is_readable(incoming), "the handle is reported too");
    }

    #[test]
    #[should_panic(expected = "added to a poll once")]
    fn handle_added_twice_is_refused() {
        let source = StopSource::new().unwrap();
        let token = source.token();
        let mut poll = Poll::new();
        poll.add(token.as_source(), Interest::READABLE);
        poll.add(token.as_source(), Interest::WRITABLE);
    }

    #[test]
    fn deadline_ends_a_wait_that_finds_nothing() {
        let source = StopSource::new().unwrap();
        let stop = source.token();
        let idle = StopSource::new().unwrap();
        let idle = idle.token();
        let mut poll = Poll::with_stop(&stop);
        let incoming = poll.add(idle.as_source(), Interest::READABLE);
        let start = Instant::now();
        let ready = poll
            .wait_deadline(Some(start + Duration::from_millis(20)))
            .unwrap();
        assert!(start.elapsed() >= Duration::from_millis(20));
        assert!(!ready.is_stop_requested());
        assert!(!ready.is_readable(incoming));
        assert!(!ready.is_error(incoming));
    }

    #[test]
    fn empty_poll_sleeps_to_its_deadline() {
        let start = Instant::now();
        let ready = Poll::new()
            .wait_deadline(Some(start + Duration::from_millis(5)))
            .unwrap();
        assert!(start.elapsed() >= Duration::from_millis(5));
        assert!(!ready.is_stop_requested());
    }

    // Winsock records a socket's bytes as one network event, and the wait is
    // still level-triggered: every wait reports a socket that holds bytes,
    // and one that arrives later ends a wait in progress.
    #[test]
    fn a_socket_that_holds_bytes_is_reported_by_every_wait() {
        let (mut host, guest) = connected_pair("level");
        let source = StopSource::new().unwrap();
        let stop = source.token();
        let soon = || Some(Instant::now() + Duration::from_millis(20));

        let mut poll = Poll::with_stop(&stop);
        let socket = poll.add(guest.as_source(), Interest::READABLE);
        assert!(!poll.wait_deadline(soon()).unwrap().is_readable(socket));

        let writer = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(20));
            host.write_all(b"x").unwrap();
            host
        });
        let mut poll = Poll::with_stop(&stop);
        let socket = poll.add(guest.as_source(), Interest::READABLE);
        assert!(poll.wait_deadline(None).unwrap().is_readable(socket));
        let host = writer.join().unwrap();
        for _ in 0..2 {
            let mut poll = Poll::with_stop(&stop);
            let socket = poll.add(guest.as_source(), Interest::READABLE);
            assert!(poll.wait_deadline(soon()).unwrap().is_readable(socket));
        }

        // A peer that is gone reads as a hangup, which counts as readable.
        drop(host);
        let mut poll = Poll::with_stop(&stop);
        let socket = poll.add(guest.as_source(), Interest::READABLE);
        assert!(poll.wait_deadline(soon()).unwrap().is_readable(socket));
    }
}
