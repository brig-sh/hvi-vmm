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

//! The stop of a run on Unix: a socket pair whose write half the request
//! shuts down.

use std::io;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd};
use std::os::unix::net::UnixStream;
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::poll::{Interest, Poll};

/// What [`StopToken::wait`] waits on beside the stop: a descriptor.
pub type Waitable<'a> = BorrowedFd<'a>;

/// The requesting end of a stop.
pub struct StopSource {
    write: UnixStream,
    read: Arc<UnixStream>,
}

impl StopSource {
    /// Creates the pair, with no stop requested.
    ///
    /// # Errors
    ///
    /// Errors if the socket pair cannot be created.
    pub fn new() -> io::Result<Self> {
        let (write, read) = UnixStream::pair()?;
        Ok(Self {
            write,
            read: Arc::new(read),
        })
    }

    /// Returns a token for a helper thread.
    #[must_use]
    pub fn token(&self) -> StopToken {
        StopToken(Arc::clone(&self.read))
    }

    /// Requests the stop, so every [`StopToken::wait`] returns `false` from now
    /// on.
    pub fn request_stop(&self) {
        let _ = self.write.shutdown(std::net::Shutdown::Write);
    }
}

/// A helper thread's view of a [`StopSource`].
///
/// Its descriptor becomes readable when the stop is requested and stays
/// readable, so a thread can add it to a `poll` set beside its own descriptors.
/// Every token of a run shares the descriptor, so a thread polls it and neither
/// reads it nor shuts it down.
#[derive(Clone)]
pub struct StopToken(Arc<UnixStream>);

impl AsFd for StopToken {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.0.as_fd()
    }
}

impl StopToken {
    /// Blocks until `fd` is readable or the stop is requested.
    ///
    /// Returns `true` when `fd` has data or a hangup to read and no stop is
    /// requested. A hangup counts as readable because a stream socket reports
    /// it with bytes still queued, and the read that follows returns them, then
    /// zero. A descriptor error is not waited out, since `poll` would report it
    /// again at once.
    ///
    /// # Errors
    ///
    /// Errors if `poll` fails for a reason other than a signal, or if the
    /// descriptor reports an error or is not open.
    pub fn wait(&self, fd: Waitable<'_>) -> io::Result<bool> {
        let mut poll = Poll::with_stop(self);
        let incoming = (!self.holds(fd)).then(|| poll.add(fd, Interest::READABLE));
        let ready = poll.wait()?;
        if ready.is_stop_requested() {
            return Ok(false);
        }
        if incoming.is_some_and(|incoming| ready.is_readable(incoming)) {
            Ok(true)
        } else {
            Err(io::Error::other("cannot be read anymore"))
        }
    }

    /// Sleeps for `duration` unless the stop is requested first.
    ///
    /// Returns `true` when the whole duration passed and `false` when the stop
    /// ended the sleep.
    ///
    /// # Errors
    ///
    /// Errors if `poll` fails for a reason other than a signal.
    pub fn sleep(&self, duration: Duration) -> io::Result<bool> {
        // A duration past the end of the clock is a sleep with no end.
        let deadline = Instant::now().checked_add(duration);
        Ok(!Poll::with_stop(self)
            .wait_deadline(deadline)?
            .is_stop_requested())
    }

    /// Returns whether `fd` is the token's own descriptor, which a poll with
    /// the stop already holds.
    fn holds(&self, fd: BorrowedFd<'_>) -> bool {
        fd.as_raw_fd() == self.0.as_raw_fd()
    }
}

/// Sleeps for 1 ms, or until `deadline` when that comes sooner.
///
/// It sleeps in `poll`, which every seccomp allowlist allows, so a vCPU thread
/// can call it. `clock_nanosleep` is in the `vmm` allowlist only.
pub(crate) fn sleep_step(deadline: Instant) {
    let next = (Instant::now() + Duration::from_millis(1)).min(deadline);
    let _ = Poll::new().wait_deadline(Some(next));
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn stop_wakes_waiter_on_idle_descriptor() {
        let source = StopSource::new().expect("pair");
        let token = source.token();
        let (_idle_peer, idle) = UnixStream::pair().expect("pair");
        let waiter = std::thread::spawn(move || token.wait(idle.as_fd()).expect("poll"));
        source.request_stop();
        assert!(!waiter.join().expect("thread"));
    }

    // `poll` takes whole milliseconds, so a shorter sleep is rounded up, not
    // down to no wait at all.
    #[test]
    fn sleep_shorter_than_a_millisecond_still_sleeps() {
        let source = StopSource::new().expect("pair");
        let start = Instant::now();
        assert!(source
            .token()
            .sleep(Duration::from_micros(500))
            .expect("poll"));
        assert!(start.elapsed() >= Duration::from_micros(500));
    }

    #[test]
    fn readable_descriptor_is_reported_before_stop() {
        let source = StopSource::new().expect("pair");
        let (mut peer, ready) = UnixStream::pair().expect("pair");
        peer.write_all(b"x").expect("write");
        assert!(source.token().wait(ready.as_fd()).expect("poll"));
    }

    // A pipe whose writer has gone reports the hangup alone, with no data bit.
    // That is stdin at end of file when the console is a pipe.
    #[test]
    fn hung_up_descriptor_is_readable() {
        let source = StopSource::new().expect("pair");
        let (reader, writer) = std::io::pipe().expect("pipe");
        drop(writer);
        assert!(source.token().wait(reader.as_fd()).expect("poll"));
    }

    // A plugin may hand a wait the descriptor of its own token, which the wait
    // already holds for the stop, or a duplicate of it.
    #[test]
    fn waits_take_the_descriptor_of_their_own_token() {
        let source = StopSource::new().expect("pair");
        let token = source.token();
        let duplicate = token.as_fd().try_clone_to_owned().expect("dup");
        let waiters = [None, Some(duplicate.try_clone().expect("dup"))].map(|fd| {
            let token = token.clone();
            std::thread::spawn(move || {
                let fd = fd.as_ref().map_or(token.as_fd(), |fd| fd.as_fd());
                token.wait(fd).expect("poll")
            })
        });
        std::thread::sleep(Duration::from_millis(50));
        assert!(
            waiters.iter().all(|waiter| !waiter.is_finished()),
            "the waits block until the stop"
        );
        source.request_stop();
        for waiter in waiters {
            assert!(!waiter.join().expect("thread"), "the stop ends the wait");
        }
        for fd in [token.as_fd(), duplicate.as_fd()] {
            assert!(!token.wait(fd).expect("poll"));
        }
    }

    // Dropping the source must stop the tokens, so `boot` unwinding past its
    // own `request_stop` call still stops the helpers.
    #[test]
    fn dropping_source_stops_tokens() {
        let source = StopSource::new().expect("pair");
        let token = source.token();
        drop(source);
        let (_idle_peer, idle) = UnixStream::pair().expect("pair");
        assert!(!token.wait(idle.as_fd()).expect("poll"));
    }

    #[test]
    fn stop_stays_requested_for_every_token() {
        let source = StopSource::new().expect("pair");
        let first = source.token();
        let second = source.token();
        source.request_stop();
        let (_idle_peer, idle) = UnixStream::pair().expect("pair");
        assert!(!first.wait(idle.as_fd()).expect("poll"));
        assert!(!second.wait(idle.as_fd()).expect("poll"));
        assert!(!first.wait(idle.as_fd()).expect("poll"));
    }

    #[test]
    fn sleep_ends_when_stopped() {
        let source = StopSource::new().expect("pair");
        let token = source.token();
        let sleeper = std::thread::spawn(move || token.sleep(Duration::from_secs(30)));
        source.request_stop();
        assert!(!sleeper.join().expect("thread").expect("poll"));
    }

    #[test]
    fn sleep_runs_to_the_end_when_not_stopped() {
        let source = StopSource::new().expect("pair");
        assert!(source
            .token()
            .sleep(Duration::from_millis(10))
            .expect("poll"));
    }
}
