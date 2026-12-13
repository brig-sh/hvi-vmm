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

//! The stop of a run on Windows: a manual-reset event that the request sets
//! and that stays set.

use std::io;
use std::os::windows::io::{AsHandle, BorrowedHandle};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::win32::{wait_any, Event};

/// What [`StopToken::wait`] waits on beside the stop: a waitable handle, such
/// as an event or a console input handle.
pub type Waitable<'a> = BorrowedHandle<'a>;

/// The requesting end of a stop: an event that the request and the drop set.
pub struct StopSource {
    /// The event every token of the run waits on.
    event: Arc<Event>,
}

impl StopSource {
    /// Creates the event, with no stop requested.
    ///
    /// # Errors
    ///
    /// Errors if the event cannot be created.
    pub fn new() -> io::Result<Self> {
        Ok(Self {
            event: Arc::new(Event::manual()?),
        })
    }

    /// Returns a token for a helper thread.
    #[must_use]
    pub fn token(&self) -> StopToken {
        StopToken(Arc::clone(&self.event))
    }

    /// Requests the stop, so every [`StopToken::wait`] returns `false` from now
    /// on.
    pub fn request_stop(&self) {
        self.event.set();
    }
}

impl Drop for StopSource {
    /// Sets the event, so a token reports the stop when `boot` unwinds past
    /// the source, as closing the socket pair does on Unix.
    fn drop(&mut self) {
        self.request_stop();
    }
}

/// A helper thread's view of a [`StopSource`].
///
/// Its handle is the stop event, which is set when the stop is requested and
/// stays set, so a thread can wait on it beside its own handles. Every token
/// of a run shares the event, so a thread waits on it and never resets it.
#[derive(Clone)]
pub struct StopToken(Arc<Event>);

impl AsHandle for StopToken {
    fn as_handle(&self) -> BorrowedHandle<'_> {
        self.0.as_handle()
    }
}

impl StopToken {
    /// Blocks until `waitable` is signaled or the stop is requested.
    ///
    /// Returns `true` when `waitable` is signaled and no stop is requested.
    /// What signaled means depends on the handle: an event is set, a console
    /// input handle has an input record queued.
    ///
    /// # Errors
    ///
    /// Errors if the wait fails, such as for a handle that is not waitable.
    pub fn wait(&self, waitable: Waitable<'_>) -> io::Result<bool> {
        match wait_any(&[waitable, self.as_handle()], None)? {
            // Both can be signaled at once, and the lower index wins the wait,
            // so a stop that is set too still ends the caller's loop.
            Some(0) => Ok(!self.is_stopped()),
            _ => Ok(false),
        }
    }

    /// Sleeps for `duration` unless the stop is requested first.
    ///
    /// Returns `true` when the whole duration passed and `false` when the stop
    /// ended the sleep. The wait is rounded up to whole milliseconds.
    ///
    /// # Errors
    ///
    /// Errors if the wait fails.
    pub fn sleep(&self, duration: Duration) -> io::Result<bool> {
        Ok(!self.0.wait(Some(duration))?)
    }

    /// Returns whether the stop has been requested, without blocking.
    #[must_use]
    pub fn is_stopped(&self) -> bool {
        self.0.is_set()
    }
}

/// Sleeps for 1 ms, or until `deadline` when that comes sooner.
///
/// Windows has no seccomp filter, so the sleep is a plain thread sleep.
pub(crate) fn sleep_step(deadline: Instant) {
    let next = (Instant::now() + Duration::from_millis(1)).min(deadline);
    std::thread::sleep(next.saturating_duration_since(Instant::now()));
}

// The twins of the Unix tests, over events.
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stop_wakes_waiter_on_idle_event() {
        let source = StopSource::new().expect("event");
        let token = source.token();
        // A second source's event is never set, so it stays idle.
        let idle = StopSource::new().expect("event");
        let idle = idle.token();
        let waiter = std::thread::spawn(move || token.wait(idle.as_handle()).expect("wait"));
        source.request_stop();
        assert!(!waiter.join().expect("thread"));
    }

    #[test]
    fn signaled_handle_is_reported_before_stop() {
        let source = StopSource::new().expect("event");
        let ready = StopSource::new().expect("event");
        ready.request_stop();
        assert!(source
            .token()
            .wait(ready.token().as_handle())
            .expect("wait"));
    }

    // A handle that is signaled while the stop is too ends the caller's loop.
    #[test]
    fn stop_wins_over_a_signaled_handle() {
        let source = StopSource::new().expect("event");
        let ready = StopSource::new().expect("event");
        ready.request_stop();
        source.request_stop();
        assert!(!source
            .token()
            .wait(ready.token().as_handle())
            .expect("wait"));
    }

    #[test]
    fn dropping_source_stops_tokens() {
        let source = StopSource::new().expect("event");
        let token = source.token();
        drop(source);
        assert!(token.is_stopped());
    }

    #[test]
    fn sleep_ends_when_stopped() {
        let source = StopSource::new().expect("event");
        let token = source.token();
        let sleeper = std::thread::spawn(move || token.sleep(Duration::from_secs(30)));
        source.request_stop();
        assert!(!sleeper.join().expect("thread").expect("wait"));
    }

    #[test]
    fn sleep_runs_to_the_end_when_not_stopped() {
        let source = StopSource::new().expect("event");
        let start = Instant::now();
        assert!(source
            .token()
            .sleep(Duration::from_micros(500))
            .expect("wait"));
        assert!(start.elapsed() >= Duration::from_micros(500));
    }
}
