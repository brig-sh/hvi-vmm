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

//! The wait a thread makes on its descriptors.
//!
//! A thread builds a [`Poll`] before each wait, from the descriptors it can use
//! at that moment, and reads what the wait found from the `Ready` it returns.
//! A descriptor the thread has no use for yet is left out.
//!
//! The wait is level-triggered: a descriptor that stays ready is reported by
//! every wait that asks for it.
//!
//! `poll(2)` is the primitive on every Unix backend. Every Linux seccomp
//! allowlist carries it (as `ppoll` on aarch64, which is what glibc's `poll`
//! calls there).
//!
//! Windows has no `poll(2)` over arbitrary handles. There a poll holds handles
//! that stay signaled until they are reset, such as the stop's event and a
//! worker's wake, and the wait is `WaitForMultipleObjects` on them. A handle is
//! ready while it is signaled, whatever the interest, so a wait does not reset
//! it.
//!
//! A Winsock socket is in a Windows poll by the event its network events are
//! selected for. Before each look, the poll resets the event, and then asks
//! `WSAPoll` what the socket is ready for. A socket is so ready for as long as
//! its state says, as a descriptor is under `poll(2)`, and a network event
//! recorded after the look sets the event and ends the wait. The reset leaves
//! the socket's record of network events alone.
//!
//! The wait is per OS, in `unix` and `windows`.

#[cfg(unix)]
mod unix;
#[cfg(windows)]
mod windows;

#[cfg(unix)]
pub(crate) use unix::{Interest, Poll, Source};
#[cfg(windows)]
pub(crate) use windows::{Interest, Poll, Source};

/// The most descriptors a poll holds, the stop among them.
const CAPACITY: usize = 8;

/// A value a [`Poll`] can wait on.
pub(crate) trait AsSource {
    /// Returns what a poll waits on for `self`.
    fn as_source(&self) -> Source<'_>;
}

impl std::ops::BitOr for Interest {
    type Output = Self;

    fn bitor(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }
}

/// A descriptor in a [`Poll`], by which the `Ready` of its wait is asked
/// about it.
#[derive(Clone, Copy)]
pub(crate) struct Token(usize);
