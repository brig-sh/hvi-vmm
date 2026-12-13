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
//! The wait is per OS, and the Unix one is in `unix`.

#[cfg(unix)]
mod unix;

#[cfg(unix)]
pub(crate) use unix::{Interest, Poll, Source};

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
