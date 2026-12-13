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

//! The raw mode of the operator's terminal for the length of a run.
//!
//! [`RawTerm`] puts stdin in raw mode and restores the settings it found when
//! it is dropped. A drop does not run when a signal ends the process, so
//! `RawTerm` also publishes the settings, and [`RawTerm::restore_saved`]
//! restores them from any thread, a signal handler included.
//! [`restore_on_fatal_signals`] installs a handler that calls it before a fatal
//! signal takes its default action.
//!
//! Windows has no termios. There raw mode is the console's input mode with
//! line input, echo and Ctrl+C processing turned off and virtual-terminal
//! input on, so the guest receives the keys and the escape sequences a Unix
//! terminal would send. The saved mode is published in an atomic, and
//! [`restore_on_fatal_signals`] installs C runtime signal handlers for the
//! signals the C runtime raises, and a vectored exception handler for the
//! hardware faults it does not.
//!
//! Each OS has its half in a submodule, `unix` and `windows`.

#[cfg(unix)]
mod unix;
#[cfg(windows)]
mod windows;

/// What one read of stdin found.
pub(crate) enum Input {
    /// A byte.
    Byte(u8),
    /// The kick of the I/O threads' stop ended the read.
    Kicked,
    /// The end of stdin, or a read that failed.
    End,
}

#[cfg(unix)]
pub use unix::{fatal_signals, restore_on_fatal_signals};
#[cfg(unix)]
pub(crate) use unix::{read_byte, stdin_waitable, RawTerm};
#[cfg(windows)]
pub use windows::{fatal_signals, restore_on_fatal_signals};
#[cfg(windows)]
pub(crate) use windows::{read_byte, stdin_waitable, RawTerm};
