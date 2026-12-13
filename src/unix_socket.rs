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

//! The AF_UNIX stream socket the gateway speaks on every host, and the agent
//! socket's listener.
//!
//! On Unix the socket is the standard library's `UnixStream`, and the listener
//! its `UnixListener`. Windows has AF_UNIX stream sockets in Winsock, but
//! neither type in the standard library, so `windows` has its own, over
//! socket2 as OpenVMM's `support/unix_socket` has. They have the methods of
//! the standard library's that the NIC's and the vsock device's workers call.

/// The gateway's stream socket on Unix: the standard library's.
#[cfg(unix)]
pub(crate) type UnixStream = std::os::unix::net::UnixStream;

/// The agent socket's listener on Unix: the standard library's.
#[cfg(unix)]
pub(crate) type UnixListener = std::os::unix::net::UnixListener;

#[cfg(windows)]
mod windows;

#[cfg(all(test, windows))]
pub(crate) use windows::testing;
#[cfg(windows)]
pub use windows::InheritedListener;
#[cfg(windows)]
pub(crate) use windows::{wsa_poll, UnixListener, UnixStream, Watch};
