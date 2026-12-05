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

//! virtio-vsock over virtio-mmio, bridged to a host Unix socket — the
//! transport an `exec`-style command needs.
//!
//! The convention this implements: an in-guest agent serves connections on
//! guest vsock port 1024, and a host-side caller dials a Unix socket that the
//! VMM bridges to that port. This device implements enough virtio-vsock
//! (STREAM) for that: a host `UnixListener` accepts connections, each becomes a
//! vsock stream the device opens to the guest (host CID 2 -> guest CID 3, port
//! 1024), and bytes relay both ways.
//!
//! Host bytes for the guest wait in a per-connection backlog. They go out only
//! while the guest has credit for them, which is its advertised `buf_alloc`
//! minus what we sent and it has not yet consumed (`fwd_cnt`). A Linux guest
//! resets a connection that overruns its receive buffer. A full backlog stops
//! the bridge from reading the host socket (see
//! [`HostGate`]), so a slow guest
//! blocks the host writer and the backlog stays bounded.
//!
//! Guest bytes for the host go out with a non-blocking send, so a vCPU never
//! waits on a host reader. What the socket does not take waits in a
//! per-connection buffer as large as the credit we advertise, and a writer
//! thread sends it once the socket drains. Our `fwd_cnt` counts only the bytes
//! the socket took, so a slow host reader holds back the guest's writes. A
//! guest that overruns that credit gets `OP_RST`. A guest that writes to a host
//! that has gone gets `OP_SHUTDOWN` for its sends, and `OP_RST` after the last
//! host byte.
//!
//! Each direction ends on its own. A guest `OP_SHUTDOWN` that says it sends
//! nothing more shuts the host stream's write half once the host has every
//! guest byte, and host bytes keep flowing to the guest. A host that shuts down
//! only its write half reaches the guest as an `OP_SHUTDOWN` that says the host
//! sends nothing more, and guest bytes keep flowing to the host. The bridge
//! watches such a host stream until it closes for good. A guest that receives
//! nothing more stops the bridge from reading the host socket, so the host's
//! writes back up. The connection is dropped once both directions are done.

mod bridge;
mod device;
mod muxer;
mod packet;

pub(crate) use bridge::open;
#[cfg(target_os = "macos")]
pub(crate) use bridge::BRIDGE_DESCRIPTORS;
pub use bridge::{retry_read, wait_host_close};
pub use device::VirtioVsock;
pub use muxer::HostGate;
pub use packet::{AGENT_PORT, GUEST_CID, HOST_CID};
