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

//! virtio-vsock over virtio-mmio, relayed to a host Unix socket, which is the
//! transport an `exec`-style command needs.
//!
//! The convention this implements: an in-guest agent serves connections on
//! guest vsock port 1024, and a host-side caller dials a Unix socket that the
//! VMM relays to that port. This device implements enough virtio-vsock (STREAM)
//! for that: a host `UnixListener` accepts connections, each becomes a vsock
//! stream the device opens to the guest (host CID 2 -> guest CID 3, port 1024),
//! and bytes relay both ways. On Windows the listener and the connections are
//! AF_UNIX Winsock sockets, see `unix_socket`.
//!
//! One worker thread serves the queues, the listener and every connection. It
//! waits on all of them in one poll, and no read or send waits on a host
//! socket, so a slow host holds up neither a vCPU nor another connection.
//!
//! Host bytes for the guest stay in the host socket until the guest can take
//! them, so a slow guest blocks the host writer. The worker reads a socket only
//! while the guest has a receive buffer and credit for the bytes. The credit is
//! the guest's advertised `buf_alloc` minus what we sent and it has not yet
//! consumed (`fwd_cnt`). A Linux guest resets a connection that overruns its
//! receive buffer. A read goes through one buffer of the worker into the
//! guest's, so hvi keeps no host bytes between reads.
//!
//! Guest bytes for the host go out with a non-blocking send. What the socket
//! does not take waits in a per-connection buffer as large as the credit we
//! advertise, and the worker sends it once the socket has room. Our `fwd_cnt`
//! counts only the bytes the socket took, so a slow host reader holds back the
//! guest's writes. A guest that overruns that credit gets `OP_RST`. A guest
//! that writes to a host that has gone gets `OP_SHUTDOWN` for its sends, and
//! `OP_RST` after the last host byte.
//!
//! Each direction ends on its own. A guest `OP_SHUTDOWN` that says it sends
//! nothing more shuts the host stream's write half once the host has every
//! guest byte, and host bytes keep flowing to the guest. A host that shuts down
//! only its write half reaches the guest as an `OP_SHUTDOWN` that says the host
//! sends nothing more, and guest bytes keep flowing to the host. The poll
//! reports such a host stream when it closes for good. A guest that receives
//! nothing more stops the worker from reading the host socket, so the host's
//! writes back up. Once the guest sends nothing more either, the worker reads
//! the host's bytes and drops them, so a host that writes before it reads gets
//! to the guest's last bytes. The connection is dropped once both directions
//! are done.

mod device;
mod muxer;
mod packet;
mod worker;

pub(crate) use device::open;
pub use device::VirtioVsock;
pub use packet::{AGENT_PORT, GUEST_CID, HOST_CID};
#[cfg(any(target_os = "macos", target_os = "windows"))]
pub(crate) use worker::BRIDGE_DESCRIPTORS;
