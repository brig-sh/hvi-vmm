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

//! virtio-net over virtio-mmio, with the frames carried in user space. The VMM
//! is the device, so it records the guest's flows as it serves them.
//!
//! The [`VirtioNet`] behind the transport holds what the registers read. One
//! worker thread serves both queues and the backend, and a notification of a
//! queue only wakes it. The worker copies a transmit chain out of guest RAM and
//! fills a receive buffer under a lock it shares with the device. It calls the
//! backend and a plugin's sink with no lock held. It records the flow of an
//! IPv4 TCP, UDP or ICMP frame the guest sends. The built-in stack records the
//! frames it parses. On a gateway or a tap the record of a TLS ClientHello has
//! its server name.
//!
//! One of these backends carries the frames:
//!
//! - **The built-in stack** (`new`), a responder inside the VMM with
//!   slirp-style addressing (guest 10.0.2.15/24, gateway 10.0.2.2, DNS
//!   10.0.2.3). It answers ARP, ICMP echo and DHCP, and a DNS question with no
//!   records. It forwards nothing: a TCP attempt is recorded and goes nowhere.
//!   It needs no `vmnet` on macOS, and so no entitlement.
//! - **A gateway** (`with_gateway`): the frames go to a gvisor-tap-vsock
//!   gateway over its QEMU stream socket, each behind a 4-byte big-endian
//!   length. The gateway owns DHCP, DNS and NAT (guest 10.87.0.2/24, gateway
//!   and DNS 10.87.0.1 under urunc).
//! - **A tap** (`with_tap`, on Linux): the frames go to a tap device its
//!   creator wired to the container's veth. The guest then is the container on
//!   the network, with its address, gateway and DNS. `set_mac` matters most
//!   here: the redirect delivers the veth's frames unchanged, so a guest that
//!   answers to another address drops every reply.

mod backend;
mod device;
mod dhcp;
mod flow;
mod gateway;
mod packet;
mod stub;
mod worker;

pub(crate) use device::open;
pub use device::{VirtioNet, NET_HDR_LEN};
pub use stub::{stub_stack_line, STUB_STACK};
