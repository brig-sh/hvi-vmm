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

//! virtio-net over virtio-mmio with a user-space network backend. Being the
//! device is what lets the VMM record the guest's flows as it serves them.
//!
//! No `vmnet` (and so no entitlement): the backend is a tiny user-space stack.
//! The guest self-configures a static address (see the initramfs `/init`); this
//! device answers ARP and ICMP, answers a DNS question with no records
//! (capturing the queried name), and captures every frame the guest transmits,
//! logging each IPv4 flow. Because we are the device, that capture is
//! intrinsic.
//!
//! Three backends share this device:
//!
//! - **Built-in stack** (`new`): the self-contained user-space responder above,
//!   slirp-style addressing (guest 10.0.2.15/24, gateway 10.0.2.2, DNS
//!   10.0.2.3). No egress — TCP attempts are observed but not forwarded.
//! - **Gateway relay** (`with_gateway`): raw Ethernet frames are shuttled to
//!   urunc's gvisor-tap-vsock gateway over its QEMU stream socket (4-byte
//!   big-endian length prefix per frame), giving real TCP/UDP egress with the
//!   gateway's own DHCP/DNS/NAT (guest 10.87.0.2/24, gateway/DNS 10.87.0.1). We
//!   still see every frame, so the flow ledger — now including **TLS SNI** from
//!   ClientHello — is intrinsic.
//! - **Tap** (`with_tap`): frames go to a tap device urunc has already created
//!   in the container's network namespace and wired to the veth with a pair of
//!   tc mirred redirects. The guest then *is* the container on the network,
//!   with its address, gateway and DNS — which is why `set_mac` is mandatory
//!   here: the redirect delivers the veth's frames unchanged, so a guest
//!   answering to any other address drops every reply. The capture is intrinsic
//!   in this mode too.

mod device;
mod flow;
mod gateway;
mod packet;
mod relay;
mod stub;

pub(crate) use device::open;
pub use device::{VirtioNet, NET_HDR_LEN};
pub use stub::{stub_stack_line, STUB_STACK};
