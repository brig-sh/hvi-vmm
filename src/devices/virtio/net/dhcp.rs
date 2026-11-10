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

//! The DHCP messages the device reads: the requests the built-in stack
//! answers, and on a gateway or a tap the guest's client transactions and the
//! replies to them, which decide the address leased to the guest.

use std::net::Ipv4Addr;

use super::packet::{ETH_IPV4, IP_UDP};

/// DHCP message types, option 53.
pub(super) const DHCP_DISCOVER: u8 = 1;
pub(super) const DHCP_OFFER: u8 = 2;
pub(super) const DHCP_REQUEST: u8 = 3;
pub(super) const DHCP_ACK: u8 = 5;
pub(super) const DHCP_NAK: u8 = 6;
pub(super) const DHCP_RELEASE: u8 = 7;

/// The address DHCP leased to the guest on a gateway or a tap, as the guest's
/// own client transactions and the replies it received decide it.
///
/// An activation of the device starts with none, so a device reset clears it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct Lease {
    /// The address the DHCP ACK that answered the guest's request leased to
    /// it. A NAK or a RELEASE clears it.
    pub(super) addr: Option<Ipv4Addr>,
    /// The transaction id of the guest's DHCP DISCOVER or REQUEST that no ACK
    /// or NAK has answered yet.
    pub(super) xid: Option<[u8; 4]>,
}

impl Lease {
    /// Follows `frame`, a frame the guest with the MAC `mac` sent.
    pub(super) fn follow_client(&mut self, frame: &[u8], mac: [u8; 6]) {
        match from_client(frame, mac) {
            Some((DHCP_DISCOVER | DHCP_REQUEST, xid)) => self.xid = Some(xid),
            // The RELEASE itself is sent from the leased address, so the
            // caller records it before the lease goes.
            Some((DHCP_RELEASE, _)) => self.addr = None,
            _ => {}
        }
    }

    /// Follows `frame`, a frame a buffer of the guest with the MAC `mac` took.
    ///
    /// The guest has the answer, so the transaction is over. A later ACK that
    /// echoes the xid, which every host on the segment saw broadcast, leases
    /// nothing.
    pub(super) fn follow_delivered(&mut self, frame: &[u8], mac: [u8; 6]) {
        let Some(xid) = self.xid else {
            return;
        };
        match reply_to(frame, mac, xid) {
            Some((DHCP_ACK, addr)) if !addr.is_unspecified() => {
                self.addr = Some(addr);
                self.xid = None;
            }
            Some((DHCP_NAK, _)) => {
                self.addr = None;
                self.xid = None;
            }
            _ => {}
        }
    }
}

/// Returns whether `src` is `leased`, the address leased to the guest, or
/// `None` while no lease is known.
///
/// The unspecified address is what a DHCP client sends from before it has a
/// lease, so it is neither leased nor forged and gets no flag.
pub(super) fn src_leased(src: Ipv4Addr, leased: Option<Ipv4Addr>) -> Option<bool> {
    if src.is_unspecified() {
        return None;
    }
    leased.map(|addr| addr == src)
}

/// Returns the DHCP message type (option 53) of a BOOTP message, or `None`
/// when it has no DHCP magic cookie or no message type.
pub(super) fn message_type(bootp: &[u8]) -> Option<u8> {
    if bootp.len() < 240 || bootp[236..240] != [0x63, 0x82, 0x53, 0x63] {
        return None;
    }
    let mut msg_type = None;
    let mut i = 240;
    while i < bootp.len() {
        match bootp[i] {
            255 => break, // end
            0 => i += 1,  // pad
            code => {
                let len = *bootp.get(i + 1)? as usize;
                let data = i + 2;
                if data + len > bootp.len() {
                    break;
                }
                if code == 53 && len >= 1 {
                    msg_type = Some(bootp[data]);
                }
                i = data + len;
            }
        }
    }
    msg_type
}

/// Returns the BOOTP payload of an Ethernet frame that carries UDP from
/// `sport` to `dport`.
fn bootp_in_frame(frame: &[u8], sport: u16, dport: u16) -> Option<&[u8]> {
    if u16::from_be_bytes([*frame.get(12)?, *frame.get(13)?]) != ETH_IPV4 {
        return None;
    }
    let ip = &frame[14..];
    if ip.len() < 20 || ip[9] != IP_UDP {
        return None;
    }
    let udp = ip.get(((ip[0] & 0x0f) as usize) * 4..)?;
    let ports = [sport.to_be_bytes(), dport.to_be_bytes()].concat();
    if udp.get(0..4)? != ports.as_slice() {
        return None;
    }
    udp.get(8..)
}

/// Returns the message type and transaction id of a DHCP message `frame`
/// carries from the client `mac`, or `None` when it carries none.
fn from_client(frame: &[u8], mac: [u8; 6]) -> Option<(u8, [u8; 4])> {
    let bootp = bootp_in_frame(frame, 68, 67)?;
    if bootp.first() != Some(&1) || bootp.get(28..34)? != mac {
        return None;
    }
    Some((message_type(bootp)?, bootp.get(4..8)?.try_into().ok()?))
}

/// Returns the message type and `yiaddr` of a DHCP reply `frame` carries to
/// the client `mac` for the transaction `xid`, or `None` when it carries none.
fn reply_to(frame: &[u8], mac: [u8; 6], xid: [u8; 4]) -> Option<(u8, Ipv4Addr)> {
    let bootp = bootp_in_frame(frame, 67, 68)?;
    if bootp.first() != Some(&2) || bootp.get(4..8)? != xid || bootp.get(28..34)? != mac {
        return None;
    }
    let addr = Ipv4Addr::new(bootp[16], bootp[17], bootp[18], bootp[19]);
    Some((message_type(bootp)?, addr))
}
