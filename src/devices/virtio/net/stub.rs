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

//! The built-in stub stack.

use std::net::Ipv4Addr;

use super::dhcp::{self, DHCP_ACK, DHCP_DISCOVER, DHCP_OFFER, DHCP_REQUEST};
use super::flow::net_flow;
use super::packet::{
    checksum16, eth_frame, ipv4_packet, udp_datagram, ETH_ARP, ETH_IPV4, IP_ICMP, IP_TCP, IP_UDP,
};
use crate::events::CapturedEvent;

/// Name the built-in stack goes by on the console.
///
/// It answers ARP, ICMP, DNS and DHCP and forwards nothing either way, so a
/// guest on it looks online and carries no traffic. The name says so.
pub const STUB_STACK: &str = "built-in stub stack";

/// Returns the description hvi prints when a guest is on the built-in stack.
///
/// It is built from the addressing constants the stack itself uses, so the line
/// cannot drift from them.
#[must_use]
pub fn stub_stack_line() -> String {
    format!("{STUB_STACK} (guest {GUEST_IP}, gw {GW_IP}, DHCP; no egress, no inbound)")
}

pub(super) const OUR_MAC: [u8; 6] = [0x52, 0x54, 0x00, 0x12, 0x34, 0x56];
pub(super) const GUEST_MAC: [u8; 6] = [0x52, 0x54, 0x00, 0x12, 0x34, 0x57];
pub(super) const GUEST_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 2, 15);
pub(super) const GW_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 2, 2);
const DNS_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 2, 3);

/// The address the stack leases to the guest, for the ledger's lease flag.
const LEASED: Option<Ipv4Addr> = Some(GUEST_IP);

/// The stderr line for a guest's DNS query.
///
/// The name is the guest's bytes, and stderr is often the operator's terminal,
/// where an ESC or BEL in a label would act as an escape sequence. The name is
/// printed escaped, so the line holds printable ASCII and the CR LF around it.
/// The ledger takes the name as is.
fn dns_query_line(name: &str) -> String {
    format!("\r\n[virtio-net] dns query {}\r\n", name.escape_default())
}

/// Parses a DNS name starting at `off`, returning the dotted name and the
/// offset just past the question's type+class fields.
fn parse_dns_name(msg: &[u8], off: usize) -> Option<(String, usize)> {
    let mut name = String::new();
    let mut i = off;
    while i < msg.len() {
        let len = msg[i] as usize;
        if len == 0 {
            i += 1;
            break;
        }
        if len & 0xc0 != 0 {
            return None; // compression not expected in a question
        }
        i += 1;
        let end = i + len;
        let label = msg.get(i..end)?;
        if !name.is_empty() {
            name.push('.');
        }
        name.push_str(&String::from_utf8_lossy(label));
        i = end;
    }
    // A question is the name followed by QTYPE and QCLASS. Report the end only
    // when those four bytes are really there: the caller slices the question
    // out of the message with this offset, so a name that runs to the end of a
    // truncated message would take the slice past it.
    let qend = i.checked_add(4)?;
    if qend > msg.len() {
        return None;
    }
    Some((name, qend))
}

/// The built-in stack, which answers a guest's ARP, ICMP echo, DHCP and DNS and
/// forwards nothing.
pub(super) struct Stack {
    /// The guest's MAC, which each IPv4 reply is addressed to.
    mac: [u8; 6],
    /// Whether each packet writes a `[virtio-net]` console line.
    trace: bool,
}

impl Stack {
    /// Returns a stack that answers the guest whose MAC is `mac`, and writes a
    /// console line for each packet when `trace` is set.
    pub(super) fn new(mac: [u8; 6], trace: bool) -> Self {
        Self { mac, trace }
    }

    /// Returns the replies to `frame`, an Ethernet frame the guest sent, adding
    /// its flow to `events`.
    pub(super) fn handle_frame(
        &self,
        frame: &[u8],
        events: &mut Vec<CapturedEvent>,
    ) -> Vec<Vec<u8>> {
        if frame.len() < 14 {
            return vec![];
        }
        let ethertype = u16::from_be_bytes([frame[12], frame[13]]);
        match ethertype {
            ETH_ARP => self.handle_arp(&frame[14..]).into_iter().collect(),
            ETH_IPV4 => self.handle_ipv4(&frame[14..], events).into_iter().collect(),
            _ => vec![],
        }
    }

    /// Answers ARP "who-has" for the gateway/DNS addresses with our MAC.
    fn handle_arp(&self, arp: &[u8]) -> Option<Vec<u8>> {
        if arp.len() < 28 || u16::from_be_bytes([arp[6], arp[7]]) != 1 {
            return None; // not a request
        }
        let target_ip = Ipv4Addr::new(arp[24], arp[25], arp[26], arp[27]);
        if target_ip != GW_IP && target_ip != DNS_IP {
            return None;
        }
        let sender_mac = &arp[8..14];
        let sender_ip = &arp[14..18];
        let mut a = vec![0u8; 28];
        a[0..2].copy_from_slice(&1u16.to_be_bytes()); // htype ethernet
        a[2..4].copy_from_slice(&ETH_IPV4.to_be_bytes()); // ptype IPv4
        a[4] = 6;
        a[5] = 4;
        a[6..8].copy_from_slice(&2u16.to_be_bytes()); // reply
        a[8..14].copy_from_slice(&OUR_MAC);
        a[14..18].copy_from_slice(&target_ip.octets());
        a[18..24].copy_from_slice(sender_mac);
        a[24..28].copy_from_slice(sender_ip);
        Some(eth_frame(
            sender_mac.try_into().unwrap(),
            OUR_MAC,
            ETH_ARP,
            &a,
        ))
    }

    /// Returns the reply to an IPv4 packet, adding its flow to `events`.
    fn handle_ipv4(&self, ip: &[u8], events: &mut Vec<CapturedEvent>) -> Option<Vec<u8>> {
        if ip.len() < 20 {
            return None;
        }
        let ihl = ((ip[0] & 0x0f) as usize) * 4;
        let proto = ip[9];
        let src = Ipv4Addr::new(ip[12], ip[13], ip[14], ip[15]);
        let dst = Ipv4Addr::new(ip[16], ip[17], ip[18], ip[19]);
        let payload = ip.get(ihl..)?;

        match proto {
            IP_ICMP => self.handle_icmp(src, dst, payload, events),
            IP_UDP if payload.len() >= 8 => {
                let sport = u16::from_be_bytes([payload[0], payload[1]]);
                let dport = u16::from_be_bytes([payload[2], payload[3]]);
                if dport == 67 {
                    // DHCP: hand the guest our slirp address so `ip=dhcp`
                    // configures it consistently with this stack.
                    events.push(net_flow(
                        IP_UDP,
                        src,
                        sport,
                        dst,
                        dport,
                        payload.len() as u64,
                        None,
                        LEASED,
                    ));
                    self.handle_dhcp(&payload[8..])
                } else if dport == 53 && dst == DNS_IP {
                    self.handle_dns(src, sport, &payload[8..], events)
                } else {
                    if self.trace {
                        stderr!("\r\n[virtio-net] udp {src}:{sport} -> {dst}:{dport}\r\n");
                    }
                    events.push(net_flow(
                        IP_UDP,
                        src,
                        sport,
                        dst,
                        dport,
                        payload.len() as u64,
                        None,
                        LEASED,
                    ));
                    None
                }
            }
            IP_TCP if payload.len() >= 4 => {
                let sport = u16::from_be_bytes([payload[0], payload[1]]);
                let dport = u16::from_be_bytes([payload[2], payload[3]]);
                let flags = payload.get(13).copied().unwrap_or(0);
                let syn = flags & 0x02 != 0;
                if self.trace {
                    stderr!(
                        "\r\n[virtio-net] tcp {src}:{sport} -> {dst}:{dport}{}\r\n",
                        if syn { " SYN" } else { "" }
                    );
                }
                events.push(net_flow(
                    IP_TCP,
                    src,
                    sport,
                    dst,
                    dport,
                    payload.len() as u64,
                    None,
                    LEASED,
                ));
                None // no egress yet
            }
            _ => None,
        }
    }

    /// Replies to an ICMP echo request (ping to the gateway works).
    fn handle_icmp(
        &self,
        src: Ipv4Addr,
        dst: Ipv4Addr,
        icmp: &[u8],
        events: &mut Vec<CapturedEvent>,
    ) -> Option<Vec<u8>> {
        if icmp.len() < 8 || icmp[0] != 8 {
            return None; // not an echo request
        }
        let mut msg = icmp.to_vec();
        msg[0] = 0; // echo reply
        msg[2] = 0;
        msg[3] = 0;
        let ck = checksum16(&msg);
        msg[2..4].copy_from_slice(&ck.to_be_bytes());
        if self.trace {
            stderr!("\r\n[virtio-net] icmp echo {src} -> {dst}\r\n");
        }
        events.push(net_flow(
            IP_ICMP,
            src,
            0,
            dst,
            0,
            icmp.len() as u64,
            None,
            LEASED,
        ));
        Some(self.ipv4_to_guest(dst, src, IP_ICMP, &msg))
    }

    /// Answers a DHCP DISCOVER/REQUEST, handing the guest this stack's slirp
    /// address (10.0.2.15) so an `ip=dhcp` boot (as a container runtime
    /// configures) lands on an address consistent with our ARP/DNS/gateway.
    fn handle_dhcp(&self, bootp: &[u8]) -> Option<Vec<u8>> {
        if bootp.first() != Some(&1) {
            return None; // not a BOOTP request
        }
        let msg_type = dhcp::message_type(bootp)?;
        let reply_type = match msg_type {
            DHCP_DISCOVER => DHCP_OFFER,
            DHCP_REQUEST => DHCP_ACK,
            _ => return None,
        };
        if self.trace {
            stderr!(
                "\r\n[virtio-net] dhcp {} -> {GUEST_IP}\r\n",
                if msg_type == DHCP_DISCOVER {
                    "discover"
                } else {
                    "request"
                }
            );
        }

        let mut r = vec![0u8; 240];
        r[0] = 2; // op = reply
        r[1] = 1; // htype = ethernet
        r[2] = 6; // hlen
        r[4..8].copy_from_slice(&bootp[4..8]); // xid
        r[16..20].copy_from_slice(&GUEST_IP.octets()); // yiaddr
        r[20..24].copy_from_slice(&GW_IP.octets()); // siaddr (next server)
        r[28..44].copy_from_slice(&bootp[28..44]); // chaddr
        r[236..240].copy_from_slice(&[0x63, 0x82, 0x53, 0x63]); // magic cookie

        // Options: msg type, server id, lease, subnet mask, router, DNS, end.
        r.extend_from_slice(&[53, 1, reply_type]);
        r.extend_from_slice(&[54, 4]);
        r.extend_from_slice(&GW_IP.octets());
        r.extend_from_slice(&[51, 4]);
        r.extend_from_slice(&86400u32.to_be_bytes());
        r.extend_from_slice(&[1, 4, 255, 255, 255, 0]);
        r.extend_from_slice(&[3, 4]);
        r.extend_from_slice(&GW_IP.octets());
        r.extend_from_slice(&[6, 4]);
        r.extend_from_slice(&DNS_IP.octets());
        r.push(255);

        let udp = udp_datagram(67, 68, &r);
        Some(self.ipv4_to_guest(GW_IP, Ipv4Addr::BROADCAST, IP_UDP, &udp))
    }

    /// Returns the reply to a DNS question, or `None` when the question does
    /// not parse.
    ///
    /// Captures the queried name. The reply is NOERROR with no answer record,
    /// so a resolver fails the lookup at once.
    fn handle_dns(
        &self,
        src: Ipv4Addr,
        client_port: u16,
        dns: &[u8],
        events: &mut Vec<CapturedEvent>,
    ) -> Option<Vec<u8>> {
        if dns.len() < 12 {
            return None;
        }
        let (name, qend) = parse_dns_name(dns, 12)?;
        if self.trace {
            stderr!("{}", dns_query_line(&name));
        }
        events.push(net_flow(
            IP_UDP,
            src,
            client_port,
            DNS_IP,
            53,
            (dns.len() + 8) as u64,
            Some(name),
            LEASED,
        ));

        let mut resp = Vec::new();
        resp.extend_from_slice(&dns[0..2]); // id
        resp.extend_from_slice(&0x8180u16.to_be_bytes()); // QR, RD, RA, NOERROR
        resp.extend_from_slice(&1u16.to_be_bytes()); // qdcount
        resp.extend_from_slice(&[0, 0]); // ancount
        resp.extend_from_slice(&[0, 0, 0, 0]); // ns/ar count

        // the question (name+type+class)
        resp.extend_from_slice(&dns[12..qend]);
        let udp = udp_datagram(53, client_port, &resp);
        Some(self.ipv4_to_guest(DNS_IP, GUEST_IP, IP_UDP, &udp))
    }

    /// Wraps an IPv4 payload for delivery to the guest.
    ///
    /// Addresses the frame to `self.mac`, not to the built-in default: the
    /// guest takes its address from config space, so a reply framed to the
    /// default is a mismatched unicast its IP stack drops.
    fn ipv4_to_guest(&self, src: Ipv4Addr, dst: Ipv4Addr, proto: u8, payload: &[u8]) -> Vec<u8> {
        let ip = ipv4_packet(src, dst, proto, payload);
        eth_frame(self.mac, OUR_MAC, ETH_IPV4, &ip)
    }
}

/// Builders of a guest's messages, for the tests in the module's other files.
#[cfg(test)]
pub(super) mod testing {
    /// Returns a minimal BOOTP DISCOVER from `chaddr`: op, htype and hlen, the
    /// client's chaddr, the magic cookie, and option 53 = 1.
    pub(in crate::devices::virtio::net) fn bootp_discover(chaddr: [u8; 6]) -> Vec<u8> {
        let mut bootp = vec![0u8; 240];
        bootp[0] = 1; // op = request
        bootp[1] = 1; // htype = ethernet
        bootp[2] = 6; // hlen
        bootp[28..34].copy_from_slice(&chaddr);
        bootp[236..240].copy_from_slice(&[0x63, 0x82, 0x53, 0x63]);
        bootp.extend_from_slice(&[53, 1, super::DHCP_DISCOVER, 255]);
        bootp
    }
}

#[cfg(test)]
mod tests {
    use super::testing::bootp_discover;
    use super::*;

    // A guest chooses the bytes of a DNS label, and with `HVI_NET_TRACE` set
    // the query name is printed to stderr. Between its CR LF the line must hold
    // printable ASCII only, so a label holding an escape sequence cannot reach
    // the operator's terminal as one.
    #[test]
    fn dns_name_is_printed_escaped() {
        let labels: [&[u8]; 4] = [
            b"\x1b]52;c;ZWNobyBwd25lZA==\x07",
            b"\x1b]0;title\x07",
            b"\x1bc\x1b[1;37;41m banner \x1b[0m",
            b"\xc2\x9b6n\x9d",
        ];
        for label in labels {
            let mut m = vec![0u8; 12];
            m.push(label.len() as u8);
            m.extend_from_slice(label);
            m.push(0);
            m.extend_from_slice(&[0, 1, 0, 1]);
            let (name, _) = parse_dns_name(&m, 12).unwrap();
            let line = dns_query_line(&name);
            let body = line.trim_matches(['\r', '\n']);
            assert!(body.bytes().all(|b| (0x20..0x7f).contains(&b)), "{line:?}");
        }
    }

    #[test]
    fn dns_name_parse() {
        // "example.com" question: 7 example 3 com 0, then type(2)+class(2).
        let mut m = vec![0u8; 12];
        m.extend_from_slice(&[7]);
        m.extend_from_slice(b"example");
        m.push(3);
        m.extend_from_slice(b"com");
        m.push(0);
        m.extend_from_slice(&[0, 1, 0, 1]);
        let (name, end) = parse_dns_name(&m, 12).unwrap();
        assert_eq!(name, "example.com");
        assert_eq!(end, m.len());
    }

    #[test]
    fn dhcp_offers_guest_ip() {
        let stack = Stack::new(GUEST_MAC, false);
        let bootp = bootp_discover(GUEST_MAC);
        let frame = stack.handle_dhcp(&bootp).expect("an OFFER frame");
        // Ethernet(14) + IPv4(20) + UDP(8) = 42, then BOOTP; yiaddr at +16.
        assert_eq!(frame[42], 2, "op = reply");
        assert_eq!(
            &frame[42 + 16..42 + 20],
            &[10, 0, 2, 15],
            "yiaddr = guest IP"
        );
    }

    // NOERROR with no answer record tells a resolver the name has no address.
    #[test]
    fn dns_question_gets_a_reply_with_no_answer() {
        // id 0xbeef, one question: `example.com`, type A, class IN.
        let mut query = vec![0xbe, 0xef, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        let question = b"\x07example\x03com\x00\x00\x01\x00\x01";
        query.extend_from_slice(question);

        let stack = Stack::new(GUEST_MAC, false);
        let mut events = Vec::new();
        let frame = stack
            .handle_dns(GUEST_IP, 1234, &query, &mut events)
            .expect("a reply");
        // Ethernet (14), IPv4 (20) and UDP (8) headers precede the message.
        let dns = &frame[42..];
        assert_eq!(&dns[0..2], &[0xbe, 0xef], "id");
        assert_eq!(dns[2] & 0x80, 0x80, "a response");
        assert_eq!(dns[3] & 0x0f, 0, "NOERROR");
        assert_eq!(&dns[4..6], &[0, 1], "one question");
        assert_eq!(&dns[6..8], &[0, 0], "no answer record");
        assert_eq!(&dns[12..], question);
        assert!(matches!(
            events.as_slice(),
            [CapturedEvent::NetFlow { dns: Some(name), .. }] if name == "example.com"
        ));
    }

    /// Returns the source and the lease flag of each record the stack takes
    /// for a UDP datagram that `src` sends to `dst`:`dport`.
    fn stub_flags(
        src: Ipv4Addr,
        dst: Ipv4Addr,
        dport: u16,
        payload: &[u8],
    ) -> Vec<(Ipv4Addr, Option<bool>)> {
        let stack = Stack::new(GUEST_MAC, false);
        let udp = udp_datagram(1234, dport, payload);
        let ip = ipv4_packet(src, dst, IP_UDP, &udp);
        let mut events = Vec::new();
        let _ = stack.handle_frame(&eth_frame(OUR_MAC, GUEST_MAC, ETH_IPV4, &ip), &mut events);
        events
            .into_iter()
            .filter_map(|event| match event {
                CapturedEvent::NetFlow {
                    src, src_leased, ..
                } => Some((src, src_leased)),
                _ => None,
            })
            .collect()
    }

    // The stack leases 10.0.2.15 itself, so each record says whether the guest
    // sent from it. The DNS record keeps the source on the wire too.
    #[test]
    fn the_stub_ledger_flags_a_source_it_did_not_lease() {
        let other = Ipv4Addr::new(10, 0, 2, 99);
        let far = Ipv4Addr::new(1, 2, 3, 4);
        assert_eq!(
            stub_flags(GUEST_IP, far, 9999, b"x"),
            [(GUEST_IP, Some(true))]
        );
        assert_eq!(stub_flags(other, far, 9999, b"x"), [(other, Some(false))]);

        let mut query = vec![0xbe, 0xef, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
        query.extend_from_slice(b"\x07example\x03com\x00\x00\x01\x00\x01");
        assert_eq!(
            stub_flags(GUEST_IP, DNS_IP, 53, &query),
            [(GUEST_IP, Some(true))]
        );
        assert_eq!(
            stub_flags(other, DNS_IP, 53, &query),
            [(other, Some(false))]
        );
    }

    // A DHCP client sends from 0.0.0.0 before it has a lease, which is neither
    // the lease nor a forged source.
    #[test]
    fn dhcp_client_traffic_from_the_unspecified_address_has_no_lease_flag() {
        let unspecified = Ipv4Addr::UNSPECIFIED;
        assert_eq!(
            stub_flags(
                unspecified,
                Ipv4Addr::BROADCAST,
                67,
                &bootp_discover(GUEST_MAC)
            ),
            [(unspecified, None)],
            "the stack flags its own DHCP DISCOVER"
        );
    }

    // The offset `parse_dns_name` reports slices the question back into the
    // reply, so one past the end of the message would panic the thread that
    // serves the guest.
    #[test]
    fn dns_question_without_type_and_class_is_refused() {
        let mut truncated = vec![0u8; 12];
        truncated.push(0); // root label, and then nothing
        assert_eq!(parse_dns_name(&truncated, 12), None);

        let stack = Stack::new(GUEST_MAC, false);
        assert_eq!(
            stack.handle_dns(GUEST_IP, 1234, &truncated, &mut Vec::new()),
            None
        );
    }
}
