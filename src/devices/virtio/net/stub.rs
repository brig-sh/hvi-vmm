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

//! The built-in stub stack's name, its addresses and its DNS parsing.

use std::net::Ipv4Addr;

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
pub(super) const DNS_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 2, 3);

/// The stderr line for a guest's DNS query.
///
/// The name is the guest's bytes, and stderr is often the operator's
/// terminal, where an ESC or BEL in a label would act as an escape sequence.
/// The name is printed escaped, so the line holds printable ASCII and the
/// CR LF around it. The ledger and the host lookup take the name as is.
pub(super) fn dns_query_line(name: &str) -> String {
    format!("\r\n[virtio-net] dns query {}\r\n", name.escape_default())
}

/// Parses a DNS name starting at `off`, returning the dotted name and the
/// offset just past the question's type+class fields.
pub(super) fn parse_dns_name(msg: &[u8], off: usize) -> Option<(String, usize)> {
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
    // A question is the name followed by QTYPE and QCLASS. Report the end
    // only when those four bytes are really there: the caller slices the
    // question out of the message with this offset, so a name that runs to
    // the end of a truncated message would take the slice past it.
    let qend = i.checked_add(4)?;
    if qend > msg.len() {
        return None;
    }
    Some((name, qend))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A guest chooses the bytes of a DNS label, and the query name is
    /// printed to stderr. Between its CR LF the line must hold printable ASCII
    /// only, so a label holding an escape sequence cannot reach the operator's
    /// terminal as one.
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
}
