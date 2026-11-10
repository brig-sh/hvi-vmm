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

//! The flow record of a frame the guest transmits.

use std::net::Ipv4Addr;

use super::dhcp;
use super::packet::{ETH_IPV4, IP_ICMP, IP_TCP, IP_UDP};
use crate::events::CapturedEvent;

/// Returns the record of one IPv4 flow, with no TLS server name.
///
/// `leased` is the address leased to the guest, or `None` while the device has
/// seen no lease. The record says whether `src` is that address.
#[allow(clippy::too_many_arguments)]
pub(super) fn net_flow(
    proto: u8,
    src: Ipv4Addr,
    src_port: u16,
    dst: Ipv4Addr,
    dst_port: u16,
    bytes: u64,
    dns: Option<String>,
    leased: Option<Ipv4Addr>,
) -> CapturedEvent {
    CapturedEvent::NetFlow {
        proto,
        src,
        src_port,
        dst,
        dst_port,
        bytes,
        dns,
        sni: None,
        src_leased: dhcp::src_leased(src, leased),
    }
}

/// Returns the flow record of a frame the guest transmits, or `None` when the
/// frame is not an IPv4 TCP, UDP or ICMP packet, or is cut short.
///
/// The record holds the five-tuple, and for a TLS ClientHello the server name.
/// It says whether the source is `leased`, the address leased to the guest.
pub(super) fn observe(frame: &[u8], leased: Option<Ipv4Addr>) -> Option<CapturedEvent> {
    if frame.len() < 14 || u16::from_be_bytes([frame[12], frame[13]]) != ETH_IPV4 {
        return None;
    }
    let ip = &frame[14..];
    if ip.len() < 20 {
        return None;
    }
    let ihl = ((ip[0] & 0x0f) as usize) * 4;
    let proto = ip[9];
    let src = Ipv4Addr::new(ip[12], ip[13], ip[14], ip[15]);
    let dst = Ipv4Addr::new(ip[16], ip[17], ip[18], ip[19]);
    let l4 = ip.get(ihl..)?;
    match proto {
        IP_TCP if l4.len() >= 20 => {
            let sport = u16::from_be_bytes([l4[0], l4[1]]);
            let dport = u16::from_be_bytes([l4[2], l4[3]]);
            let data_off = ((l4[12] >> 4) as usize) * 4;
            let sni = l4.get(data_off..).and_then(parse_tls_sni);
            Some(CapturedEvent::NetFlow {
                proto,
                src,
                src_port: sport,
                dst,
                dst_port: dport,
                bytes: l4.len() as u64,
                dns: None,
                sni,
                src_leased: dhcp::src_leased(src, leased),
            })
        }
        IP_UDP if l4.len() >= 8 => {
            let sport = u16::from_be_bytes([l4[0], l4[1]]);
            let dport = u16::from_be_bytes([l4[2], l4[3]]);
            Some(net_flow(
                IP_UDP,
                src,
                sport,
                dst,
                dport,
                l4.len() as u64,
                None,
                leased,
            ))
        }
        IP_ICMP => Some(net_flow(
            IP_ICMP,
            src,
            0,
            dst,
            0,
            l4.len() as u64,
            None,
            leased,
        )),
        _ => None,
    }
}

/// Best-effort TLS SNI from a TCP payload that begins with a TLS ClientHello.
/// Fully bounds-checked: any inconsistency (including a ClientHello split
/// across TCP segments) returns `None` rather than misreading.
fn parse_tls_sni(rec: &[u8]) -> Option<String> {
    // TLS record: content_type(1)=0x16 handshake, version(2), length(2).
    if rec.len() < 5 || rec[0] != 0x16 {
        return None;
    }
    let body = rec.get(5..)?;
    // Handshake: msg_type(1)=0x01 ClientHello, length(3).
    if body.len() < 4 || body[0] != 0x01 {
        return None;
    }
    // Skip: handshake header(4) + client_version(2) + random(32).
    let mut p = 4usize.checked_add(2 + 32)?;
    let sid = *body.get(p)? as usize; // session_id
    p = p.checked_add(1 + sid)?;
    let cs = u16::from_be_bytes([*body.get(p)?, *body.get(p + 1)?]) as usize; // cipher suites
    p = p.checked_add(2 + cs)?;
    let cm = *body.get(p)? as usize; // compression methods
    p = p.checked_add(1 + cm)?;
    let ext_total = u16::from_be_bytes([*body.get(p)?, *body.get(p + 1)?]) as usize;
    p += 2;
    let ext_end = p.checked_add(ext_total)?.min(body.len());
    while p + 4 <= ext_end {
        let etype = u16::from_be_bytes([body[p], body[p + 1]]);
        let elen = u16::from_be_bytes([body[p + 2], body[p + 3]]) as usize;
        let data = body.get(p + 4..p + 4 + elen)?;
        if etype == 0 {
            // server_name extension: list_len(2), name_type(1), name_len(2),
            // name.
            if data.len() >= 5 && data[2] == 0 {
                let nlen = u16::from_be_bytes([data[3], data[4]]) as usize;
                let name = data.get(5..5 + nlen)?;
                if !name.is_empty() && name.iter().all(u8::is_ascii_graphic) {
                    return Some(String::from_utf8_lossy(name).into_owned());
                }
            }
            return None;
        }
        p += 4 + elen;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tls_sni_extracted_from_client_hello() {
        // Build a minimal ClientHello for "example.com" with only the SNI ext.
        let host = b"example.com";
        let mut sni_ext = Vec::new();
        sni_ext.extend_from_slice(&(host.len() as u16 + 3).to_be_bytes()); // list len
        sni_ext.push(0); // name type = host_name
        sni_ext.extend_from_slice(&(host.len() as u16).to_be_bytes());
        sni_ext.extend_from_slice(host);
        let mut ext = Vec::new();
        ext.extend_from_slice(&0u16.to_be_bytes()); // ext type 0 (server_name)
        ext.extend_from_slice(&(sni_ext.len() as u16).to_be_bytes());
        ext.extend_from_slice(&sni_ext);

        let mut hs = Vec::new();
        hs.extend_from_slice(&[0x03, 0x03]); // client_version
        hs.extend_from_slice(&[0u8; 32]); // random
        hs.push(0); // session_id len
        hs.extend_from_slice(&2u16.to_be_bytes()); // cipher suites len
        hs.extend_from_slice(&[0x13, 0x01]); // one suite
        hs.push(1); // compression methods len
        hs.push(0); // null compression
        hs.extend_from_slice(&(ext.len() as u16).to_be_bytes());
        hs.extend_from_slice(&ext);

        let mut body = vec![0x01]; // ClientHello
        let l = hs.len();
        body.extend_from_slice(&[(l >> 16) as u8, (l >> 8) as u8, l as u8]);
        body.extend_from_slice(&hs);

        let mut rec = vec![0x16, 0x03, 0x01]; // handshake, TLS 1.0 record
        rec.extend_from_slice(&(body.len() as u16).to_be_bytes());
        rec.extend_from_slice(&body);

        assert_eq!(parse_tls_sni(&rec).as_deref(), Some("example.com"));
        // Not a handshake / truncated -> None, never a panic.
        assert_eq!(parse_tls_sni(&[0x17, 0x03, 0x03, 0, 0]), None);
        assert_eq!(parse_tls_sni(&rec[..20]), None);
    }
}
