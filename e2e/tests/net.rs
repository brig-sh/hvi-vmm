// Copyright (c) 2026, NOFire AI
//
// Licensed under the Apache License, Version 2.0 (the "License"); you may not
// use this file except in compliance with the License. You may obtain a copy of
// the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS, WITHOUT
// WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the
// License for the specific language governing permissions and limitations under
// the License.

//! The guest's network, through each of hvi's three modes: the built-in stub
//! stack, a gvisor-tap-vsock gateway, and a Linux tap.

use std::io::{Read, Write};
use std::net::{Ipv4Addr, TcpListener};
use std::thread::JoinHandle;
use std::time::Duration;

use hvi_e2e::{accept_guest, pattern, scratch_dir, sha256, Gateway, Suite, Vm};

/// A locally administered MAC address for the tests that set one.
const MAC: &str = "52:54:00:e2:e0:01";

/// Returns the MAC address of the guest's `eth0`.
fn guest_mac(vm: &Vm) -> String {
    vm.sh("cat /sys/class/net/eth0/address")
        .assert_success()
        .stdout
        .trim()
        .to_string()
}

/// Spawns a thread that accepts one connection on `listener` and reads it to
/// its end.
fn receive_one(listener: TcpListener) -> JoinHandle<Vec<u8>> {
    std::thread::spawn(move || {
        let mut stream = accept_guest(&listener);
        stream
            .set_read_timeout(Some(Suite::get().timeout(Duration::from_secs(30))))
            .unwrap();
        let mut bytes = Vec::new();
        stream.read_to_end(&mut bytes).unwrap();
        bytes
    })
}

/// Spawns a thread that accepts one connection on `listener` and writes `bytes`
/// to it.
fn send_one(listener: TcpListener, bytes: Vec<u8>) -> JoinHandle<()> {
    std::thread::spawn(move || {
        let mut stream = accept_guest(&listener);
        stream.write_all(&bytes).unwrap();
    })
}

/// Checks that 4 MiB sent from the guest to a listener on `host`, and 4 MiB
/// sent back, arrive whole.
///
/// `listen` is the address the host binds. It differs from `host` when a
/// gateway forwards the connection.
fn transfers_both_ways(vm: &Vm, host: Ipv4Addr, listen: Ipv4Addr) {
    let to_host = TcpListener::bind((listen, 0)).unwrap();
    let port = to_host.local_addr().unwrap().port();
    let received = receive_one(to_host);
    let sent_digest = vm
        .sh(&format!(
            "dd if=/dev/urandom of=/tmp/out bs=1M count=4 2>/dev/null && \
             nc -w 10 {host} {port} < /tmp/out && sha256sum /tmp/out"
        ))
        .assert_success()
        .stdout;
    let received = received.join().unwrap();
    assert!(
        sent_digest.starts_with(&sha256(&received)),
        "the host received {} bytes that differ from what the guest sent",
        received.len()
    );

    let to_guest = TcpListener::bind((listen, 0)).unwrap();
    let port = to_guest.local_addr().unwrap().port();
    let bytes = pattern(4 << 20, 7);
    let digest = sha256(&bytes);
    let sender = send_one(to_guest, bytes);
    let received_digest = vm
        .sh(&format!(
            "nc -w 10 {host} {port} > /tmp/in; sha256sum /tmp/in"
        ))
        .assert_success()
        .stdout;
    sender.join().unwrap();
    assert!(
        received_digest.starts_with(&digest),
        "the guest received different bytes: {received_digest}"
    );
}

#[test]
fn no_network_flag_means_no_nic() {
    let vm = Vm::builder().boot();
    let missing = vm.sh("test ! -e /sys/class/net/eth0");
    vm.power_off();
    missing.assert_success();
}

mod stub {
    use super::*;

    #[test]
    fn dhcp_gives_the_documented_lease() {
        let vm = Vm::builder().net_stub().boot();
        let lease = vm.dhcp();
        let resolv = vm.sh("cat /etc/resolv.conf").assert_success().stdout;
        vm.power_off();
        assert!(lease.contains("inet 10.0.2.15/24"), "{lease}");
        assert!(lease.contains("default via 10.0.2.2"), "{lease}");
        assert!(resolv.contains("nameserver 10.0.2.3"), "{resolv}");
    }

    #[test]
    fn gateway_answers_ping_and_no_other_address_does() {
        let vm = Vm::builder().net_stub().boot();
        vm.dhcp();
        let gateway = vm.sh("ping -c 3 -W 2 10.0.2.2");
        let other = vm.sh("ping -c 1 -W 1 10.0.2.9");
        vm.power_off();
        gateway.assert_success();
        assert!(
            !other.is_success(),
            "an address the stub does not own answered"
        );
    }

    #[test]
    fn tcp_is_recorded_and_not_forwarded() {
        let vm = Vm::builder().net_stub().boot();
        vm.dhcp();
        let connect = vm.sh("nc -w 2 10.0.2.2 8080 < /dev/null");
        let ended = vm.power_off();
        assert!(
            !connect.is_success(),
            "a TCP connection through the stub succeeded"
        );
        assert!(
            ended.ledger.records_from("net").any(|record| {
                let flow = &record["payload"]["five_tuple"];
                flow["proto"] == 6 && flow["dst_port"] == 8080
            }),
            "the ledger has no record of the connection\n{}",
            ended.context()
        );
    }

    #[test]
    fn packets_are_logged_only_under_the_trace_switch() {
        for traced in [false, true] {
            let builder = Vm::builder().net_stub();
            let vm = if traced {
                builder.env("HVI_NET_TRACE", "1")
            } else {
                builder.env_remove("HVI_NET_TRACE")
            }
            .boot();
            vm.dhcp();
            vm.sh("ping -c 1 -W 2 10.0.2.2").assert_success();
            let ended = vm.power_off();
            assert_eq!(
                ended.stderr.contains("[virtio-net] icmp echo"),
                traced,
                "{}",
                ended.context()
            );
        }
    }

    // busybox's nslookup exits 0 on a reply with no answer, so the test reads
    // what it prints.
    #[test]
    fn dns_question_is_recorded_and_hvi_keeps_running() {
        let vm = Vm::builder().net_stub().boot();
        vm.dhcp();
        let lookup = vm
            .sh("nslookup hvi-e2e.example 10.0.2.3 2>&1; true")
            .assert_success();
        let printed = &lookup.stdout;
        assert!(printed.contains("Non-authoritative answer:"), "{printed}");
        // The messages are matched in lowercase: busybox prints "server can't
        // find" for an error from the server, and "Can't find" for a reply it
        // cannot parse.
        let lowercase = printed.to_lowercase();
        for unexpected in ["name:", "can't find", "timed out"] {
            assert!(!lowercase.contains(unexpected), "{printed}");
        }
        vm.sh("true").assert_success();
        let ended = vm.power_off();
        assert!(
            ended
                .ledger
                .records_from("net")
                .any(|record| record["payload"]["dns"] == "hvi-e2e.example"),
            "the ledger has no record of the question\n{}",
            ended.context()
        );
    }

    #[test]
    fn mac_is_the_one_given() {
        let vm = Vm::builder().net_stub().net_mac(MAC).boot();
        let mac = guest_mac(&vm);
        vm.power_off();
        assert_eq!(mac, MAC);
    }

    // The guest lists the features its driver accepted as a string of bits, the
    // first for feature 0. `VIRTIO_RING_F_EVENT_IDX` is feature 29.
    #[test]
    fn driver_accepts_event_idx() {
        let vm = Vm::builder().net_stub().boot();
        let features = vm
            .sh("cat /sys/class/net/eth0/device/features")
            .assert_success()
            .stdout;
        vm.power_off();
        assert_eq!(
            features.trim().as_bytes().get(29),
            Some(&b'1'),
            "{features}"
        );
    }

    #[test]
    fn deprecated_net_flag_attaches_the_stub_with_a_note() {
        let vm = Vm::builder().arg("--net").boot();
        let lease = vm.dhcp();
        let ended = vm.power_off();
        assert!(lease.contains("inet 10.0.2.15/24"), "{lease}");
        assert!(
            ended.stderr.contains("--net is now --net-stub"),
            "{}",
            ended.context()
        );
    }
}

mod gateway {
    use super::*;

    #[test]
    fn dhcp_gives_an_address_from_the_gateway() {
        let gateway = Gateway::start();
        let vm = Vm::builder().net_gateway(&gateway).boot();
        let lease = vm.dhcp();
        vm.power_off();
        assert!(
            lease.contains(&format!("inet {}", Gateway::SUBNET_PREFIX)),
            "{lease}"
        );
        assert!(
            lease.contains(&format!("default via {}", Gateway::ADDRESS)),
            "{lease}"
        );
    }

    #[test]
    fn guest_and_host_exchange_data() {
        let gateway = Gateway::start();
        let vm = Vm::builder().net_gateway(&gateway).boot();
        vm.dhcp();
        transfers_both_ways(&vm, Gateway::HOST, Ipv4Addr::LOCALHOST);
        vm.power_off();
    }

    #[test]
    fn dns_is_answered_by_the_gateway() {
        let gateway = Gateway::start();
        let vm = Vm::builder().net_gateway(&gateway).boot();
        vm.dhcp();
        let answer = vm.sh(&format!(
            "nslookup gateway.containers.internal {}",
            Gateway::ADDRESS
        ));
        vm.power_off();
        let answer = answer.assert_success();
        // nslookup prints the server it asked, the gateway, before the answer,
        // so only an address under the answer's `Name:` line counts.
        let resolved = answer
            .stdout
            .split_once("Name:")
            .map(|(_, after)| after)
            .unwrap_or_default()
            .lines()
            .filter_map(|line| line.strip_prefix("Address:"))
            .any(|address| address.trim() == Gateway::ADDRESS.to_string());
        assert!(
            resolved,
            "the name did not resolve to the gateway\n{}",
            answer.stdout
        );
    }

    #[test]
    fn mac_is_the_one_given() {
        let gateway = Gateway::start();
        let vm = Vm::builder().net_gateway(&gateway).net_mac(MAC).boot();
        let mac = guest_mac(&vm);
        vm.power_off();
        assert_eq!(mac, MAC);
    }

    #[test]
    fn missing_socket_is_refused_and_named() {
        let missing = scratch_dir().join("missing.sock");
        Vm::builder()
            .arg("--net-gateway")
            .arg(&missing)
            .spawn()
            .wait(Duration::from_secs(10))
            .assert_refused("missing.sock: connecting to the gateway");
    }

    // A path past the platform's `sockaddr_un` limit cannot be connected to.
    #[test]
    fn socket_path_too_long_is_refused() {
        let long = scratch_dir().join(format!("{}.sock", "x".repeat(120)));
        Vm::builder()
            .arg("--net-gateway")
            .arg(&long)
            .spawn()
            .wait(Duration::from_secs(10))
            .assert_refused("connecting to the gateway");
    }

    #[test]
    fn wins_over_the_stub() {
        let gateway = Gateway::start();
        let vm = Vm::builder().net_gateway(&gateway).net_stub().boot();
        let lease = vm.dhcp();
        vm.power_off();
        assert!(
            lease.contains(&format!("inet {}", Gateway::SUBNET_PREFIX)),
            "{lease}"
        );
    }

    #[test]
    fn killed_gateway_leaves_the_guest_running() {
        let mut gateway = Gateway::start();
        let vm = Vm::builder().net_gateway(&gateway).boot();
        vm.dhcp();
        gateway.kill();
        vm.sh(&format!(
            "ping -c 2 -W 1 {} >/dev/null 2>&1; true",
            Gateway::ADDRESS
        ))
        .assert_success();
        vm.sh("true").assert_success();
        vm.power_off();
    }

    // The guest turns the carrier off once its driver has handled the
    // notification, so the test waits for it, up to the guest command's
    // timeout.
    #[test]
    fn killed_gateway_takes_the_link_down_and_is_recorded() {
        let mut gateway = Gateway::start();
        let vm = Vm::builder().net_gateway(&gateway).boot();
        vm.dhcp();
        gateway.kill();
        let down =
            vm.sh("while [ \"$(cat /sys/class/net/eth0/carrier)\" != 0 ]; do sleep 0.05; done");
        let ended = vm.power_off();
        assert!(
            down.is_success(),
            "the carrier stayed on\n{}",
            ended.context()
        );
        let lost: Vec<_> = ended
            .ledger
            .records_from("vmm.net_lost")
            .map(|record| &record["payload"])
            .collect();
        assert_eq!(
            lost,
            [&serde_json::json!({ "backend": "gateway" })],
            "{}",
            ended.context()
        );
    }

    // A ping goes out whether or not it is answered, so 4000 large ones fill
    // the socket to the stopped gateway many times over. The ping before the
    // stop puts the gateway's MAC in the guest's ARP cache. Without it, the
    // guest would hold every ping back waiting for an ARP reply. Once the
    // gateway reads again, the guest's traffic goes on.
    #[test]
    fn stalled_gateway_leaves_the_guest_running() {
        let gateway = Gateway::start();
        let vm = Vm::builder().net_gateway(&gateway).boot();
        vm.dhcp();
        vm.sh(&format!("ping -c 1 -W 2 {}", Gateway::ADDRESS))
            .assert_success();
        gateway.signal(libc::SIGSTOP);
        vm.sh(&format!(
            "ping -q -c 4000 -s 1400 -i 0.001 {} >/dev/null 2>&1; true",
            Gateway::ADDRESS
        ))
        .assert_success();
        vm.sh("true").assert_success();
        gateway.signal(libc::SIGCONT);
        vm.sh(&format!("ping -c 5 -W 2 {}", Gateway::ADDRESS))
            .assert_success();
        vm.power_off();
    }
}

#[cfg(target_os = "linux")]
mod tap {
    use std::net::TcpStream;
    use std::time::Instant;

    use super::*;

    #[test]
    fn guest_and_host_exchange_data() {
        let tap = Suite::get().tap();
        let vm = Vm::builder().net_tap(&tap.name).boot();
        tap.configure_guest(&vm);
        vm.sh(&format!("ping -c 3 -W 2 {}", tap.host))
            .assert_success();
        transfers_both_ways(&vm, tap.host, tap.host);
        vm.power_off();
    }

    /// The `TUNSETOFFLOAD` flags a VMM that offered the guest checksum and TCP
    /// segmentation offload leaves on a tap.
    const CSUM_AND_TSO: libc::c_uint = libc::TUN_F_CSUM | libc::TUN_F_TSO4 | libc::TUN_F_TSO6;

    /// A tap whose offloads are turned off when the value is dropped.
    struct OffloadGuard<'a>(&'a str);

    impl<'a> OffloadGuard<'a> {
        /// Returns the tap named `name` with its offloads set to `flags`.
        ///
        /// # Panics
        ///
        /// Panics if the tap cannot be attached or refuses the flags.
        fn new(name: &'a str, flags: libc::c_uint) -> Self {
            Self::set_offload(name, flags).unwrap();
            Self(name)
        }

        /// Sets the offloads of the tap named `name` to `flags`, through a
        /// descriptor of its own that it closes.
        ///
        /// # Errors
        ///
        /// Errors if the tap cannot be attached or refuses the flags.
        fn set_offload(name: &str, flags: libc::c_uint) -> std::io::Result<()> {
            use std::os::fd::AsRawFd;

            /// `struct ifreq`: an `IFNAMSIZ`-byte name followed by a 24-byte
            /// union.
            #[repr(C)]
            struct IfReq {
                name: [u8; libc::IFNAMSIZ],
                flags: i16,
                _pad: [u8; 22],
            }
            let tun = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open("/dev/net/tun")?;
            let mut req = IfReq {
                name: [0; libc::IFNAMSIZ],
                flags: (libc::IFF_TAP | libc::IFF_NO_PI | libc::IFF_VNET_HDR) as i16,
                _pad: [0; 22],
            };
            req.name[..name.len()].copy_from_slice(name.as_bytes());
            let fd = tun.as_raw_fd();
            // SAFETY: fd is a tun character device and req is a correctly
            // shaped ifreq.
            if unsafe { libc::ioctl(fd, libc::TUNSETIFF, std::ptr::addr_of_mut!(req)) } < 0 {
                return Err(std::io::Error::last_os_error());
            }
            // SAFETY: fd is an attached tap, and the request takes its flags by
            // value.
            if unsafe { libc::ioctl(fd, libc::TUNSETOFFLOAD, libc::c_ulong::from(flags)) } < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        }
    }

    impl Drop for OffloadGuard<'_> {
        fn drop(&mut self) {
            // The drop can run in a failed test, where a second panic would
            // hide the first.
            let _ = Self::set_offload(self.0, 0);
        }
    }

    // A tap that outlives its user keeps the offloads that user set. With them
    // on, the host leaves each TCP checksum to the tap's reader, and a guest
    // that was offered no offload drops the segment.
    #[test]
    fn guest_and_host_exchange_data_on_a_tap_left_with_offloads() {
        let tap = Suite::get().tap();
        // The tests that follow use the same tap.
        let _guard = OffloadGuard::new(&tap.name, CSUM_AND_TSO);
        let vm = Vm::builder().net_tap(&tap.name).boot();
        tap.configure_guest(&vm);
        transfers_both_ways(&vm, tap.host, tap.host);
        vm.power_off();
    }

    #[test]
    fn host_connects_to_a_guest_listener() {
        let tap = Suite::get().tap();
        let vm = Vm::builder().net_tap(&tap.name).boot();
        tap.configure_guest(&vm);
        vm.sh("(nc -l -p 5555 > /tmp/in) >/dev/null 2>&1 &")
            .assert_success();
        let bytes = pattern(1 << 20, 8);
        let deadline = Instant::now() + Suite::get().timeout(Duration::from_secs(5));
        let mut stream = loop {
            match TcpStream::connect((tap.guest(), 5555)) {
                Ok(stream) => break stream,
                Err(e) if Instant::now() >= deadline => {
                    panic!("connecting to the guest's listener: {e}")
                }
                Err(_) => std::thread::sleep(Duration::from_millis(100)),
            }
        };
        stream.write_all(&bytes).unwrap();
        drop(stream);
        let digest = vm.file_sha256("/tmp/in", bytes.len());
        vm.power_off();
        assert!(
            digest.starts_with(&sha256(&bytes)),
            "the guest has {digest}"
        );
    }

    #[test]
    fn host_sees_the_mac_given() {
        let tap = Suite::get().tap();
        let vm = Vm::builder().net_tap(&tap.name).net_mac(MAC).boot();
        tap.configure_guest(&vm);
        vm.sh(&format!("ping -c 1 -W 2 {}", tap.host))
            .assert_success();
        let neighbors = std::process::Command::new("ip")
            .args(["neigh", "show", "dev", &tap.name])
            .output()
            .unwrap();
        vm.power_off();
        let neighbors = String::from_utf8_lossy(&neighbors.stdout);
        assert!(
            neighbors.contains(&format!("{} lladdr {MAC}", tap.guest())),
            "{neighbors}"
        );
    }

    #[test]
    fn wins_over_the_gateway_and_the_stub() {
        let tap = Suite::get().tap();
        let gateway = Gateway::start();
        let vm = Vm::builder()
            .net_stub()
            .net_gateway(&gateway)
            .net_tap(&tap.name)
            .boot();
        tap.configure_guest(&vm);
        vm.sh(&format!("ping -c 2 -W 2 {}", tap.host))
            .assert_success();
        vm.power_off();
    }

    #[test]
    fn unusable_tap_is_refused_and_named() {
        Vm::builder()
            .net_tap("hvi-e2e-nope")
            .spawn()
            .wait(Duration::from_secs(10))
            .assert_refused("hvi-e2e-nope");
    }

    #[test]
    fn name_longer_than_fifteen_bytes_is_refused() {
        Vm::builder()
            .net_tap("hvi-e2e-much-too-long")
            .spawn()
            .wait(Duration::from_secs(10))
            .assert_refused("tap name must be 1..15 bytes");
    }
}
