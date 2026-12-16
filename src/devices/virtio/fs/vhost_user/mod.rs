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

//! virtio-fs for the Linux backends, served by an out-of-process vhost-user
//! daemon.
//!
//! On Linux an export is served by a vhost-user daemon the caller runs, such as
//! `virtiofsd`. The daemon maps guest RAM through the memfd that backs it and
//! walks the virtqueues in its own process. What stays here is the device the
//! virtio-mmio transport serves: the features the daemon offers, the
//! configuration space, and the handshake that hands the rings to the daemon.
//! The daemon signals a used buffer on a queue's call eventfd. Where the
//! device's interrupt takes an irqfd, KVM delivers that signal to the guest.
//! Elsewhere a thread per queue reads it and raises the interrupt.
//!
//! The split costs one thing. A request the daemon serves never crosses this
//! process, so the file-level events the macOS device captures have no
//! counterpart here. The block and network boundaries are unaffected.

/// Length of the tag field in the virtio-fs config space.
pub const TAG_LEN: usize = 36;

/// Size of the virtio-fs config space, the tag and the request-queue count.
pub const CONFIG_LEN: usize = TAG_LEN + 4;

/// Feature bits the guest may negotiate, before intersecting with what the
/// daemon offers.
///
/// Bit 28 is `VIRTIO_RING_F_INDIRECT_DESC` and bit 29
/// `VIRTIO_RING_F_EVENT_IDX`, which the daemon serves, since it walks the
/// rings.
pub const GUEST_FEATURES: u64 = (1 << 28) | (1 << 29);

/// Returns the virtio-fs config space for `tag`, which is the NUL-padded
/// mount tag followed by the request-queue count.
///
/// A tag longer than [`TAG_LEN`] is truncated. The guest mounts what it reads
/// here, so a truncated tag is still a usable one.
#[must_use]
pub fn config_space(tag: &str, request_queues: u32) -> Vec<u8> {
    let mut out = vec![0u8; CONFIG_LEN];
    let bytes = tag.as_bytes();
    let len = bytes.len().min(TAG_LEN);
    out[..len].copy_from_slice(&bytes[..len]);
    out[TAG_LEN..].copy_from_slice(&request_queues.to_le_bytes());
    out
}

/// Returns the virtqueue count for a device with `request_queues` request
/// queues, counting the hiprio queue the spec puts first.
#[must_use]
pub fn queue_count(request_queues: usize) -> usize {
    request_queues + 1
}

// The device needs the `vhost` crate, which only the Linux build has.
#[cfg(target_os = "linux")]
pub use self::device::{
    attach, connect_waiting, shut_down, Export, ShutdownFds, VhostUserFs, SOCKET_WAIT,
};

#[cfg(target_os = "linux")]
mod device;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_space_carries_the_tag_and_the_queue_count() {
        let config = config_space("shared", 1);
        assert_eq!(config.len(), CONFIG_LEN);
        assert_eq!(&config[..6], b"shared");
        assert!(config[6..TAG_LEN].iter().all(|&b| b == 0));
        assert_eq!(&config[TAG_LEN..], &1u32.to_le_bytes());
    }

    // A tag the guest can still mount beats a config space that runs past its
    // own length.
    #[test]
    fn overlong_tag_is_truncated() {
        let tag = "t".repeat(TAG_LEN + 10);
        let config = config_space(&tag, 1);
        assert_eq!(config.len(), CONFIG_LEN);
        assert!(config[..TAG_LEN].iter().all(|&b| b == b't'));
    }

    #[test]
    fn the_hiprio_queue_is_counted() {
        assert_eq!(queue_count(1), 2);
        assert_eq!(queue_count(4), 5);
    }
}
