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

//! The virtio-fs configuration space, which both implementations serve.

/// The length of the mount tag field.
pub(crate) const TAG_LEN: usize = 36;

/// The length of the configuration space, which holds the tag and the count of
/// request queues.
const CONFIG_LEN: usize = TAG_LEN + 4;

/// Returns the configuration space for `tag`, which is the NUL-padded mount tag
/// followed by the count of request queues.
///
/// A tag longer than [`TAG_LEN`] is truncated. The guest mounts what it reads
/// here, so a truncated tag is still a usable one.
#[must_use]
pub(crate) fn encode(tag: &str, request_queues: u32) -> Vec<u8> {
    let mut out = vec![0u8; CONFIG_LEN];
    let bytes = tag.as_bytes();
    let len = bytes.len().min(TAG_LEN);
    out[..len].copy_from_slice(&bytes[..len]);
    out[TAG_LEN..].copy_from_slice(&request_queues.to_le_bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encoding_carries_the_tag_and_the_queue_count() {
        let config = encode("shared", 1);
        assert_eq!(config.len(), CONFIG_LEN);
        assert_eq!(&config[..6], b"shared");
        assert!(config[6..TAG_LEN].iter().all(|&b| b == 0));
        assert_eq!(&config[TAG_LEN..], &1u32.to_le_bytes());
    }

    // The guest can still mount a truncated tag, and the configuration space
    // keeps its length.
    #[test]
    fn overlong_tag_is_truncated() {
        let tag = "t".repeat(TAG_LEN + 10);
        let config = encode(&tag, 1);
        assert_eq!(config.len(), CONFIG_LEN);
        assert!(config[..TAG_LEN].iter().all(|&b| b == b't'));
    }
}
