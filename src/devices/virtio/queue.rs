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

//! The split virtqueue the virtio devices share.
//!
//! A [`QueueConfig`] holds what the driver programs into one queue and checks
//! it against guest RAM. A [`Queue`] is what the device serves once the driver
//! made the queue ready: it hands out the available chains as
//! [`DescriptorChain`]s and publishes completed ones to the used ring.

use std::sync::atomic::Ordering;

use virtio_bindings::virtio_ring::VIRTIO_RING_F_EVENT_IDX;
use virtio_queue::desc::split::Descriptor;
use virtio_queue::{QueueOwnedT, QueueT};
use vm_memory::{GuestAddress, GuestMemoryMmap};

use crate::memory::GuestRam;

/// Descriptor flags, which the tests write into the rings they build.
#[cfg(test)]
pub(super) const VIRTQ_DESC_F_NEXT: u16 = virtio_bindings::virtio_ring::VRING_DESC_F_NEXT as u16;
#[cfg(test)]
pub(super) const VIRTQ_DESC_F_WRITE: u16 = virtio_bindings::virtio_ring::VRING_DESC_F_WRITE as u16;
#[cfg(test)]
pub(super) const VIRTQ_DESC_F_INDIRECT: u16 =
    virtio_bindings::virtio_ring::VRING_DESC_F_INDIRECT as u16;

/// The largest queue size the in-process devices offer in the `QUEUE_NUM_MAX`
/// register.
pub(super) const QUEUE_MAX_SIZE: u16 = 256;

/// One virtqueue's driver-programmed state, and the largest size it takes.
///
/// Every field but `max_size` is driver-controlled, so the fields are private
/// and the setters check what the driver writes. `num` is stored only if it is
/// a non-zero power of two no greater than `max_size`, so [`QueueConfig::size`]
/// is a valid `u16` queue size. The check runs on the `u32` the driver wrote,
/// since `0x10000` is non-zero as a `u32` and zero as a `u16`.
pub(crate) struct QueueConfig {
    /// The largest size the driver may program.
    max_size: u16,
    /// The queue size, or 0 until the driver programs a valid one.
    num: u32,
    /// The queue the device serves, or `None` unless the driver set READY on
    /// the current programming and it passed the checks.
    queue: Option<virtio_queue::Queue>,
    /// The guest address of the descriptor table.
    desc: u64,
    /// The guest address of the avail ring.
    avail: u64,
    /// The guest address of the used ring.
    used: u64,
}

impl QueueConfig {
    /// Returns an unprogrammed queue that takes sizes up to `max_size`.
    pub(crate) fn new(max_size: u16) -> Self {
        Self {
            max_size,
            num: 0,
            queue: None,
            desc: 0,
            avail: 0,
            used: 0,
        }
    }

    /// Records the driver's queue size, ignoring anything the spec does not
    /// allow. A rejected size leaves the queue unusable rather than trusted.
    pub(crate) fn set_num(&mut self, v: u32) {
        self.num = if v != 0 && v <= u32::from(self.max_size) && v.is_power_of_two() {
            v
        } else {
            0
        };
        self.queue = None; // resizing invalidates the ring bounds we checked
    }

    /// Returns the validated ring size, or 0 when the driver has not programmed
    /// a valid one.
    pub(crate) fn size(&self) -> u16 {
        self.num as u16 // <= max_size by construction in `set_num`
    }

    /// Marks the queue ready when `v` sets READY, the size is valid, and the
    /// three rings fit inside guest RAM at the addresses the driver gave.
    ///
    /// Each ring must also sit at its virtio 1.2 (2.7) alignment: 16 bytes for
    /// the descriptor table, 2 for the avail ring and 4 for the used ring. An
    /// avail ring at address 0 is refused too, because the crate takes it for
    /// an unprogrammed queue and never serves it.
    pub(crate) fn set_ready(&mut self, v: u32, mem: &GuestRam) {
        self.queue = (v & 1 == 1 && self.avail != 0 && self.rings_fit(mem))
            .then(|| self.build())
            .flatten();
    }

    /// Returns the crate's queue for this programming, or `None` when the crate
    /// refuses the size or a ring address.
    fn build(&self) -> Option<virtio_queue::Queue> {
        let mut queue = virtio_queue::Queue::new(self.max_size).ok()?;
        queue.try_set_size(self.size()).ok()?;
        queue
            .try_set_desc_table_address(GuestAddress(self.desc))
            .ok()?;
        queue
            .try_set_avail_ring_address(GuestAddress(self.avail))
            .ok()?;
        queue
            .try_set_used_ring_address(GuestAddress(self.used))
            .ok()?;
        queue.set_ready(true);
        Some(queue)
    }

    /// Returns whether the driver made the queue ready.
    pub(crate) fn is_ready(&self) -> bool {
        self.queue.is_some()
    }

    /// Returns the address and the length in bytes of the descriptor table, the
    /// avail ring and the used ring, in that order.
    fn ring_extents(&self) -> [(u64, u64); 3] {
        ring_extents(self.size(), [self.desc, self.avail, self.used])
    }

    /// Returns whether the queue has a size and its three rings are in guest
    /// RAM.
    fn rings_fit(&self, mem: &GuestRam) -> bool {
        self.num != 0
            && self
                .ring_extents()
                .iter()
                .all(|&(address, len)| mem.contains(address, len))
    }

    pub(crate) fn set_desc_lo(&mut self, v: u32) {
        self.desc = set_lo(self.desc, v);
        self.queue = None;
    }
    pub(crate) fn set_desc_hi(&mut self, v: u32) {
        self.desc = set_hi(self.desc, v);
        self.queue = None;
    }
    pub(crate) fn set_avail_lo(&mut self, v: u32) {
        self.avail = set_lo(self.avail, v);
        self.queue = None;
    }
    pub(crate) fn set_avail_hi(&mut self, v: u32) {
        self.avail = set_hi(self.avail, v);
        self.queue = None;
    }
    pub(crate) fn set_used_lo(&mut self, v: u32) {
        self.used = set_lo(self.used, v);
        self.queue = None;
    }
    pub(crate) fn set_used_hi(&mut self, v: u32) {
        self.used = set_hi(self.used, v);
        self.queue = None;
    }
}

/// A queue the driver made ready, as its device serves it.
///
/// The device keeps its own place in both rings: the next avail entry to take
/// and the next used entry to fill. It also keeps what it last asked of the
/// driver about notifying the queue. None of them is read back from guest RAM,
/// where the guest could rewrite it.
pub(crate) struct Queue {
    /// The split virtqueue.
    inner: virtio_queue::Queue,
    /// What the device last asked of the driver about notifying the queue.
    notification_request: NotificationRequest,
    /// What a test runs on guest RAM just before the request to notify is
    /// written, where a driver may make a chain available.
    #[cfg(test)]
    enable_hook: Option<fn(&GuestRam)>,
}

/// What a device last asked of the driver about notifying a queue.
enum NotificationRequest {
    /// Not to notify, by `VRING_USED_F_NO_NOTIFY` in the used ring's flags.
    Off,
    /// To notify, by that flag left clear.
    On,
    /// To notify once the driver passes this avail entry, which the device
    /// published in `avail_event`.
    At(u16),
}

impl Queue {
    /// Returns the queue a device serves from `config`, whose rings are in
    /// `ram`, or `None` when the driver did not make the queue ready.
    ///
    /// `driver_features` are the features the driver accepted. The queue's
    /// notifications are on: the used ring's flags, where the driver may have
    /// left `VRING_USED_F_NO_NOTIFY` set, are cleared, and with
    /// `VIRTIO_RING_F_EVENT_IDX` the queue's first entry is published in
    /// `avail_event`.
    pub(crate) fn new(config: QueueConfig, ram: &GuestRam, driver_features: u64) -> Option<Self> {
        let mut inner = config.queue?;
        if driver_features & (1 << VIRTIO_RING_F_EVENT_IDX) != 0 {
            // Virtio 1.2 (2.7.10.2) has the device set the flags to 0 with the
            // feature. The crate writes them only without it.
            let _ = inner.enable_notification(ram.memory());
            inner.set_event_idx(true);
        }
        let mut queue = Self {
            inner,
            notification_request: NotificationRequest::Off,
            #[cfg(test)]
            enable_hook: None,
        };
        queue.request_notification(ram);
        Some(queue)
    }

    /// Asks the driver in `ram` to notify the queue of its next entry.
    fn request_notification(&mut self, ram: &GuestRam) {
        // The rings were checked against guest RAM when the queue was made
        // ready, so the write does not fail. A request that was not written is
        // not recorded, and the next one is written again.
        if self.inner.enable_notification(ram.memory()).is_ok() {
            self.notification_request = if self.inner.event_idx_enabled() {
                NotificationRequest::At(self.inner.next_avail())
            } else {
                NotificationRequest::On
            };
        }
    }

    /// Returns the number of entries in each ring.
    pub(crate) fn size(&self) -> u16 {
        self.inner.size()
    }

    /// Returns the next chain the driver made available, or `None` when there
    /// is none or the avail ring claims more than the queue holds.
    pub(crate) fn pop<'r>(&mut self, ram: &'r GuestRam) -> Option<DescriptorChain<'r>> {
        let inner = self.inner.pop_descriptor_chain(ram.memory())?;
        Some(DescriptorChain {
            inner,
            left: self.inner.max_size(),
            complete: false,
        })
    }

    /// Returns whether [`pop`](Self::pop) has no chain to return: the driver
    /// made none available past those popped, or the avail ring claims more
    /// than the queue holds.
    pub(crate) fn is_empty(&self, ram: &GuestRam) -> bool {
        self.inner
            .avail_idx(ram.memory(), Ordering::Acquire)
            .map_or(true, |idx| {
                let available = idx.0.wrapping_sub(self.inner.next_avail());
                available == 0 || available > self.inner.size()
            })
    }

    /// Returns the address and the length in bytes of the descriptor table, the
    /// avail ring and the used ring, in that order.
    #[cfg(target_os = "linux")]
    pub(crate) fn ring_extents(&self) -> [(u64, u64); 3] {
        ring_extents(
            self.size(),
            [
                self.inner.desc_table(),
                self.inner.avail_ring(),
                self.inner.used_ring(),
            ],
        )
    }

    /// Asks the driver not to notify the queue, until
    /// [`enable_notification`](Self::enable_notification).
    ///
    /// The request is the used ring's `VRING_USED_F_NO_NOTIFY` flag, written
    /// only when the last request was to notify. With `VIRTIO_RING_F_EVENT_IDX`
    /// there is none to write: the driver stops notifying once the device takes
    /// the entry it published. A driver may notify anyway.
    pub(crate) fn disable_notification(&mut self, ram: &GuestRam) {
        if !matches!(self.notification_request, NotificationRequest::On) {
            return;
        }
        // The used ring was checked against guest RAM when the queue was made
        // ready, so the write does not fail.
        let _ = self.inner.disable_notification(ram.memory());
        self.notification_request = NotificationRequest::Off;
    }

    /// Returns whether a chain is available, after asking the driver to notify
    /// the queue again when none is.
    ///
    /// The request is written only when the notifications are not on. The ring
    /// is read after it, so a chain the driver made available while
    /// notifications were off is found here. With a chain available the queue
    /// is left as [`disable_notification`](Self::disable_notification) leaves
    /// it, since the device knows of the chain.
    pub(crate) fn enable_notification(&mut self, ram: &GuestRam) -> bool {
        if self.is_empty(ram) {
            if self.is_notification_requested() {
                return false;
            }
            #[cfg(test)]
            if let Some(hook) = self.enable_hook {
                hook(ram);
            }
            // The crate's answer is `true` too when the avail ring claims more
            // than the queue holds, which `pop` refuses, so the ring is read
            // again.
            self.request_notification(ram);
            if self.is_empty(ram) {
                return false;
            }
        }
        self.disable_notification(ram);
        true
    }

    /// Returns the next chain as [`pop`](Self::pop) does, with the driver asked
    /// to notify the queue only when it has none.
    ///
    /// Once the device has a chain the queue is left as
    /// [`disable_notification`](Self::disable_notification) leaves it. With
    /// none, the driver is asked to notify as
    /// [`enable_notification`](Self::enable_notification) does, and a chain
    /// found then is returned.
    pub(crate) fn pop_or_enable_notification<'r>(
        &mut self,
        ram: &'r GuestRam,
    ) -> Option<DescriptorChain<'r>> {
        if let Some(chain) = self.pop(ram) {
            self.disable_notification(ram);
            return Some(chain);
        }
        if self.enable_notification(ram) {
            self.pop(ram)
        } else {
            None
        }
    }

    /// Returns whether the device's last request has the driver notify the
    /// queue of its next entry.
    ///
    /// A published entry counts only while it is the queue's next one, since
    /// the driver notifies only when it passes that entry.
    fn is_notification_requested(&self) -> bool {
        match self.notification_request {
            NotificationRequest::Off => false,
            NotificationRequest::On => true,
            NotificationRequest::At(entry) => entry == self.inner.next_avail(),
        }
    }

    /// Returns whether the driver wants a used-buffer notification for the
    /// chains put on the used ring in `ram` since the last call.
    ///
    /// With `VIRTIO_RING_F_EVENT_IDX` it does when one of them is the entry it
    /// published in `used_event`. Without the feature it always does: the
    /// device does not read `VRING_AVAIL_F_NO_INTERRUPT`. Each call starts the
    /// count again, so the caller sends the notification after a `true`.
    pub(crate) fn needs_used_buffer_notification(&mut self, ram: &GuestRam) -> bool {
        // The avail ring was checked against guest RAM when the queue was made
        // ready, so the read does not fail.
        self.inner.needs_notification(ram.memory()).unwrap_or(true)
    }

    /// Puts the chain [`pop`](Self::pop) returned last back at the front of the
    /// queue, so the next `pop` returns it again.
    pub(crate) fn undo_pop(&mut self) {
        self.inner.go_to_previous_position();
    }

    /// Puts chain `head` on the used ring with `len` device-written bytes, and
    /// returns whether it did.
    ///
    /// A head outside the ring gets no used entry. Only a driver that wrote an
    /// index outside the ring produces one.
    ///
    /// The used entry is written before the used index, which is stored with
    /// release ordering, so a guest that sees the index also sees the entry. On
    /// arm64 a guest on another core could otherwise see the new index with the
    /// previous wrap's entry, take a descriptor id it already freed, and mark
    /// the queue broken.
    pub(crate) fn add_used(&mut self, ram: &GuestRam, head: u16, len: u32) -> bool {
        self.inner.add_used(ram.memory(), head, len).is_ok()
    }
}

/// The descriptors of one chain, at most as many as the largest size its queue
/// takes.
///
/// Virtio 1.2 (2.7.5.3.1) bounds a chain at the queue size, counting the
/// descriptors of an indirect table too. The crate ends a chain in the
/// descriptor table at the size the driver programmed, and allows an indirect
/// table its own length, up to 65535 entries, so the bound across a table is
/// kept here. The bound is the largest size and not the programmed one, since a
/// device derives its own limit on a chain from the largest size.
///
/// The crate follows an indirect table whether or not the driver negotiated
/// `VIRTIO_RING_F_INDIRECT_DESC`, which the same section requires of a driver
/// before it sets the flag. So a chain that sets the flag on a device that does
/// not offer the feature is followed too, within the bound.
pub(crate) struct DescriptorChain<'r> {
    /// The crate's walk of the chain.
    inner: virtio_queue::DescriptorChain<&'r GuestMemoryMmap>,
    /// How many more descriptors the chain may yield.
    left: u16,
    /// Whether the last descriptor yielded ended the chain.
    complete: bool,
}

impl DescriptorChain<'_> {
    /// Returns the index of the chain's first descriptor, which the used ring
    /// names.
    pub(crate) fn head_index(&self) -> u16 {
        self.inner.head_index()
    }

    /// Returns whether the walk ended at a descriptor without NEXT.
    ///
    /// A chain is incomplete when it is longer than its bound, loops, names a
    /// descriptor outside its table or guest RAM, or has an indirect table the
    /// crate refuses.
    pub(crate) fn is_complete(&self) -> bool {
        self.complete
    }

    /// Returns the bytes of the chain's device-readable descriptors, in order,
    /// or `None` when the chain is incomplete, a read fails or the bytes would
    /// pass `max`.
    ///
    /// Each length comes from the guest, so it is checked against `max` before
    /// it sizes the buffer, and the bytes are read straight into the buffer.
    pub(crate) fn read_to_vec(mut self, ram: &GuestRam, max: usize) -> Option<Vec<u8>> {
        let mut buf = Vec::new();
        for descriptor in self.by_ref() {
            if descriptor.is_write_only() {
                continue;
            }
            let start = buf.len();
            let end = start.checked_add(descriptor.len() as usize)?;
            if end > max {
                return None;
            }
            buf.resize(end, 0);
            ram.read(descriptor.addr().0, &mut buf[start..]).ok()?;
        }
        self.is_complete().then_some(buf)
    }

    /// Reads the bytes of the chain's device-readable descriptors into `buf`,
    /// in order, returning how many it read, or `None` when the chain is
    /// incomplete, a read fails or the bytes do not fit in `buf`.
    ///
    /// Each length comes from the guest, so it is checked against the room left
    /// in `buf` before its descriptor is read.
    pub(crate) fn read_into(mut self, ram: &GuestRam, buf: &mut [u8]) -> Option<usize> {
        let mut len = 0usize;
        for descriptor in self.by_ref() {
            if descriptor.is_write_only() {
                continue;
            }
            let end = len.checked_add(descriptor.len() as usize)?;
            ram.read(descriptor.addr().0, buf.get_mut(len..end)?).ok()?;
            len = end;
        }
        self.is_complete().then_some(len)
    }
}

impl Iterator for DescriptorChain<'_> {
    type Item = Descriptor;

    fn next(&mut self) -> Option<Descriptor> {
        self.left = self.left.checked_sub(1)?;
        let descriptor = self.inner.next()?;
        self.complete = !descriptor.has_next();
        Some(descriptor)
    }
}

/// Returns the address and the length in bytes of the descriptor table, the
/// avail ring and the used ring of a split virtqueue of `size` entries whose
/// rings start at `desc`, `avail` and `used`.
///
/// The lengths are `16*n` for the descriptor table, `6+2*n` for the avail ring
/// and `6+8*n` for the used ring, each ring with its 2-byte event suffix.
fn ring_extents(size: u16, [desc, avail, used]: [u64; 3]) -> [(u64, u64); 3] {
    let n = u64::from(size);
    [(desc, 16 * n), (avail, 6 + 2 * n), (used, 6 + 8 * n)]
}

fn set_lo(v: u64, lo: u32) -> u64 {
    (v & 0xffff_ffff_0000_0000) | u64::from(lo)
}
fn set_hi(v: u64, hi: u32) -> u64 {
    (v & 0x0000_0000_ffff_ffff) | (u64::from(hi) << 32)
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: u64 = 0x4000_0000;

    #[test]
    fn queue_rejects_zero_non_power_of_two_and_over_max() {
        let mem = GuestRam::from_ranges(&[(BASE, 0x4000)]);
        // 0x1_0001 is 1, a valid size, when it is cut to 16 bits.
        for bad in [
            0,
            3,
            100,
            u32::from(QUEUE_MAX_SIZE) + 1,
            0x1_0000,
            0x1_0001,
            u32::MAX,
        ] {
            let mut q = QueueConfig::new(QUEUE_MAX_SIZE);
            q.set_num(bad);
            assert_eq!(q.size(), 0, "{bad} should be refused");
            q.set_ready(1, &mem);
            assert!(!q.is_ready(), "{bad} must not become ready");
        }
        for good in [1, 2, 4, 128, u32::from(QUEUE_MAX_SIZE)] {
            let mut q = QueueConfig::new(QUEUE_MAX_SIZE);
            q.set_num(good);
            assert_eq!(u32::from(q.size()), good, "{good} should be accepted");
        }
    }

    const DESC: u64 = BASE;
    const AVAIL: u64 = BASE + 0x1000;
    const USED: u64 = BASE + 0x2000;

    /// Returns guest RAM large enough for the rings and a 300-entry indirect
    /// table at `BASE + 0x3000`.
    fn ram() -> GuestRam {
        GuestRam::from_ranges(&[(BASE, 0x8000)])
    }

    /// Returns the config of a queue of `size` entries with its rings at
    /// `DESC`, `AVAIL` and `USED`.
    fn config(size: u32) -> QueueConfig {
        let mut config = QueueConfig::new(QUEUE_MAX_SIZE);
        config.set_num(size);
        config.set_desc_lo(DESC as u32);
        config.set_desc_hi((DESC >> 32) as u32);
        config.set_avail_lo(AVAIL as u32);
        config.set_avail_hi((AVAIL >> 32) as u32);
        config.set_used_lo(USED as u32);
        config.set_used_hi((USED >> 32) as u32);
        config
    }

    /// Returns the queue a device serves from [`config`], made ready.
    fn ready(mem: &GuestRam, size: u32) -> Queue {
        let mut config = config(size);
        config.set_ready(1, mem);
        Queue::new(config, mem, 0).expect("the queue should be ready")
    }

    /// Returns a ready queue of `size` entries whose driver accepted
    /// `VIRTIO_RING_F_EVENT_IDX`.
    fn ready_event_idx(mem: &GuestRam, size: u32) -> Queue {
        let mut config = config(size);
        config.set_ready(1, mem);
        Queue::new(config, mem, 1 << VIRTIO_RING_F_EVENT_IDX).expect("the queue should be ready")
    }

    /// The address of `avail_event`, after the used ring of 8 entries.
    const AVAIL_EVENT: u64 = USED + 4 + 8 * 8;
    /// The address of `used_event`, after the avail ring of 8 entries.
    const USED_EVENT: u64 = AVAIL + 4 + 2 * 8;

    /// Makes a chain of one descriptor available on the queue of 8 entries,
    /// takes it and puts it on the used ring.
    fn complete_chain(queue: &mut Queue, mem: &GuestRam) {
        write_descriptor(mem, DESC, 0, BASE + 0x3000, 16, 0, 0);
        make_available(mem, 8, 0);
        let head = queue
            .pop(mem)
            .expect("the chain made available")
            .head_index();
        assert!(queue.add_used(mem, head, 0));
    }

    /// Writes entry `index` of the descriptor table at `table`.
    fn write_descriptor(
        mem: &GuestRam,
        table: u64,
        index: u64,
        addr: u64,
        len: u32,
        flags: u16,
        next: u16,
    ) {
        let at = table + index * 16;
        mem.write_u64(at, addr).unwrap();
        mem.write_u32(at + 8, len).unwrap();
        mem.write_u16(at + 12, flags).unwrap();
        mem.write_u16(at + 14, next).unwrap();
    }

    /// Makes chain `head` available as the next entry of the avail ring of a
    /// queue of `size` entries.
    fn make_available(mem: &GuestRam, size: u16, head: u16) {
        let idx = mem.read_u16(AVAIL + 2).unwrap();
        mem.write_u16(AVAIL + 4 + u64::from(idx % size) * 2, head)
            .unwrap();
        mem.write_u16(AVAIL + 2, idx.wrapping_add(1)).unwrap();
    }

    /// Returns how many descriptors the next available chain yields, and
    /// whether it is complete.
    fn walk(queue: &mut Queue, mem: &GuestRam) -> (usize, bool) {
        let mut chain = queue.pop(mem).expect("a chain should be available");
        let count = chain.by_ref().count();
        (count, chain.is_complete())
    }

    // An avail index more than a queue's worth ahead is refused, so one
    // notification cannot start 65535 chain walks.
    #[test]
    fn avail_idx_beyond_the_ring_is_refused() {
        let mem = ram();
        let mut queue = ready(&mem, 8);
        mem.write_u16(AVAIL + 2, 9).unwrap();
        assert!(queue.pop(&mem).is_none(), "one past the ring is refused");
        mem.write_u16(AVAIL + 2, 8).unwrap();
        assert!(queue.pop(&mem).is_some(), "a full ring is fine");
    }

    #[test]
    fn misaligned_ring_is_not_ready() {
        let mem = ram();
        let mut aligned = config(8);
        aligned.set_ready(1, &mem);
        assert!(aligned.is_ready(), "the aligned rings are ready");

        let mut desc = config(8);
        desc.set_desc_lo((DESC + 8) as u32);
        let mut avail = config(8);
        avail.set_avail_lo((AVAIL + 1) as u32);
        let mut used = config(8);
        used.set_used_lo((USED + 2) as u32);
        for (ring, mut config) in [("desc", desc), ("avail", avail), ("used", used)] {
            config.set_ready(1, &mem);
            assert!(!config.is_ready(), "a misaligned {ring} ring is not ready");
            assert!(Queue::new(config, &mem, 0).is_none());
        }
    }

    // On x86 guest RAM starts at address 0, so a driver can place the avail
    // ring there.
    #[test]
    fn avail_ring_at_address_zero_is_not_ready() {
        let mem = GuestRam::from_ranges(&[(0, 0x4000)]);
        let mut config = QueueConfig::new(QUEUE_MAX_SIZE);
        config.set_num(8);
        config.set_desc_lo(0x1000);
        config.set_used_lo(0x2000);
        config.set_ready(1, &mem);
        assert!(!config.is_ready(), "an avail ring at 0 is refused");

        config.set_avail_lo(0x3000);
        config.set_ready(1, &mem);
        assert!(config.is_ready(), "the same queue elsewhere is ready");
    }

    // The flags field of the used ring is its first 16 bits.
    #[test]
    fn notifications_are_off_until_enabled_again() {
        let mem = ram();
        let mut queue = ready(&mem, 8);
        write_descriptor(&mem, DESC, 0, BASE + 0x3000, 16, 0, 0);

        queue.disable_notification(&mem);
        assert_eq!(mem.read_u16(USED).unwrap(), 1, "VRING_USED_F_NO_NOTIFY");
        assert!(!queue.enable_notification(&mem), "the ring is empty");
        assert_eq!(mem.read_u16(USED).unwrap(), 0);

        queue.disable_notification(&mem);
        make_available(&mem, 8, 0);
        assert!(
            queue.enable_notification(&mem),
            "a chain made available while notifications were off"
        );
        queue.pop(&mem).unwrap();
        assert!(!queue.enable_notification(&mem), "the chain was taken");

        mem.write_u16(AVAIL + 2, 10).unwrap();
        assert!(
            !queue.enable_notification(&mem),
            "an avail index past the ring has no chain to serve"
        );
    }

    // A driver may leave the flag in a ring from an earlier use of the memory.
    #[test]
    fn queue_starts_with_its_notifications_on() {
        let mem = ram();
        mem.write_u16(USED, 1).unwrap();
        let queue = ready(&mem, 8);
        assert_eq!(mem.read_u16(USED).unwrap(), 0);
        assert!(queue.is_notification_requested());
    }

    // A driver may leave a value in `avail_event`, and a flag in the used ring,
    // from an earlier use of the memory.
    #[test]
    fn queue_with_event_idx_publishes_its_first_entry() {
        let mem = ram();
        mem.write_u16(USED, 1).unwrap();
        mem.write_u16(AVAIL_EVENT, 7).unwrap();
        let queue = ready_event_idx(&mem, 8);
        assert_eq!(mem.read_u16(USED).unwrap(), 0, "the ring's flags");
        assert_eq!(mem.read_u16(AVAIL_EVENT).unwrap(), 0);
        assert!(queue.is_notification_requested());
    }

    // The driver notifies when it passes the entry published, so a chain taken
    // since leaves that entry behind and the driver silent. The next request
    // publishes the queue's next entry.
    #[test]
    fn entry_published_before_a_take_is_published_again() {
        let mem = ram();
        let mut queue = ready_event_idx(&mem, 8);
        complete_chain(&mut queue, &mem);
        assert!(!queue.is_notification_requested());

        assert!(!queue.enable_notification(&mem));
        assert_eq!(mem.read_u16(AVAIL_EVENT).unwrap(), 1);
        assert!(queue.is_notification_requested());

        // The value the test writes stays only if the second request writes
        // nothing.
        mem.write_u16(AVAIL_EVENT, 9).unwrap();
        assert!(!queue.enable_notification(&mem));
        assert_eq!(mem.read_u16(AVAIL_EVENT).unwrap(), 9);
    }

    // With the feature the driver reads no flag, and nothing takes back the
    // entry published.
    #[test]
    fn disable_with_event_idx_writes_nothing() {
        let mem = ram();
        let mut queue = ready_event_idx(&mem, 8);
        queue.disable_notification(&mem);
        assert_eq!(mem.read_u16(USED).unwrap(), 0, "VRING_USED_F_NO_NOTIFY");
        assert_eq!(mem.read_u16(AVAIL_EVENT).unwrap(), 0);
        assert!(queue.is_notification_requested());
    }

    // The entry published is past the chain put back, which the driver sends no
    // notification for.
    #[test]
    fn chain_put_back_after_a_request_is_found() {
        let mem = ram();
        let mut queue = ready_event_idx(&mem, 8);
        write_descriptor(&mem, DESC, 0, BASE + 0x3000, 16, 0, 0);
        make_available(&mem, 8, 0);
        queue.pop(&mem).unwrap();
        assert!(!queue.enable_notification(&mem));
        assert_eq!(mem.read_u16(AVAIL_EVENT).unwrap(), 1);

        queue.undo_pop();
        assert!(!queue.is_notification_requested());
        assert!(queue.enable_notification(&mem));
    }

    // The driver reads `avail_event` as behind and sends no notification for
    // the chain it makes available just before the device publishes.
    #[test]
    fn chain_made_available_before_the_entry_is_published_is_found() {
        let mem = ram();
        let mut queue = ready_event_idx(&mem, 8);
        complete_chain(&mut queue, &mem);
        queue.enable_hook = Some(|mem| make_available(mem, 8, 0));

        assert!(queue.pop_or_enable_notification(&mem).is_some());
    }

    #[test]
    fn driver_with_event_idx_wants_the_notification_at_its_entry() {
        let mem = ram();
        let mut queue = ready_event_idx(&mem, 8);
        // The driver wants one for the first chain.
        complete_chain(&mut queue, &mem);
        assert!(queue.needs_used_buffer_notification(&mem));
        assert!(
            !queue.needs_used_buffer_notification(&mem),
            "no chain since the last"
        );

        // It then wants one for the fourth, which the second batch holds.
        mem.write_u16(USED_EVENT, 3).unwrap();
        complete_chain(&mut queue, &mem);
        assert!(!queue.needs_used_buffer_notification(&mem));
        complete_chain(&mut queue, &mem);
        complete_chain(&mut queue, &mem);
        assert!(queue.needs_used_buffer_notification(&mem));
    }

    // The used index wraps at 65,536 entries, and the entry the driver names is
    // compared with it across the wrap.
    #[test]
    fn driver_with_event_idx_wants_the_notification_across_the_index_wrap() {
        let mem = ram();
        let mut queue = ready_event_idx(&mem, 8);
        queue.inner.set_next_avail(u16::MAX);
        queue.inner.set_next_used(u16::MAX);
        mem.write_u16(AVAIL + 2, u16::MAX).unwrap();
        mem.write_u16(USED + 2, u16::MAX).unwrap();

        mem.write_u16(USED_EVENT, 0).unwrap();
        complete_chain(&mut queue, &mem);
        assert!(
            !queue.needs_used_buffer_notification(&mem),
            "entry 65535 is not entry 0"
        );
        complete_chain(&mut queue, &mem);
        assert!(queue.needs_used_buffer_notification(&mem));
    }

    // The device does not read `VRING_AVAIL_F_NO_INTERRUPT`.
    #[test]
    fn driver_without_event_idx_always_wants_the_notification() {
        let mem = ram();
        let mut queue = ready(&mem, 8);
        mem.write_u16(AVAIL, 1).unwrap();
        mem.write_u16(USED_EVENT, 5).unwrap();
        complete_chain(&mut queue, &mem);
        assert!(queue.needs_used_buffer_notification(&mem));
    }

    // The device knows of the chain, so the driver has no notification to send
    // for it.
    #[test]
    fn notifications_stay_off_when_a_chain_waits() {
        let mem = ram();
        let mut queue = ready(&mem, 8);
        write_descriptor(&mem, DESC, 0, BASE + 0x3000, 16, 0, 0);
        queue.disable_notification(&mem);
        make_available(&mem, 8, 0);

        assert!(queue.enable_notification(&mem));
        assert_eq!(mem.read_u16(USED).unwrap(), 1, "VRING_USED_F_NO_NOTIFY");
        assert!(!queue.is_notification_requested());

        queue.pop(&mem).unwrap();
        assert!(!queue.enable_notification(&mem));
        assert_eq!(mem.read_u16(USED).unwrap(), 0);
        assert!(queue.is_notification_requested());

        make_available(&mem, 8, 0);
        assert!(queue.enable_notification(&mem));
        assert_eq!(mem.read_u16(USED).unwrap(), 1, "VRING_USED_F_NO_NOTIFY");
    }

    // The driver reads the flag as set and sends no notification for the chain
    // it makes available just before the device clears it.
    #[test]
    fn chain_made_available_before_the_request_is_found() {
        let mem = ram();
        let mut queue = ready(&mem, 8);
        write_descriptor(&mem, DESC, 0, BASE + 0x3000, 16, 0, 0);
        queue.disable_notification(&mem);
        queue.enable_hook = Some(|mem| make_available(mem, 8, 0));

        assert!(queue.enable_notification(&mem));
        assert_eq!(mem.read_u16(USED).unwrap(), 1, "VRING_USED_F_NO_NOTIFY");
    }

    // The flag the test sets stays set only if the second request writes
    // nothing.
    #[test]
    fn repeated_enable_writes_the_flag_once() {
        let mem = ram();
        let mut queue = ready(&mem, 8);
        queue.disable_notification(&mem);
        assert!(!queue.enable_notification(&mem));
        mem.write_u16(USED, 1).unwrap();

        assert!(!queue.enable_notification(&mem));
        assert_eq!(mem.read_u16(USED).unwrap(), 1);
    }

    #[test]
    fn pop_asks_for_a_notification_only_when_the_queue_is_empty() {
        let mem = ram();
        let mut queue = ready(&mem, 8);
        write_descriptor(&mem, DESC, 0, BASE + 0x3000, 16, 0, 0);
        make_available(&mem, 8, 0);

        assert!(queue.pop_or_enable_notification(&mem).is_some());
        assert_eq!(mem.read_u16(USED).unwrap(), 1, "VRING_USED_F_NO_NOTIFY");

        assert!(queue.pop_or_enable_notification(&mem).is_none());
        assert_eq!(mem.read_u16(USED).unwrap(), 0);

        // The flag the test sets stays set only if the next request writes
        // nothing.
        mem.write_u16(USED, 1).unwrap();
        assert!(queue.pop_or_enable_notification(&mem).is_none());
        assert_eq!(mem.read_u16(USED).unwrap(), 1);
    }

    // The chain comes after the look that found none and before the request,
    // so the driver sends no notification for it.
    #[test]
    fn pop_returns_a_chain_made_available_before_the_request() {
        let mem = ram();
        let mut queue = ready(&mem, 8);
        write_descriptor(&mem, DESC, 0, BASE + 0x3000, 16, 0, 0);
        queue.disable_notification(&mem);
        queue.enable_hook = Some(|mem| make_available(mem, 8, 0));

        assert!(queue.pop_or_enable_notification(&mem).is_some());
        assert_eq!(mem.read_u16(USED).unwrap(), 1, "VRING_USED_F_NO_NOTIFY");
    }

    // The flag the test clears stays clear only if the second request writes
    // nothing.
    #[test]
    fn repeated_disable_writes_the_flag_once() {
        let mem = ram();
        let mut queue = ready(&mem, 8);
        queue.disable_notification(&mem);
        mem.write_u16(USED, 0).unwrap();

        queue.disable_notification(&mem);
        assert_eq!(mem.read_u16(USED).unwrap(), 0);
    }

    #[test]
    fn chain_without_next_is_complete() {
        let mem = ram();
        let mut queue = ready(&mem, 8);
        write_descriptor(&mem, DESC, 0, BASE + 0x3000, 16, VIRTQ_DESC_F_NEXT, 1);
        write_descriptor(&mem, DESC, 1, BASE + 0x3100, 16, VIRTQ_DESC_F_WRITE, 0);
        make_available(&mem, 8, 0);

        assert_eq!(walk(&mut queue, &mem), (2, true));
    }

    #[test]
    fn direct_loop_ends_incomplete_at_the_queue_size() {
        let mem = ram();
        let mut queue = ready(&mem, 8);
        write_descriptor(&mem, DESC, 0, BASE + 0x3000, 16, VIRTQ_DESC_F_NEXT, 0);
        make_available(&mem, 8, 0);

        assert_eq!(walk(&mut queue, &mem), (8, false));
    }

    /// Makes a chain available whose only descriptor refers to an indirect
    /// table at `table`, after writing the table with `len` zero-length
    /// entries, each chained to the next.
    fn make_table_available(mem: &GuestRam, table: u64, len: u16) {
        for index in 0..len {
            let flags = if index + 1 < len {
                VIRTQ_DESC_F_NEXT
            } else {
                0
            };
            write_descriptor(
                mem,
                table,
                u64::from(index),
                BASE + 0x7000,
                0,
                flags,
                index + 1,
            );
        }
        let bytes = u32::from(len) * 16;
        write_descriptor(mem, DESC, 0, table, bytes, VIRTQ_DESC_F_INDIRECT, 0);
        make_available(mem, 8, 0);
    }

    // The crate allows an indirect table its own length, up to 65535 entries.
    // Zero-length entries add no bytes, so the count of descriptors is the only
    // bound, and it is the largest size the queue takes.
    #[test]
    fn indirect_table_past_the_largest_queue_size_ends_incomplete_there() {
        let mem = ram();
        let mut queue = ready(&mem, 8);
        make_table_available(&mem, BASE + 0x3000, 300);

        assert_eq!(walk(&mut queue, &mem), (usize::from(QUEUE_MAX_SIZE), false));
    }

    // Linux programs fewer entries than the queue takes when it cannot allocate
    // the rings, and still sends a request of the device's `seg_max` segments
    // through a table.
    #[test]
    fn indirect_table_past_the_programmed_queue_size_is_followed() {
        let mem = ram();
        let mut queue = ready(&mem, 8);
        make_table_available(&mem, BASE + 0x3000, QUEUE_MAX_SIZE);

        assert_eq!(walk(&mut queue, &mem), (usize::from(QUEUE_MAX_SIZE), true));
    }

    // Virtio 1.2 (2.7.5.3.2) lets direct descriptors come before the one that
    // refers to an indirect table.
    #[test]
    fn indirect_table_after_direct_descriptors_is_followed() {
        let mem = ram();
        let mut queue = ready(&mem, 8);
        let table = BASE + 0x3000;
        write_descriptor(&mem, table, 0, BASE + 0x7000, 16, VIRTQ_DESC_F_NEXT, 1);
        write_descriptor(&mem, table, 1, BASE + 0x7100, 16, VIRTQ_DESC_F_WRITE, 0);
        write_descriptor(&mem, DESC, 0, BASE + 0x7200, 16, VIRTQ_DESC_F_NEXT, 1);
        write_descriptor(&mem, DESC, 1, BASE + 0x7300, 16, VIRTQ_DESC_F_NEXT, 2);
        write_descriptor(&mem, DESC, 2, table, 2 * 16, VIRTQ_DESC_F_INDIRECT, 0);
        make_available(&mem, 8, 0);

        assert_eq!(walk(&mut queue, &mem), (4, true));
    }

    #[test]
    fn indirect_table_inside_a_table_ends_incomplete() {
        let mem = ram();
        let mut queue = ready(&mem, 8);
        let table = BASE + 0x3000;
        write_descriptor(&mem, table, 0, table, 16, VIRTQ_DESC_F_INDIRECT, 0);
        write_descriptor(&mem, DESC, 0, table, 16, VIRTQ_DESC_F_INDIRECT, 0);
        make_available(&mem, 8, 0);

        assert_eq!(walk(&mut queue, &mem), (0, false));
    }

    #[test]
    fn indirect_table_of_a_partial_entry_ends_incomplete() {
        let mem = ram();
        let mut queue = ready(&mem, 8);
        let table = BASE + 0x3000;
        write_descriptor(&mem, table, 0, BASE + 0x7000, 16, 0, 0);
        write_descriptor(&mem, DESC, 0, table, 24, VIRTQ_DESC_F_INDIRECT, 0);
        make_available(&mem, 8, 0);

        assert_eq!(walk(&mut queue, &mem), (0, false));
    }

    #[test]
    fn read_to_vec_joins_the_readable_descriptors_in_order() {
        let mem = ram();
        let mut queue = ready(&mem, 8);
        mem.write(BASE + 0x3000, b"abc").unwrap();
        mem.write(BASE + 0x3100, b"de").unwrap();
        write_descriptor(&mem, DESC, 0, BASE + 0x3000, 3, VIRTQ_DESC_F_NEXT, 1);
        write_descriptor(
            &mem,
            DESC,
            1,
            BASE + 0x3200,
            8,
            VIRTQ_DESC_F_WRITE | VIRTQ_DESC_F_NEXT,
            2,
        );
        write_descriptor(&mem, DESC, 2, BASE + 0x3100, 2, 0, 0);
        make_available(&mem, 8, 0);

        let chain = queue.pop(&mem).unwrap();

        assert_eq!(chain.read_to_vec(&mem, 5), Some(b"abcde".to_vec()));
    }

    #[test]
    fn read_into_joins_the_readable_descriptors_in_order() {
        let mem = ram();
        let mut queue = ready(&mem, 8);
        mem.write(BASE + 0x3000, b"abc").unwrap();
        mem.write(BASE + 0x3100, b"de").unwrap();
        write_descriptor(&mem, DESC, 0, BASE + 0x3000, 3, VIRTQ_DESC_F_NEXT, 1);
        write_descriptor(
            &mem,
            DESC,
            1,
            BASE + 0x3200,
            8,
            VIRTQ_DESC_F_WRITE | VIRTQ_DESC_F_NEXT,
            2,
        );
        write_descriptor(&mem, DESC, 2, BASE + 0x3100, 2, 0, 0);
        make_available(&mem, 8, 0);
        let mut buf = [0u8; 5];

        let chain = queue.pop(&mem).unwrap();

        assert_eq!(chain.read_into(&mem, &mut buf), Some(5));
        assert_eq!(&buf, b"abcde");
    }

    #[test]
    fn read_into_past_the_buffer_is_refused() {
        let mem = ram();
        let mut queue = ready(&mem, 8);
        write_descriptor(&mem, DESC, 0, BASE + 0x3000, 6, 0, 0);
        make_available(&mem, 8, 0);

        let chain = queue.pop(&mem).unwrap();

        assert_eq!(chain.read_into(&mem, &mut [0u8; 5]), None);
    }

    #[test]
    fn read_into_of_an_incomplete_chain_is_refused() {
        let mem = ram();
        let mut queue = ready(&mem, 8);
        write_descriptor(&mem, DESC, 0, BASE + 0x3000, 1, VIRTQ_DESC_F_NEXT, 0);
        make_available(&mem, 8, 0);

        let chain = queue.pop(&mem).unwrap();

        assert_eq!(chain.read_into(&mem, &mut [0u8; 64]), None);
    }

    #[test]
    fn read_to_vec_past_the_limit_is_refused() {
        let mem = ram();
        let mut queue = ready(&mem, 8);
        write_descriptor(&mem, DESC, 0, BASE + 0x3000, 6, 0, 0);
        make_available(&mem, 8, 0);

        let chain = queue.pop(&mem).unwrap();

        assert_eq!(chain.read_to_vec(&mem, 5), None);
    }

    #[test]
    fn read_to_vec_of_an_incomplete_chain_is_refused() {
        let mem = ram();
        let mut queue = ready(&mem, 8);
        write_descriptor(&mem, DESC, 0, BASE + 0x3000, 1, VIRTQ_DESC_F_NEXT, 0);
        make_available(&mem, 8, 0);

        let chain = queue.pop(&mem).unwrap();

        assert_eq!(chain.read_to_vec(&mem, 64), None);
    }

    #[test]
    fn head_outside_the_ring_gets_no_used_entry() {
        let mem = ram();
        let mut queue = ready(&mem, 8);
        make_available(&mem, 8, 8);

        let mut chain = queue.pop(&mem).expect("a chain should be available");
        let head = chain.head_index();
        assert_eq!(chain.by_ref().count(), 0);
        assert!(!chain.is_complete());

        assert!(!queue.add_used(&mem, head, 0));
        assert_eq!(mem.read_u16(USED + 2).unwrap(), 0);
    }

    // The guest can write `used.idx`. The device keeps its own place in the
    // used ring, so the next entry goes in slot 1, not after the index the
    // guest wrote.
    #[test]
    fn used_index_written_by_the_guest_does_not_move_the_next_entry() {
        let mem = ram();
        let mut queue = ready(&mem, 8);
        queue.add_used(&mem, 3, 10);
        mem.write_u16(USED + 2, 5).unwrap();

        queue.add_used(&mem, 4, 20);

        assert_eq!(
            mem.read_u32(USED + 4 + 8).unwrap(),
            4,
            "slot 1 holds the head"
        );
        assert_eq!(mem.read_u32(USED + 4 + 8 + 4).unwrap(), 20);
        assert_eq!(mem.read_u16(USED + 2).unwrap(), 2);
    }
}

// A litmus test for the used-ring publish in `Queue::add_used`. It models what
// a share's worker does on macOS: a host thread that is not the vCPU thread
// appends completions to the used ring while the guest is running and consuming
// that same ring.
#[cfg(test)]
mod ordering_tests {
    use super::{Queue, QueueConfig};
    use crate::memory::GuestRam;
    use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU32, Ordering as AOrd};

    const BASE: u64 = 0x4000_0000;
    const N: u32 = 256;
    const ITERS: u32 = 4_000_000;

    /// How long each arm may run for. The iteration count is the ceiling; this
    /// is what actually ends the run anywhere the two threads cannot spin
    /// freely.
    const BUDGET: std::time::Duration = std::time::Duration::from_secs(3);

    /// Back off while waiting on the other thread.
    ///
    /// A bare `spin_loop` assumes the other thread is running on another core
    /// right now. On a runner with fewer cores than that it is a way to hold a
    /// core doing nothing until the scheduler takes it away, which is how this
    /// test went from half a second to tens of minutes on a hosted macOS
    /// runner. Spin briefly for the common case, then yield so progress never
    /// depends on there being a spare core.
    fn wait(idle: &mut u32) {
        *idle += 1;
        if *idle < 64 {
            std::hint::spin_loop();
        } else {
            *idle = 0;
            std::thread::yield_now();
        }
    }

    /// The head descriptor id the device hands back for completion `i`. A real
    /// guest allocates heads from a free list, so the id in a given used slot
    /// differs from one wrap of the ring to the next; making it `slot` would
    /// make a stale id indistinguishable from a fresh one.
    fn expected_head(i: u32) -> u32 {
        (i % N + i / N) % N
    }

    /// Publishes through `Queue::add_used`, whose `used.idx` store has release
    /// ordering. This arm tears on a weakly ordered host if that store loses
    /// its release.
    fn publish_real(q: &mut Queue, mem: &GuestRam, _used: u64, head: u16, len: u32) {
        q.add_used(mem, head, len);
    }

    /// Publishes with a relaxed `used.idx` store: the element stores, then the
    /// index store, with nothing ordering them.
    ///
    /// This is the harness's positive control. It is a local copy rather than a
    /// call into `Queue`, so it keeps tearing whatever `add_used` does, and the
    /// test cannot pass by asserting against itself.
    fn publish_relaxed(_q: &mut Queue, mem: &GuestRam, used: u64, head: u16, len: u32) {
        let n = N as u16;
        let Ok(used_idx) = mem.read_u16(used + 2) else {
            return;
        };
        let entry = used + 4 + u64::from(used_idx % n) * 8;
        let _ = mem.write_u32(entry, u32::from(head));
        let _ = mem.write_u32(entry + 4, len);
        let _ = mem.write_u16(used + 2, used_idx.wrapping_add(1));
    }

    /// Runs the device thread against a guest thread that consumes the used
    /// ring the way `virtqueue_get_buf_ctx_split` does: an acquire on
    /// `used.idx` (the guest's `virtio_rmb`), then a read of the element it
    /// claims to describe. Returns how many elements the guest observed stale
    /// (i.e. how many times it would have printed "is not a head!"), how many
    /// of those were a bogus descriptor id, and how many completions it got
    /// through. That last count is below `ITERS` when the time budget ended the
    /// run first.
    fn run(publish: fn(&mut Queue, &GuestRam, u64, u16, u32)) -> (u32, u32, u32) {
        let start = std::time::Instant::now();
        let mem = GuestRam::from_ranges(&[(BASE, 0x8000)]);
        let used = BASE + 0x1000;

        let desc = BASE + 0x2000;
        let avail = BASE + 0x3000;
        let mut config = QueueConfig::new(N as u16);
        config.set_num(N);
        config.set_desc_lo(desc as u32);
        config.set_desc_hi((desc >> 32) as u32);
        config.set_avail_lo(avail as u32);
        config.set_avail_hi((avail >> 32) as u32);
        config.set_used_lo(used as u32);
        config.set_used_hi((used >> 32) as u32);
        config.set_ready(1, &mem);
        let mut q = Queue::new(config, &mem, 0).expect("the queue should be ready");

        // Pre-stamp every slot with a generation the guest recognises as stale.
        for s in 0..N {
            let e = used + 4 + u64::from(s) * 8;
            mem.write_u32(e, 0xdead_beef).unwrap();
            mem.write_u32(e + 4, u32::MAX).unwrap();
        }
        mem.write_u16(used + 2, 0).unwrap();

        let done = AtomicBool::new(false);
        let stale = AtomicU32::new(0);
        // A real device can never publish more than a ring's worth ahead of the
        // guest: the descriptors are not free again until the guest consumes
        // the used element. Without this the guest simply laps and every read
        // is stale for reasons that have nothing to do with ordering.
        let consumed = AtomicU32::new(0);
        let bad_head = AtomicU32::new(0);
        // used.idx as the guest sees it: an acquire load, not a plain read.
        let idx_addr = mem.host_ptr(used + 2, 2).unwrap() as usize;

        std::thread::scope(|s| {
            let start = &start;
            let mem = &mem;
            let done = &done;
            let stale = &stale;
            let consumed = &consumed;
            let bad_head = &bad_head;

            // The guest driver: poll used.idx, consume every new element.
            s.spawn(move || {
                let atomic_idx = unsafe { &*(idx_addr as *const AtomicU16) };
                let mut seen: u32 = 0;
                let mut idle = 0u32;
                loop {
                    let cur = atomic_idx.load(AOrd::Acquire);
                    // How far ahead the device claims to be, as a count rather
                    // than by chasing equality. Chasing it deadlocks: the
                    // control arm exists to make `used.idx` observable stale,
                    // so `cur` can appear *behind* `seen`, and "consume until
                    // they are equal" then walks 65535 phantom entries.
                    // `consumed` overshoots the device, its `i - consumed`
                    // underflows to a huge number, and it waits for a guest
                    // that has already run away. That is a real deadlock. It
                    // needs a torn read to trigger, so it happens only on
                    // arm64, which is where this test is meant to run.
                    let avail = cur.wrapping_sub(seen as u16);
                    // A real device is held to a ring's depth by the flow
                    // control below, so anything beyond that is a stale index
                    // rather than work. Re-read instead of chasing it.
                    if u32::from(avail) > N {
                        wait(&mut idle);
                        continue;
                    }
                    for _ in 0..avail {
                        let e = used + 4 + u64::from(seen % N) * 8;
                        let id = mem.read_u32(e).unwrap();
                        let len = mem.read_u32(e + 4).unwrap();
                        let want_id = expected_head(seen);
                        if len != seen || id != want_id {
                            stale.fetch_add(1, AOrd::Relaxed);
                        }
                        if id != want_id {
                            // The guest just read a descriptor id it was not
                            // given for this slot: BAD_RING "id %u is not a
                            // head!" and vq->broken = true.
                            bad_head.fetch_add(1, AOrd::Relaxed);
                        }
                        seen = seen.wrapping_add(1);
                        consumed.store(seen, AOrd::Release);
                    }
                    if done.load(AOrd::Acquire) && (seen as u16) == atomic_idx.load(AOrd::Acquire) {
                        break;
                    }
                    // Independent of the device's own budget. A deadlock is a
                    // state neither thread can end on its own, so each carries
                    // its own way out.
                    if start.elapsed() > BUDGET {
                        break;
                    }
                    wait(&mut idle);
                }
            });

            // The device: what the fs worker's drain does, one completion per
            // iteration, with `len` carrying the generation.
            s.spawn(move || {
                let mut idle = 0u32;
                for i in 0..ITERS {
                    // Wall clock, not just an iteration count. These two
                    // threads are tightly coupled, because the device may not
                    // run more than a ring ahead. On a small virtualized runner
                    // that costs a context switch per batch rather than a few
                    // nanoseconds. Left unbounded it turned a 0.5-second test
                    // into a CI job still going 47 minutes later. Whatever it
                    // manages in the budget is enough: the assertion is that
                    // the guarded arm never tears, and the control reports
                    // whether it tore at all.
                    if i % 4096 == 0 && start.elapsed() > BUDGET {
                        break;
                    }
                    while i.wrapping_sub(consumed.load(AOrd::Acquire)) >= N - 1 {
                        // The budget has to be inside this loop, not only at
                        // the top of the iteration: this is where the device
                        // blocks, so a check it never reaches is not a bound at
                        // all.
                        if start.elapsed() > BUDGET {
                            done.store(true, AOrd::Release);
                            return;
                        }
                        wait(&mut idle);
                    }
                    publish(&mut q, mem, used, expected_head(i) as u16, i);
                }
                done.store(true, AOrd::Release);
            });
        });

        (
            stale.load(AOrd::Relaxed),
            bad_head.load(AOrd::Relaxed),
            consumed.load(AOrd::Relaxed),
        )
    }

    // A timing-dependent stress test, ignored by default. Run it with:
    //
    //     cargo test --release ordering_tests -- --ignored --nocapture
    //
    // A pass is weak evidence, because the race may not land within the budget.
    // The relaxed control reports whether this host tears at all. The store the
    // test guards is the `used.idx` store in the `virtio-queue` crate's
    // `Queue::add_used`: with `Ordering::Relaxed` there in place of
    // `Ordering::Release`, the test fails.
    #[ignore = "timing-dependent stress test; run explicitly with --ignored"]
    #[test]
    fn add_used_is_never_observed_torn() {
        let (torn, bad, n) = run(publish_real);
        eprintln!(
            "add_used         : {torn} torn elements, {bad} bogus descriptor ids, in {n} completions"
        );
        let (ctl_torn, ctl_bad, ctl_n) = run(publish_relaxed);
        eprintln!(
            "relaxed control  : {ctl_torn} torn elements, {ctl_bad} bogus descriptor ids, in {ctl_n} completions"
        );

        // The guard. A bogus id is the fatal one: the guest takes a descriptor
        // it has already freed, prints "id %u is not a head!", sets vq->broken,
        // and every later enqueue returns -EIO for the life of the guest.
        assert_eq!(
            bad, 0,
            "add_used handed the guest a descriptor id it had already freed"
        );
        assert_eq!(torn, 0, "add_used was observed torn");

        // The control says whether this host can detect the race at all. A
        // strongly ordered host (x86) does not tear even with a relaxed store,
        // and then the assertions above have not been exercised, so the test
        // says so.
        if ctl_torn == 0 {
            eprintln!(
                "note: the relaxed control did not tear on this host, so the check \
                 above did not exercise the ordering it is guarding. Run it on arm64."
            );
        }
    }
}
