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

//! How many host descriptors a VM's exports may hold between them.
//!
//! virtio-fs pins one host file descriptor per open guest handle: a `File` in
//! `handles` for every OPEN, another in `dir_handles` for every OPENDIR,
//! released only when the guest sends RELEASE or RELEASEDIR. That is the right
//! design -- the guest's fd is a host fd -- but it means the guest's
//! concurrency is spent out of hvi's own descriptor table, whose limit
//! `crate::limits` reads and raises. This module derives from that limit what
//! the exports may hold, after what the rest of the VMM holds.

/// The descriptors held back for the parts of the VMM that hold a fixed number
/// whatever devices the VM has: the kernel and the initramfs while they load,
/// the event ledger, the control socket, the network connection and stdio.
///
/// A guest that took the process's last descriptor would break parts of the VMM
/// it never talks to. Only virtio-fs turns that failure into an errno the guest
/// understands, and every other part fails with no clear cause. [`vmm_reserve`]
/// adds what the VM's devices hold.
const BASE_RESERVE: u64 = 128;

/// The descriptors a disk holds while the VM runs: its image, and the two ends
/// of the pipe that wakes its worker.
const DISK_DESCRIPTORS: usize = 3;

/// Returns how many descriptors the VMM holds outside its exports' budget, for
/// a VM with `disks` disks and `exports` exports, and with an agent bridge if
/// `agent`.
///
/// The sum is [`BASE_RESERVE`], [`DISK_DESCRIPTORS`] for each disk,
/// `server::UNBUDGETED_DESCRIPTORS` for each export and, for an agent bridge,
/// `vsock::DESCRIPTORS_PER_CONNECTION` for each of the
/// `vsock::MAX_HOST_CONNECTIONS` connections it relays at most. Each part that
/// grows while the VM runs is bounded where it is made. With every part
/// reserved, the host refuses a descriptor below the budget only when the
/// system-wide table is full or a program that embeds hvi holds the room.
#[must_use]
pub(crate) fn vmm_reserve(disks: usize, exports: usize, agent: bool) -> u64 {
    use crate::devices::virtio::vsock::{DESCRIPTORS_PER_CONNECTION, MAX_HOST_CONNECTIONS};

    let bridge = if agent {
        MAX_HOST_CONNECTIONS * DESCRIPTORS_PER_CONNECTION
    } else {
        0
    };
    let devices = disks
        .saturating_mul(DISK_DESCRIPTORS)
        .saturating_add(exports.saturating_mul(super::server::UNBUDGETED_DESCRIPTORS))
        .saturating_add(bridge);
    BASE_RESERVE.saturating_add(u64::try_from(devices).unwrap_or(u64::MAX))
}

/// The fewest descriptors a VM's exports are given, whatever the reserve.
pub(crate) const MIN_BUDGET: usize = crate::config::MIN_EXPORT_OPEN_FILES;

/// Returns how many host descriptors a VM's exports may hold between them, when
/// the process can hold `usable` and the rest of the VMM holds `reserve`.
///
/// It is the difference, and never less than [`MIN_BUDGET`]. The number is
/// derived from the limit in force and not written down: a fixed number is
/// either so low that it breaks a real build or so high that it is not a limit.
/// `server::DescriptorBudget` says why the VM's exports share it.
#[must_use]
pub(crate) fn process_budget(usable: u64, reserve: u64) -> usize {
    usize::try_from(usable.saturating_sub(reserve))
        .unwrap_or(usize::MAX)
        .max(MIN_BUDGET)
}

/// Returns whether [`process_budget`] is the floor, [`MIN_BUDGET`], because a
/// process that can hold `usable` has no room for `reserve` and the floor
/// beside it. The exports' descriptors then come out of the reserve.
#[must_use]
pub(crate) fn is_floored(usable: u64, reserve: u64) -> bool {
    usable < reserve.saturating_add(MIN_BUDGET as u64)
}

/// Returns the open-file limit of a VM whose caller asked for `limit`, in a
/// process that can hold `usable`: the lower of the two.
///
/// The limit is the most descriptors hvi holds for the VM, which is
/// `vmm_reserve` and the exports' budget together. The limits of the VMs on a
/// host therefore add up to what the VMs can take of the system-wide table.
#[must_use]
pub(crate) fn vm_limit(limit: usize, usable: u64) -> u64 {
    u64::try_from(limit).unwrap_or(u64::MAX).min(usable)
}

#[cfg(test)]
mod tests {
    use super::*;

    // The VM's limit is what its caller asked for, and never more than the
    // process can hold.
    #[test]
    fn vm_limit_is_what_the_caller_set_up_to_what_the_process_can_hold() {
        assert_eq!(vm_limit(512, 92_160), 512);
        assert_eq!(vm_limit(usize::MAX, 92_160), 92_160);
        assert_eq!(vm_limit(16_384, 256), 256);
    }

    // The reserve grows with what the VM holds beside its exports' budget, so
    // another disk, another export or an agent bridge takes its descriptors
    // from that budget and not from the room the rest of the VMM needs.
    #[test]
    fn reserve_counts_each_disk_each_export_and_the_agent_bridge() {
        use crate::devices::virtio::vsock::{DESCRIPTORS_PER_CONNECTION, MAX_HOST_CONNECTIONS};

        let disk = u64::try_from(DISK_DESCRIPTORS).unwrap();
        let export = u64::try_from(super::super::server::UNBUDGETED_DESCRIPTORS).unwrap();
        let bridge = u64::try_from(MAX_HOST_CONNECTIONS * DESCRIPTORS_PER_CONNECTION).unwrap();
        assert_eq!(vmm_reserve(0, 0, false), BASE_RESERVE);
        assert_eq!(vmm_reserve(2, 0, false), BASE_RESERVE + 2 * disk);
        assert_eq!(vmm_reserve(0, 2, false), BASE_RESERVE + 2 * export);
        assert_eq!(
            vmm_reserve(1, 1, true),
            BASE_RESERVE + disk + export + bridge
        );
    }

    // The budget is what the process can hold less the reserve. A limit too
    // small to leave a guest a shell after the reserve still gives it one.
    #[test]
    fn budget_is_the_usable_limit_less_the_reserve() {
        let floor = MIN_BUDGET as u64;
        assert_eq!(process_budget(16_384, 456), 16_384 - 456);
        assert!(!is_floored(16_384, 456));
        assert_eq!(process_budget(256, 456), MIN_BUDGET);
        assert!(is_floored(256, 456));
        assert_eq!(process_budget(456 + floor, 456), MIN_BUDGET);
        assert!(!is_floored(456 + floor, 456));
        assert!(is_floored(456 + floor - 1, 456));
    }
}
