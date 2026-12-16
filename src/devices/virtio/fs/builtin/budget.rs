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
//! An export holds a host descriptor for each handle the guest has open, each
//! parked descriptor and each cached directory. Each counts against the
//! process's open-file limit, which [`crate::limits`] reads and raises.
//! [`VmOpenFiles`] takes the VM's open-file limit, or the process's when that
//! is lower, and leaves the exports what the rest of the VMM does not hold.

use crate::config::{BootConfig, MIN_EXPORT_OPEN_FILES};
use crate::devices::virtio::vsock::BRIDGE_DESCRIPTORS;
use crate::limits::BASE_RESERVE;

/// The descriptors a disk holds while the VM runs: its image, and the two ends
/// of the pipe that wakes its worker.
const DISK_DESCRIPTORS: usize = 3;

/// Returns how many descriptors the VMM holds outside its exports' budget, for
/// a VM with `disks` disks and `exports` exports, and with an agent bridge if
/// `agent`.
///
/// The sum is [`BASE_RESERVE`], [`DISK_DESCRIPTORS`] for each disk,
/// `server::UNBUDGETED_DESCRIPTORS` for each export and, for an agent bridge,
/// `vsock::BRIDGE_DESCRIPTORS`. Each part that grows while the VM runs is
/// bounded where it is made. With every part reserved, the host refuses a
/// descriptor below the budget only when the system-wide table is full or a
/// program that embeds hvi holds the room.
#[must_use]
pub(crate) fn vmm_reserve(disks: usize, exports: usize, agent: bool) -> usize {
    let bridge = if agent { BRIDGE_DESCRIPTORS } else { 0 };
    BASE_RESERVE
        .saturating_add(disks.saturating_mul(DISK_DESCRIPTORS))
        .saturating_add(exports.saturating_mul(super::server::UNBUDGETED_DESCRIPTORS))
        .saturating_add(bridge)
}

/// The limit that bounds a VM's descriptor budget, and so the one to raise for
/// a larger budget.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Bound {
    /// The process's open-file limit, or `kern.maxfilesperproc`, when it is
    /// lower than the VM's.
    Process,
    /// The VM's own open-file limit, when the process can hold that many.
    Vm,
}

impl Bound {
    /// Returns the log text that says which limit to raise for a larger budget.
    ///
    /// The text for [`Bound::Vm`] names the VM's open-file limit, which a
    /// program that embeds hvi sets, and the `--max-open-files` flag.
    pub(crate) fn remedy(self) -> &'static str {
        match self {
            Bound::Process => "a higher open-file limit or kern.maxfilesperproc raises the budget",
            Bound::Vm => "a higher open-file limit for the VM (--max-open-files) raises the budget",
        }
    }
}

/// The VM's open-file limit, split into what the rest of the VMM holds and what
/// the VM's exports may hold.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct VmOpenFiles {
    /// The most descriptors hvi holds for the VM, which is the VM's open-file
    /// limit, or what the process can hold when that is lower.
    pub(crate) limit: usize,
    /// What the rest of the VMM holds; see [`vmm_reserve`].
    pub(crate) reserve: usize,
    /// Which limit `limit` is.
    pub(crate) bound: Bound,
}

impl VmOpenFiles {
    /// Returns the split for a VM that `cfg` describes, in a process that can
    /// hold `usable` descriptors.
    #[must_use]
    pub(crate) fn new(cfg: &BootConfig, usable: usize) -> Self {
        let wanted = cfg.open_file_limit();
        let (limit, bound) = if wanted <= usable {
            (wanted, Bound::Vm)
        } else {
            (usable, Bound::Process)
        };
        Self {
            limit,
            reserve: vmm_reserve(
                cfg.disks.len(),
                cfg.fs_shares.len(),
                cfg.agent_sock.is_some(),
            ),
            bound,
        }
    }

    /// Returns how many host descriptors the exports may hold between them,
    /// which is the limit less the reserve, and never less than
    /// [`MIN_EXPORT_OPEN_FILES`].
    ///
    /// The number is derived from the limit in force. A constant would be
    /// either so low that it breaks a real build or so high that it is not a
    /// limit. `server::descriptor::Budget` says why the VM's exports share it.
    #[must_use]
    pub(crate) fn budget(self) -> usize {
        self.limit
            .saturating_sub(self.reserve)
            .max(MIN_EXPORT_OPEN_FILES)
    }

    /// Returns the least limit with room for the reserve and the floor beside
    /// it.
    #[must_use]
    pub(crate) fn least_limit(self) -> usize {
        self.reserve.saturating_add(MIN_EXPORT_OPEN_FILES)
    }

    /// Returns whether [`budget`](Self::budget) is the floor because the limit
    /// is less than [`least_limit`](Self::least_limit).
    ///
    /// The exports' descriptors then come out of the reserve.
    #[must_use]
    pub(crate) fn is_floored(self) -> bool {
        self.limit < self.least_limit()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // The reserve grows with what the VM holds beside its exports' budget, so
    // another disk, another export or an agent bridge takes its descriptors
    // from that budget and not from the room the rest of the VMM needs.
    #[test]
    fn reserve_counts_each_disk_each_export_and_the_agent_bridge() {
        let export = super::super::server::UNBUDGETED_DESCRIPTORS;
        let bridge = BRIDGE_DESCRIPTORS;
        assert_eq!(vmm_reserve(0, 0, false), BASE_RESERVE);
        assert_eq!(
            vmm_reserve(2, 0, false),
            BASE_RESERVE + 2 * DISK_DESCRIPTORS
        );
        assert_eq!(vmm_reserve(0, 2, false), BASE_RESERVE + 2 * export);
        assert_eq!(
            vmm_reserve(1, 1, true),
            BASE_RESERVE + DISK_DESCRIPTORS + export + bridge
        );
    }

    /// Returns the split for a VM with no devices whose caller asked for
    /// `wanted`, in a process that can hold `usable`.
    fn open_files(wanted: usize, usable: usize) -> VmOpenFiles {
        let cfg = BootConfig {
            max_open_files: Some(wanted),
            ..BootConfig::with_no_devices(1)
        };
        VmOpenFiles::new(&cfg, usable)
    }

    // The budget's refusal names whichever limit is lower.
    #[test]
    fn limit_is_what_the_caller_set_up_to_what_the_process_can_hold() {
        assert_eq!(
            (open_files(512, 92_160).limit, open_files(512, 92_160).bound),
            (512, Bound::Vm)
        );
        assert_eq!(open_files(16_384, 16_384).bound, Bound::Vm);
        assert_eq!(
            (
                open_files(16_384, 4_096).limit,
                open_files(16_384, 4_096).bound
            ),
            (4_096, Bound::Process)
        );
    }

    // A limit too small to leave a guest a shell after the reserve still gives
    // it one.
    #[test]
    fn budget_is_the_limit_less_the_reserve() {
        let floor = MIN_EXPORT_OPEN_FILES;
        let reserve = BASE_RESERVE;
        assert_eq!(open_files(16_384, 16_384).budget(), 16_384 - reserve);
        assert!(!open_files(16_384, 16_384).is_floored());
        assert_eq!(open_files(16_384, 100).budget(), floor);
        assert!(open_files(16_384, 100).is_floored());
        assert_eq!(open_files(16_384, reserve + floor).budget(), floor);
        assert!(!open_files(16_384, reserve + floor).is_floored());
        assert!(open_files(16_384, reserve + floor - 1).is_floored());
    }
}
