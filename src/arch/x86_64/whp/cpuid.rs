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

//! What the CPUID exit answers.
//!
//! The partition exits on leaves 0, 1, 6 and 0xe to 0x16 ([`EXIT_LEAVES`]). A
//! CPUID result list would give every vCPU the same values, and leaf 1 carries
//! the vCPU's own APIC id in EBX bits 31 to 24, so the exit answers from the
//! per-vCPU defaults WHP puts in the exit context, changed as
//! [`Leaves::adjust`] says.
//!
//! The guest has no PIT, no 8259 and no PM timer, as on KVM's split irqchip,
//! so Linux must learn its TSC, CPU and local APIC timer rates without
//! calibrating them against a timer, and must find a local APIC timer that
//! keeps running in every C-state. `apic_needs_pit` then answers no, and
//! `calibrate_APIC_clock` takes the preset period:
//!
//! - Leaf 0x15 gives the TSC rate and the APIC timer period. Its crystal is
//!   WHP's `InterruptClockFrequency`, the clock of the xAPIC emulation's timer,
//!   and the ratio makes the TSC `ProcessorClockFrequency`.
//!   `native_calibrate_tsc` presets `lapic_timer_period` from the crystal and
//!   sets `TSC_KNOWN_FREQ`. A real crystal would be wrong here: the emulated
//!   APIC timer does not run on it.
//! - Leaf 0x16 gives the CPU rate, where `native_calibrate_cpu_early` would
//!   otherwise fall back to `quick_pit_calibrate`.
//! - Leaf 6's ARAT bit says the APIC timer needs no broadcast.
//!
//! The TSC-deadline bit stays as WHP reports it. The xAPIC emulation reports it
//! clear and refuses `IA32_TSC_DEADLINE` (a guest WRMSR to 0x6e0 raises #GP),
//! so the guest's APIC timer runs in one-shot mode.
//!
//! A Linux guest reads a hypervisor leaf only through a recognised vendor
//! signature, so a generic leaf range would be ignored. The Hyper-V set WHP can
//! serve itself is a product decision recorded in docs/windows-whp.md.

use crate::arch::x86_64::cpuid;
#[cfg(test)]
use crate::arch::x86_64::cpuid::CPUID_1_ECX_HYPERVISOR;

/// The highest basic leaf and the vendor.
const LEAF_0: u32 = 0;
/// The feature leaf.
const LEAF_1: u32 = 1;
/// The thermal and power management leaf.
const LEAF_6: u32 = 6;
/// The first leaf past the XSAVE leaf, 0xd, the highest basic leaf some
/// hosts report.
const LEAF_E: u32 = 0xe;
/// The TSC and core crystal clock leaf.
const LEAF_15: u32 = 0x15;
/// The processor frequency leaf: base, maximum and bus MHz.
const LEAF_16: u32 = 0x16;
/// The leaves the partition exits on.
pub(super) const EXIT_LEAVES: [u32; 12] = [
    LEAF_0, LEAF_1, LEAF_6, LEAF_E, 0xf, 0x10, 0x11, 0x12, 0x13, 0x14, LEAF_15, LEAF_16,
];

/// What the CPUID exit changes in WHP's defaults, for one vCPU.
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct Leaves {
    /// Leaf 0x15 as EAX (denominator), EBX (numerator) and ECX (crystal Hz),
    /// from [`crystal_leaf`]; `None` when a clock is unknown.
    pub(super) crystal: Option<[u32; 3]>,
    /// The processor clock in MHz that leaf 0x16 reports as base and maximum,
    /// 0 when unknown.
    pub(super) mhz: u64,
    /// The highest basic leaf WHP reported in leaf 0, recorded from its
    /// first exit; 0 until then.
    pub(super) max_basic: u32,
}

/// Returns leaf 0x15 for a crystal of `crystal_hz` and a TSC of `tsc_hz`:
/// the denominator, the numerator and the crystal in Hz, or `None` when a
/// clock is unknown or the crystal does not fit the leaf.
///
/// Linux computes the TSC in kHz as `crystal_khz * numerator / denominator`
/// in 32 bits, so the ratio is the closest one whose numerator times the
/// crystal in kHz fits in 32 bits.
pub(super) fn crystal_leaf(crystal_hz: u64, tsc_hz: u64) -> Option<[u32; 3]> {
    let crystal_khz = crystal_hz / 1000;
    if crystal_khz == 0 || tsc_hz == 0 || crystal_hz > u64::from(u32::MAX) {
        return None;
    }
    let max_num = u64::from(u32::MAX) / crystal_khz;
    let mut best: Option<(u64, u64, u64)> = None;
    for den in 1..=u64::from(u32::MAX) {
        let num = (tsc_hz * den + crystal_hz / 2) / crystal_hz;
        if num > max_num {
            break;
        }
        if num == 0 {
            continue;
        }
        // The error in parts per billion: the rounding keeps the difference
        // under half the crystal, so the product does not overflow.
        let err = (crystal_hz * num).abs_diff(tsc_hz * den) * 1_000_000_000 / (tsc_hz * den);
        if best.is_none_or(|(e, _, _)| err < e) {
            best = Some((err, num, den));
        }
    }
    let (_, num, den) = best?;
    Some([den as u32, num as u32, crystal_hz as u32])
}

impl Leaves {
    /// Returns the result of CPUID `leaf` from WHP's `default` result, in
    /// RAX, RBX, RCX, RDX order, and records WHP's highest basic leaf from
    /// leaf 0.
    ///
    /// - Leaf 0 reports at least 0x16 as the highest basic leaf when a clock is
    ///   known, so the guest reads leaves 0x15 and 0x16.
    /// - Leaves 1 and 6 go through the shared [`cpuid::patch`]: leaf 1 gets the
    ///   hypervisor bit and keeps the rest, the TSC-deadline bit and the APIC
    ///   id in RBX included, and leaf 6 gets ARAT.
    /// - Leaf 0x15 is [`crystal`](Self::crystal), whatever WHP reports.
    /// - Leaf 0x16 reports [`mhz`](Self::mhz) as base and maximum.
    /// - A leaf from 0xe to 0x15 past WHP's highest basic leaf otherwise reads
    ///   all zero, so the raised leaf 0 exposes no leaf WHP does not have: a
    ///   processor answers such a leaf with its highest leaf's values.
    ///
    /// Every other leaf is the default.
    pub(super) fn adjust(&mut self, leaf: u32, default: [u64; 4]) -> [u64; 4] {
        let raised = self.crystal.is_some() || self.mhz != 0;
        let mut result = default;
        match leaf {
            LEAF_0 => {
                self.max_basic = default[0] as u32;
                if raised {
                    result[0] = result[0].max(u64::from(LEAF_16));
                }
            }
            LEAF_1 | LEAF_6 => {
                // The patch takes the 32-bit results, which WHP gives in the
                // low halves of the 64-bit registers.
                let mut regs = default.map(|value| value as u32);
                cpuid::patch(leaf, &mut regs);
                for (value, patched) in result.iter_mut().zip(regs) {
                    *value = (*value & !0xffff_ffff) | u64::from(patched);
                }
            }
            LEAF_15 if self.crystal.is_some() => {
                let [den, num, hz] = self.crystal.unwrap_or_default();
                result = [u64::from(den), u64::from(num), u64::from(hz), 0];
            }
            LEAF_16 if self.mhz != 0 => result = [self.mhz, self.mhz, 0, 0],
            LEAF_E..=LEAF_16 if raised && leaf > self.max_basic => result = [0; 4],
            _ => {}
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::arch::x86_64::cpuid::CPUID_1_ECX_TSC_DEADLINE;

    /// The clocks of the nested Server 2025 rig: a 200 MHz APIC timer and a
    /// 3993.597 MHz TSC.
    const APIC_HZ: u64 = 200_000_000;
    const TSC_HZ: u64 = 3_993_597_000;

    fn leaves() -> Leaves {
        Leaves {
            crystal: crystal_leaf(APIC_HZ, TSC_HZ),
            mhz: TSC_HZ / 1_000_000,
            max_basic: 0,
        }
    }

    #[test]
    fn leaf_1_gets_the_hypervisor_bit_and_keeps_tsc_deadline() {
        let default = [
            0x000a_0655,
            0x0300_0800,
            u64::from(CPUID_1_ECX_TSC_DEADLINE),
            0x078b_fbff,
        ];
        let mut leaves = leaves();
        let [rax, rbx, rcx, rdx] = leaves.adjust(LEAF_1, default);
        assert_eq!(
            rcx,
            u64::from(CPUID_1_ECX_HYPERVISOR | CPUID_1_ECX_TSC_DEADLINE)
        );
        assert_eq!([rax, rbx, rdx], [default[0], default[1], default[3]]);
        assert_eq!(
            leaves.adjust(7, default),
            default,
            "other leaves are the default"
        );
    }

    #[test]
    fn the_crystal_leaf_gives_linux_the_tsc_in_32_bits() {
        let [den, num, hz] = crystal_leaf(APIC_HZ, TSC_HZ).unwrap();
        assert_eq!(hz, 200_000_000);
        let crystal_khz = hz / 1000;
        let khz = crystal_khz.checked_mul(num).expect("fits in 32 bits") / den;
        assert!(khz.abs_diff(3_993_597) <= 1, "{khz} kHz");
        assert_eq!(crystal_leaf(0, TSC_HZ), None);
        assert_eq!(crystal_leaf(APIC_HZ, 0), None);
    }

    #[test]
    fn the_timer_leaves_tell_the_guest_it_needs_no_pit() {
        let mut leaves = leaves();
        assert_eq!(leaves.adjust(LEAF_0, [0xd, 1, 2, 3]), [0x16, 1, 2, 3]);
        assert_eq!(leaves.max_basic, 0xd);
        assert_eq!(leaves.adjust(LEAF_6, [0x1, 0, 0, 0])[0], 0x5);
        let [den, num, hz] = leaves.crystal.unwrap();
        let crystal = [u64::from(den), u64::from(num), u64::from(hz), 0];
        assert_eq!(leaves.adjust(LEAF_15, [7, 8, 9, 10]), crystal);
        assert_eq!(leaves.adjust(LEAF_16, [0; 4]), [3993, 3993, 0, 0]);
        assert_eq!(leaves.adjust(0x14, [7, 8, 9, 10]), [0; 4]);
        // A host whose highest leaf is past 0x16 keeps its own leaves, but
        // not its crystal, which the emulated APIC timer does not run on.
        assert_eq!(leaves.adjust(LEAF_0, [0x20, 1, 2, 3]), [0x20, 1, 2, 3]);
        assert_eq!(leaves.adjust(0x14, [7, 8, 9, 10]), [7, 8, 9, 10]);
        assert_eq!(leaves.adjust(LEAF_15, [7, 8, 9, 10]), crystal);
        // Unknown clocks change none of the leaves past leaf 6.
        let mut unknown = Leaves::default();
        assert_eq!(unknown.adjust(LEAF_0, [0xd, 1, 2, 3]), [0xd, 1, 2, 3]);
        assert_eq!(unknown.adjust(LEAF_15, [1, 2, 3, 4]), [1, 2, 3, 4]);
        assert_eq!(unknown.adjust(LEAF_16, [1, 2, 3, 4]), [1, 2, 3, 4]);
    }
}
