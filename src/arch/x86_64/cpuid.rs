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

//! The CPUID bits an x86-64 guest gets whatever the hypervisor, as Cloud
//! Hypervisor's `arch::x86_64::CpuidPatch` sets its bits on the CPUID each
//! backend reports.
//!
//! Each backend reads the leaves its hypervisor supports and passes each one it
//! changes through [`patch`], then adds what is its own. KVM passes leaf 1 only
//! and adds the TSC-deadline bit; WHP passes leaves 1 and 6 and answers the
//! clock leaves.

/// Leaf 1 ECX bit 24: the local APIC timer has a TSC-deadline mode.
#[cfg(any(test, target_os = "linux"))]
pub(crate) const CPUID_1_ECX_TSC_DEADLINE: u32 = 1 << 24;
/// Leaf 1 ECX bit 31: the processor runs under a hypervisor.
pub(crate) const CPUID_1_ECX_HYPERVISOR: u32 = 1 << 31;
/// Leaf 6 EAX bit 2: the local APIC timer runs in every C-state (ARAT).
pub(crate) const CPUID_6_EAX_ARAT: u32 = 1 << 2;

/// Sets in `regs`, the EAX, EBX, ECX and EDX of CPUID `leaf`, the bits every
/// hvi guest gets.
///
/// - Leaf 1 sets the hypervisor bit, so the guest looks for the hypervisor's
///   leaves from `0x4000_0000`.
/// - Leaf 6 sets ARAT, so the guest's local APIC timer needs no broadcast timer
///   in deep C-states.
///
/// Every other leaf stays as it is.
pub(crate) fn patch(leaf: u32, regs: &mut [u32; 4]) {
    match leaf {
        1 => regs[2] |= CPUID_1_ECX_HYPERVISOR,
        6 => regs[0] |= CPUID_6_EAX_ARAT,
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_patch_sets_its_bits_and_keeps_the_rest() {
        let mut leaf_1 = [0x000a_0655, 0x0300_0800, 1 << 24, 0x078b_fbff];
        patch(1, &mut leaf_1);
        assert_eq!(
            leaf_1,
            [0x000a_0655, 0x0300_0800, 1 << 24 | 1 << 31, 0x078b_fbff]
        );
        let mut leaf_6 = [1, 2, 3, 4];
        patch(6, &mut leaf_6);
        assert_eq!(leaf_6, [5, 2, 3, 4]);
        let mut leaf_7 = [1, 2, 3, 4];
        patch(7, &mut leaf_7);
        assert_eq!(leaf_7, [1, 2, 3, 4]);
    }
}
