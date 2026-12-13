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

//! The registers the boot vCPU of an x86-64 guest enters long mode with,
//! whatever the hypervisor.
//!
//! [`LongModeEntry`] holds the segments of the boot GDT, the GDT register, the
//! control registers, EFER and the general registers the boot protocol sets.
//! Each backend converts it to its own register format, as Cloud Hypervisor's
//! `hypervisor::arch::x86` does with its `SegmentRegister` and
//! `SpecialRegisters` and their `From` impls. A [`Segment`] is read from the
//! descriptor `longmode` writes, as Cloud Hypervisor's
//! `arch::x86_64::gdt::segment_from_gdt` reads one, so the registers and the
//! table cannot disagree.

use crate::arch::x86_64::layout::{BOOT_STACK, GDT_ADDR, PML4_ADDR};
use crate::arch::x86_64::longmode::{
    CODE_DESCRIPTOR, CODE_SELECTOR, CR0_PE_PG, CR4_PAE, DATA_DESCRIPTOR, DATA_SELECTOR,
    EFER_LME_LMA, GDT_LIMIT,
};

/// A segment register, with the fields of the GDT descriptor it is loaded
/// from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Segment {
    /// The base address.
    pub(crate) base: u64,
    /// The 20-bit limit, in 4 KiB units when [`g`](Self::g) is set.
    pub(crate) limit: u32,
    /// The selector.
    pub(crate) selector: u16,
    /// The 4-bit segment type.
    pub(crate) type_: u8,
    /// Whether the segment is present.
    pub(crate) present: bool,
    /// The descriptor privilege level.
    pub(crate) dpl: u8,
    /// The default operation size bit, set for a 32-bit segment.
    pub(crate) db: bool,
    /// The descriptor type bit, set for a code or data segment.
    pub(crate) s: bool,
    /// The 64-bit code segment bit.
    pub(crate) l: bool,
    /// The granularity bit, set for a limit in 4 KiB units.
    pub(crate) g: bool,
    /// The bit available to software.
    pub(crate) avl: bool,
}

impl Segment {
    /// Returns the segment that `selector` loads from `descriptor`.
    pub(crate) fn from_descriptor(selector: u16, descriptor: u64) -> Self {
        let bit = |n: u32| descriptor >> n & 1 != 0;
        Self {
            base: (descriptor >> 16 & 0xff_ffff) | (descriptor >> 56 & 0xff) << 24,
            limit: (descriptor & 0xffff | (descriptor >> 48 & 0xf) << 16) as u32,
            selector,
            type_: (descriptor >> 40 & 0xf) as u8,
            s: bit(44),
            dpl: (descriptor >> 45 & 0b11) as u8,
            present: bit(47),
            avl: bit(52),
            l: bit(53),
            db: bit(54),
            g: bit(55),
        }
    }
}

/// A descriptor table register.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct TableRegister {
    /// The table's guest address.
    pub(crate) base: u64,
    /// The table's limit, its length less one.
    pub(crate) limit: u16,
}

/// The registers the boot vCPU enters long mode with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct LongModeEntry {
    /// CS, the boot GDT's 64-bit code segment.
    pub(crate) cs: Segment,
    /// DS, and ES, FS, GS and SS: the boot GDT's data segment.
    pub(crate) ds: Segment,
    /// The GDT register, which points at the boot GDT.
    pub(crate) gdt: TableRegister,
    /// CR0, with protection and paging on.
    pub(crate) cr0: u64,
    /// CR3, the identity page tables' PML4.
    pub(crate) cr3: u64,
    /// CR4, with PAE on.
    pub(crate) cr4: u64,
    /// EFER, with long mode enabled and active.
    pub(crate) efer: u64,
    /// The kernel's 64-bit entry point.
    pub(crate) rip: u64,
    /// The zero page, which the boot protocol passes in RSI.
    pub(crate) rsi: u64,
    /// The boot stack.
    pub(crate) rsp: u64,
    /// The boot stack, as RBP.
    pub(crate) rbp: u64,
    /// RFLAGS, with only its reserved bit set.
    pub(crate) rflags: u64,
}

impl LongModeEntry {
    /// Returns the entry at `rip` with `zero_page` in RSI, on the boot GDT,
    /// the identity page tables and the boot stack.
    pub(crate) fn new(rip: u64, zero_page: u64) -> Self {
        Self {
            cs: Segment::from_descriptor(CODE_SELECTOR, CODE_DESCRIPTOR),
            ds: Segment::from_descriptor(DATA_SELECTOR, DATA_DESCRIPTOR),
            gdt: TableRegister {
                base: GDT_ADDR,
                limit: GDT_LIMIT,
            },
            cr0: CR0_PE_PG,
            cr3: PML4_ADDR,
            cr4: CR4_PAE,
            efer: EFER_LME_LMA,
            rip,
            rsi: zero_page,
            rsp: BOOT_STACK,
            rbp: BOOT_STACK,
            rflags: 0x2,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_boot_segments_are_flat_code_and_data() {
        let entry = LongModeEntry::new(0x0100_0200, 0x7000);
        let code = Segment {
            base: 0,
            limit: 0xf_ffff,
            selector: 0x08,
            type_: 0b1011,
            present: true,
            dpl: 0,
            db: false,
            s: true,
            l: true,
            g: true,
            avl: false,
        };
        assert_eq!(entry.cs, code);
        let data = Segment {
            selector: 0x10,
            type_: 0b0011,
            db: true,
            l: false,
            ..code
        };
        assert_eq!(entry.ds, data);
    }

    #[test]
    fn a_segment_reads_every_descriptor_field() {
        // Base 0x12345678, limit 0x9bcde, type 5, DPL 3, AVL set, granularity
        // clear.
        let segment = Segment::from_descriptor(0x1b, 0x1219_f534_5678_bcde);
        assert_eq!(segment.base, 0x1234_5678);
        assert_eq!(segment.limit, 0x9_bcde);
        assert_eq!((segment.type_, segment.dpl), (5, 3));
        assert!(segment.present && segment.s && segment.avl);
        assert!(!segment.l && !segment.db && !segment.g);
    }
}
