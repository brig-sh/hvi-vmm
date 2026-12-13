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

//! The long-mode state the boot vCPU of an x86-64 guest enters with on WHP:
//! the shared [`LongModeEntry`] in WHP's register format, with the MSRs a
//! Linux loader sets beyond it.

use std::error::Error;

use windows_sys::Win32::System::Hypervisor::{
    WHvX64RegisterCr0, WHvX64RegisterCr3, WHvX64RegisterCr4, WHvX64RegisterCs, WHvX64RegisterDs,
    WHvX64RegisterEfer, WHvX64RegisterEs, WHvX64RegisterFs, WHvX64RegisterGdtr, WHvX64RegisterGs,
    WHvX64RegisterMsrMtrrDefType, WHvX64RegisterMsrMtrrFix16k80000,
    WHvX64RegisterMsrMtrrFix64k00000, WHvX64RegisterPat, WHvX64RegisterRbp, WHvX64RegisterRflags,
    WHvX64RegisterRip, WHvX64RegisterRsi, WHvX64RegisterRsp, WHvX64RegisterSs, WHV_REGISTER_NAME,
    WHV_REGISTER_VALUE, WHV_X64_SEGMENT_REGISTER, WHV_X64_SEGMENT_REGISTER_0,
    WHV_X64_TABLE_REGISTER,
};

use super::partition::Vcpu;
use crate::arch::x86_64::regs::{LongModeEntry, Segment, TableRegister};

// The values beyond the shared entry follow OpenVMM's Linux loader
// (`vm/loader/src/linux.rs` and `vm/loader/src/common.rs`) and its `x86defs`
// names.

/// `IA32_EFER.SCE`: `syscall` and `sysret` enabled.
const EFER_SCE: u64 = 0x1;
/// `IA32_EFER.NXE`: the no-execute bit of a page table entry is honoured,
/// so the NX bits the kernel sets are legal rather than reserved.
const EFER_NXE: u64 = 0x800;
/// `IA32_PAT` at reset: WB, WT, UC-, UC in each half, the layout Linux
/// assumes before it programs its own.
const PAT_DEFAULT: u64 = 0x0007_0406_0007_0406;
/// `IA32_MTRR_DEF_TYPE` as UEFI leaves it: MTRRs and the fixed ranges
/// enabled, with uncached as the default type.
const MTRR_DEF_TYPE_UC_ENABLED: u64 = 0xc00;
/// A fixed-range MTRR whose eight ranges are all write-back, as UEFI sets
/// the ones that cover the low 640 KiB.
const MTRR_FIX_WB: u64 = 0x0606_0606_0606_0606;

impl From<Segment> for WHV_X64_SEGMENT_REGISTER {
    /// Returns the segment in WHP's format: the limit in bytes, not in the
    /// descriptor's units (OpenVMM's loader, vm/loader/src/common.rs 80-95),
    /// and the access byte and flags nibble of the descriptor as one
    /// attribute word, the type in bits 0 to 3 and the granularity in bit 15.
    fn from(segment: Segment) -> Self {
        let limit = if segment.g {
            segment.limit << 12 | 0xfff
        } else {
            segment.limit
        };
        let attributes = u16::from(segment.type_)
            | u16::from(segment.s) << 4
            | u16::from(segment.dpl) << 5
            | u16::from(segment.present) << 7
            | u16::from(segment.avl) << 12
            | u16::from(segment.l) << 13
            | u16::from(segment.db) << 14
            | u16::from(segment.g) << 15;
        Self {
            Base: segment.base,
            Limit: limit,
            Selector: segment.selector,
            Anonymous: WHV_X64_SEGMENT_REGISTER_0 {
                Attributes: attributes,
            },
        }
    }
}

impl From<TableRegister> for WHV_X64_TABLE_REGISTER {
    fn from(table: TableRegister) -> Self {
        Self {
            Pad: [0; 3],
            Limit: table.limit,
            Base: table.base,
        }
    }
}

/// Returns the registers that set the boot vCPU into 64-bit long mode with
/// `entry`, for one register write.
///
/// CS is the entry's code segment and the other segment registers its data
/// segment. EFER adds NXE, which makes the NX bits in the kernel's page tables
/// legal, and SCE, which enables `syscall`, to the entry's long-mode bits.
/// PAT is the reset default Linux assumes, and the default MTRR type and the
/// two fixed ranges are what UEFI leaves, write-back (OpenVMM
/// vm/loader/src/linux.rs 845-860).
fn long_mode_registers(entry: &LongModeEntry) -> [(WHV_REGISTER_NAME, WHV_REGISTER_VALUE); 20] {
    let code = WHV_X64_SEGMENT_REGISTER::from(entry.cs);
    let data = WHV_X64_SEGMENT_REGISTER::from(entry.ds);
    let reg64 = |value: u64| WHV_REGISTER_VALUE { Reg64: value };
    let seg = |segment: WHV_X64_SEGMENT_REGISTER| WHV_REGISTER_VALUE { Segment: segment };
    [
        (WHvX64RegisterCs, seg(code)),
        (WHvX64RegisterDs, seg(data)),
        (WHvX64RegisterEs, seg(data)),
        (WHvX64RegisterFs, seg(data)),
        (WHvX64RegisterGs, seg(data)),
        (WHvX64RegisterSs, seg(data)),
        (
            WHvX64RegisterGdtr,
            WHV_REGISTER_VALUE {
                Table: entry.gdt.into(),
            },
        ),
        (WHvX64RegisterCr0, reg64(entry.cr0)),
        (WHvX64RegisterCr3, reg64(entry.cr3)),
        (WHvX64RegisterCr4, reg64(entry.cr4)),
        (WHvX64RegisterEfer, reg64(entry.efer | EFER_SCE | EFER_NXE)),
        (WHvX64RegisterRip, reg64(entry.rip)),
        (WHvX64RegisterRsi, reg64(entry.rsi)),
        (WHvX64RegisterRsp, reg64(entry.rsp)),
        (WHvX64RegisterRbp, reg64(entry.rbp)),
        (WHvX64RegisterRflags, reg64(entry.rflags)),
        (WHvX64RegisterPat, reg64(PAT_DEFAULT)),
        (
            WHvX64RegisterMsrMtrrDefType,
            reg64(MTRR_DEF_TYPE_UC_ENABLED),
        ),
        (WHvX64RegisterMsrMtrrFix64k00000, reg64(MTRR_FIX_WB)),
        (WHvX64RegisterMsrMtrrFix16k80000, reg64(MTRR_FIX_WB)),
    ]
}

/// Sets the boot vCPU into 64-bit long mode with `entry`, in one register
/// write, as [`long_mode_registers`] describes.
///
/// # Errors
///
/// Errors when WHP refuses the registers.
pub(super) fn setup_long_mode(
    vcpu: &Vcpu,
    entry: &LongModeEntry,
) -> Result<(), Box<dyn Error + Send + Sync>> {
    let (names, values): (Vec<_>, Vec<_>) = long_mode_registers(entry).into_iter().unzip();
    vcpu.set_regs(&names, &values)
        .map_err(|e| format!("vcpu0: setting the long-mode registers: {e}"))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::arch::x86_64::layout::GDT_ADDR;
    use crate::arch::x86_64::longmode::write_boot_gdt;
    use crate::memory::GuestRam;

    /// Returns the attribute word of a GDT descriptor: its access byte and
    /// its flags nibble, as WHP lays them out.
    fn attributes(descriptor: u64) -> u16 {
        (((descriptor >> 40) & 0xff) | (((descriptor >> 52) & 0xf) << 12)) as u16
    }

    #[test]
    fn segments_match_the_boot_gdt() {
        let ram = GuestRam::from_ranges(&[(0, 0x10_0000)]);
        write_boot_gdt(&ram).unwrap();
        let entry = LongModeEntry::new(0x0100_0200, 0x7000);
        for segment in [entry.cs, entry.ds] {
            let descriptor = ram
                .read_u64(GDT_ADDR + u64::from(segment.selector))
                .unwrap();
            let built = WHV_X64_SEGMENT_REGISTER::from(segment);
            // SAFETY: `from` writes the `Attributes` arm of the union.
            let built = unsafe { built.Anonymous.Attributes };
            assert_eq!(built, attributes(descriptor), "{segment:?}");
        }
    }

    // The values the backend wrote before the entry was shared.
    #[test]
    fn the_entry_registers_are_the_ones_whp_had() {
        let entry = LongModeEntry::new(0x0100_0200, 0x7000);
        let registers = long_mode_registers(&entry);
        let read = |name: WHV_REGISTER_NAME| {
            let (_, value) = registers.iter().find(|(n, _)| *n == name).unwrap();
            *value
        };
        for (name, selector, attributes) in [
            (WHvX64RegisterCs, 0x08, 0xa09b),
            (WHvX64RegisterDs, 0x10, 0xc093),
            (WHvX64RegisterSs, 0x10, 0xc093),
        ] {
            // SAFETY: the segment registers hold the `Segment` arm.
            let segment = unsafe { read(name).Segment };
            // SAFETY: `from` writes the `Attributes` arm of the union.
            let built = unsafe { segment.Anonymous.Attributes };
            assert_eq!(
                (segment.Base, segment.Limit, segment.Selector, built),
                (0, 0xffff_ffff, selector, attributes)
            );
        }
        // SAFETY: the GDTR holds the `Table` arm.
        let gdt = unsafe { read(WHvX64RegisterGdtr).Table };
        assert_eq!((gdt.Base, gdt.Limit), (0xc000, 23));
        // SAFETY: these registers hold the `Reg64` arm.
        let reg64 = |name| unsafe { read(name).Reg64 };
        assert_eq!(reg64(WHvX64RegisterEfer), 0xd01);
        assert_eq!(
            [
                WHvX64RegisterCr0,
                WHvX64RegisterCr3,
                WHvX64RegisterCr4,
                WHvX64RegisterRip,
                WHvX64RegisterRsi,
                WHvX64RegisterRsp,
                WHvX64RegisterRflags,
                WHvX64RegisterPat,
                WHvX64RegisterMsrMtrrDefType,
                WHvX64RegisterMsrMtrrFix16k80000,
            ]
            .map(reg64),
            [
                0x8005_0033,
                0x9000,
                0x20,
                0x0100_0200,
                0x7000,
                0x6ff0,
                0x2,
                0x0007_0406_0007_0406,
                0xc00,
                0x0606_0606_0606_0606,
            ]
        );
    }
}
