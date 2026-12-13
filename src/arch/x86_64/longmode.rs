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

//! The long-mode tables an x86-64 guest's boot vCPU enters on, whatever the
//! hypervisor: the identity page tables and the boot GDT, and the control
//! register values that turn them on.
//!
//! The shared setup writes these into guest RAM, and each backend loads the
//! matching segment and control registers, which `regs` describes, in its own
//! register format.

use crate::arch::x86_64::layout::{GDT_ADDR, PDPT_ADDR, PML4_ADDR};
use crate::memory::GuestRam;

/// CR0 with PE, MP, ET, NE, WP, AM and PG set.
pub(crate) const CR0_PE_PG: u64 = 0x8005_0033;
/// CR4 with PAE set.
pub(crate) const CR4_PAE: u64 = 0x0000_0020;
/// EFER with LME and LMA set.
pub(crate) const EFER_LME_LMA: u64 = 0x0000_0500;
/// The limit of the boot GDT: a null, a code and a data descriptor.
pub(crate) const GDT_LIMIT: u16 = 3 * 8 - 1;
/// The selector of the boot GDT's 64-bit code segment.
pub(crate) const CODE_SELECTOR: u16 = 0x08;
/// The selector of the boot GDT's data segment.
pub(crate) const DATA_SELECTOR: u16 = 0x10;
/// The boot GDT's 64-bit code descriptor: present, code, long mode, 4 KiB
/// granularity.
pub(crate) const CODE_DESCRIPTOR: u64 = 0x00af_9b00_0000_ffff;
/// The boot GDT's data descriptor: present, data, 32-bit, 4 KiB granularity.
pub(crate) const DATA_DESCRIPTOR: u64 = 0x00cf_9300_0000_ffff;

// Page-table entry bits.
const PDE64_PRESENT_RW_PS: u64 = 0x83; // present | writable | page-size (1 GiB)
const PDE64_PRESENT_RW: u64 = 0x03; // present | writable (table)

/// Identity-maps the first 4 GiB with 1 GiB pages.
///
/// `PML4[0]` points at the PDPT, and `PDPT[0..4]` are the pages. They cover
/// RAM, the virtio MMIO hole and the APIC region.
pub(crate) fn write_boot_page_tables(
    ram: &GuestRam,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    ram.write_u64(PML4_ADDR, PDPT_ADDR | PDE64_PRESENT_RW)?;
    for i in 0..4u64 {
        ram.write_u64(PDPT_ADDR + i * 8, (i << 30) | PDE64_PRESENT_RW_PS)?;
    }
    Ok(())
}

/// Writes the boot GDT: a null entry, then a 64-bit code descriptor at
/// selector 0x08 and a 32-bit data descriptor at selector 0x10.
///
/// Both are flat, with base 0, a 4 GiB limit and 4 KiB granularity, and
/// match the code and data segments each backend loads into CS and into the
/// other segment registers.
pub(crate) fn write_boot_gdt(
    ram: &GuestRam,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    ram.write_u64(GDT_ADDR, 0)?;
    ram.write_u64(GDT_ADDR + u64::from(CODE_SELECTOR), CODE_DESCRIPTOR)?;
    ram.write_u64(GDT_ADDR + u64::from(DATA_SELECTOR), DATA_DESCRIPTOR)?;
    Ok(())
}
