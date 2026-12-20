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

//! The identity page tables the boot vCPU of an x86-64 guest enters long mode
//! on.

use crate::arch::x86_64::layout::{PDPT_ADDR, PD_ADDR, PD_COUNT, PML4_ADDR};
use crate::memory::GuestRam;

// Page-table entry bits.
const PDE64_PRESENT_RW_PS: u64 = 0x83; // present | writable | page-size (2 MiB)
const PDE64_PRESENT_RW: u64 = 0x03; // present | writable (table)
const PAGE_SIZE: u64 = 0x1000;
const ENTRIES_PER_TABLE: u64 = 512;

/// Identity-maps the first 4 GiB with 2 MiB pages, which every long-mode CPU
/// has.
///
/// `PML4[0]` points at the PDPT, `PDPT[0..4]` at one page directory each, and
/// every directory entry is a page. They cover RAM, the virtio MMIO hole and
/// the APIC region.
pub(crate) fn write_boot_page_tables(
    ram: &GuestRam,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    ram.write_u64(PML4_ADDR, PDPT_ADDR | PDE64_PRESENT_RW)?;
    for gib in 0..PD_COUNT {
        let pd = PD_ADDR + gib * PAGE_SIZE;
        ram.write_u64(PDPT_ADDR + gib * 8, pd | PDE64_PRESENT_RW)?;
        for entry in 0..ENTRIES_PER_TABLE {
            let page = (gib << 30) | (entry << 21);
            ram.write_u64(pd + entry * 8, page | PDE64_PRESENT_RW_PS)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::arch::x86_64::layout::{HIGH_MEM_START, IOAPIC_ADDR, LAPIC_ADDR, VIRTIO_MMIO_BASE};

    const PRESENT: u64 = 1 << 0;
    const PAGE_SIZE_BIT: u64 = 1 << 7;
    const TABLE_ADDR: u64 = 0x000f_ffff_ffff_f000;

    /// Returns the physical address the boot tables in `ram` map `addr` to and
    /// the size of the page that maps it, walking from the PML4 as a CPU does,
    /// or `None` where an entry is not present.
    fn translate(ram: &GuestRam, addr: u64) -> Option<(u64, u64)> {
        let index = |shift: u32| (addr >> shift) & 0x1ff;
        let mut table = PML4_ADDR;
        for (shift, page) in [(39, None), (30, Some(1 << 30)), (21, Some(1u64 << 21))] {
            let entry = ram.read_u64(table + index(shift) * 8).unwrap();
            if entry & PRESENT == 0 {
                return None;
            }
            match page {
                Some(size) if entry & PAGE_SIZE_BIT != 0 => {
                    let base = entry & TABLE_ADDR & !(size - 1);
                    return Some((base | (addr & (size - 1)), size));
                }
                _ => table = entry & TABLE_ADDR,
            }
        }
        None
    }

    #[test]
    fn boot_page_tables_map_the_first_4_gib_onto_itself_in_2_mib_pages() {
        let ram = GuestRam::from_ranges(&[(0, 2 << 20)]);
        write_boot_page_tables(&ram).unwrap();

        for addr in [
            0,
            HIGH_MEM_START + 0x200,
            (1 << 30) - 1,
            1 << 30,
            VIRTIO_MMIO_BASE,
            u64::from(IOAPIC_ADDR),
            u64::from(LAPIC_ADDR) + 0x30,
            (4 << 30) - 1,
        ] {
            assert_eq!(translate(&ram, addr), Some((addr, 1 << 21)), "{addr:#x}");
        }
        assert_eq!(translate(&ram, 4 << 30), None);
    }
}
