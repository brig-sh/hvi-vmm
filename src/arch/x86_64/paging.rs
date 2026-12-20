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

/// The present bit of an entry, set when it maps a page or points at a table.
const PRESENT: u64 = 1 << 0;
/// The writable bit of an entry, set when writes through it are allowed.
const WRITABLE: u64 = 1 << 1;
/// The page-size bit of a page directory entry, set when it maps a 2 MiB page.
const LARGE_PAGE: u64 = 1 << 7;
/// The size of a table.
const TABLE_SIZE: u64 = 0x1000;
/// The number of entries in a table.
const ENTRIES_PER_TABLE: u64 = 512;

/// Identity-maps the first 4 GiB with 2 MiB pages, which every long-mode CPU
/// has.
///
/// `PML4[0]` points at the PDPT, and each of `PDPT[0..4]` points at one page
/// directory. Every directory entry maps a page. The pages cover RAM, the
/// virtio MMIO hole and the APIC region.
///
/// # Errors
///
/// Errors when a table misses guest RAM.
pub(crate) fn write_identity_map(
    ram: &GuestRam,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    ram.write_u64(PML4_ADDR, PDPT_ADDR | PRESENT | WRITABLE)?;
    for gib in 0..PD_COUNT {
        let pd = PD_ADDR + gib * TABLE_SIZE;
        ram.write_u64(PDPT_ADDR + gib * 8, pd | PRESENT | WRITABLE)?;
        for entry in 0..ENTRIES_PER_TABLE {
            let page = (gib << 30) | (entry << 21);
            ram.write_u64(pd + entry * 8, page | PRESENT | WRITABLE | LARGE_PAGE)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::arch::x86_64::layout::{HIGH_MEM_START, IOAPIC_ADDR, LAPIC_ADDR, VIRTIO_MMIO_BASE};

    /// The bits of an entry that hold a physical address.
    const ADDRESS: u64 = 0x000f_ffff_ffff_f000;

    /// Returns the physical address the boot tables in `ram` map `addr` to and
    /// the size of the page that maps it, or `None` when an entry is not
    /// present.
    ///
    /// The walk starts at the PML4, as a CPU's does.
    fn translate(ram: &GuestRam, addr: u64) -> Option<(u64, u64)> {
        let index = |shift: u32| (addr >> shift) & 0x1ff;
        let mut table = PML4_ADDR;
        for (shift, page) in [(39, None), (30, Some(1 << 30)), (21, Some(1u64 << 21))] {
            let entry = ram.read_u64(table + index(shift) * 8).unwrap();
            if entry & PRESENT == 0 {
                return None;
            }
            match page {
                Some(size) if entry & LARGE_PAGE != 0 => {
                    let base = entry & ADDRESS & !(size - 1);
                    return Some((base | (addr & (size - 1)), size));
                }
                _ => table = entry & ADDRESS,
            }
        }
        None
    }

    #[test]
    fn boot_page_tables_map_the_first_4_gib_onto_itself_in_2_mib_pages() {
        let ram = GuestRam::from_ranges(&[(0, 2 << 20)]);
        write_identity_map(&ram).unwrap();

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
