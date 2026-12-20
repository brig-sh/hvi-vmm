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

//! The boot GDT of an x86-64 guest, its descriptors and its selectors.

use crate::arch::x86_64::layout::GDT_ADDR;
use crate::memory::GuestRam;

/// The limit of the boot GDT, which holds a null, a code and a data descriptor.
pub(crate) const LIMIT: u16 = 3 * 8 - 1;
/// The selector of the boot GDT's 64-bit code segment.
pub(crate) const CODE_SELECTOR: u16 = 0x08;
/// The selector of the boot GDT's data segment.
pub(crate) const DATA_SELECTOR: u16 = 0x10;
/// The boot GDT's 64-bit code descriptor, present and with 4 KiB granularity.
pub(crate) const CODE_DESCRIPTOR: u64 = 0x00af_9b00_0000_ffff;
/// The boot GDT's 32-bit data descriptor, present and with 4 KiB granularity.
pub(crate) const DATA_DESCRIPTOR: u64 = 0x00cf_9300_0000_ffff;

/// Writes the boot GDT into `ram`, with a null entry and the code and data
/// entries the boot vCPU's segment registers match.
///
/// # Errors
///
/// Errors when the table misses guest RAM.
pub(crate) fn write(ram: &GuestRam) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    ram.write_u64(GDT_ADDR, 0)?;
    ram.write_u64(GDT_ADDR + u64::from(CODE_SELECTOR), CODE_DESCRIPTOR)?;
    ram.write_u64(GDT_ADDR + u64::from(DATA_SELECTOR), DATA_DESCRIPTOR)?;
    Ok(())
}
