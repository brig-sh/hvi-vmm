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

//! The steps of an x86-64 boot that are the same whatever the hypervisor: the
//! guest RAM, and the kernel, the initramfs, the MP table, the ACPI tables and
//! the long-mode tables written into it, as Cloud Hypervisor's
//! `arch::configure_system` writes its boot structures for every backend.
//!
//! Each backend calls [`guest_ram`], maps the RAM into its VM, attaches the
//! devices, calls [`load_guest`] with their records, and enters the boot vCPU
//! with a [`LongModeEntry`](crate::arch::x86_64::regs::LongModeEntry) built
//! from the loaded kernel.

use std::error::Error;
use std::sync::Arc;

use crate::arch::x86_64::layout::{
    ACPI_ADDR, HIGH_RAM_BASE, MMIO_GAP_START, MPTABLE_ADDR, RAM_BASE,
};
use crate::arch::x86_64::loader::{splice_kernel_args, LoadedKernel};
use crate::arch::x86_64::longmode::{write_boot_gdt, write_boot_page_tables};
use crate::arch::x86_64::{acpi, mptable};
use crate::config::BootConfig;
use crate::devices::manager::DeviceRecord;
use crate::memory::{GuestRam, SharedRam};
use crate::plugin::RamRegion;
use crate::LOG_PREFIX;

/// Returns the guest RAM of `cfg` and the object that backs it.
///
/// The RAM is split around the sub-4 GiB MMIO hole (see [`MMIO_GAP_START`]):
/// the backing object is one contiguous file, and the high half is the bytes
/// after the low half, mapped at [`HIGH_RAM_BASE`]. The object is shareable so
/// an out-of-process plugin can map the same pages; the hypervisor only needs a
/// valid host address, so the guest is unaffected.
///
/// # Errors
///
/// Errors when the backing object cannot be made or mapped.
pub(crate) fn guest_ram(
    cfg: &BootConfig,
) -> Result<(SharedRam, Arc<GuestRam>), Box<dyn Error + Send + Sync>> {
    let low_bytes = cfg.mem_bytes.min(MMIO_GAP_START);
    let high_bytes = cfg.mem_bytes.saturating_sub(low_bytes);
    let shared_ram = SharedRam::new(cfg.mem_bytes as usize)?;
    let mut regions = vec![RamRegion {
        gpa: RAM_BASE,
        size: low_bytes,
        file_offset: 0,
    }];
    if high_bytes > 0 {
        regions.push(RamRegion {
            gpa: HIGH_RAM_BASE,
            size: high_bytes,
            file_offset: low_bytes,
        });
        eprintln!(
            "{LOG_PREFIX} RAM {} MiB: {} MiB at {:#x} + {} MiB at {HIGH_RAM_BASE:#x}",
            cfg.mem_bytes >> 20,
            low_bytes >> 20,
            RAM_BASE,
            high_bytes >> 20
        );
    }
    let ram = Arc::new(GuestRam::new(&shared_ram, &regions)?);
    Ok((shared_ram, ram))
}

/// Loads the guest of `cfg` into `ram`, with the virtio devices `records`
/// level-triggered when `level_triggered`, and returns how to enter it.
///
/// It writes the kernel, its zero page and its command line (the caller's
/// arguments and the ttyS0 console; the devices are in the DSDT), the
/// initramfs, the MP table and the ACPI tables, and then the identity page
/// tables and the boot GDT. Both tables declare the virtio lines as the
/// IOAPIC delivers them.
///
/// # Errors
///
/// Errors when the kernel does not load or a write misses guest RAM.
pub(crate) fn load_guest(
    cfg: &BootConfig,
    ram: &GuestRam,
    records: &[DeviceRecord],
    level_triggered: bool,
) -> Result<LoadedKernel, Box<dyn Error + Send + Sync>> {
    let num_cpus = cfg.vcpus.max(1);
    let cmdline = splice_kernel_args(cfg.cmdline.trim(), "console=ttyS0");
    let initrd_len = cfg.initramfs.as_ref().map_or(0, |v| v.len() as u64);
    let kernel = LoadedKernel::load(ram.memory(), &cfg.kernel, &cmdline, initrd_len)?;
    if let (Some(addr), Some(initramfs)) = (kernel.initrd_addr, &cfg.initramfs) {
        ram.write(addr, initramfs)?;
    }
    let virtio = acpi::virtio_devices(records, level_triggered);
    let level_lines: Vec<u32> = virtio
        .iter()
        .filter(|device| device.level_triggered)
        .map(|device| device.gsi)
        .collect();
    ram.write(MPTABLE_ADDR, &mptable::build(num_cpus, &level_lines))?;
    ram.write(ACPI_ADDR, &acpi::build(num_cpus, &virtio))?;
    write_boot_page_tables(ram)?;
    write_boot_gdt(ram)?;
    Ok(kernel)
}
