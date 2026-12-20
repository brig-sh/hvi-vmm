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
//! kernel, the initramfs, the MP table, the ACPI tables and the long-mode
//! tables written into guest RAM.
//!
//! Each backend maps the guest RAM into its VM, attaches the devices, calls
//! [`load_guest`] with their records, and loads the
//! [`BootRegisters`] it returns into the boot vCPU.

use std::error::Error;

use crate::arch::x86_64::acpi::TriggerMode;
use crate::arch::x86_64::gdt::write_boot_gdt;
use crate::arch::x86_64::layout::{ACPI_ADDR, MPTABLE_ADDR};
use crate::arch::x86_64::loader::{splice_kernel_args, LoadedKernel};
use crate::arch::x86_64::paging::write_boot_page_tables;
use crate::arch::x86_64::regs::BootRegisters;
use crate::arch::x86_64::{acpi, mptable};
use crate::config::BootConfig;
use crate::devices::manager::DeviceRecord;
use crate::memory::GuestRam;

/// Loads the guest of `cfg` into `ram`, with the virtio devices `records` on
/// lines of `trigger_mode`, and returns the loaded kernel and the registers the
/// boot vCPU enters it with.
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
    trigger_mode: TriggerMode,
) -> Result<(LoadedKernel, BootRegisters), Box<dyn Error + Send + Sync>> {
    let num_cpus = cfg.vcpus.max(1);
    let cmdline = splice_kernel_args(cfg.cmdline.trim(), "console=ttyS0");
    let initrd_len = cfg.initramfs.as_ref().map_or(0, |v| v.len() as u64);
    let kernel = LoadedKernel::load(ram.memory(), &cfg.kernel, &cmdline, initrd_len)?;
    if let (Some(addr), Some(initramfs)) = (kernel.initrd_addr, &cfg.initramfs) {
        ram.write(addr, initramfs)?;
    }
    let virtio = acpi::virtio_devices(records, trigger_mode);
    let level_lines: Vec<u32> = virtio
        .iter()
        .filter(|device| device.trigger_mode == TriggerMode::Level)
        .map(|device| device.gsi)
        .collect();
    ram.write(MPTABLE_ADDR, &mptable::build(num_cpus, &level_lines))?;
    ram.write(ACPI_ADDR, &acpi::build(num_cpus, &virtio))?;
    write_boot_page_tables(ram)?;
    write_boot_gdt(ram)?;
    let registers = BootRegisters::new(kernel.entry, kernel.zero_page_addr);
    Ok((kernel, registers))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::arch::x86_64::layout::{CMDLINE_ADDR, GDT_ADDR, PML4_ADDR};
    use crate::arch::x86_64::loader::tests::synthetic_bzimage;
    use crate::devices::manager::DeviceKind;

    /// Returns the `len` bytes of `ram` at `addr`.
    fn bytes(ram: &GuestRam, addr: u64, len: usize) -> Vec<u8> {
        let mut data = vec![0; len];
        ram.read(addr, &mut data).unwrap();
        data
    }

    #[test]
    fn loaded_guest_has_its_tables_initramfs_and_command_line_in_place() {
        let initramfs = vec![0x5a; 0x3000];
        let cfg = BootConfig {
            kernel: synthetic_bzimage().into(),
            initramfs: Some(initramfs.clone()),
            cmdline: "quiet".into(),
            ..BootConfig::with_no_devices(2)
        };
        let ram = GuestRam::from_ranges(&[(0, 64 << 20)]);
        let records = [DeviceRecord {
            kind: DeviceKind::Block,
            range: 0xd000_0000..0xd000_0200,
            irq: 5,
        }];
        let (kernel, _) = load_guest(&cfg, &ram, &records, TriggerMode::Edge).unwrap();

        assert_eq!(bytes(&ram, MPTABLE_ADDR, 4), b"_MP_");
        assert_eq!(bytes(&ram, ACPI_ADDR, 8), b"RSD PTR ");
        let initrd = kernel.initrd_addr.unwrap();
        assert_eq!(bytes(&ram, initrd, initramfs.len()), initramfs);
        let cmdline = bytes(&ram, CMDLINE_ADDR, 64);
        let cmdline = String::from_utf8_lossy(&cmdline);
        assert!(cmdline.starts_with("quiet console=ttyS0\0"), "{cmdline:?}");
        assert_ne!(ram.read_u64(PML4_ADDR).unwrap(), 0);
        assert_ne!(ram.read_u64(GDT_ADDR + 8).unwrap(), 0);
    }

    #[test]
    fn boot_registers_start_at_the_loaded_kernel_with_its_zero_page() {
        let cfg = BootConfig {
            kernel: synthetic_bzimage().into(),
            ..BootConfig::with_no_devices(1)
        };
        let ram = GuestRam::from_ranges(&[(0, 64 << 20)]);
        let (kernel, registers) = load_guest(&cfg, &ram, &[], TriggerMode::Edge).unwrap();
        assert_eq!(
            (registers.rip, registers.rsi),
            (kernel.entry, kernel.zero_page_addr)
        );
    }
}
