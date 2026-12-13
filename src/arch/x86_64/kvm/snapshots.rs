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

//! Snapshots of what the KVM backend gives an x86-64 guest, so a change to the
//! code that builds it shows as a changed hash.
//!
//! The hashes were taken from the KVM backend before its boot steps, long-mode
//! registers and CPUID patch move into code a second x86-64 backend can share,
//! and the shared code must give the same bytes. They cover the ACPI tables
//! and the MP table for the arguments KVM's boot passes, and guest RAM after
//! the boot's load steps. The long-mode registers and the CPUID of a real vCPU
//! depend on the host's KVM, so [`kvm_vcpu_snapshot`] prints their hashes for a
//! comparison on one host, and checks the fields hvi sets.

use kvm_ioctls::Kvm;

use super::cpuid::guest_cpuid;
use super::regs::setup_long_mode;
use crate::arch::x86_64::layout::{
    ACPI_ADDR, BOOT_STACK, GDT_ADDR, MPTABLE_ADDR, PML4_ADDR, VIRTIO_MMIO_BASE,
};
use crate::arch::x86_64::loader::tests::synthetic_bzimage;
use crate::arch::x86_64::loader::{splice_kernel_args, LoadedKernel};
use crate::arch::x86_64::longmode::{write_boot_gdt, write_boot_page_tables};
use crate::arch::x86_64::{acpi, mptable};
use crate::config::BootConfig;
use crate::devices::manager::{DeviceKind, DeviceRecord};
use crate::memory::GuestRam;

/// The 64-bit FNV-1a hash of `bytes`.
fn fnv(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0xcbf2_9ce4_8422_2325, |hash, &byte| {
        (hash ^ u64::from(byte)).wrapping_mul(0x0100_0000_01b3)
    })
}

/// The bytes of a plain `repr(C)` value, for a hash.
fn bytes_of<T: Copy>(value: &T) -> &[u8] {
    // SAFETY: the KVM structures hashed here are plain data with explicit
    // padding fields, so every byte is initialized.
    unsafe { std::slice::from_raw_parts(std::ptr::from_ref(value).cast(), size_of::<T>()) }
}

/// Three virtio devices, as a boot with a disk, a network and vsock has them.
fn records() -> Vec<DeviceRecord> {
    [DeviceKind::Block, DeviceKind::Net, DeviceKind::Vsock]
        .into_iter()
        .zip(0u32..)
        .map(|(kind, index)| {
            let start = VIRTIO_MMIO_BASE + u64::from(index) * 0x1000;
            DeviceRecord {
                kind,
                range: start..start + 0x200,
                irq: 5 + index,
            }
        })
        .collect()
}

/// The guest RAM the load snapshot fills.
const RAM_BYTES: usize = 64 << 20;

/// Loads a guest as the KVM boot does, for `num_cpus` vCPUs with
/// level-triggered virtio lines when `level`, and returns the loaded kernel.
fn kvm_load(cfg: &BootConfig, ram: &GuestRam, level: bool) -> LoadedKernel {
    let records = records();
    let cmdline = splice_kernel_args(cfg.cmdline.trim(), "console=ttyS0");
    let initrd_len = cfg.initramfs.as_ref().map_or(0, |v| v.len() as u64);
    let kernel = LoadedKernel::load(ram.memory(), &cfg.kernel, &cmdline, initrd_len).unwrap();
    if let (Some(addr), Some(initramfs)) = (kernel.initrd_addr, &cfg.initramfs) {
        ram.write(addr, initramfs).unwrap();
    }
    let virtio = acpi::virtio_devices(&records, level);
    let level_triggered: Vec<u32> = virtio
        .iter()
        .filter(|device| device.level_triggered)
        .map(|device| device.gsi)
        .collect();
    ram.write(MPTABLE_ADDR, &mptable::build(cfg.vcpus, &level_triggered))
        .unwrap();
    ram.write(ACPI_ADDR, &acpi::build(cfg.vcpus, &virtio))
        .unwrap();
    write_boot_page_tables(ram).unwrap();
    write_boot_gdt(ram).unwrap();
    kernel
}

/// Returns the hash of guest RAM and of the loaded kernel's fields after
/// [`kvm_load`].
fn load_snapshot(num_cpus: u32, level: bool) -> (u64, u64) {
    let cfg = BootConfig {
        kernel: synthetic_bzimage(),
        initramfs: Some((0..0x3000u32).map(|i| (i % 253) as u8).collect()),
        cmdline: "quiet loglevel=4 -- init-arg".into(),
        ..BootConfig::with_no_devices(num_cpus)
    };
    let ram = GuestRam::from_ranges(&[(0, RAM_BYTES)]);
    let kernel = kvm_load(&cfg, &ram, level);
    let mut image = vec![0u8; RAM_BYTES];
    ram.read(0, &mut image).unwrap();
    let fields = format!(
        "{:?} {:#x} {:?} {:#x}",
        kernel.format, kernel.zero_page_addr, kernel.initrd_addr, kernel.entry
    );
    (fnv(&image), fnv(fields.as_bytes()))
}

// The KVM boot passes level-triggered lines only to its in-kernel IOAPIC.
#[test]
fn acpi_and_mp_tables_keep_their_bytes() {
    let mut seen = Vec::new();
    for num_cpus in [1, 2, 4, 254] {
        for (devices, level) in [(false, false), (true, false), (true, true)] {
            let records = if devices { records() } else { Vec::new() };
            let virtio = acpi::virtio_devices(&records, level);
            let level_triggered: Vec<u32> = virtio
                .iter()
                .filter(|device| device.level_triggered)
                .map(|device| device.gsi)
                .collect();
            let acpi = acpi::build(num_cpus, &virtio);
            let mp = mptable::build(num_cpus, &level_triggered);
            seen.push((
                num_cpus,
                devices,
                level,
                fnv(&acpi),
                acpi.len(),
                fnv(&mp),
                mp.len(),
            ));
        }
    }
    for line in &seen {
        eprintln!("snapshot tables {line:x?}");
    }
    assert_eq!(seen, TABLES);
}

/// The hashes and lengths of the ACPI tables and the MP table for each vCPU
/// count, with no devices, with three edge-triggered and with three
/// level-triggered ones.
const TABLES: [(u32, bool, bool, u64, usize, u64, usize); 12] = [
    (
        1,
        false,
        false,
        0x57771a6ce075d841,
        648,
        0xaf3f05be3317da53,
        288,
    ),
    (
        1,
        true,
        false,
        0x8289bd1cf3a6dd61,
        840,
        0xaf3f05be3317da53,
        288,
    ),
    (
        1,
        true,
        true,
        0x42b5ff6215fd2bc1,
        840,
        0x0eda19288eae2e87,
        288,
    ),
    (
        2,
        false,
        false,
        0x1514ac6a26544985,
        656,
        0x719cae0e1dffcf77,
        308,
    ),
    (
        2,
        true,
        false,
        0x1964f8da62170e75,
        848,
        0x719cae0e1dffcf77,
        308,
    ),
    (
        2,
        true,
        true,
        0xfd246eb929041415,
        848,
        0xd8452e2023224ed9,
        308,
    ),
    (
        4,
        false,
        false,
        0x78650ba5dca0f2c7,
        672,
        0xdcdc1aff836f2d45,
        348,
    ),
    (
        4,
        true,
        false,
        0xe14e2f9e416967b7,
        864,
        0xdcdc1aff836f2d45,
        348,
    ),
    (
        4,
        true,
        true,
        0xe7d5728948eb5657,
        864,
        0x10323b5e38697c49,
        348,
    ),
    (
        254,
        false,
        false,
        0x967a1d03eab92799,
        2672,
        0x5bd01419f97706ad,
        5348,
    ),
    (
        254,
        true,
        false,
        0x7d563302cedd6ce1,
        2864,
        0x5bd01419f97706ad,
        5348,
    ),
    (
        254,
        true,
        true,
        0xd0e7d49dfa0ad9f1,
        2864,
        0xd520de8cb7950537,
        5348,
    ),
];

#[test]
fn guest_ram_after_the_load_keeps_its_bytes() {
    let mut seen = Vec::new();
    for (num_cpus, level) in [(1, false), (2, true), (4, false)] {
        let (ram, kernel) = load_snapshot(num_cpus, level);
        seen.push((num_cpus, level, ram, kernel));
    }
    for line in &seen {
        eprintln!("snapshot load {line:x?}");
    }
    assert_eq!(seen, LOADS);
}

/// The hashes of guest RAM and of the loaded kernel's fields, per vCPU count
/// and trigger mode.
const LOADS: [(u32, bool, u64, u64); 3] = [
    (1, false, 0xf708d29110702db7, 0x1eae5142d6ba2a76),
    (2, true, 0x9dff9828ae43e6c1, 0x1eae5142d6ba2a76),
    (4, false, 0x7e396318e644509f, 0x1eae5142d6ba2a76),
];

// It needs a usable `/dev/kvm`, so it is ignored by default. Its hashes depend
// on the host's KVM and CPU: compare them on one host before and after a
// change.
#[test]
#[ignore]
fn kvm_vcpu_snapshot() {
    let kvm = Kvm::new().expect("/dev/kvm should be usable");
    let vm = kvm.create_vm().unwrap();
    let vcpu = vm.create_vcpu(0).unwrap();
    let (entry, zero_page) = (0x0100_0200, 0x7000);
    setup_long_mode(&vcpu, entry, zero_page).unwrap();
    let sregs = vcpu.get_sregs().unwrap();
    let regs = vcpu.get_regs().unwrap();
    let cpuid = guest_cpuid(
        kvm.get_supported_cpuid(kvm_bindings::KVM_MAX_CPUID_ENTRIES)
            .unwrap(),
    );
    let cpuid_hash = cpuid.as_slice().iter().fold(0u64, |hash, entry| {
        hash ^ fnv(bytes_of(entry)).rotate_left(entry.function)
    });
    eprintln!(
        "snapshot kvm sregs={:#018x} regs={:#018x} cpuid={cpuid_hash:#018x} entries={}",
        fnv(bytes_of(&sregs)),
        fnv(bytes_of(&regs)),
        cpuid.as_slice().len()
    );
    eprintln!(
        "snapshot kvm cs={:?} ds={:?} gdt={:?}",
        sregs.cs, sregs.ds, sregs.gdt
    );
    eprintln!(
        "snapshot kvm cr0={:#x} cr3={:#x} cr4={:#x} efer={:#x} rip={:#x} rsi={:#x} rsp={:#x} rbp={:#x} rflags={:#x}",
        sregs.cr0, sregs.cr3, sregs.cr4, sregs.efer, regs.rip, regs.rsi, regs.rsp, regs.rbp, regs.rflags
    );
    for (segment, code) in [
        (sregs.cs, true),
        (sregs.ds, false),
        (sregs.es, false),
        (sregs.fs, false),
        (sregs.gs, false),
        (sregs.ss, false),
    ] {
        assert_eq!(segment.selector, if code { 0x08 } else { 0x10 });
        assert_eq!((segment.base, segment.limit), (0, 0xf_ffff));
        assert_eq!((segment.l, segment.db), (u8::from(code), u8::from(!code)));
        assert_eq!((segment.present, segment.s, segment.g), (1, 1, 1));
    }
    assert_eq!((sregs.gdt.base, sregs.gdt.limit), (GDT_ADDR, 23));
    assert_eq!(
        (sregs.cr0, sregs.cr3, sregs.cr4, sregs.efer),
        (0x8005_0033, PML4_ADDR, 0x20, 0x500)
    );
    assert_eq!(
        (regs.rip, regs.rsi, regs.rsp, regs.rbp, regs.rflags),
        (entry, zero_page, BOOT_STACK, BOOT_STACK, 2)
    );
}
