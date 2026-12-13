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

//! The boot of an x86-64 guest on KVM, from the VM, its RAM and devices to the
//! vCPUs and the run.
//!
//! The IOAPIC that `BootConfig::irqchip` chooses is built before the devices,
//! which take their lines and triggers from it, and before the vCPUs, since KVM
//! enables the split irqchip only on a VM with no vCPU. A boot with the split
//! irqchip fails on a host whose KVM lacks `KVM_CAP_SPLIT_IRQCHIP`.

use std::os::fd::AsRawFd;
use std::sync::{Arc, Mutex};

use kvm_bindings::kvm_pit_config;
use kvm_ioctls::{Cap, Kvm};

use super::cpuid::guest_cpuid;
use super::ioapic::{IoApic, KernelIoApic};
use super::regs::setup_long_mode;
use super::vcpu::{run_cpu, VcpuContext};
use crate::arch::x86_64::layout::{virtio_slots, COM1_GSI};
use crate::arch::x86_64::ports::port_bus;
use crate::arch::x86_64::regs::LongModeEntry;
use crate::arch::x86_64::setup::{guest_ram, load_guest};
use crate::config::{BootConfig, IrqChip, Stop};
use crate::devices::irq;
use crate::devices::legacy::uart16550::Uart16550;
use crate::devices::manager::{DeviceManager, Devices};
use crate::events::Ledger;
use crate::hypervisor::guest::{mmio_report_limiter, Guest, PluginThreads};
use crate::hypervisor::kvm::{
    kick_handle, register_ioeventfd, run_guest, start_io_threads, Kicker,
};
use crate::hypervisor::vcpus::{Kick, Vcpus};
use crate::plugin::GuestArch;
use crate::sandbox::Thread;
use crate::signal::install_kick_handler;
use crate::LOG_PREFIX;

/// Boots `cfg` on KVM (x86-64), as [`crate::boot`] describes.
pub(crate) fn boot(mut cfg: BootConfig) -> Result<Stop, Box<dyn std::error::Error + Send + Sync>> {
    let num_cpus = cfg.vcpus.max(1);
    // Refuse more virtio devices than the IOAPIC has lines for before any of
    // them opens.
    let slots = virtio_slots();
    slots.check_room(cfg.virtio_device_count())?;
    install_kick_handler();

    let kvm = Kvm::new()?;
    // A kick relies on `kvm_run.immediate_exit`. Without it, one that lands
    // just before `KVM_RUN` is lost, and a stop with it.
    if !kvm.check_extension(Cap::ImmediateExit) {
        return Err("hvi needs KVM_CAP_IMMEDIATE_EXIT, which Linux 4.11 added".into());
    }
    let vm = Arc::new(kvm.create_vm()?);

    // Intel VMX needs a TSS and an identity-map page for guest-mode setup, even
    // though the guest enters directly in long mode. Set them before creating
    // the irqchip and the vCPUs.
    vm.set_tss_address(0xfffb_d000)?;
    vm.set_identity_map_address(0xfffb_c000)?;

    // Guest RAM, as `setup::guest_ram` describes. KVM only needs a valid host
    // address, so the guest is unaffected by the object being shareable.
    let (shared_ram, ram) = guest_ram(&cfg)?;
    ram.register_kvm_slots(&vm)?;

    let mode = cfg.irqchip.unwrap_or_default();
    let ioapic = match mode {
        IrqChip::Split => Some(Arc::new(IoApic::create(&vm)?)),
        IrqChip::Kernel => {
            vm.create_irq_chip()?;
            vm.create_pit2(kvm_pit_config::default())?;
            None
        }
    };
    let kernel_ioapic;
    let irq_chip: &dyn irq::Chip = match &ioapic {
        Some(ioapic) => ioapic.as_ref(),
        None => {
            kernel_ioapic = KernelIoApic {
                vm: Arc::clone(&vm),
            };
            &kernel_ioapic
        }
    };

    // The ledger exists first, since each device's transport writes to it.
    let ledger = Arc::new(Ledger::new(cfg.events.as_deref(), &cfg.sandbox_id)?);
    let com1_line = irq_chip.line(COM1_GSI);
    let mut devices = DeviceManager::new(&ram, &ledger, slots, irq_chip, {
        let vm = Arc::clone(&vm);
        move |fd, address, value| register_ioeventfd(&vm, fd, address, value)
    });
    devices.attach_virtio_devices(&cfg, shared_ram.as_raw_fd())?;

    // The kernel, the initramfs and the tables. The in-kernel IOAPIC's virtio
    // triggers hold a level-triggered line, and both tables tell the guest so.
    let kernel = load_guest(&cfg, &ram, devices.records(), mode == IrqChip::Kernel)?;
    eprintln!(
        "{LOG_PREFIX} {num_cpus} vCPU(s)  irqchip {mode}  {} entry@{:#x}",
        kernel.format, kernel.entry
    );

    // vCPUs. The BSP enters in long mode; APs wait for the guest's SIPI.
    let cpuid = guest_cpuid(kvm.get_supported_cpuid(kvm_bindings::KVM_MAX_CPUID_ENTRIES)?);
    let trace = std::env::var_os("HVI_X86_TRACE").is_some();
    // What the guest gets depends on the host's KVM, so the trace prints leaf 1
    // and KVM's feature leaf.
    if trace {
        for entry in cpuid.as_slice() {
            if entry.function == 1 || entry.function == 0x4000_0001 {
                stderrln!(
                    "[trace] CPUID {:#x}: eax={:#010x} ecx={:#010x}",
                    entry.function,
                    entry.eax,
                    entry.ecx
                );
            }
        }
    }
    let mut vcpus = Vec::with_capacity(num_cpus as usize);
    let mut kick_handles = Vec::with_capacity(num_cpus as usize);
    for id in 0..num_cpus {
        let vcpu = vm.create_vcpu(u64::from(id))?;
        vcpu.set_cpuid2(&cpuid)?;
        if id == 0 {
            setup_long_mode(
                &vcpu,
                &LongModeEntry::new(kernel.entry, kernel.zero_page_addr),
            )?;
        }
        kick_handles.push(kick_handle(&vm, &vcpu)?);
        vcpus.push(vcpu);
    }

    let Devices {
        mut mmio_bus,
        disks,
        net,
        mut host,
    } = devices.finish();
    let uart = Arc::new(Mutex::new(Uart16550::new()));
    let mut port_bus = port_bus(&uart)?;
    if let Some(ioapic) = &ioapic {
        ioapic.attach(&mut mmio_bus, &mut port_bus)?;
    }
    let context = VcpuContext {
        guest: Arc::new(Guest {
            arch: GuestArch::X86_64,
            sandbox_id: cfg.sandbox_id.clone(),
            ram,
            shared_ram,
            ledger,
            mmio_bus,
            mmio_report_limiter: mmio_report_limiter(),
            disks,
            net,
            vcpus: Arc::new(Vcpus::new(
                num_cpus,
                Kicker::new(num_cpus),
                cfg.take_stop_handle()?,
            )),
            plugin_threads: PluginThreads::new(),
        }),
        port_bus: Arc::new(port_bus),
        plugin: cfg.plugin.clone(),
    };

    uart.lock().unwrap().connect_irq(com1_line);
    // Debug watchdog: force a register dump on a stuck guest (HVI_X86_TRACE).
    if trace {
        let guest = Arc::clone(&context.guest);
        host.spawn("trace watchdog", Thread::Vmm, move |watch| {
            for _ in 0..4 {
                match watch.sleep(std::time::Duration::from_secs(2)) {
                    Ok(true) => guest.vcpus.kicker().kick(0),
                    Ok(false) => break,
                    Err(e) => {
                        stderrln!("{LOG_PREFIX} trace watchdog: {e}; trace watchdog stopped");
                        break;
                    }
                }
            }
        });
    }
    let (filters, io_threads, ledger_guard) = start_io_threads(
        &cfg,
        &context.guest,
        move |byte| uart.lock().unwrap().push_rx(byte),
        host,
    )?;

    // The run closes the ledger from here on.
    ledger_guard.disarm();

    run_guest(
        &context.guest,
        &context,
        vcpus,
        kick_handles,
        run_cpu,
        filters,
        io_threads,
    )
}
