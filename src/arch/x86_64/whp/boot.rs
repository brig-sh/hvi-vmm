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

//! The boot of an x86-64 guest on WHP, from the partition, its RAM and devices
//! to the vCPUs and the run.
//!
//! The vCPUs are created with the partition, before the IOAPIC's routing and
//! the kicker exist, so an early interrupt or kick targets a processor that
//! exists.
//!
//! The guest gets the interrupt controllers and timers of KVM's split
//! irqchip: WHP's local APICs, whose timer is the guest's clockevent, and
//! hvi's IOAPIC, with every line edge-triggered. There is no 8259, no PIT and
//! no ACPI PM timer: [`NoPic`] fails Linux's probe of the 8259 ports, the
//! MADT has no `PCAT_COMPAT` flag and no override for ISA IRQ 0, and the FADT
//! declares no PM timer. The ACPI tables and the MP table are KVM's, through
//! `setup::load_guest`. The guest is told its TSC rate and its APIC timer's
//! clock (CPUID leaf 0x15) and its CPU rate (leaf 0x16), and finds ARAT in
//! leaf 6, so it calibrates nothing against a timer it lacks: see `cpuid`.
//!
//! The IOAPIC is built before the devices, which take their lines and triggers
//! from it. The process enters the Windows lockdown (`sandbox::lockdown`) once
//! it holds everything it opens by name and before the first I/O thread
//! exists, as the HVF boot enters its Seatbelt profile.

use std::error::Error;
use std::sync::{Arc, Mutex};

use vm_memory::{Address, GuestMemoryBackend, GuestMemoryRegion};

use super::cpuid::{crystal_leaf, Leaves};
use super::ioapic::{IoApic, Routing};
use super::kick::Kicker;
use super::partition::Partition;
use super::regs::setup_long_mode;
use super::vcpu::{run_cpu, VcpuContext, VcpuThread};
use crate::arch::x86_64::layout::{virtio_slots, COM1_GSI};
use crate::arch::x86_64::ports::port_bus;
#[cfg(doc)]
use crate::arch::x86_64::ports::NoPic;
use crate::arch::x86_64::regs::LongModeEntry;
use crate::arch::x86_64::setup::{guest_ram, load_guest};
use crate::config::{BootConfig, Stop};
use crate::devices::irq::Chip as _;
use crate::devices::legacy::uart16550::Uart16550;
use crate::devices::manager::{DeviceManager, Devices};
use crate::events::Ledger;
use crate::hypervisor::guest::{mmio_report_limiter, Guest, PluginThreads};
use crate::hypervisor::vcpus::Vcpus;
use crate::io_threads::IoThreads;
use crate::plugin::GuestArch;
use crate::run::{record_start, run_to_stop};
use crate::teardown::StopSource;
use crate::terminal;
use crate::LOG_PREFIX;

/// Boots `cfg` on the Windows Hypervisor Platform (x86-64), as [`crate::boot`]
/// describes.
pub(crate) fn boot(mut cfg: BootConfig) -> Result<Stop, Box<dyn Error + Send + Sync>> {
    let num_cpus = cfg.vcpus.max(1);
    // Refuse more virtio devices than the IOAPIC has lines for before any of
    // them opens.
    let slots = virtio_slots();
    slots.check_room(cfg.virtio_device_count())?;

    // Guest RAM, as `setup::guest_ram` describes.
    let (shared_ram, ram) = guest_ram(&cfg).map_err(|e| format!("guest RAM: {e}"))?;

    let (partition, vcpus) = Partition::new(num_cpus)?;
    // The guest has no PIT and no PM timer to calibrate anything against, so
    // CPUID leaf 0x15 tells it the TSC rate and the APIC timer's clock, from
    // which Linux presets the APIC timer period (see `cpuid`).
    let clock = |what: &str, hz: std::io::Result<u64>| {
        hz.unwrap_or_else(|e| {
            eprintln!("{LOG_PREFIX} {what} unknown: {e}");
            0
        })
    };
    let tsc_hz = clock("TSC frequency", partition.processor_clock_frequency());
    let apic_hz = clock(
        "APIC timer frequency",
        partition.interrupt_clock_frequency(),
    );
    let crystal = crystal_leaf(apic_hz, tsc_hz);
    match crystal {
        Some(_) => eprintln!(
            "{LOG_PREFIX} TSC {} kHz, APIC timer {apic_hz} Hz: told to the guest in CPUID leaf 0x15",
            tsc_hz / 1000
        ),
        None => eprintln!(
            "{LOG_PREFIX} no CPUID leaf 0x15 for TSC {tsc_hz} Hz and APIC timer {apic_hz} Hz: \
             the guest will find no working timer"
        ),
    }
    // `tsc_early_khz` would skip the leaf, and with it the APIC timer period,
    // and leave the guest no timer.
    if sets_tsc_early_khz(&cfg.cmdline) {
        eprintln!(
            "{LOG_PREFIX} the command line sets tsc_early_khz, which makes Linux skip \
             CPUID leaf 0x15: the guest will find no working timer"
        );
    }
    for region in ram.memory().iter() {
        partition.map_ram(
            region.as_ptr(),
            region.start_addr().raw_value(),
            region.len() as usize,
        )?;
    }

    // The IOAPIC exists before the devices, which take their lines from it.
    let ioapic = Arc::new(IoApic::new(Routing::new(Arc::clone(&partition))));
    let com1_line = ioapic.line(COM1_GSI);
    // The ledger exists before the devices, since each device's transport
    // writes to it.
    let ledger = Arc::new(Ledger::new(cfg.events.as_deref(), &cfg.sandbox_id)?);
    let mut devices = DeviceManager::new(&ram, &ledger, slots, &*ioapic);
    devices.attach_virtio_devices(&cfg)?;

    // The kernel, the initramfs and the tables. The IOAPIC is edge-only, as on
    // KVM's split irqchip, so both tables declare the virtio-mmio interrupts
    // edge-triggered.
    let kernel = load_guest(&cfg, &ram, devices.records(), false)?;
    // The boot vCPU is set up here, before any thread runs, as OpenVMM's
    // loader does; its registers are written while it is not running.
    setup_long_mode(
        &vcpus[0],
        &LongModeEntry::new(kernel.entry, kernel.zero_page_addr),
    )?;
    eprintln!(
        "{LOG_PREFIX} {num_cpus} vCPU(s)  WHP  {} entry@{:#x}",
        kernel.format, kernel.entry
    );

    let Devices {
        mut mmio_bus,
        disks,
        net,
        host,
        exports,
    } = devices.finish();
    let uart = Arc::new(Mutex::new(Uart16550::new()));
    let mut port_bus = port_bus(&uart)?;
    ioapic.attach(&mut mmio_bus, &mut port_bus)?;

    let context = VcpuContext {
        partition: Arc::clone(&partition),
        guest: Arc::new(Guest {
            arch: GuestArch::X86_64,
            sandbox_id: cfg.sandbox_id.clone(),
            ram,
            shared_ram,
            ledger,
            mmio_bus,
            port_bus,
            mmio_report_limiter: mmio_report_limiter(),
            disks,
            net,
            vcpus: Arc::new(Vcpus::new(
                num_cpus,
                Kicker::new(partition, num_cpus),
                cfg.take_stop_handle()?,
            )),
            plugin_threads: PluginThreads::new(),
        }),
        leaves: Leaves {
            crystal,
            mhz: tsc_hz / 1_000_000,
            max_basic: 0,
        },
        plugin: cfg.plugin.clone(),
    };
    uart.lock().unwrap().connect_irq(com1_line);

    // Hand the plugin the guest before any vCPU runs.
    let (plugin_threads, ledger_guard) = context.guest.attach(context.plugin.as_ref())?;
    // The console control handler is installed before the console goes raw, so
    // a first Ctrl+C stops the run rather than ending the process.
    crate::signal::start_stop_signal_thread()?;
    let _raw = terminal::RawTerm::enable();
    // Lock the process down before the first I/O thread exists. Everything
    // above acquires host authority (the partition, the guest RAM, the disk
    // images, the share roots, the ledger, the gateway connection, the agent
    // listener, the console); everything below serves guest I/O with what is
    // already open. A lockdown that does not go on fails the boot, because
    // continuing would leave a guest-facing process with what it gave up.
    if cfg.sandbox {
        let entered = crate::sandbox::lockdown::enter()
            .map_err(|e| format!("{e}; re-run with --no-sandbox to boot without the lockdown"))?;
        stderrln!("{LOG_PREFIX} {}", entered.summary());
    } else {
        stderrln!("{LOG_PREFIX} lockdown: OFF (--no-sandbox); the VMM keeps full host authority");
    }

    let io_threads = IoThreads::start(
        StopSource::new()?,
        &context.guest,
        context.plugin.clone(),
        move |byte| uart.lock().unwrap().push_rx(byte),
        plugin_threads,
        host,
    )?;
    // The run closes the ledger from here on.
    ledger_guard.disarm();
    let _current = record_start(&context.guest, cfg.sandbox);
    let (threads, spawned) = context.guest.vcpus.spawn(
        vcpus.into_iter().map(|vcpu| VcpuThread {
            context: context.clone(),
            vcpu,
        }),
        run_cpu,
    );
    let failure: Option<Box<dyn Error + Send + Sync>> = spawned.err().map(Into::into);
    let result = run_to_stop(&context.guest, threads, failure, io_threads);

    // Report what the guest used, so a limit can be set from a real number.
    for (index, export) in exports.iter().enumerate() {
        export.report_usage(index);
    }
    result
}

/// Returns whether the kernel's own parameters in `cmdline`, the ones before a
/// standalone `--`, set `tsc_early_khz`.
fn sets_tsc_early_khz(cmdline: &str) -> bool {
    cmdline
        .split_whitespace()
        .take_while(|token| *token != "--")
        .any(|token| token.starts_with("tsc_early_khz="))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tsc_early_khz_counts_only_before_the_init_arguments() {
        assert!(sets_tsc_early_khz("quiet tsc_early_khz=1000"));
        assert!(!sets_tsc_early_khz("console=ttyS0 quiet"));
        assert!(!sets_tsc_early_khz(""));
        // After `--` the words are init's arguments, not the kernel's.
        assert!(!sets_tsc_early_khz("quiet -- tsc_early_khz=1"));
    }
}
