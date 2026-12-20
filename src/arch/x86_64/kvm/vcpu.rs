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

//! A vCPU thread of an x86-64 guest on KVM, with its exit loop.

use std::ops::ControlFlow;
use std::sync::Arc;
use std::time::Duration;

use kvm_ioctls::{VcpuExit, VcpuFd};

use crate::config::Stop;
use crate::devices::bus::Bus;
use crate::hypervisor::guest::{Guest, SafepointVcpu};
use crate::hypervisor::kvm::{run_vcpu, unhandled_exit, Kicker};
use crate::hypervisor::vcpus::Outcome;
use crate::memory::GuestRam;
use crate::plugin::{Plugin, RegsView};
use crate::LOG_PREFIX;

/// The shortest pause the guest is notified of.
///
/// It stays below the soft-lockup and RCU stall thresholds a Linux guest can be
/// set to, and above the pause an observation takes. Each notice resets the
/// soft-lockup check of its vCPU and the guest-wide RCU stall and hung-task
/// checks, so leaving out shorter pauses keeps those checks armed through
/// frequent observations.
const MIN_NOTIFIED_PAUSE: Duration = Duration::from_secs(1);

/// The state a vCPU thread needs beyond its own vCPU.
#[derive(Clone)]
pub(super) struct VcpuContext {
    /// The guest's RAM, virtio devices and vCPUs.
    pub(super) guest: Arc<Guest<Kicker>>,
    /// The devices the vCPU reaches through port I/O.
    pub(super) port_bus: Arc<Bus>,
    /// The plugin, if the caller supplied one.
    pub(super) plugin: Option<Arc<dyn Plugin>>,
}

/// Runs one vCPU until the VM stops, servicing its port I/O and MMIO exits.
pub(super) fn run_cpu(cpu_id: u32, vcpu: VcpuFd, kick_handle: VcpuFd, context: VcpuContext) {
    let dbg = std::env::var_os("HVI_X86_TRACE").is_some();
    let mut n_exit = 0u64;
    let pc = || {
        let read = |vcpu: &VcpuFd| vcpu.get_regs().ok().map(|regs| regs.rip);
        context.guest.vcpus.kicker().with_vcpu(cpu_id, read)?
    };
    run_vcpu(
        cpu_id,
        vcpu,
        kick_handle,
        &context.guest,
        context.plugin.as_deref(),
        |exit| {
            // The trace reads registers through the vCPU's second handle, since
            // the exit borrows the one the run uses.
            let dump = |tag: &str| {
                let kicker = context.guest.vcpus.kicker();
                kicker.with_vcpu(cpu_id, |vcpu| {
                    dump_regs(vcpu, &context.guest.ram, cpu_id, tag)
                });
            };
            match exit {
                VcpuExit::IoIn(port, data) => {
                    if dbg && n_exit < 80 {
                        stderrln!("[trace] vcpu{cpu_id} IoIn {port:#x}");
                        n_exit += 1;
                    }
                    // A port no device claims reads all ones, as an absent port
                    // does on a PC.
                    if context.port_bus.read(u64::from(port), data).is_err() {
                        data.fill(0xff);
                    }
                }
                VcpuExit::IoOut(port, data) => {
                    let stop = context
                        .port_bus
                        .write(u64::from(port), data)
                        .unwrap_or(None);
                    // A write that ends the run is traced past the first exits
                    // too.
                    if dbg && (n_exit < 80 || stop.is_some()) {
                        stderrln!(
                            "[trace] vcpu{cpu_id} IoOut {port:#x} = {:02x?}",
                            &data[..data.len().min(4)]
                        );
                        n_exit += 1;
                    }
                    if let Some(stop) = stop {
                        return ControlFlow::Break(Outcome::Stopped(stop));
                    }
                }
                VcpuExit::MmioRead(addr, data) => {
                    if dbg && n_exit < 80 {
                        stderrln!("[trace] vcpu{cpu_id} MmioRead {addr:#x}");
                        n_exit += 1;
                    }
                    context.guest.read_mmio(cpu_id, addr, data, pc);
                }
                VcpuExit::MmioWrite(addr, data) => {
                    if dbg && n_exit < 80 {
                        stderrln!("[trace] vcpu{cpu_id} MmioWrite {addr:#x}");
                        n_exit += 1;
                    }
                    if let Some(stop) = context.guest.write_mmio(cpu_id, addr, data, pc) {
                        return ControlFlow::Break(Outcome::Stopped(stop));
                    }
                }
                VcpuExit::Shutdown => {
                    if dbg {
                        dump("SHUTDOWN");
                    }
                    return ControlFlow::Break(Outcome::Stopped(Stop::SystemReset));
                }
                // The EOI of a level-triggered input of the split irqchip's
                // IOAPIC, which keeps no remote IRR (see
                // `devices::legacy::ioapic`).
                VcpuExit::IoapicEoi(_) => {}
                VcpuExit::Intr => {
                    if dbg && cpu_id == 0 {
                        dump("kick");
                    }
                }
                other => return unhandled_exit(cpu_id, &other),
            }
            ControlFlow::Continue(())
        },
    );
}

impl SafepointVcpu for VcpuFd {
    fn regs(&self) -> RegsView {
        // CR3 is the walk root on x86-64; the arm64 registers stay zero.
        RegsView {
            root: self.get_sregs().map(|s| s.cr3).unwrap_or(0),
            pc: self.get_regs().map(|r| r.rip).unwrap_or(0),
            ..RegsView::default()
        }
    }

    fn notify_guest_paused(&self, paused_for: Duration) {
        if paused_for < MIN_NOTIFIED_PAUSE {
            return;
        }
        // The notice is the mark `KVM_KVMCLOCK_CTRL` leaves in the vCPU's
        // kvm-clock page. KVM refuses it with `EINVAL` while the guest has no
        // kvm-clock set up, such as early in boot, and then nothing in the
        // guest would read it.
        if let Err(e) = self.kvmclock_ctrl() {
            if e.errno() != libc::EINVAL {
                stderrln!("{LOG_PREFIX} could not notify the guest of the pause: {e}");
            }
        }
    }
}

/// Prints the vCPU's control and state registers and the instruction bytes at
/// RIP, for `HVI_X86_TRACE`.
///
/// It reads RIP as a guest-physical address, which holds while the early kernel
/// is identity-mapped.
fn dump_regs(vcpu: &VcpuFd, mem: &GuestRam, cpu_id: u32, tag: &str) {
    if let (Ok(r), Ok(s)) = (vcpu.get_regs(), vcpu.get_sregs()) {
        let mut code = [0u8; 16];
        let _ = mem.read(r.rip, &mut code);
        stderrln!(
            "[trace] vcpu{cpu_id} {tag}: rip={:#x} rsp={:#x} rflags={:#x} cs.sel={:#x} cs.l={} cr0={:#x} cr3={:#x} cr4={:#x} efer={:#x} code@rip={:02x?}",
            r.rip, r.rsp, r.rflags, s.cs.selector, s.cs.l, s.cr0, s.cr3, s.cr4, s.efer, code
        );
    }
}
