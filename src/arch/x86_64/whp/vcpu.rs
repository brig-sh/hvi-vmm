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

//! A vCPU thread of an x86-64 guest on WHP, with the exits it serves in the
//! shared run loop ([`run_loop`]).
//!
//! A port access that is neither a string nor a `rep` access is decoded from
//! the exit context and served through the guest's port dispatch here. A
//! string or `rep` port access, and every MMIO access, goes to the instruction
//! emulator ([`Emulator`]). `HVI_X86_TRACE` prints the first exits of each
//! vCPU and the registers at a triple fault.

use std::ops::ControlFlow;
use std::sync::Arc;

use windows_sys::Win32::System::Hypervisor::{
    WHvRunVpExitReasonCanceled, WHvRunVpExitReasonInvalidVpRegisterValue,
    WHvRunVpExitReasonMemoryAccess, WHvRunVpExitReasonUnrecoverableException,
    WHvRunVpExitReasonX64ApicEoi, WHvRunVpExitReasonX64Cpuid, WHvRunVpExitReasonX64Halt,
    WHvRunVpExitReasonX64IoPortAccess, WHvX64RegisterCr0, WHvX64RegisterCr3, WHvX64RegisterCr4,
    WHvX64RegisterEfer, WHvX64RegisterRax, WHvX64RegisterRbx, WHvX64RegisterRcx, WHvX64RegisterRdx,
    WHvX64RegisterRip, WHvX64RegisterRsp, WHV_REGISTER_NAME, WHV_REGISTER_VALUE,
    WHV_RUN_VP_EXIT_CONTEXT, WHV_X64_CPUID_ACCESS_CONTEXT, WHV_X64_IO_PORT_ACCESS_CONTEXT,
};

use super::cpuid::Leaves;
use super::emulator::Emulator;
use super::kick::Kicker;
use super::partition::{Partition, Vcpu};
use crate::config::Stop;
use crate::hypervisor::guest::{Guest, SafepointVcpu};
use crate::hypervisor::vcpus::{report_on_panic, run_loop, Outcome};
use crate::plugin::{Plugin, RegsView};

/// How many exits `HVI_X86_TRACE` prints per vCPU.
const TRACE_EXITS: u32 = 80;

/// The state a vCPU thread needs beyond its own vCPU.
#[derive(Clone)]
pub(super) struct VcpuContext {
    /// The partition the vCPU is created in.
    pub(super) partition: Arc<Partition>,
    /// The guest's RAM, devices and vCPUs.
    pub(super) guest: Arc<Guest<Kicker>>,
    /// What the CPUID exit changes, before the vCPU records its highest
    /// basic leaf.
    pub(super) leaves: Leaves,
    /// The plugin, if the caller supplied one.
    pub(super) plugin: Option<Arc<dyn Plugin>>,
}

/// What a vCPU thread starts from: the shared context and its own vCPU,
/// created with the partition.
pub(super) struct VcpuThread {
    /// The state shared by every vCPU thread.
    pub(super) context: VcpuContext,
    /// The vCPU this thread runs.
    pub(super) vcpu: Vcpu,
}

/// Runs vCPU `cpu_id` until the VM stops.
///
/// The vCPU was created with the partition and, for the boot vCPU, put in
/// long mode by the boot thread. The APs stay in the reset state WHP creates
/// them in, for the guest's INIT-SIPI-SIPI through the emulated xAPIC. A
/// vCPU that cannot get an emulator reports the failure and returns.
pub(super) fn run_cpu(cpu_id: u32, thread: VcpuThread) {
    let VcpuThread { context, mut vcpu } = thread;
    debug_assert_eq!(vcpu.index(), cpu_id);
    let emulator = match Emulator::new() {
        Ok(emulator) => emulator,
        Err(e) => {
            return context
                .guest
                .vcpus
                .report(Outcome::Failed(format!("vcpu{cpu_id}: {e}")))
        }
    };
    // Declared after the vCPU, so it drops first.
    let _registration = context.guest.vcpus.kicker().register(cpu_id);
    // A panic report names where the guest was, read through the partition,
    // since the loop holds the vCPU.
    let _detail = report_on_panic({
        let partition = Arc::clone(&context.partition);
        move || {
            let rip = partition.get_regs(cpu_id, &[WHvX64RegisterRip]).ok()?;
            // SAFETY: RIP is a 64-bit register, which WHP returns in `Reg64`.
            Some(format!("rip {:#x}", unsafe { rip.first()?.Reg64 }))
        }
    });
    context.guest.vcpus.mark_started(cpu_id);

    let trace = std::env::var_os("HVI_X86_TRACE").is_some();
    let mut leaves = context.leaves;
    let mut exits = 0u32;
    run_loop(
        &context.guest,
        cpu_id,
        &mut vcpu,
        context.plugin.as_deref(),
        |vcpu| match vcpu.run() {
            Ok(exit) => {
                let exit = *exit;
                if trace && exits < TRACE_EXITS {
                    exits += 1;
                    stderrln!(
                        "[trace] vcpu{cpu_id} exit {} rip={:#x}",
                        exit.ExitReason,
                        exit.VpContext.Rip
                    );
                }
                handle_exit(vcpu, &emulator, &context, cpu_id, &exit, &mut leaves)
            }
            Err(e) => ControlFlow::Break(Outcome::Failed(format!("vcpu{cpu_id}: {e}"))),
        },
    );
}

/// The registers a fatal exit reports.
///
/// The ones read from the exit itself are always there; the ones fetched from
/// the vCPU are `None` when the fetch fails.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct RegisterDump {
    /// The instruction pointer.
    rip: u64,
    /// The stack pointer.
    rsp: Option<u64>,
    /// CR0.
    cr0: Option<u64>,
    /// CR3, the page table root.
    cr3: Option<u64>,
    /// CR4.
    cr4: Option<u64>,
    /// `IA32_EFER`.
    efer: Option<u64>,
    /// The code segment's selector.
    cs_selector: u16,
    /// The code segment's base.
    cs_base: u64,
    /// The code segment's limit.
    cs_limit: u32,
    /// The code segment's attributes.
    cs_attributes: u16,
    /// RFLAGS.
    rflags: u64,
}

/// Returns the one line that reports `what` ended vCPU `cpu_id`, with every
/// register of `dump`: `vcpuN: what: rip=.. rsp=.. cr0=.. cr3=.. cr4=..
/// efer=.. cs=selector/base/limit/attributes rflags=..`, in hex, with `?`
/// for a register that could not be read.
fn format_register_dump(cpu_id: u32, what: &str, dump: &RegisterDump) -> String {
    let hex = |value: Option<u64>| value.map_or_else(|| "?".to_owned(), |v| format!("{v:#x}"));
    format!(
        "vcpu{cpu_id}: {what}: rip={:#x} rsp={} cr0={} cr3={} cr4={} efer={} \
         cs={:#x}/{:#x}/{:#x}/{:#x} rflags={:#x}",
        dump.rip,
        hex(dump.rsp),
        hex(dump.cr0),
        hex(dump.cr3),
        hex(dump.cr4),
        hex(dump.efer),
        dump.cs_selector,
        dump.cs_base,
        dump.cs_limit,
        dump.cs_attributes,
        dump.rflags,
    )
}

/// Reads what a fatal or traced exit prints: RIP, CS and RFLAGS from the exit
/// context, and the stack pointer, control registers and EFER from the vCPU,
/// each `None` when the read fails.
fn read_register_dump(vcpu: &Vcpu, exit: &WHV_RUN_VP_EXIT_CONTEXT) -> RegisterDump {
    let context = &exit.VpContext;
    let mut dump = RegisterDump {
        rip: context.Rip,
        cs_selector: context.Cs.Selector,
        cs_base: context.Cs.Base,
        cs_limit: context.Cs.Limit,
        // SAFETY: `Attributes` is the 16-bit view of the segment's attribute
        // union, which WHP always fills.
        cs_attributes: unsafe { context.Cs.Anonymous.Attributes },
        rflags: context.Rflags,
        ..RegisterDump::default()
    };
    let names = [
        WHvX64RegisterRsp,
        WHvX64RegisterCr0,
        WHvX64RegisterCr3,
        WHvX64RegisterCr4,
        WHvX64RegisterEfer,
    ];
    if let Ok(values) = vcpu.get_regs(&names) {
        // SAFETY: all five are 64-bit registers, which WHP returns in `Reg64`.
        let at = |i: usize| values.get(i).map(|value| unsafe { value.Reg64 });
        dump.rsp = at(0);
        dump.cr0 = at(1);
        dump.cr3 = at(2);
        dump.cr4 = at(3);
        dump.efer = at(4);
    }
    dump
}

/// Services one exit of vCPU `cpu_id`.
///
/// Returns `ControlFlow::Break` with the run's outcome when the exit ends the
/// run, and `ControlFlow::Continue` otherwise. A cancel is a kick; a triple
/// fault (an unrecoverable exception) resets the machine, as on a PC and as
/// the KVM backend's shutdown exit does, and `HVI_X86_TRACE` prints its
/// register dump; an invalid register state is fatal with the same dump; an
/// APIC EOI and a halt need nothing; CPUID, port I/O and MMIO are served;
/// anything else fails the run with the exit reason.
// The exit reasons are windows-sys constants, named as the Windows headers
// name them.
#[allow(non_upper_case_globals)]
fn handle_exit(
    vcpu: &Vcpu,
    emulator: &Emulator,
    context: &VcpuContext,
    cpu_id: u32,
    exit: &WHV_RUN_VP_EXIT_CONTEXT,
    leaves: &mut Leaves,
) -> ControlFlow<Outcome> {
    match exit.ExitReason {
        WHvRunVpExitReasonCanceled => {
            // The loop's next pass takes the pending flag and checks the
            // running flag.
            if cpu_id == 0 && std::env::var_os("HVI_X86_TRACE").is_some() {
                stderrln!("[trace] vcpu0 kick");
            }
            ControlFlow::Continue(())
        }
        WHvRunVpExitReasonUnrecoverableException => {
            // Linux falls back to a triple fault to reboot when its other
            // methods have not, and `reboot=t` asks for one first, so a
            // guest that reboots can end here.
            if std::env::var_os("HVI_X86_TRACE").is_some() {
                let dump = read_register_dump(vcpu, exit);
                stderrln!(
                    "[trace] {}",
                    format_register_dump(cpu_id, "triple fault (unrecoverable exception)", &dump)
                );
            }
            ControlFlow::Break(Outcome::Stopped(Stop::SystemReset))
        }
        WHvRunVpExitReasonInvalidVpRegisterValue => {
            let dump = read_register_dump(vcpu, exit);
            ControlFlow::Break(Outcome::Failed(format_register_dump(
                cpu_id,
                "invalid register state",
                &dump,
            )))
        }
        // Every interrupt is requested edge-triggered, so none should exit
        // on its EOI; the IOAPIC keeps no remote IRR, as on KVM's split
        // irqchip.
        WHvRunVpExitReasonX64ApicEoi => ControlFlow::Continue(()),
        WHvRunVpExitReasonX64Halt => ControlFlow::Continue(()),
        WHvRunVpExitReasonX64Cpuid => {
            // SAFETY: a CPUID exit fills the `CpuidAccess` arm.
            let access = unsafe { &exit.Anonymous.CpuidAccess };
            handle_cpuid(vcpu, cpu_id, access, exit, leaves)
        }
        WHvRunVpExitReasonX64IoPortAccess => {
            // SAFETY: a port I/O exit fills the `IoPortAccess` arm.
            let access = unsafe { &exit.Anonymous.IoPortAccess };
            handle_port(vcpu, emulator, context, cpu_id, access, exit)
        }
        WHvRunVpExitReasonMemoryAccess => emulator.mmio(vcpu, &context.guest, cpu_id, exit),
        reason => ControlFlow::Break(Outcome::Failed(format!(
            "vcpu{cpu_id}: unhandled WHP exit {reason}"
        ))),
    }
}

/// A port access as the exit context describes it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct PortAccess {
    /// The port.
    pub(super) port: u16,
    /// Whether the access is an `out`.
    pub(super) write: bool,
    /// The access size in bytes, 1, 2 or 4.
    pub(super) size: u8,
    /// Whether the access is a string or a `rep` access, which the emulator
    /// serves.
    pub(super) string_or_rep: bool,
    /// The value an `out` writes, the low `size` bytes of RAX.
    pub(super) value: u32,
}

/// Decodes the port access of `ctx`.
///
/// `AccessInfo` holds IsWrite in bit 0, AccessSize in bits 1 to 3, StringOp in
/// bit 4 and RepPrefix in bit 5.
pub(super) fn decode_port(ctx: &WHV_X64_IO_PORT_ACCESS_CONTEXT) -> PortAccess {
    // SAFETY: `AsUINT32` is the whole word the bitfield arm overlays, and
    // every bit pattern is valid for it.
    let info = unsafe { ctx.AccessInfo.AsUINT32 };
    let size = ((info >> 1) & 0x7) as u8;
    // Only 1, 2 and 4 are sizes an `in` or `out` has; anything else reads as a
    // byte so the access still completes.
    let size = if matches!(size, 1 | 2 | 4) { size } else { 1 };
    let mask = u32::MAX >> (32 - 8 * u32::from(size));
    PortAccess {
        port: ctx.PortNumber,
        write: info & 1 != 0,
        size,
        string_or_rep: info & ((1 << 4) | (1 << 5)) != 0,
        value: (ctx.Rax as u32) & mask,
    }
}

/// Serves a port I/O exit: on the port bus for a plain `in` or `out`, through
/// the emulator for a string or `rep` access.
///
/// An unclaimed read fills all ones, as an absent port does on a PC, and a
/// write that asks for a stop ends the run. RIP advances past the instruction.
fn handle_port(
    vcpu: &Vcpu,
    emulator: &Emulator,
    context: &VcpuContext,
    cpu_id: u32,
    ctx: &WHV_X64_IO_PORT_ACCESS_CONTEXT,
    exit: &WHV_RUN_VP_EXIT_CONTEXT,
) -> ControlFlow<Outcome> {
    let access = decode_port(ctx);
    let guest = &context.guest;
    if access.string_or_rep {
        return emulator.port(vcpu, guest, cpu_id, exit, ctx);
    }
    let size = usize::from(access.size).min(4);
    if access.write {
        let bytes = access.value.to_le_bytes();
        if let Some(stop) = guest.pio_write(access.port, &bytes[..size]) {
            return ControlFlow::Break(Outcome::Stopped(stop));
        }
        return advance_rip(vcpu, cpu_id, exit, &[], &[]);
    }
    let mut data = [0u8; 4];
    guest.pio_read(access.port, &mut data[..size]);
    // A 1- or 2-byte `in` replaces AL or AX and keeps the rest of RAX. A
    // 4-byte one writes EAX, which zero-extends into RAX in long mode.
    let value = u64::from(u32::from_le_bytes(data));
    let rax = if size == 4 {
        value
    } else {
        let mask = (1u64 << (8 * size)) - 1;
        (ctx.Rax & !mask) | (value & mask)
    };
    advance_rip(
        vcpu,
        cpu_id,
        exit,
        &[WHvX64RegisterRax],
        &[WHV_REGISTER_VALUE { Reg64: rax }],
    )
}

/// Serves a CPUID exit with [`Leaves::adjust`] of WHP's default result, and
/// advances RIP.
fn handle_cpuid(
    vcpu: &Vcpu,
    cpu_id: u32,
    access: &WHV_X64_CPUID_ACCESS_CONTEXT,
    exit: &WHV_RUN_VP_EXIT_CONTEXT,
    leaves: &mut Leaves,
) -> ControlFlow<Outcome> {
    let defaults = [
        access.DefaultResultRax,
        access.DefaultResultRbx,
        access.DefaultResultRcx,
        access.DefaultResultRdx,
    ];
    let result = leaves.adjust(access.Rax as u32, defaults);
    advance_rip(
        vcpu,
        cpu_id,
        exit,
        &[
            WHvX64RegisterRax,
            WHvX64RegisterRbx,
            WHvX64RegisterRcx,
            WHvX64RegisterRdx,
        ],
        &result.map(|value| WHV_REGISTER_VALUE { Reg64: value }),
    )
}

/// Sets `names` to `values` and RIP past the instruction that exited, in one
/// register write.
///
/// The instruction length is the low 4 bits of the exit's `_bitfield`. The
/// sum wraps: RIP is the guest's to choose, and an overflow would abort the
/// process.
fn advance_rip(
    vcpu: &Vcpu,
    cpu_id: u32,
    exit: &WHV_RUN_VP_EXIT_CONTEXT,
    names: &[WHV_REGISTER_NAME],
    values: &[WHV_REGISTER_VALUE],
) -> ControlFlow<Outcome> {
    let length = u64::from(exit.VpContext._bitfield & 0xf);
    set_rip(
        vcpu,
        cpu_id,
        exit.VpContext.Rip.wrapping_add(length),
        names,
        values,
    )
}

/// The most registers [`set_rip`] writes besides RIP.
const SET_RIP_MAX: usize = 4;

/// Sets `names` to `values` and RIP to `rip`, in one register write, with no
/// allocation. The callers pass at most [`SET_RIP_MAX`] registers.
fn set_rip(
    vcpu: &Vcpu,
    cpu_id: u32,
    rip: u64,
    names: &[WHV_REGISTER_NAME],
    values: &[WHV_REGISTER_VALUE],
) -> ControlFlow<Outcome> {
    let count = names.len();
    if count > SET_RIP_MAX || values.len() != count {
        return ControlFlow::Break(Outcome::Failed(format!(
            "vcpu{cpu_id}: {count} registers to set with RIP"
        )));
    }
    let mut all_names = [WHvX64RegisterRip; SET_RIP_MAX + 1];
    // SAFETY: the register value is plain data, for which all zeroes is valid.
    let mut all_values = [unsafe { std::mem::zeroed::<WHV_REGISTER_VALUE>() }; SET_RIP_MAX + 1];
    all_names[..count].copy_from_slice(names);
    all_values[..count].copy_from_slice(values);
    all_names[count] = WHvX64RegisterRip;
    all_values[count] = WHV_REGISTER_VALUE { Reg64: rip };
    match vcpu.set_regs(&all_names[..=count], &all_values[..=count]) {
        Ok(()) => ControlFlow::Continue(()),
        Err(e) => ControlFlow::Break(Outcome::Failed(format!("vcpu{cpu_id}: {e}"))),
    }
}

impl SafepointVcpu for Vcpu {
    fn regs(&self) -> RegsView {
        // CR3 is the walk root on x86-64; the arm64 registers stay zero.
        let values = self.get_regs(&[WHvX64RegisterCr3, WHvX64RegisterRip]);
        let read = |index: usize| {
            values
                .as_ref()
                .ok()
                .and_then(|values| values.get(index))
                // SAFETY: CR3 and RIP are 64-bit registers, which WHP returns
                // in `Reg64`.
                .map_or(0, |value| unsafe { value.Reg64 })
        };
        RegsView {
            root: read(0),
            pc: read(1),
            ..RegsView::default()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::System::Hypervisor::WHV_X64_IO_PORT_ACCESS_INFO;

    /// Returns a port access context for `port` with `info` and RAX `rax`.
    fn context(port: u16, info: u32, rax: u64) -> WHV_X64_IO_PORT_ACCESS_CONTEXT {
        // SAFETY: the context is plain data, for which all zeroes is valid.
        let mut ctx: WHV_X64_IO_PORT_ACCESS_CONTEXT = unsafe { std::mem::zeroed() };
        ctx.PortNumber = port;
        ctx.AccessInfo = WHV_X64_IO_PORT_ACCESS_INFO { AsUINT32: info };
        ctx.Rax = rax;
        ctx
    }

    #[test]
    fn an_inb_is_a_one_byte_read() {
        let access = decode_port(&context(0x3fd, 1 << 1, 0));
        assert_eq!((access.port, access.write, access.size), (0x3fd, false, 1));
        assert!(!access.string_or_rep);
    }

    #[test]
    fn an_outw_carries_the_low_half_of_rax() {
        let access = decode_port(&context(0x604, 1 | (2 << 1), 0xdead_2000));
        assert_eq!((access.write, access.size, access.value), (true, 2, 0x2000));
    }

    #[test]
    fn a_register_dump_is_one_line_with_every_named_register() {
        let dump = RegisterDump {
            rip: 0x0100_0000,
            rsp: Some(0x8ff0),
            cr0: Some(0x8005_0033),
            cr3: Some(0x9000),
            cr4: Some(0x20),
            efer: Some(0xd01),
            cs_selector: 0x8,
            cs_base: 0,
            cs_limit: 0xffff_ffff,
            cs_attributes: 0xa09b,
            rflags: 0x2,
        };
        let line = format_register_dump(0, "triple fault (unrecoverable exception)", &dump);
        assert_eq!(
            line,
            "vcpu0: triple fault (unrecoverable exception): rip=0x1000000 rsp=0x8ff0 \
             cr0=0x80050033 cr3=0x9000 cr4=0x20 efer=0xd01 cs=0x8/0x0/0xffffffff/0xa09b \
             rflags=0x2"
        );
        assert!(!line.contains('\n'));

        let unread = RegisterDump {
            rsp: None,
            efer: None,
            ..dump
        };
        let line = format_register_dump(3, "invalid register state", &unread);
        assert!(line.starts_with("vcpu3: invalid register state: rip=0x1000000 rsp=? "));
        assert!(line.contains(" efer=? cs="), "{line}");
        assert!(!line.contains('\n'));
    }

    #[test]
    fn a_rep_outsb_goes_to_the_emulator() {
        let access = decode_port(&context(0x3f8, 1 | (1 << 1) | (1 << 4) | (1 << 5), 0));
        assert!(access.string_or_rep);
    }
}
