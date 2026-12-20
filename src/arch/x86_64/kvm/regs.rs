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

//! The shared [`BootRegisters`] of an x86-64 guest, in KVM's register format.

use kvm_bindings::{kvm_dtable, kvm_segment};
use kvm_ioctls::VcpuFd;

use crate::arch::x86_64::regs::{BootRegisters, DescriptorTable, Segment};

impl From<Segment> for kvm_segment {
    /// Returns the segment for `KVM_SET_SREGS`, with its 20-bit limit, as KVM
    /// takes it.
    fn from(segment: Segment) -> Self {
        Self {
            base: segment.base,
            limit: segment.limit,
            selector: segment.selector,
            type_: segment.type_,
            present: u8::from(segment.present),
            dpl: segment.dpl,
            db: u8::from(segment.db),
            s: u8::from(segment.s),
            l: u8::from(segment.l),
            g: u8::from(segment.g),
            avl: u8::from(segment.avl),
            unusable: 0,
            padding: 0,
        }
    }
}

impl From<DescriptorTable> for kvm_dtable {
    fn from(table: DescriptorTable) -> Self {
        Self {
            base: table.base,
            limit: table.limit,
            padding: [0; 3],
        }
    }
}

/// Sets the BSP into 64-bit long mode with `registers`.
///
/// # Errors
///
/// Errors when KVM refuses to get or set the vCPU's registers.
pub(super) fn load_boot_registers(
    vcpu: &VcpuFd,
    registers: &BootRegisters,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let mut sregs = vcpu.get_sregs()?;
    let cs = kvm_segment::from(registers.cs);
    let ds = kvm_segment::from(registers.ds);
    sregs.cs = cs;
    sregs.ds = ds;
    sregs.es = ds;
    sregs.fs = ds;
    sregs.gs = ds;
    sregs.ss = ds;
    sregs.gdt = registers.gdt.into();
    sregs.cr3 = registers.cr3;
    sregs.cr0 = registers.cr0;
    sregs.cr4 = registers.cr4;
    sregs.efer = registers.efer;
    vcpu.set_sregs(&sregs)?;

    let mut regs = vcpu.get_regs()?;
    regs.rip = registers.rip;
    regs.rsi = registers.rsi; // boot_params
    regs.rsp = registers.rsp;
    regs.rbp = registers.rbp;
    regs.rflags = registers.rflags;
    vcpu.set_regs(&regs)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Returns the flat code or data segment of selector `selector`, in KVM's
    /// format, with every field written out.
    fn flat_segment(selector: u16, code: bool) -> kvm_segment {
        kvm_segment {
            base: 0,
            limit: 0xf_ffff,
            selector,
            type_: if code { 0b1011 } else { 0b0011 },
            present: 1,
            dpl: 0,
            db: u8::from(!code),
            s: 1,
            l: u8::from(code),
            g: 1,
            avl: 0,
            unusable: 0,
            padding: 0,
        }
    }

    #[test]
    fn entry_converts_to_flat_kvm_segments() {
        let registers = BootRegisters::new(0x0100_0200, 0x7000);
        assert_eq!(kvm_segment::from(registers.cs), flat_segment(0x08, true));
        assert_eq!(kvm_segment::from(registers.ds), flat_segment(0x10, false));
        let gdt = kvm_dtable::from(registers.gdt);
        assert_eq!((gdt.base, gdt.limit, gdt.padding), (0xc000, 23, [0; 3]));
    }
}
