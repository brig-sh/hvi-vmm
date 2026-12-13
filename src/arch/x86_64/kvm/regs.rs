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

//! The long-mode state the boot vCPU of an x86-64 guest enters with on KVM:
//! the shared [`LongModeEntry`] in KVM's register format.

use kvm_bindings::{kvm_dtable, kvm_segment};
use kvm_ioctls::VcpuFd;

use crate::arch::x86_64::regs::{LongModeEntry, Segment, TableRegister};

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

impl From<TableRegister> for kvm_dtable {
    fn from(table: TableRegister) -> Self {
        Self {
            base: table.base,
            limit: table.limit,
            padding: [0; 3],
        }
    }
}

/// Sets the BSP into 64-bit long mode with the registers of `entry`.
pub(super) fn setup_long_mode(
    vcpu: &VcpuFd,
    entry: &LongModeEntry,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let mut sregs = vcpu.get_sregs()?;
    let cs = kvm_segment::from(entry.cs);
    let ds = kvm_segment::from(entry.ds);
    sregs.cs = cs;
    sregs.ds = ds;
    sregs.es = ds;
    sregs.fs = ds;
    sregs.gs = ds;
    sregs.ss = ds;
    sregs.gdt = entry.gdt.into();
    sregs.cr3 = entry.cr3;
    sregs.cr0 = entry.cr0;
    sregs.cr4 = entry.cr4;
    sregs.efer = entry.efer;
    vcpu.set_sregs(&sregs)?;

    let mut regs = vcpu.get_regs()?;
    regs.rip = entry.rip;
    regs.rsi = entry.rsi; // boot_params
    regs.rsp = entry.rsp;
    regs.rbp = entry.rbp;
    regs.rflags = entry.rflags;
    vcpu.set_regs(&regs)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Returns the flat segment KVM's boot vCPU got before the entry was
    /// shared, as it was written then.
    fn kvm_seg(selector: u16, code: bool) -> kvm_segment {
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
    fn the_entry_converts_to_the_segments_kvm_had() {
        let entry = LongModeEntry::new(0x0100_0200, 0x7000);
        assert_eq!(kvm_segment::from(entry.cs), kvm_seg(0x08, true));
        assert_eq!(kvm_segment::from(entry.ds), kvm_seg(0x10, false));
        let gdt = kvm_dtable::from(entry.gdt);
        assert_eq!((gdt.base, gdt.limit, gdt.padding), (0xc000, 23, [0; 3]));
        assert_eq!(
            (entry.cr0, entry.cr3, entry.cr4, entry.efer),
            (0x8005_0033, 0x9000, 0x20, 0x500)
        );
        assert_eq!(
            (entry.rip, entry.rsi, entry.rsp, entry.rbp, entry.rflags),
            (0x0100_0200, 0x7000, 0x6ff0, 0x6ff0, 0x2)
        );
    }
}
