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

//! The x86-64 guest on the Windows Hypervisor Platform (WHP).
//!
//! `docs/windows-whp.md` lists what is missing and what is unverified.
//!
//! WHP runs the vCPUs, guest memory and, with `LocalApicEmulationMode` set to
//! xAPIC, the local APICs. hvi serves the rest, as on KVM's split irqchip: the
//! IOAPIC, whose edges it delivers with `WHvRequestInterrupt`, the 16550
//! serial, the i8042 command port, the CMOS RTC, the ACPI PM registers and the
//! virtio-mmio devices. There is no 8259, no PIT and no ACPI PM timer. The
//! guest brings up its APs with INIT-SIPI-SIPI, which the xAPIC emulation
//! handles. The shared x86-64 setup (`arch::x86_64::setup`) loads the bzImage
//! or vmlinux and writes the tables, and the BSP enters in long mode at the
//! 64-bit entry with RSI pointing at the zero page.
//!
//! Port I/O exits are decoded here unless they are string or `rep` accesses;
//! those and every MMIO exit go through the instruction emulator in
//! `WinHvEmulation.dll`. CPUID leaves 0, 1, 6 and 0xe to 0x16 exit, so the
//! guest finds the hypervisor bit, ARAT and the clocks it needs with no timer
//! to calibrate against. Everything `BootConfig::check` refuses on Windows
//! stays refused. Set `HVI_X86_TRACE=1` for exit tracing.
//!
//! `boot` builds the partition, its RAM, devices and vCPUs, and runs it.
//! `partition` wraps the WHP partition and its virtual processors, `vcpu` runs
//! each vCPU thread in the shared run loop and routes its exits to the devices,
//! `emulator` wraps the instruction emulator, `kick` cancels a run, `regs`
//! converts the long-mode entry to WHP's registers, `cpuid` answers the CPUID
//! exits, and `ioapic` routes the IOAPIC's inputs.
mod boot;
mod cpuid;
mod emulator;
mod ioapic;
mod kick;
mod partition;
mod regs;
mod vcpu;

pub(crate) use boot::boot;
