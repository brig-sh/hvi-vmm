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

//! The devices a guest finds without virtio.
//!
//! The PL011 and 16550 UARTs carry the serial console. An x86-64 guest reads
//! the MC146818 CMOS RTC for the wall clock at boot, and powers off and resets
//! through the ACPI registers or the i8042. An arm64 guest reads the PL031 RTC
//! for the wall clock at boot.
//!
//! An x86-64 guest on a hypervisor that runs only the local APICs, KVM's split
//! irqchip or the Windows Hypervisor Platform, also gets its IOAPIC from here,
//! and no PIC, no PIT and no PM timer.

pub mod acpi_pm;
#[cfg(target_arch = "x86_64")]
pub(crate) mod i8042;
#[cfg(all(
    target_arch = "x86_64",
    any(target_os = "linux", target_os = "windows")
))]
pub(crate) mod ioapic;
pub mod pl011;
pub mod rtc_cmos;
pub mod rtc_pl031;
pub mod uart16550;
