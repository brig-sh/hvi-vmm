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

//! The delivery of the IOAPIC's inputs on WHP.
//!
//! hvi serves the IOAPIC (`devices::legacy::ioapic`), and WHP's xAPIC
//! emulation takes each interrupt through `WHvRequestInterrupt`. [`Routing`]
//! keeps the route of each input as the IOAPIC sets it, and a signal requests
//! the route's interrupt: the type, fixed or lowest priority, the destination
//! mode and the destination. Every request is edge-triggered, as on KVM's split
//! irqchip, so the xAPIC emulation reports no EOI and the IOAPIC keeps no
//! remote IRR.

use std::io;
use std::sync::{Arc, Mutex};

use windows_sys::Win32::System::Hypervisor::{
    WHvX64InterruptDestinationModeLogical, WHvX64InterruptDestinationModePhysical,
    WHvX64InterruptTriggerModeEdge, WHvX64InterruptTypeFixed, WHvX64InterruptTypeLowestPriority,
    WHV_INTERRUPT_CONTROL,
};

use super::partition::Partition;
use crate::arch::x86_64::layout::IOAPIC_INPUTS;
use crate::devices::legacy::ioapic::{self, Msi, MsiRouting};

/// The IOAPIC of a WHP guest.
pub(super) type IoApic = ioapic::IoApic<Routing>;

/// The routing of a WHP partition's IOAPIC inputs: the route of each, which a
/// signal requests from the partition.
pub(super) struct Routing {
    /// The partition the interrupts go to.
    partition: Arc<Partition>,
    /// The route of each input, indexed by GSI, or `None` for one with none.
    routes: Mutex<[Option<Msi>; IOAPIC_INPUTS as usize]>,
}

impl Routing {
    /// Returns the routing of `partition`, with no input routed.
    pub(super) fn new(partition: Arc<Partition>) -> Self {
        Self {
            partition,
            routes: Mutex::new([None; IOAPIC_INPUTS as usize]),
        }
    }
}

impl MsiRouting for Routing {
    fn set_routes(&self, routes: &[(u32, Msi)]) -> io::Result<()> {
        let mut table = [None; IOAPIC_INPUTS as usize];
        for &(gsi, msi) in routes {
            if let Some(slot) = table.get_mut(gsi as usize) {
                *slot = Some(msi);
            }
        }
        *self.routes.lock().unwrap() = table;
        Ok(())
    }

    /// Requests the interrupt of `gsi`'s route. The IOAPIC signals only a
    /// routed input, so one with no route delivers nothing.
    fn signal(&self, gsi: u32) -> io::Result<()> {
        let route = self
            .routes
            .lock()
            .unwrap()
            .get(gsi as usize)
            .copied()
            .flatten();
        route.map_or(Ok(()), |msi| {
            self.partition.request_interrupt(&interrupt_control(msi))
        })
    }
}

/// The delivery mode field of an MSI's data, shifted down.
const DELIVERY_MODE: u32 = 0b111;
/// The lowest priority delivery mode.
const LOWEST_PRIORITY: u32 = 0b001;

/// Returns the interrupt request that delivers `msi`.
///
/// The type sits in bits 0 to 7 of the bitfield, the destination mode in bits
/// 8 to 11 and the trigger mode, always edge, in bits 12 to 15. The MSI's own
/// trigger mode, level for an entry the guest programs level-triggered, is not
/// part of the request.
pub(super) fn interrupt_control(msi: Msi) -> WHV_INTERRUPT_CONTROL {
    let kind = if (msi.data >> Msi::DELIVERY_MODE_SHIFT) & DELIVERY_MODE == LOWEST_PRIORITY {
        WHvX64InterruptTypeLowestPriority
    } else {
        WHvX64InterruptTypeFixed
    };
    let mode = if msi.address & Msi::LOGICAL != 0 {
        WHvX64InterruptDestinationModeLogical
    } else {
        WHvX64InterruptDestinationModePhysical
    };
    WHV_INTERRUPT_CONTROL {
        _bitfield: (kind as u64)
            | ((mode as u64) << 8)
            | ((WHvX64InterruptTriggerModeEdge as u64) << 12),
        Destination: (msi.address >> Msi::DESTINATION_SHIFT) & 0xff,
        Vector: msi.data & 0xff,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_request_carries_the_entry_fields() {
        // Vector 0x31, lowest priority, logical destination 0x05.
        let msi = Msi {
            address: 0xfee0_0000 | (0x05 << 12) | (1 << 3) | (1 << 2),
            data: 0x31 | (0b001 << 8),
        };
        let control = interrupt_control(msi);
        assert_eq!(control.Vector, 0x31);
        assert_eq!(control.Destination, 0x05);
        let expected = (WHvX64InterruptTypeLowestPriority as u64)
            | ((WHvX64InterruptDestinationModeLogical as u64) << 8)
            | ((WHvX64InterruptTriggerModeEdge as u64) << 12);
        assert_eq!(control._bitfield, expected);
    }

    #[test]
    fn a_fixed_physical_entry_is_a_fixed_physical_request() {
        // Physical destination 3, vector 0x30.
        let msi = ioapic::entry_msi(0x0300_0000_0000_0030).unwrap();
        let control = interrupt_control(msi);
        assert_eq!((control.Vector, control.Destination), (0x30, 3));
        let expected = (WHvX64InterruptTypeFixed as u64)
            | ((WHvX64InterruptDestinationModePhysical as u64) << 8)
            | ((WHvX64InterruptTriggerModeEdge as u64) << 12);
        assert_eq!(control._bitfield, expected);
    }

    #[test]
    fn a_level_entry_is_requested_as_an_edge() {
        // Fixed, physical destination 0, vector 0x30, level-triggered.
        let msi = ioapic::entry_msi(0x30 | 1 << 15).unwrap();
        let control = interrupt_control(msi);
        assert_eq!(control.Vector, 0x30);
        let expected = (WHvX64InterruptTypeFixed as u64)
            | ((WHvX64InterruptDestinationModePhysical as u64) << 8)
            | ((WHvX64InterruptTriggerModeEdge as u64) << 12);
        assert_eq!(control._bitfield, expected);
    }
}
