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

//! The NMI status and control port of a PC, for a guest whose hypervisor serves
//! no PIT.

use std::sync::Arc;

use crate::arch::x86_64::layout::NMI_STATUS_PORT;
use crate::arch::x86_64::pio;
use crate::config::Stop;
use crate::devices::bus;

/// The NMI status and control port of a PC, which reads
/// [`NmiStatus::TIMER_OUT`] and ignores writes.
///
/// Linux reads the port for the reason of an NMI no handler claims. The two
/// top bits say a system error or an I/O check raised it, and hvi raises
/// neither. KVM serves the port only beside its PIT, which a guest of the
/// split irqchip does not have.
pub(crate) struct NmiStatus;

impl NmiStatus {
    /// The output of PIT channel 2, which reads set, so a guest that waits for
    /// it to rise after a countdown does not wait for good.
    const TIMER_OUT: u8 = 0x20;

    /// Puts the port on `pio_bus`.
    ///
    /// # Errors
    ///
    /// Errors if the port overlaps a range already on the bus.
    pub(crate) fn attach(pio_bus: &mut pio::Bus) -> Result<(), String> {
        pio_bus.insert(NMI_STATUS_PORT, 1, Arc::new(Self))
    }
}

impl bus::Device for NmiStatus {
    fn read(&self, _offset: u64, data: &mut [u8]) {
        data.fill(Self::TIMER_OUT);
    }

    fn write(&self, _offset: u64, _data: &[u8]) -> Option<Stop> {
        None
    }
}
