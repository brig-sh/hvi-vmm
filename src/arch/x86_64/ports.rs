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

//! The bus of an x86-64 guest's port I/O, with the legacy PC devices on their
//! ports, whatever the hypervisor that forwards the guest's `in` and `out`.

use std::sync::{Arc, Mutex};

use crate::arch::x86_64::layout::{
    ACPI_PM_PORT, COM1_PORT, I8042_COMMAND_PORT, NMI_STATUS_PORT, PIC_PORTS, RTC_PORT,
};
use crate::config::Stop;
use crate::devices::bus::{self, Bus};
use crate::devices::legacy::acpi_pm::{PmRegisters, PM_REGISTERS_LEN};
use crate::devices::legacy::i8042::I8042;
use crate::devices::legacy::rtc_cmos::{RtcCmos, RTC_REGISTERS_LEN};
use crate::devices::legacy::uart16550::{Uart16550, UART_REGISTERS_LEN};

/// Returns the bus of an x86-64 guest's port I/O, with `uart` as COM1.
///
/// # Errors
///
/// Errors if two ranges overlap.
pub(crate) fn port_bus(uart: &Arc<Mutex<Uart16550>>) -> Result<Bus, String> {
    let mut ports = Bus::new();
    ports.insert(
        u64::from(COM1_PORT),
        u64::from(UART_REGISTERS_LEN),
        Arc::clone(uart) as Arc<dyn bus::Device>,
    )?;
    ports.insert(
        u64::from(RTC_PORT),
        u64::from(RTC_REGISTERS_LEN),
        Arc::new(Mutex::new(RtcCmos::new())),
    )?;
    ports.insert(u64::from(I8042_COMMAND_PORT), 1, Arc::new(I8042))?;
    ports.insert(
        u64::from(ACPI_PM_PORT),
        u64::from(PM_REGISTERS_LEN),
        Arc::new(Mutex::new(PmRegisters::default())),
    )?;
    Ok(ports)
}

/// Puts [`NoPic`] on the 8259 ports of `port_bus` and [`NmiStatus`] on its
/// port, for a guest whose IOAPIC has no 8259 beside it: KVM's split irqchip
/// and WHP.
///
/// # Errors
///
/// Errors if a range overlaps one already on the bus.
pub(crate) fn attach_no_pic(port_bus: &mut Bus) -> Result<(), String> {
    for port in PIC_PORTS {
        port_bus.insert(u64::from(port), 2, Arc::new(NoPic))?;
    }
    port_bus.insert(u64::from(NMI_STATUS_PORT), 1, Arc::new(NmiStatus))?;
    Ok(())
}

/// The ports of the absent 8259 pair beside an IOAPIC, which read 0 and
/// ignore writes.
///
/// Linux probes for the master PIC by writing its mask register and reading it
/// back, and finds none when the value differs.
pub(crate) struct NoPic;

impl bus::Device for NoPic {
    fn read(&self, _offset: u64, data: &mut [u8]) {
        data.fill(0);
    }

    fn write(&self, _offset: u64, _data: &[u8]) -> Option<Stop> {
        None
    }
}

/// The NMI status and control port beside an IOAPIC with no PIT, which reads
/// [`NmiStatus::TIMER_OUT`] and ignores writes.
///
/// Linux reads the port for the reason of an NMI no handler claims. The two
/// top bits say a system error or an I/O check raised it, and hvi raises
/// neither. KVM serves the port only beside its PIT, which a guest of the
/// split irqchip does not have, and WHP serves no port at all.
pub(crate) struct NmiStatus;

impl NmiStatus {
    /// The output of PIT channel 2, which reads set, so a guest that waits for
    /// it to rise after a countdown does not wait for good.
    const TIMER_OUT: u8 = 0x20;
}

impl bus::Device for NmiStatus {
    fn read(&self, _offset: u64, data: &mut [u8]) {
        data.fill(Self::TIMER_OUT);
    }

    fn write(&self, _offset: u64, _data: &[u8]) -> Option<Stop> {
        None
    }
}

#[cfg(test)]
mod pio_tests {
    use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};

    use super::*;
    use crate::config::Stop;
    use crate::devices::bus::UnclaimedError;
    use crate::devices::irq;
    use crate::devices::legacy::acpi_pm::{PM1_CONTROL, SLP_EN, SLP_TYP_S5, SLP_TYP_SHIFT};

    /// Returns the byte a read of `port` gets.
    fn read_byte(ports: &Bus, port: u16) -> u8 {
        let mut data = [0];
        ports.read(u64::from(port), &mut data).unwrap();
        data[0]
    }

    /// Returns the bus with a COM1 of its own.
    fn ports() -> Bus {
        port_bus(&Arc::new(Mutex::new(Uart16550::new()))).unwrap()
    }

    // A routing mistake that leaves 0x70 or 0x71 to the 0xff of an unclaimed
    // port would hang the guest's boot while the device's own tests still pass.
    #[test]
    fn rtc_ports_reach_the_device() {
        let ports = ports();

        // out 0x70, 0x0b; in 0x71, for status register B.
        const REG_B: u8 = 0x0b;
        ports.write(u64::from(RTC_PORT), &[REG_B]).unwrap();
        let via_ports = read_byte(&ports, RTC_PORT + 1);

        // Status B reports BCD and 24-hour mode.
        assert_eq!(via_ports & 0x04, 0, "DM clear means BCD");
        assert_eq!(via_ports & 0x02, 0x02, "24-hour mode");
    }

    // The guest programs COM1's pin as edge-triggered. This is its transmit
    // start, split across two vCPUs: one enables THR-empty, the interrupted one
    // reads IIR, and the THR writes that follow must raise a new edge.
    #[test]
    fn com1_rises_again_for_the_writes_after_an_iir_read() {
        let line = Arc::new(EdgeCounter::default());
        let mut com1 = Uart16550::new();
        com1.connect_irq(Arc::clone(&line) as Arc<dyn irq::Line>);
        let ports = port_bus(&Arc::new(Mutex::new(com1))).unwrap();
        const IER: u16 = COM1_PORT + 1;
        const IIR: u16 = COM1_PORT + 2;

        ports.write(u64::from(IER), &[0x02]).unwrap();
        assert_eq!(line.edges.load(Ordering::SeqCst), 1);
        assert_eq!(read_byte(&ports, IIR), 0xc2);
        assert!(
            !line.high.load(Ordering::SeqCst),
            "the IIR read drops the line"
        );
        for b in b"0123456789abcdef" {
            ports.write(u64::from(COM1_PORT), &[*b]).unwrap();
        }
        assert_eq!(
            line.edges.load(Ordering::SeqCst),
            2,
            "the THR writes raise a second edge"
        );
    }

    // KVM hands over an `outw` as one slice of bytes for one port.
    #[test]
    fn com1_takes_several_bytes_as_writes_to_one_port() {
        let ports = ports();
        const IER: u16 = COM1_PORT + 1;
        ports.write(u64::from(IER), &[0x01, 0x02]).unwrap();
        assert_eq!(read_byte(&ports, IER), 0x02);
    }

    #[test]
    fn i8042_reset_command_ends_the_run() {
        let ports = ports();
        assert!(matches!(
            ports.write(u64::from(I8042_COMMAND_PORT), &[0xfe]),
            Ok(Some(Stop::SystemReset))
        ));
        assert!(matches!(ports.write(0x60, &[0xfe]), Err(UnclaimedError)));
    }

    #[test]
    fn acpi_power_off_ends_the_run() {
        let ports = ports();
        let pm1_control = u64::from(ACPI_PM_PORT + PM1_CONTROL);
        let off = (u16::from(SLP_TYP_S5) << SLP_TYP_SHIFT) | SLP_EN;
        assert!(matches!(
            ports.write(pm1_control, &off.to_le_bytes()),
            Ok(Some(Stop::SystemOff))
        ));
    }

    #[test]
    fn acpi_range_covers_its_registers_only() {
        let ports = ports();
        let mut data = [0];
        let first = u64::from(ACPI_PM_PORT);
        let end = first + u64::from(PM_REGISTERS_LEN);
        assert_eq!(ports.read(first - 1, &mut data), Err(UnclaimedError));
        ports.read(first, &mut data).unwrap();
        ports.read(end - 1, &mut data).unwrap();
        assert_eq!(ports.read(end, &mut data), Err(UnclaimedError));
    }

    /// A line that holds its level and counts the times it rose.
    #[derive(Default)]
    struct EdgeCounter {
        /// The level the line was last set to.
        high: AtomicBool,
        /// The number of times the line rose.
        edges: AtomicU32,
    }

    impl irq::Line for EdgeCounter {
        fn set_level(&self, level: bool) -> std::io::Result<()> {
            if level && !self.high.swap(level, Ordering::SeqCst) {
                self.edges.fetch_add(1, Ordering::SeqCst);
            }
            self.high.store(level, Ordering::SeqCst);
            Ok(())
        }
    }
}
