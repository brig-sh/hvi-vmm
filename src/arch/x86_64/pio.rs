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

//! The bus of an x86-64 guest's port I/O, with COM1, the CMOS RTC, the i8042
//! and the ACPI PM registers on their ports.

use std::sync::{Arc, Mutex};

use crate::arch::x86_64::layout::{ACPI_PM_PORT, COM1_PORT, I8042_COMMAND_PORT, RTC_PORT};
use crate::config::Stop;
use crate::devices::bus;
use crate::devices::legacy::acpi_pm::{PmRegisters, PM_REGISTERS_LEN};
use crate::devices::legacy::i8042::I8042;
use crate::devices::legacy::rtc_cmos::{RtcCmos, RTC_REGISTERS_LEN};
use crate::devices::legacy::uart16550::{Uart16550, UART_REGISTERS_LEN};

/// The bus of an x86-64 guest's port I/O.
pub(crate) struct Bus(bus::Bus);

impl Bus {
    /// Returns the bus with the legacy devices on their ports and `uart` as
    /// COM1.
    ///
    /// # Errors
    ///
    /// Errors if two ranges overlap.
    pub(crate) fn new(uart: &Arc<Mutex<Uart16550>>) -> Result<Self, String> {
        let mut ports = Self(bus::Bus::new());
        ports.insert(
            COM1_PORT,
            UART_REGISTERS_LEN,
            Arc::clone(uart) as Arc<dyn bus::Device>,
        )?;
        ports.insert(
            RTC_PORT,
            RTC_REGISTERS_LEN,
            Arc::new(Mutex::new(RtcCmos::new())),
        )?;
        ports.insert(I8042_COMMAND_PORT, 1, Arc::new(I8042))?;
        ports.insert(
            ACPI_PM_PORT,
            PM_REGISTERS_LEN,
            Arc::new(Mutex::new(PmRegisters::default())),
        )?;
        Ok(ports)
    }

    /// Puts `device` on the `len` ports from `port`.
    ///
    /// # Errors
    ///
    /// Errors if the ports overlap a range already on the bus.
    pub(crate) fn insert(
        &mut self,
        port: u16,
        len: u16,
        device: Arc<dyn bus::Device>,
    ) -> Result<(), String> {
        self.0.insert(u64::from(port), u64::from(len), device)
    }

    /// Fills `data` from the device on `port`.
    ///
    /// A port no device claims reads all ones, as an absent port does on a PC.
    pub(crate) fn read(&self, port: u16, data: &mut [u8]) {
        if self.0.read(u64::from(port), data).is_err() {
            data.fill(0xff);
        }
    }

    /// Writes `data` to the device on `port`.
    ///
    /// Returns the stop the write asks for, or `None` when it asks for none. A
    /// write to a port no device claims is dropped.
    pub(crate) fn write(&self, port: u16, data: &[u8]) -> Option<Stop> {
        self.0.write(u64::from(port), data).unwrap_or(None)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};

    use super::*;
    use crate::devices::bus::UnclaimedError;
    use crate::devices::irq;
    use crate::devices::legacy::acpi_pm::{PM1_CONTROL, SLP_EN, SLP_TYP_S5, SLP_TYP_SHIFT};
    use crate::devices::legacy::nmi_status::NmiStatus;

    /// Returns the byte a read of `port` gets.
    fn read_byte(ports: &bus::Bus, port: u16) -> u8 {
        let mut data = [0];
        ports.read(u64::from(port), &mut data).unwrap();
        data[0]
    }

    /// Returns the [`bus::Bus`] inside a [`pio_bus`], which reports an
    /// unclaimed port as an error.
    fn ports() -> bus::Bus {
        pio_bus().0
    }

    /// Returns the port I/O bus with a COM1 of its own.
    fn pio_bus() -> Bus {
        Bus::new(&Arc::new(Mutex::new(Uart16550::new()))).unwrap()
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
        let ports = Bus::new(&Arc::new(Mutex::new(com1))).unwrap().0;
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

    // A port exit carries an `outw` as one slice of bytes for one port.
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

    #[test]
    fn nmi_status_port_answers_and_the_pic_ports_are_unclaimed() {
        let mut ports = pio_bus();
        NmiStatus::attach(&mut ports).unwrap();
        let ports = ports.0;
        ports.write(0x61, &[0xff]).unwrap();
        assert_eq!(
            read_byte(&ports, 0x61),
            0x20,
            "neither NMI reason, and the timer's output"
        );
        let mut data = [0];
        for port in [0x20, 0x21, 0xa0, 0xa1, 0x62] {
            assert!(ports.read(port, &mut data).is_err(), "port {port:#x}");
        }
    }

    #[test]
    fn unclaimed_port_reads_all_ones_and_drops_a_write() {
        let ports = pio_bus();
        let mut data = [0; 2];
        ports.read(0x60, &mut data);
        assert_eq!(data, [0xff; 2]);
        assert!(ports.write(0x60, &[0xfe]).is_none());
    }

    #[test]
    fn write_returns_the_stop_its_device_asks_for() {
        assert!(matches!(
            pio_bus().write(I8042_COMMAND_PORT, &[0xfe]),
            Some(Stop::SystemReset)
        ));
    }
}
