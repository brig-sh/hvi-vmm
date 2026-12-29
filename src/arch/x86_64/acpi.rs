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

//! The ACPI tables an x86-64 guest powers off and resets through.
//!
//! These tables give the guest a power-off. Without them, Linux turns
//! `poweroff` into a halt, which KVM's in-kernel local APIC handles with no
//! exit to the VMM.
//!
//! The FADT describes a PC's fixed hardware: the [`PmRegisters`] at
//! [`ACPI_PM_PORT`], and a system control interrupt hvi never raises. The DSDT
//! holds `\_S5`, the sleep type the guest writes to power off, and the devices:
//! COM1 and the virtio-mmio transports. The MADT lists the CPUs and the IOAPIC
//! as the MP table does, since a guest that finds ACPI tables without a MADT
//! discards the MP table.
//!
//! COM1 is in the DSDT for the time it saves at boot. Linux's 8250 driver
//! takes a port it finds in ACPI with the line the table gives. A port it
//! finds only at the legacy ISA address carries the flag that asks for its
//! line to be autodetected, on a kernel built with
//! `CONFIG_SERIAL_8250_DETECT_IRQ`. The autodetection calls `probe_irq_on`
//! twice, and each call sleeps 120 ms to let stray interrupts arrive.
//!
//! The FADT is not hardware-reduced. A hardware-reduced guest powers off
//! through the FADT's sleep control and status registers, which hvi does not
//! provide. It writes the sleep type to PM1 instead.
//!
//! [`PmRegisters`]: crate::devices::legacy::acpi_pm::PmRegisters

use acpi_tables::aml::{
    Device, EISAName, Interrupt, Memory32Fixed, Name, Package, ResourceTemplate, Scope, IO,
};
use acpi_tables::facs::FACS;
use acpi_tables::fadt::{FADTBuilder, Flags, FADT};
use acpi_tables::gas::{AccessSize, AddressSpace, GAS};
use acpi_tables::madt::{
    EnabledStatus, IoApic, LocalInterruptController, ProcessorLocalApic, MADT,
};
use acpi_tables::rsdp::Rsdp;
use acpi_tables::sdt::Sdt;
use acpi_tables::xsdt::XSDT;
use acpi_tables::Aml;

use crate::arch::x86_64::layout::{
    ACPI_ADDR, ACPI_PM_PORT, COM1_GSI, COM1_PORT, IOAPIC_ADDR, LAPIC_ADDR, SCI_GSI,
};
use crate::arch::x86_64::MAX_VCPUS;
use crate::devices::legacy::acpi_pm::{
    PM1_CONTROL, PM1_CONTROL_LEN, PM1_EVENT_LEN, PM1_STATUS, RESET_REGISTER, RESET_VALUE,
    SLP_TYP_S5,
};
use crate::devices::legacy::uart16550::UART_REGISTERS_LEN;
use crate::devices::manager::DeviceRecord;

/// The OEM id every table carries.
const OEM_ID: [u8; 6] = *b"HVI   ";
/// The OEM table id every table carries.
const OEM_TABLE_ID: [u8; 8] = *b"HVI x86 ";
/// The OEM revision every table carries.
const OEM_REVISION: u32 = 1;

/// The alignment of the FACS, 64 bytes.
const FACS_ALIGN: usize = 64;

/// The IA-PC boot architecture flag that says the guest has no VGA.
const IAPC_VGA_NOT_PRESENT: u16 = 1 << 2;
/// The IA-PC boot architecture flag that says the guest must not enable MSI.
const IAPC_MSI_NOT_SUPPORTED: u16 = 1 << 3;

/// The `_HID` of a virtio-mmio transport, which the guest's `virtio_mmio`
/// driver binds to.
const VIRTIO_MMIO_HID: &str = "LNRO0005";

/// The `_HID` of a 16550-compatible serial port, which the guest's 8250
/// driver binds to.
const COM1_HID: &str = "PNP0501";

/// How an interrupt line signals, as the tables describe it to the guest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TriggerMode {
    /// The line sends an edge for each interrupt.
    Edge,
    /// The line holds its level while the interrupt is pending.
    Level,
}

/// One virtio-mmio device the DSDT describes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MmioDevice {
    /// Guest-physical base of the device's registers.
    pub base: u64,
    /// Size of the range.
    pub size: u64,
    /// The IOAPIC line the device raises.
    pub gsi: u32,
    /// The trigger mode of the line.
    pub trigger_mode: TriggerMode,
}

/// Returns the virtio devices of `records`, in their order, with lines of
/// `trigger_mode`.
pub(crate) fn virtio_devices(
    records: &[DeviceRecord],
    trigger_mode: TriggerMode,
) -> Vec<MmioDevice> {
    records
        .iter()
        .map(|record| MmioDevice {
            base: record.range.start,
            size: record.range.end - record.range.start,
            gsi: record.irq,
            trigger_mode,
        })
        .collect()
}

/// Builds the tables for `num_cpus` vCPUs and the virtio-mmio `devices`, as the
/// bytes to write at [`ACPI_ADDR`].
///
/// The guest finds the devices in the DSDT, as it does on Firecracker, so the
/// kernel command line carries no `virtio_mmio.device=`. A guest that does not
/// read ACPI finds no virtio device, and the DSDT is the only description there
/// is of a device on an IOAPIC line past 15, which Linux maps through ACPI.
/// Such a guest still finds COM1 at its legacy address.
///
/// # Panics
///
/// Panics if `num_cpus` exceeds [`MAX_VCPUS`], if there are 100 devices or
/// more, or if a device's range does not fit in 32 bits.
#[must_use]
pub fn build(num_cpus: u32, devices: &[MmioDevice]) -> Vec<u8> {
    assert!(
        num_cpus <= MAX_VCPUS,
        "{num_cpus} vCPUs, at most {MAX_VCPUS}"
    );
    assert!(devices.len() < 100, "{} devices, at most 99", devices.len());
    let mut tables = Tables::new();
    let mut dsdt = Sdt::new(*b"DSDT", 36, 2, OEM_ID, OEM_TABLE_ID, OEM_REVISION);
    Name::new("_S5_".into(), &Package::new(vec![&SLP_TYP_S5])).to_aml_bytes(&mut dsdt);
    let com1_len = u8::try_from(UART_REGISTERS_LEN).expect("eight UART registers");
    let com1_io = IO::new(COM1_PORT, COM1_PORT, 1, com1_len);
    // The arguments of an `Interrupt` are whether the device consumes it, and
    // whether it is edge-triggered, active-low and shared. The ISA lines are
    // active-high, and a device on a line past them is wired the same way.
    let com1_line = Interrupt::new(true, true, false, false, COM1_GSI);
    let com1_crs = ResourceTemplate::new(vec![&com1_io, &com1_line]);
    let com1_hid = EISAName::new(COM1_HID);
    let [hid, uid, crs] = [
        Name::new("_HID".into(), &com1_hid),
        Name::new("_UID".into(), &0usize),
        Name::new("_CRS".into(), &com1_crs),
    ];
    let com1 = Device::new("COM1".into(), vec![&hid, &uid, &crs]);
    let resources: Vec<(Memory32Fixed, Interrupt)> = devices
        .iter()
        .map(|device| {
            let base = u32::try_from(device.base).expect("a range under 4 GiB");
            let size = u32::try_from(device.size).expect("a range under 4 GiB");
            (
                Memory32Fixed::new(true, base, size),
                Interrupt::new(
                    true,
                    device.trigger_mode == TriggerMode::Edge,
                    false,
                    false,
                    device.gsi,
                ),
            )
        })
        .collect();
    let crs: Vec<ResourceTemplate> = resources
        .iter()
        .map(|(memory, interrupt)| ResourceTemplate::new(vec![memory, interrupt]))
        .collect();
    let names: Vec<[Name; 3]> = crs
        .iter()
        .enumerate()
        .map(|(index, crs)| {
            [
                Name::new("_HID".into(), &VIRTIO_MMIO_HID),
                Name::new("_UID".into(), &index),
                Name::new("_CRS".into(), crs),
            ]
        })
        .collect();
    let entries: Vec<Device> = names
        .iter()
        .enumerate()
        .map(|(index, [hid, uid, crs])| {
            Device::new(format!("VR{index:02}").as_str().into(), vec![hid, uid, crs])
        })
        .collect();
    let children: Vec<&dyn Aml> = std::iter::once(&com1 as &dyn Aml)
        .chain(entries.iter().map(|d| d as &dyn Aml))
        .collect();
    Scope::new("\\_SB_".into(), children).to_aml_bytes(&mut dsdt);
    let dsdt = tables.place(&dsdt, 1);
    let facs = tables.place(&FACS::new(), FACS_ALIGN);
    let fadt = tables.place(&build_fadt(dsdt, facs), 1);
    let madt = tables.place(&build_madt(num_cpus), 1);
    let mut xsdt = XSDT::new(OEM_ID, OEM_TABLE_ID, OEM_REVISION);
    xsdt.add_entry(fadt);
    xsdt.add_entry(madt);
    let xsdt = tables.place(&xsdt, 1);
    tables.finish(xsdt)
}

/// Returns the FADT that points at the DSDT at `dsdt` and the FACS at `facs`.
fn build_fadt(dsdt: u64, facs: u64) -> FADT {
    // The buttons are flagged as ones the guest has no fixed hardware for.
    let mut fadt = FADTBuilder::new(OEM_ID, OEM_TABLE_ID, OEM_REVISION)
        .dsdt_64(dsdt)
        .firmware_ctrl_64(facs)
        .flag(Flags::Wbinvd)
        .flag(Flags::PwrButton)
        .flag(Flags::SlpButton)
        .flag(Flags::ResetRegSup);
    let pm = u32::from(ACPI_PM_PORT);
    fadt.sci_int = u16::try_from(SCI_GSI)
        .expect("the SCI is an IOAPIC line")
        .into();
    fadt.pm1a_evt_blk = (pm + u32::from(PM1_STATUS)).into();
    fadt.pm1a_cnt_blk = (pm + u32::from(PM1_CONTROL)).into();
    fadt.pm1_evt_len = PM1_EVENT_LEN;
    fadt.pm1_cnt_len = PM1_CONTROL_LEN;
    // The i8042 flag stays clear. hvi serves only the controller's reset
    // command, so the guest has no keyboard to probe for.
    fadt.iapc_boot_arch = (IAPC_VGA_NOT_PRESENT | IAPC_MSI_NOT_SUPPORTED).into();
    fadt.reset_reg = GAS::new(
        AddressSpace::SystemIo,
        8,
        0,
        AccessSize::ByteAccess,
        u64::from(ACPI_PM_PORT + RESET_REGISTER),
    );
    fadt.reset_value = RESET_VALUE;
    fadt.finalize()
}

/// Returns the MADT for `num_cpus` vCPUs.
///
/// The processor UID and the APIC id of each CPU are its vCPU index, and the
/// IOAPIC takes the id after the last CPU, as in the MP table. The table leaves
/// the PC-AT flag clear, so Linux probes for the 8259 by its ports rather than
/// assuming one. A guest of the split irqchip has none.
fn build_madt(num_cpus: u32) -> MADT {
    let mut madt = MADT::new(
        OEM_ID,
        OEM_TABLE_ID,
        OEM_REVISION,
        LocalInterruptController::Address(LAPIC_ADDR),
    );
    for id in 0..num_cpus {
        let id = id as u8;
        madt.add_structure(ProcessorLocalApic::new(id, id, EnabledStatus::Enabled));
    }
    madt.add_structure(IoApic::new(num_cpus as u8, IOAPIC_ADDR, 0));
    madt
}

/// The tables as they are laid out from [`ACPI_ADDR`], with the RSDP first.
struct Tables {
    /// The bytes from [`ACPI_ADDR`] on, with the RSDP's place still zero.
    bytes: Vec<u8>,
}

impl Tables {
    /// Returns an empty layout that keeps the RSDP's place.
    fn new() -> Self {
        Self {
            bytes: vec![0; Rsdp::len()],
        }
    }

    /// Appends `table` at the next multiple of `align`.
    ///
    /// Returns the table's guest address.
    fn place(&mut self, table: &dyn Aml, align: usize) -> u64 {
        let at = self.bytes.len().next_multiple_of(align);
        self.bytes.resize(at, 0);
        table.to_aml_bytes(&mut self.bytes);
        ACPI_ADDR + at as u64
    }

    /// Returns the bytes, with the RSDP written to point at the XSDT at `xsdt`.
    fn finish(mut self, xsdt: u64) -> Vec<u8> {
        let mut rsdp = Vec::new();
        Rsdp::new(OEM_ID, xsdt).to_aml_bytes(&mut rsdp);
        self.bytes[..rsdp.len()].copy_from_slice(&rsdp);
        self.bytes
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::arch::x86_64::layout::HIGH_MEM_START;
    use crate::config::Stop;
    use crate::devices::legacy::acpi_pm::{PmRegisters, SLP_EN, SLP_TYP_SHIFT};

    // Offsets and bits the ACPI specification gives the fields a guest reads
    // and writes.
    const RSDP_XSDT: usize = 24;
    const HEADER_LEN: usize = 36;
    const FADT_SCI_INT: usize = 46;
    const FADT_SMI_CMD: usize = 48;
    const FADT_PM1A_EVT_BLK: usize = 56;
    const FADT_PM1A_CNT_BLK: usize = 64;
    const FADT_PM1_EVT_LEN: usize = 88;
    const FADT_PM1_CNT_LEN: usize = 89;
    const FADT_FLAGS: usize = 112;
    const FADT_RESET_REG_ADDRESS: usize = 120;
    const FADT_RESET_VALUE: usize = 128;
    const FADT_X_FIRMWARE_CTRL: usize = 132;
    const FADT_X_DSDT: usize = 140;
    const FADT_HW_REDUCED_ACPI: u32 = 1 << 20;
    const FADT_RESET_REG_SUP: u32 = 1 << 10;
    const MADT_LOCAL_APIC: u8 = 0;
    const MADT_IO_APIC: u8 = 1;
    const AML_PACKAGE_OP: u8 = 0x12;
    const AML_BYTE_PREFIX: u8 = 0x0a;

    /// Returns the byte sum of `bytes`, which is zero over a table with a valid
    /// checksum.
    fn sum(bytes: &[u8]) -> u8 {
        bytes.iter().fold(0u8, |a, &b| a.wrapping_add(b))
    }

    /// Returns the little-endian `u16` at offset `at` of `bytes`.
    fn u16_at(bytes: &[u8], at: usize) -> u16 {
        u16::from_le_bytes(bytes[at..at + 2].try_into().unwrap())
    }

    /// Returns the little-endian `u32` at offset `at` of `bytes`.
    fn u32_at(bytes: &[u8], at: usize) -> u32 {
        u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap())
    }

    /// Returns the little-endian `u64` at offset `at` of `bytes`.
    fn u64_at(bytes: &[u8], at: usize) -> u64 {
        u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap())
    }

    /// Returns the table at guest address `addr`, by the length in its header.
    fn table(blob: &[u8], addr: u64) -> &[u8] {
        let start = usize::try_from(addr - ACPI_ADDR).unwrap();
        let len = u32_at(blob, start + 4) as usize;
        &blob[start..start + len]
    }

    /// Returns the XSDT's entries, the FADT first.
    fn xsdt_entries(blob: &[u8]) -> Vec<u64> {
        let xsdt = table(blob, u64_at(blob, RSDP_XSDT));
        assert_eq!(&xsdt[0..4], b"XSDT");
        (HEADER_LEN..xsdt.len())
            .step_by(8)
            .map(|at| u64_at(xsdt, at))
            .collect()
    }

    /// Returns the FADT, the XSDT's first entry.
    fn fadt(blob: &[u8]) -> &[u8] {
        table(blob, xsdt_entries(blob)[0])
    }

    /// Returns the DSDT of `blob`, found through the FADT.
    fn dsdt_of(blob: &[u8]) -> &[u8] {
        table(blob, u64_at(fadt(blob), FADT_X_DSDT))
    }

    /// Returns how many times `needle` occurs in `haystack`.
    fn count(haystack: &[u8], needle: &[u8]) -> usize {
        haystack
            .windows(needle.len())
            .filter(|w| *w == needle)
            .count()
    }

    // The guest scans 0xe0000-0xfffff on 16-byte boundaries for the RSDP.
    #[test]
    fn rsdp_sits_where_the_guest_scans() {
        let blob = build(MAX_VCPUS, &[]);
        assert_eq!(&blob[0..8], b"RSD PTR ");
        assert!((0xe_0000..HIGH_MEM_START).contains(&ACPI_ADDR));
        assert_eq!(ACPI_ADDR % 16, 0);
        assert!(ACPI_ADDR + blob.len() as u64 <= HIGH_MEM_START);
    }

    #[test]
    fn every_checksum_sums_to_zero() {
        let blob = build(4, &[]);
        assert_eq!(sum(&blob[..20]), 0, "RSDP, ACPI 1.0 part");
        assert_eq!(sum(&blob[..Rsdp::len()]), 0, "RSDP, extended");
        let fadt = fadt(&blob);
        let dsdt = u64_at(fadt, FADT_X_DSDT);
        for addr in [u64_at(&blob, RSDP_XSDT), dsdt]
            .into_iter()
            .chain(xsdt_entries(&blob))
        {
            assert_eq!(sum(table(&blob, addr)), 0, "table at {addr:#x}");
        }
    }

    #[test]
    fn tables_chain_from_the_rsdp() {
        let blob = build(2, &[]);
        let entries = xsdt_entries(&blob);
        assert_eq!(entries.len(), 2, "the FADT and the MADT");
        let fadt = fadt(&blob);
        assert_eq!(&fadt[0..4], b"FACP");
        assert_eq!(&table(&blob, entries[1])[0..4], b"APIC");
        assert_eq!(&table(&blob, u64_at(fadt, FADT_X_DSDT))[0..4], b"DSDT");
        let facs = u64_at(fadt, FADT_X_FIRMWARE_CTRL);
        assert_eq!(facs % 64, 0, "the FACS is 64-byte aligned");
        assert_eq!(&table(&blob, facs)[0..4], b"FACS");
    }

    // A guest that finds ACPI tables reads its CPUs from the MADT alone.
    #[test]
    fn madt_lists_every_cpu_and_the_ioapic() {
        let blob = build(3, &[]);
        let madt = table(&blob, xsdt_entries(&blob)[1]);
        assert_eq!(u32_at(madt, HEADER_LEN), LAPIC_ADDR);
        let mut at = HEADER_LEN + 8;
        let mut apic_ids = Vec::new();
        let mut ioapic = None;
        while at < madt.len() {
            let (kind, len) = (madt[at], usize::from(madt[at + 1]));
            match kind {
                MADT_LOCAL_APIC => {
                    assert_eq!(u32_at(madt, at + 4), 1, "enabled");
                    apic_ids.push(madt[at + 3]);
                }
                MADT_IO_APIC => ioapic = Some((madt[at + 2], u32_at(madt, at + 4))),
                other => panic!("unexpected MADT entry {other}"),
            }
            at += len;
        }
        assert_eq!(at, madt.len());
        assert_eq!(apic_ids, [0, 1, 2]);
        assert_eq!(ioapic, Some((3, IOAPIC_ADDR)));
    }

    #[test]
    fn madt_ids_stay_distinct_at_the_vcpu_cap() {
        let blob = build(MAX_VCPUS, &[]);
        let madt = table(&blob, xsdt_entries(&blob)[1]);
        let mut at = HEADER_LEN + 8;
        let mut apic_ids = Vec::new();
        let mut ioapic = None;
        while at < madt.len() {
            match madt[at] {
                MADT_LOCAL_APIC => apic_ids.push(madt[at + 3]),
                MADT_IO_APIC => ioapic = Some(madt[at + 2]),
                _ => {}
            }
            at += usize::from(madt[at + 1]);
        }
        let expected: Vec<u8> = (0..=253).collect();
        assert_eq!(apic_ids, expected);
        assert_eq!(ioapic, Some(254));
    }

    #[test]
    fn fadt_names_the_pm_registers() {
        let blob = build(1, &[]);
        let fadt = fadt(&blob);
        let flags = u32_at(fadt, FADT_FLAGS);
        assert_eq!(flags & FADT_HW_REDUCED_ACPI, 0, "not hardware-reduced");
        assert_ne!(flags & FADT_RESET_REG_SUP, 0);
        assert_eq!(u32::from(u16_at(fadt, FADT_SCI_INT)), SCI_GSI);
        assert_eq!(u32_at(fadt, FADT_SMI_CMD), 0, "always in ACPI mode");
        assert_eq!(
            u32_at(fadt, FADT_PM1A_EVT_BLK),
            u32::from(ACPI_PM_PORT + PM1_STATUS)
        );
        assert_eq!(
            u32_at(fadt, FADT_PM1A_CNT_BLK),
            u32::from(ACPI_PM_PORT + PM1_CONTROL)
        );
        assert_eq!(fadt[FADT_PM1_EVT_LEN], PM1_EVENT_LEN);
        assert_eq!(fadt[FADT_PM1_CNT_LEN], PM1_CONTROL_LEN);
        let reset = u16::try_from(u64_at(fadt, FADT_RESET_REG_ADDRESS)).unwrap();
        let mut pm = PmRegisters::default();
        assert!(matches!(
            pm.write(reset - ACPI_PM_PORT, &[fadt[FADT_RESET_VALUE]]),
            Some(Stop::SystemReset)
        ));
    }

    // The guest takes the sleep type from the DSDT's `\_S5` package, so the
    // test decodes it from there and writes it as ACPICA's legacy sleep does.
    #[test]
    fn s5_package_powers_off() {
        let blob = build(1, &[]);
        let dsdt = dsdt_of(&blob);
        let name = dsdt.windows(4).position(|w| w == b"_S5_").unwrap();
        let package = &dsdt[name + 4..];
        assert_eq!(package[0], AML_PACKAGE_OP);
        assert_eq!(package[2], 1, "one element: SLP_TYPa, with SLP_TYPb zero");
        assert_eq!(package[3], AML_BYTE_PREFIX);
        let slp_typ = u16::from(package[4]);

        let mut pm = PmRegisters::default();
        let typ = slp_typ << SLP_TYP_SHIFT;
        assert!(pm.write(PM1_CONTROL, &typ.to_le_bytes()).is_none());
        let off = typ | SLP_EN;
        assert!(matches!(
            pm.write(PM1_CONTROL, &off.to_le_bytes()),
            Some(Stop::SystemOff)
        ));
    }

    // The guest's 8250 driver binds to the PNP0501 device under \_SB_ and takes
    // the ports and the line from its _CRS. The ports must be COM1's legacy
    // ones, because hvi emulates the UART at 0x3f8.
    #[test]
    fn dsdt_describes_com1() {
        let blob = build(1, &[]);
        let dsdt = dsdt_of(&blob);
        assert_eq!(count(dsdt, b"COM1"), 1);
        // EisaId ("PNP0501"), a DWord.
        assert_eq!(count(dsdt, b"_HID\x0c\x41\xd0\x05\x01"), 1);
        // I/O port: tag 0x47, 16-bit decode, 0x3f8 to 0x3f8, alignment 1,
        // eight ports. Extended IRQ: tag 0x89, length 6, consumer edge high
        // exclusive, one line, GSI 4. Then the end tag.
        let crs = [
            0x47, 1, 0xf8, 0x03, 0xf8, 0x03, 1, 8, //
            0x89, 6, 0, 0b11, 1, 4, 0, 0, 0, //
            0x79, 0,
        ];
        assert_eq!(count(dsdt, &crs), 1);
    }

    // The guest's virtio_mmio driver binds to LNRO0005 devices under \_SB_, and
    // takes each one's range and line from its _CRS.
    #[test]
    fn dsdt_describes_every_virtio_mmio_device() {
        let devices = [
            MmioDevice {
                base: 0xd000_0000,
                size: 0x200,
                gsi: 5,
                trigger_mode: TriggerMode::Edge,
            },
            MmioDevice {
                base: 0xd000_1000,
                size: 0x200,
                gsi: 23,
                trigger_mode: TriggerMode::Level,
            },
        ];
        let blob = build(1, &devices);
        let dsdt = dsdt_of(&blob);
        assert_eq!(count(dsdt, b"LNRO0005"), 2, "one _HID per device");
        assert_eq!(count(dsdt, b"VR00"), 1);
        assert_eq!(count(dsdt, b"VR01"), 1);
        for device in devices {
            // Memory32Fixed: tag 0x86, length 9, read-write, base, length.
            let mut memory = vec![0x86, 9, 0, 1];
            memory.extend((device.base as u32).to_le_bytes());
            memory.extend((device.size as u32).to_le_bytes());
            assert_eq!(count(dsdt, &memory), 1, "range of {device:?}");
            // Extended IRQ: tag 0x89, length 6, consumer high exclusive, with
            // the edge bit set or clear, one line.
            let edge = u8::from(device.trigger_mode == TriggerMode::Edge) << 1;
            let mut irq = vec![0x89, 6, 0, 0b01 | edge, 1];
            irq.extend(device.gsi.to_le_bytes());
            assert_eq!(count(dsdt, &irq), 1, "line of {device:?}");
        }
        let none = build(1, &[]);
        let dsdt = dsdt_of(&none);
        assert!(!dsdt.windows(8).any(|w| w == b"LNRO0005"));
    }
}
