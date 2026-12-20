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

//! The IOAPIC of an x86-64 guest on KVM, and the interrupt lines and triggers
//! on its inputs.
//!
//! [`KernelIoApic`] is KVM's in-kernel IOAPIC, which `KVM_CREATE_IRQCHIP`
//! creates with a PIC and a PIT beside it. [`SplitIoApic`] is the IOAPIC that
//! hvi serves itself (`devices::legacy::ioapic`) over KVM's split irqchip, in
//! which KVM runs only the local APICs. Its [`Routing`] makes each input the
//! KVM GSI of the same number, whose route is the MSI the input's redirection
//! entry describes, and an irqfd on that GSI delivers the input's interrupt.
//! KVM delivers an irqfd on an MSI route in the thread that writes it. A
//! level-triggered entry gets its route too, and the vCPU loop ignores the EOI
//! exit KVM reports for it.

use std::io;
use std::sync::Arc;

use kvm_bindings::{
    kvm_enable_cap, kvm_irq_routing_entry, kvm_irq_routing_msi, KvmIrqRouting,
    KVM_CAP_SPLIT_IRQCHIP, KVM_IRQ_ROUTING_MSI,
};
use kvm_ioctls::{Cap, VmFd};
use vmm_sys_util::eventfd::EventFd;

use crate::arch::x86_64::layout::IOAPIC_INPUTS;
use crate::devices::irq;
use crate::devices::legacy::ioapic::{self, Msi, MsiRouting};
use crate::hypervisor::kvm;

/// The in-kernel IOAPIC of an x86-64 guest on KVM, whose lines and triggers are
/// its pins.
pub(super) struct KernelIoApic {
    /// The VM whose IOAPIC has the lines.
    pub(super) vm: Arc<VmFd>,
}

impl irq::Chip for KernelIoApic {
    fn line(&self, gsi: u32) -> Arc<dyn irq::Line> {
        Arc::new(kvm::IrqLine::new(Arc::clone(&self.vm), gsi))
    }

    fn trigger(&self, gsi: u32) -> io::Result<Arc<dyn irq::Trigger>> {
        Ok(Arc::new(Held(kvm::IrqLine::new(Arc::clone(&self.vm), gsi))))
    }
}

/// The trigger of a level-triggered pin of the in-kernel IOAPIC, which holds
/// the pin's line high from a trigger until it is cleared.
///
/// The pin is level-triggered because KVM's IOAPIC delivers at the guest's
/// unmask only an interrupt whose pin is level-triggered and whose line is
/// high. It drops an edge that arrives while the pin is masked. The line needs
/// no lock here, since the calls come one at a time.
struct Held<L>(L);

// `Held` keeps the default `register_irqfd`, which answers `Unsupported`. A
// plain irqfd on a pin of the in-kernel IOAPIC raises the line and lowers it at
// once, which a masked pin loses and which would lower a line this trigger
// holds. KVM also delivers it from a kernel worker thread, which is slower than
// a call from the thread that reads the eventfd.
impl<L: irq::Line> irq::Trigger for Held<L> {
    fn trigger(&self) -> io::Result<()> {
        self.0.set_level(true)
    }

    fn clear(&self) -> io::Result<()> {
        self.0.set_level(false)
    }
}

/// The IOAPIC hvi serves over KVM's split irqchip.
pub(super) type SplitIoApic = ioapic::IoApic<Routing>;

/// A function that replaces a VM's GSI routes with MSI routes, each with its
/// GSI.
type RouteSetter = Box<dyn Fn(&[(u32, Msi)]) -> io::Result<()> + Send + Sync>;

/// The GSI routing of a VM with a split irqchip, as an [`SplitIoApic`] uses it:
/// an irqfd per input, and the calls that register an irqfd and set the routes.
pub(super) struct Routing {
    /// The function that registers an irqfd.
    register_irqfd: kvm::IrqfdRegistrar,
    /// The function that sets the routes.
    set_routes: RouteSetter,
    /// The eventfd KVM delivers as each input's interrupt, indexed by GSI.
    irqfds: Vec<EventFd>,
}

impl Routing {
    /// Returns the routing that registers irqfds through `register_irqfd` and
    /// sets routes through `set_routes`, with an irqfd registered for each of
    /// the IOAPIC's inputs.
    ///
    /// # Errors
    ///
    /// Errors if an eventfd cannot be created or `register_irqfd` refuses one.
    /// A refusal names the input.
    fn with_setters(
        register_irqfd: kvm::IrqfdRegistrar,
        set_routes: RouteSetter,
    ) -> io::Result<Self> {
        let mut routing = Self {
            register_irqfd,
            set_routes,
            irqfds: Vec::with_capacity(usize::from(IOAPIC_INPUTS)),
        };
        for gsi in 0..u32::from(IOAPIC_INPUTS) {
            let irqfd = EventFd::new(libc::EFD_NONBLOCK)?;
            routing.register_irqfd(&irqfd, gsi)?;
            routing.irqfds.push(irqfd);
        }
        Ok(routing)
    }

    /// Returns the routing of `vm`: its irqfds and its GSI routing table.
    ///
    /// # Errors
    ///
    /// Errors as [`with_setters`](Self::with_setters) does.
    fn new(vm: &Arc<VmFd>) -> io::Result<Self> {
        let registrar = Arc::clone(vm);
        let vm = Arc::clone(vm);
        Self::with_setters(
            Box::new(move |fd, gsi| Ok(registrar.register_irqfd(fd, gsi)?)),
            Box::new(move |routes| {
                let entries: Vec<kvm_irq_routing_entry> = routes
                    .iter()
                    .map(|&(gsi, msi)| {
                        let mut entry = kvm_irq_routing_entry {
                            gsi,
                            type_: KVM_IRQ_ROUTING_MSI,
                            ..Default::default()
                        };
                        entry.u.msi = kvm_irq_routing_msi {
                            address_lo: msi.address,
                            data: msi.data,
                            ..Default::default()
                        };
                        entry
                    })
                    .collect();
                let table = KvmIrqRouting::from_entries(&entries)
                    .expect("one route per IOAPIC input should fit the routing table");
                Ok(vm.set_gsi_routing(&table)?)
            }),
        )
    }
}

impl MsiRouting for Routing {
    fn set_routes(&self, routes: &[(u32, Msi)]) -> io::Result<()> {
        (self.set_routes)(routes)
    }

    /// Writes the input's irqfd.
    fn signal(&self, gsi: u32) -> io::Result<()> {
        self.irqfds
            .get(gsi as usize)
            .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?
            .write(1)
    }

    /// Registers `fd` as an irqfd on `gsi`.
    ///
    /// # Errors
    ///
    /// Errors if KVM refuses it. The error names the input.
    fn register_irqfd(&self, fd: &EventFd, gsi: u32) -> io::Result<()> {
        (self.register_irqfd)(fd, gsi).map_err(|e| {
            io::Error::new(
                e.kind(),
                format!("registering an irqfd on IOAPIC input {gsi}: {e}"),
            )
        })
    }
}

impl SplitIoApic {
    /// Creates the IOAPIC hvi serves over KVM's split irqchip, after enabling
    /// the split irqchip on `vm`, which has no vCPU yet.
    ///
    /// # Errors
    ///
    /// Errors if KVM does not offer the split irqchip, refuses to enable it, or
    /// refuses an input's irqfd.
    pub(super) fn create(vm: &Arc<VmFd>) -> Result<Self, String> {
        if !vm.check_extension(Cap::SplitIrqchip) {
            return Err("enabling the split irqchip: this host's KVM lacks \
                 KVM_CAP_SPLIT_IRQCHIP; --irqchip kernel boots without it"
                .into());
        }
        // The argument reserves the GSIs of the IOAPIC's inputs, which are the
        // ones KVM reports an EOI for.
        let mut split = kvm_enable_cap {
            cap: KVM_CAP_SPLIT_IRQCHIP,
            ..Default::default()
        };
        split.args[0] = u64::from(IOAPIC_INPUTS);
        vm.enable_cap(&split)
            .map_err(|e| format!("enabling the split irqchip: {e}"))?;
        let routing = Routing::new(vm).map_err(|e| e.to_string())?;
        Ok(Self::new(routing))
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use irq::{Chip as _, Trigger as _};

    use super::*;

    /// A line that records each level it is set to, in order.
    #[derive(Default)]
    struct RecordingLine {
        /// The levels, in the order they were set.
        levels: Mutex<Vec<bool>>,
    }

    impl irq::Line for RecordingLine {
        fn set_level(&self, level: bool) -> io::Result<()> {
            self.levels.lock().unwrap().push(level);
            Ok(())
        }
    }

    impl Held<RecordingLine> {
        /// Returns the levels the line was set to, in order.
        fn levels(&self) -> Vec<bool> {
            self.0.levels.lock().unwrap().clone()
        }
    }

    #[test]
    fn held_line_stays_high_until_it_is_cleared() {
        let held = Held(RecordingLine::default());
        held.trigger().unwrap();
        assert_eq!(held.levels(), [true]);
        held.clear().unwrap();
        assert_eq!(held.levels(), [true, false]);
    }

    /// The input the tests program, a virtio device's.
    const GSI: u32 = 5;
    /// The vector the tests program.
    const VECTOR: u32 = 0x31;

    /// Each irqfd a [`Routing`] registered, as a second handle to the eventfd,
    /// with its GSI.
    type Irqfds = Arc<Mutex<Vec<(EventFd, u32)>>>;

    /// Returns an IOAPIC whose routing records the irqfds it registers, and
    /// the record.
    fn recording() -> (SplitIoApic, Irqfds) {
        let irqfds: Irqfds = Arc::default();
        let registered = Arc::clone(&irqfds);
        let routing = Routing::with_setters(
            Box::new(move |fd, gsi| {
                registered.lock().unwrap().push((fd.try_clone()?, gsi));
                Ok(())
            }),
            Box::new(|_| Ok(())),
        )
        .unwrap();
        (SplitIoApic::new(routing), irqfds)
    }

    /// Returns the number of edges the irqfd of `gsi` holds, which the read
    /// empties.
    fn edges(irqfds: &Irqfds, gsi: u32) -> u64 {
        let irqfds = irqfds.lock().unwrap();
        match irqfds[gsi as usize].0.read() {
            Ok(count) => count,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => 0,
            Err(e) => panic!("reading the irqfd: {e}"),
        }
    }

    #[test]
    fn every_input_has_an_irqfd_on_its_gsi() {
        let (_ioapic, irqfds) = recording();
        let gsis: Vec<u32> = irqfds.lock().unwrap().iter().map(|(_, gsi)| *gsi).collect();
        assert_eq!(gsis, (0..24).collect::<Vec<_>>());
    }

    // The shared IOAPIC's edges reach KVM as writes to the input's irqfd.
    #[test]
    fn unmasked_trigger_writes_the_irqfd() {
        let (ioapic, irqfds) = recording();
        let ioapic = Arc::new(ioapic);
        let mut mmio_bus = crate::devices::bus::Bus::new();
        ioapic.attach(&mut mmio_bus).unwrap();
        let base = u64::from(crate::arch::x86_64::layout::IOAPIC_ADDR);
        mmio_bus.write(base, &[0x10 + 2 * GSI as u8]).unwrap();
        mmio_bus.write(base + 0x10, &VECTOR.to_le_bytes()).unwrap();
        let trigger = ioapic.trigger(GSI).unwrap();
        trigger.trigger().unwrap();
        trigger.trigger().unwrap();
        assert_eq!(edges(&irqfds, GSI), 2);
        assert_eq!(edges(&irqfds, GSI + 1), 0);
    }

    #[test]
    fn further_irqfd_is_registered_on_the_input_gsi() {
        let (ioapic, irqfds) = recording();
        let call = EventFd::new(libc::EFD_NONBLOCK).unwrap();
        ioapic.trigger(GSI).unwrap().register_irqfd(&call).unwrap();
        let irqfds = irqfds.lock().unwrap();
        let (fd, gsi) = irqfds.last().unwrap();
        assert_eq!(*gsi, GSI);
        call.write(7).unwrap();
        assert_eq!(fd.read().unwrap(), 7, "the call eventfd itself");
    }

    #[test]
    fn refused_irqfd_names_its_input() {
        let refused = Routing::with_setters(
            Box::new(|_, gsi| match gsi {
                7 => Err(io::Error::from_raw_os_error(libc::EINVAL)),
                _ => Ok(()),
            }),
            Box::new(|_| Ok(())),
        )
        .map(|_| ())
        .unwrap_err();
        assert!(
            refused
                .to_string()
                .starts_with("registering an irqfd on IOAPIC input 7: "),
            "{refused}"
        );
    }
}

// These tests need a usable `/dev/kvm` on an x86-64 host, so they are ignored
// by default.
#[cfg(test)]
mod kvm_tests {
    use irq::Chip as _;
    use kvm_ioctls::{Kvm, VcpuExit};

    use super::*;
    use crate::devices::bus::Device as _;
    use crate::memory::GuestRam;

    /// The offset of the register select register, IOREGSEL.
    const REGISTER_SELECT: u64 = 0x00;
    /// The offset of the register window, IOWIN.
    const WINDOW: u64 = 0x10;
    /// The index of the first redirection table register, entry 0's low half.
    const REDIRECTION_TABLE: u8 = 0x10;

    /// Returns a VM with no vCPU, and the IOAPIC hvi serves on its split
    /// irqchip.
    fn vm_with_split_irqchip() -> (Arc<VmFd>, SplitIoApic) {
        let kvm = Kvm::new().expect("/dev/kvm should be usable");
        let vm = Arc::new(kvm.create_vm().unwrap());
        let ioapic = SplitIoApic::create(&vm).unwrap();
        (vm, ioapic)
    }

    // KVM refuses an eventfd that is already an irqfd with `EBUSY`, so the
    // refusal shows that the eventfd was registered.
    #[test]
    #[ignore]
    fn split_irqchip_takes_an_irqfd_on_every_input() {
        let (vm, ioapic) = vm_with_split_irqchip();
        let call = EventFd::new(libc::EFD_NONBLOCK).unwrap();
        ioapic.trigger(23).unwrap().register_irqfd(&call).unwrap();
        let refused = vm.register_irqfd(&call, 23).unwrap_err();
        assert_eq!(refused.errno(), libc::EBUSY);
    }

    #[test]
    #[ignore]
    fn route_of_every_input_is_accepted() {
        let (vm, _ioapic) = vm_with_split_irqchip();
        let routes: Vec<(u32, Msi)> = (0u32..)
            .zip(0x30u64..0x30 + u64::from(IOAPIC_INPUTS))
            .map(|(gsi, vector)| {
                let entry = vector | (vector % 2) << 8 | (vector % 3 / 2) << 15;
                (gsi, ioapic::entry_msi(entry).unwrap())
            })
            .collect();
        assert_eq!(routes.len(), usize::from(IOAPIC_INPUTS));
        Routing::new(&vm).unwrap().set_routes(&routes).unwrap();
    }

    /// The vector the guest programs.
    const VECTOR: u8 = 0x30;
    /// The input the guest programs.
    const GSI: u32 = 5;
    /// The guest RAM, which holds the real-mode interrupt vector table at 0.
    const RAM: (u64, usize) = (0, 0x2000);
    /// Where the guest code starts.
    const MAIN: u16 = 0x1000;
    /// The handler of [`VECTOR`].
    const HANDLER: u16 = 0x1100;
    /// The handler of every other vector.
    const OTHER: u16 = 0x1200;
    /// The port each piece of code writes to when it runs.
    const PORTS: (u16, u16, u16) = (0x98, 0x99, 0x9a);

    // The guest enables interrupts and spins a while, so an interrupt pending
    // in its local APIC is taken before the loop ends. Each piece of code
    // writes a port of its own, so the vCPU's first exit names the code that
    // ran.
    #[test]
    #[ignore]
    fn irqfd_write_delivers_the_programmed_vector() {
        let (vm, ioapic) = vm_with_split_irqchip();
        let ram = GuestRam::from_ranges(&[RAM]);
        ram.register_kvm_slots(&vm).unwrap();
        let mut table = Vec::with_capacity(4 * 256);
        for vector in 0..=255u8 {
            let offset = if vector == VECTOR { HANDLER } else { OTHER };
            table.extend_from_slice(&offset.to_le_bytes());
            table.extend_from_slice(&0u16.to_le_bytes());
        }
        ram.write(0, &table).unwrap();
        let main = [
            0xfb, // sti
            0xb9,
            0xff,
            0xff, // mov cx, 0xffff
            0xe2,
            0xfe, // loop $
            0xe6,
            PORTS.0 as u8, // out 0x98, al
            0xf4,          // hlt
        ];
        ram.write(u64::from(MAIN), &main).unwrap();
        ram.write(u64::from(HANDLER), &[0xe6, PORTS.1 as u8, 0xf4])
            .unwrap();
        ram.write(u64::from(OTHER), &[0xe6, PORTS.2 as u8, 0xf4])
            .unwrap();

        let mut vcpu = vm.create_vcpu(0).unwrap();
        let mut sregs = vcpu.get_sregs().unwrap();
        sregs.cs.base = 0;
        sregs.cs.selector = 0;
        vcpu.set_sregs(&sregs).unwrap();
        let mut regs = vcpu.get_regs().unwrap();
        regs.rip = u64::from(MAIN);
        regs.rsp = RAM.1 as u64;
        regs.rflags = 2;
        vcpu.set_regs(&regs).unwrap();
        // The local APIC leaves reset enabled but software-disabled, and then
        // takes no fixed interrupt. Bit 8 of the spurious vector register at
        // 0xf0 enables it.
        let mut lapic = vcpu.get_lapic().unwrap();
        lapic.regs[0xf1] |= 1;
        vcpu.set_lapic(&lapic).unwrap();

        // Physical destination 0, the vCPU's APIC id, then the vector,
        // unmasked, fixed and edge-triggered.
        let low = REDIRECTION_TABLE + 2 * GSI as u8;
        ioapic.write(REGISTER_SELECT, &[low + 1]);
        ioapic.write(WINDOW, &0u32.to_le_bytes());
        ioapic.write(REGISTER_SELECT, &[low]);
        ioapic.write(WINDOW, &u32::from(VECTOR).to_le_bytes());
        ioapic.trigger(GSI).unwrap().trigger().unwrap();

        match vcpu.run().unwrap() {
            VcpuExit::IoOut(port, _) => assert_eq!(
                port, PORTS.1,
                "port {:#x} is the main code's, {:#x} another vector's",
                PORTS.0, PORTS.2
            ),
            other => panic!("unexpected exit {other:?}"),
        }
    }
}
