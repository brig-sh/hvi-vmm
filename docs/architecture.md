# Architecture

hvi runs an unmodified Linux kernel under one of three host backends behind a
single entry point, and it is itself the virtio backend, so a guest gets the
same device model wherever it runs.

This page describes the design. For attaching a tool, read
[plugins.md](plugins.md). For linking the library, read
[embedding.md](embedding.md).

## 1. Guests, hosts and backends

hvi separates the **guest architecture**, which decides the boot protocol,
from the **host backend**, which decides the hypervisor API. Three
combinations are built, selected at compile time by target triple.

| Guest | Host | Backend module | Hypervisor API |
| --- | --- | --- | --- |
| aarch64 | macOS, Apple silicon | `arch/aarch64/hvf/` | Hypervisor.framework (`applevisor`) |
| aarch64 | Linux | `arch/aarch64/kvm/` | KVM (`kvm-ioctls` 0.25) |
| x86-64 | Linux | `arch/x86_64/kvm/` | KVM (`kvm-ioctls` 0.25) |

Two kinds of difference cut across those three, and conflating them is the
usual mistake:

- **Host differences** live in the backend modules, and in `hypervisor/kvm.rs`
  for what the two KVM backends share: creating the VM, mapping guest RAM,
  entering the guest and serving its exits, and how a kick and an interrupt
  line reach the guest. Confinement is a host difference too, and lives in
  `sandbox/`.
- **Guest-architecture differences** live in the loader and layout modules
  under `arch/<arch>/`, and they are larger. An arm64 guest gets an `Image`, a
  devicetree and PSCI. An x86-64 guest gets a `bzImage` or an uncompressed
  `vmlinux` with a `boot_params` page, an e820 map, an MP table and ACPI tables
  for power-off and reset. Some devices are architecture-specific too: PL011
  against 16550, a PL031 RTC where x86 has a CMOS RTC, and ACPI power-management
  registers that only x86 needs. The PL031 is `vm-superio`'s, the crate the
  x86-64 UART already wraps.

Porting to a new host backend means a new `arch/<arch>/<hypervisor>/` directory
with `Kick`, `irq::Chip`, `irq::Line` and `irq::Trigger` implementations, a
`Guest` built from them, and an exit loop that hands each decoded MMIO access to
`Guest::read_mmio` or `Guest::write_mmio`. It also needs its `mod` line in
`arch/<arch>/mod.rs`, its `use ... as backend` line and its target in the build
guard, both in `lib.rs`, and its dependencies in `Cargo.toml`. Porting to a new
guest architecture is a much larger job.

On any other target the build stops with a compile error.

```mermaid
flowchart TB
    subgraph host["Host process (hvi)"]
        cli["main.rs — CLI<br/>parses flags → BootConfig"]
        subgraph backend["backend boot(BootConfig) → Stop  (one of three, cfg-selected, called by hvi::boot)"]
            direction LR
            m1["arch/aarch64/hvf/<br/>Hypervisor.framework"]
            m2["arch/aarch64/kvm/<br/>KVM / aarch64"]
            m3["arch/x86_64/kvm/<br/>KVM / x86-64"]
        end
        subgraph shared["Shared core"]
            direction LR
            arch_["arch/aarch64: loader / layout / fdt<br/>arch/x86_64: loader / layout / mptable / acpi"]
            dev["devices/virtio: mmio / queue / block / net / tap<br/>vsock / fs<br/>devices/legacy: pl011 / uart16550 / rtc_cmos / rtc_pl031 / acpi_pm"]
            obs["plugin: the seam<br/>plugin::builtin · events ledger"]
            vm["hypervisor: vcpus / guest / kvm / quiesce"]
            rt["run: spawn / stop / supervisor<br/>io_threads · signal<br/>terminal: filter / raw / input"]
            conf["sandbox: seatbelt (macOS)<br/>seccomp (Linux, bpf)"]
            gm["memory: GuestRam over vm-memory<br/>SharedRam: memfd / POSIX shm"]
        end
        cli --> backend
        backend --> shared
        shared --> gm
    end
    guest["Guest: unmodified Linux kernel + initramfs/rootfs"]
    ledger["--events path: RawEvent NDJSON file"]
    backend -. "vCPU run loop, guest RAM" .-> guest
    obs -- "one JSON object per line" --> ledger
```

### The entry point

Every backend has the same signature:

```rust
pub(crate) fn boot(cfg: BootConfig) -> Result<Stop, Box<dyn std::error::Error + Send + Sync>>;
```

`hvi::boot` calls the one for the host target and returns its error as a
`BootError`, so the CLI and a linking crate use the same call. `hvi::spawn`
makes the same call on a thread of its own. `Stop` is `SystemOff`, `SystemReset`
or `Requested`.

`SystemReset` stops the process. hvi never reboots a guest.

One setting a caller supplies is not in `BootConfig`: the `HVI_*` environment
variables. See
[embedding.md](embedding.md#configuration-outside-bootconfig).

## 2. Guest memory

`GuestRam` (`memory/guest.rs`) is what makes the device models host-neutral: a
wrapper over a `vm-memory` `GuestMemoryMmap` whose regions are the guest's RAM.
Every device reads and writes guest memory only through it, and `memory()`
returns the collection for the rust-vmm crates that take guest memory. Its read
accessors live on `GuestRamView`, which it dereferences to; a tool that only
reads builds a `GuestRamView` of its own over the RAM descriptor, with
`PROT_READ` pages and no write accessor.

Every accessor that takes a guest address resolves it through the view's table
of the collection's regions and fails with an `io::Error` on a range the guest
does not own. A range that would cross from one region into the next is refused.
`scan()` takes no guest address: it walks each region's host mapping and maps
its hits back to guest addresses.

`slice` returns a bounds-checked `VolatileSlice` of one region, and
`memory/io.rs` reads and writes a host file straight into and out of such slices
with `preadv` and `pwritev`. virtio-blk and the macOS virtio-fs server use them.
`host_ptr` is a bounds-checked raw pointer into one region, for the vhost-user
memory table. Neither is a `&mut [u8]`: the guest changes the bytes during a
call, and it can point two descriptors at one address, which would alias the
borrow.

The backing object comes from `memory/shared.rs`: a memfd on Linux or a POSIX
shared-memory object on macOS, unlinked from the namespace as soon as it is
created. A tool given the descriptor builds a `GuestRamView` over the same
pages, read-only; no other process can open them by name. Each region is a
`MAP_SHARED` mapping of that object at its file offset, and the hypervisor gets
it as a KVM memory slot or through `hv_vm_map`. A region's address, size and
file offset are multiples of 1 MiB, so they are page-aligned on any host.

On Linux only a guest whose RAM another process maps needs the object: a guest
with a plugin, which can hand the descriptor to a tool of its own, or with a
vhost-user export, whose daemon maps all of guest RAM
(`BootConfig::shares_guest_ram`). Any other guest gets private anonymous memory,
one `MAP_PRIVATE` mapping per region, as Cloud Hypervisor does. Its RAM has no
descriptor, and the devices hvi serves in-process reach it through `GuestRam`.

### Huge pages on Linux

On Linux every guest RAM mapping is marked `MADV_HUGEPAGE`, so the host can back
it with 2 MiB transparent huge pages. A guest on huge pages takes fewer host
page faults and EPT or stage-2 faults as it first touches its memory, and boots
faster. A kernel without THP refuses the advice, and hvi carries on with base
pages.

Private guest RAM is anonymous memory, which gets huge pages under the default
THP mode, `madvise`, with no change to the host. A memfd is shmem, and shmem has
a THP setting of its own. Most distributions, Ubuntu among them, ship it as
`never`, and then the advice has no effect. To let a guest with a plugin or a
vhost-user export use huge pages, set it to `advise`:

```sh
cat /sys/kernel/mm/transparent_hugepage/shmem_enabled
echo advise | sudo tee /sys/kernel/mm/transparent_hugepage/shmem_enabled
```

`advise` gives huge pages only to the mappings that ask for them, so other shmem
users on the host keep base pages. Kernels since 6.11 also have a setting per
page size, `hugepages-2048kB/shmem_enabled`, which follows the global one while
it reads `inherit`. Neither setting survives a reboot, so set it from the host's
boot configuration: a systemd-tmpfiles rule, or `transparent_hugepage_shmem=` on
the command line of Linux 6.14 and later.

The cost is memory. The host allocates guest RAM in 2 MiB steps, so a guest
that touches one byte of a 2 MiB range holds all of it. khugepaged can also
collapse ranges of base pages into huge pages later, in the background. Guest
RAM the guest never touches still costs nothing. Under the default `defrag`
setting, a fault in a range marked for huge pages may compact host memory first,
which adds latency on a fragmented host.

### Guest memory maps

<img src="img/guest-memory-arm64.svg" alt="arm64 guest physical address space: GIC at 0x08000000, PL011 UART at 0x0c000000, PL031 RTC at 0x0c001000, virtio-mmio window from 0x0d000000 with one page per device in attach order, RAM at 0x40000000" width="720">

**aarch64** (`arch/aarch64/layout.rs`). Devices sit above the GIC, RAM at 1 GiB.

| Region | Address | Size | IRQ |
| --- | --- | --- | --- |
| GIC distributor | `0x0800_0000` | `0x1_0000` | |
| GIC CPU interface (v2) | `0x0801_0000` | `0x1_0000` shared | |
| GIC redistributor (v3) | `0x080A_0000` | `0x2_0000` per vCPU | |
| PL011 UART | `0x0c00_0000` | `0x1000` | SPI 1, INTID 33 |
| PL031 RTC | `0x0c00_1000` | `0x1000` | none |
| virtio device `i`, in attach order | `0x0d00_0000 + i * 0x200` | `0x200` | SPI `2 + i`, INTID `34 + i` |
| RAM | `0x4000_0000` | `--mem-mib` | |

The virtio devices take their slots in the order they are attached: the disks in
argv order, then net, vsock and the virtio-fs shares. A device the guest does
not have takes no slot. On KVM the SPIs end with the GIC's 256 interrupts, which
leaves 222 for the virtio devices of all kinds. On macOS they end with the SPIs
Hypervisor.framework's GIC has. A configuration with more virtio devices than
slots is refused before the VM exists.

INTID is `32 + SPI` on both backends. Every device range sits inside
`DEVICE_WINDOW_BASE`..`DEVICE_WINDOW_END` (`0x0800_0000`..`0x4000_0000`),
because a guest whose boot page table is fixed at link time maps only that
range as device memory and cannot reach MMIO outside it. They sit above the
GIC rather than below because `hv_gic`'s redistributor region is far larger
than QEMU's and extends past QEMU virt's `0x0900_0000`.

Those GIC values are the constants in `arch/aarch64/layout.rs`, and the
Linux/KVM backend uses them through `GicLayout::for_vcpus`. **The macOS backend
does not.** It builds its own layout: always v3, bases aligned down to what
Hypervisor.framework requires, and both sizes taken from `hv_gic`'s own getters.
A macOS guest is told whatever the framework reported, which is why a running VM
logs a redistributor region that does not match the table:

```text
[hvi] 2 vCPU(s)  GICD 0x8000000+0x10000  GICR 0x80a0000+0x2000000  UART 0xc000000
```

<img src="img/guest-memory-x86.svg" alt="x86-64 guest memory: RAM from 0 to the MMIO hole at 0xd0000000, devices in the hole, RAM resuming at 4 GiB" width="720">

**x86-64** (`arch/x86_64/layout.rs`). RAM starts at 0 and has a hole.

| Region | Address |
| --- | --- |
| boot stack | `0x6ff0` |
| `boot_params` zero page | `0x7000` |
| PML4 / PDPT | `0x9000` / `0xa000` |
| boot GDT | `0xc000` |
| kernel command line | `0x2_0000` |
| MP table (EBDA) | `0x9_fc00` |
| ACPI tables: RSDP, DSDT, FACS, FADT, MADT, XSDT | `0xe_0000` |
| `bzImage` load / 64-bit entry | `0x10_0000` / `0x10_0200` (a `vmlinux` enters at its `e_entry`) |
| RAM, low half | `0x0` to `0xd000_0000` |
| virtio device `i`, in attach order, up to 17 | `0xd000_0000 + i * 0x200`, the `i`th of GSIs 5 to 7 and 9 to 22 |
| COM1 UART | PIO `0x3f8`, GSI 4 |
| CMOS RTC | PIO `0x70` / `0x71` |
| i8042 status and reset command | PIO `0x64` |
| ACPI PM1 event, PM1 control and reset registers | PIO `0x600` / `0x604` / `0x606`, SCI on GSI 23 |
| IOAPIC / LAPIC | `0xfec0_0000` / `0xfee0_0000` |
| 8259 PIC pair, with the split irqchip | PIO `0x20` / `0xa0`, read 0 |
| NMI status port, with the split irqchip | PIO `0x61`, reads `0x20` |
| RAM, high half | `0x1_0000_0000` upward |

Guest RAM cannot be one contiguous span from zero. Two fixed things live under
4 GiB, and RAM over either one breaks, in different ways:

- RAM over the **virtio-mmio window** shadows the device registers. KVM
  services the access from memory and never exits to hvi, so the guest
  registers the device, finds no virtio magic, and never probes it. A silent
  loss of the disk, which is the dangerous half.
- RAM over the **in-kernel LAPIC page** makes KVM refuse the memory region
  outright with `EEXIST`, and the VM does not start. A loud failure.

RAM stops at the device window, the lower of the two, and the remainder
resumes at 4 GiB as a second KVM slot into the same memfd, at file offset
`low_bytes`. The two host mappings are separate, so the high half's address
cannot be derived from the low half's.

A tool reading guest memory must therefore read `ram_regions()` rather than
assume a count. It returns one region on arm64, and on x86-64 one region up to
3328 MiB of guest RAM and two above that.

## 3. Boot protocols

### 3.1 aarch64: Image, devicetree, PSCI

```mermaid
flowchart TB
    A["Payload::load: linux-loader PE::load(kernel)<br/>magic check, kernel@RAM_BASE+text_offset<br/>image_size read from the header"] --> B
    B["LoadedKernel::plan: GuestLayout::new<br/>dtb@align2M(kernel+image_size)<br/>initrd@align4K(dtb_end)"] --> C
    C["fdt::build → DTB<br/>/chosen /memory /psci /cpus /timer<br/>/intc (GICv3 or v2) /apb-pclk /pl011 /pl031<br/>virtio_mmio@… per device"] --> D
    D["linux-loader load_dtb writes the DTB (2 MiB cap), initrd copied<br/>x0=dtb_addr, pc=kernel_addr<br/>PSTATE=0x3c5 (EL1h, DAIF masked)"]
```

`arch/aarch64/fdt.rs` builds the devicetree the kernel reads at `x0`. It emits
PSCI with `method = "hvc"`, the interrupt controller the backend chose
(`arm,gic-v3`, or `arm,cortex-a15-gic` for the compatible QEMU virt advertises
for its vGICv2), the architected timer PPIs, an `/apb-pclk` fixed 24 MHz clock,
the PL011 console as `stdout-path`, the PL031 RTC as `pl031@c001000`, and one
`virtio_mmio@…` node per backed device. A virtio node's SPI is edge-rising and
the PL011's is level-high. The guest has to configure each SPI as its node says,
since nothing lowers a virtio SPI. The PL031 node has no `interrupts`, because
the `vm-superio` RTC has no alarm. Without an IRQ, Linux's rtc-pl031 offers no
alarm either. The timer node is marked `always-on`, because the hypervisor keeps
each vCPU's timer while the vCPU is out of the guest.

`/chosen` also carries a 64-byte `rng-seed`, fresh from the host's CSPRNG for
every boot. Under HVF it is the guest's only entropy source at boot, since the
guest has no RNDR and no SMCCC TRNG. Under KVM, KVM serves the TRNG call too.
Linux credits the seed and overwrites the property in its in-RAM blob.

An 8-byte `kaslr-seed` is drawn the same way. The arm64 kernel takes its KASLR
offset only from it or from RNDR, which an HVF guest does not have and a KVM
guest has only on a host with FEAT_RNG. Without it the kernel logs `KASLR
disabled due to lack of seed`. When KASLR is on, the kernel zeroes the property
once it has read it.

The `/apb-pclk` node is load-bearing rather than decorative: the PL011 node's
`clocks` property points at it twice, and the `amba-pl011` driver needs that
to bind. The PL031 node points at it once, as `apb_pclk`, the same clock the
UART uses.

Each cpu node's `reg` is the vCPU's MPIDR affinity, numbered the way KVM resets
it: the index's low four bits in Aff0 and the next eight in Aff1, so vCPU 16 is
`cpu@100`. The guest's PSCI `CPU_ON` names its target by that value. The KVM
backend checks at boot that KVM gave each vCPU that affinity, and the macOS
backend writes it into each vCPU's `MPIDR_EL1`. `enable-method = "psci"` is
emitted on the cpu nodes only when there is more than one vCPU.

The DTB's own length feeds initrd placement, so `LoadedKernel::plan` builds it
twice: once against a provisional `0x4000` slot, then again at the settled
layout. Both backends and `dump-fdt` call it.

No firmware and no bootloader. hvi drops the kernel straight into EL1.

On KVM each vCPU starts with PSCI 0.2, and with address and generic pointer
authentication when KVM supports both. KVM hides pointer authentication from a
guest whose vCPUs do not ask for it. Under HVF the guest gets the CPU features
Hypervisor.framework passes through, which on Apple silicon include pointer
authentication.

The GIC version is not a choice. KVM offers the vGIC that matches the host, so
a GIC-400 host gets v2 and refuses more than 8 vCPUs, and a GICv3 host gets
v3. The macOS backend is always v3, because Apple's `hv_gic` is one.

A v3 guest on KVM takes at most 507 vCPUs, since each vCPU adds a redistributor
frame from a fixed base and the frames must end below the UART.

### 3.2 x86-64: the Linux 64-bit boot protocol

There is no devicetree. hvi fills the boot protocol's structures with
`linux-loader`'s loaders and `LinuxBootConfigurator`. A `bzImage` is entered at
`code32_start + 0x200` and its setup header is taken from the image. For an
uncompressed `vmlinux` ELF, the segments load at their physical addresses, the
entry is `e_entry`, and the setup header is synthesized. A `vmlinux` skips the
decompressor, so it boots without KASLR.

```mermaid
flowchart TB
    A["linux-loader BzImage::load: 0xAA55, 'HdrS', protocol ≥ 2.00, LOADED_HIGH<br/>kernel@code32_start (1 MiB), entry +0x200<br/>or Elf::load(vmlinux): PT_LOADs @p_paddr, entry e_entry"] --> B
    B["boot_params @0x7000 via LinuxBootConfigurator<br/>setup hdr from the image or synthesized; type_of_loader=0xff, cmd_line_ptr=0x20000<br/>e820 from the RAM regions + ramdisk image/size"] --> C
    C["mptable::build @0x9fc00<br/>_MP_ + PCMP: N CPUs, ISA bus,<br/>IOAPIC@0xfec00000, 16 ISA IRQs<br/>acpi::build @0xe0000<br/>RSDP, DSDT (_S5, COM1, virtio), FACS,<br/>FADT (PM1 @0x600), MADT, XSDT"] --> D
    D["long mode<br/>PML4@0x9000, PDPT 4 GiB identity map, 1 GiB pages<br/>GDT@0xc000<br/>CR0=0x80050033 CR4=PAE EFER=LME|LMA"] --> E
    E["KVM: set_tss_address(0xfffbd000)<br/>set_identity_map_address(0xfffbc000)<br/>split irqchip, or irqchip + PIT2<br/>CPUID +hypervisor +TSC-deadline"] --> F
    F["BSP: rip=entry, rsi=0x7000, rsp=0x6ff0<br/>APs wait for the guest's INIT-SIPI-SIPI"]
```

Three details are load-bearing and were each the difference between a boot and
a failure:

- `set_tss_address` and `set_identity_map_address` must be set on Intel VMX
  even for a long-mode entry. Without them the guest triple-faults.
- CPUID must not advertise **RDRAND** or **RDSEED** that the host lacks. KVM
  reports both when the host has them, and hvi passes them through. A guest
  told it has RDRAND on a host without it triple-faults in the decompressor's
  KASLR code, before its console is up. One told it has RDSEED on a host
  without it oopses in `random_init_early` and hangs (#343).
- The CMOS RTC is not optional. An unimplemented PIO read returns `0xff`, so
  the update-in-progress bit would never clear and a guest polling it with
  interrupts disabled spins forever, before the console is up.

CPUID also sets the hypervisor bit and the TSC-deadline bit, which older KVMs,
such as Linux 6.8's, leave out of the CPUID they report. With the hypervisor bit
the guest reads KVM's leaves and uses every paravirtual feature they list, such
as kvm-clock, steal time and paravirtual EOI, IPIs and TLB flushes. It starts on
kvm-clock, and moves to the TSC when the host's TSC is invariant. A Linux guest
also runs its local APIC in x2APIC mode, which it allows without interrupt
remapping only under a hypervisor. With the TSC-deadline bit the guest runs its
APIC timer in that mode and skips calibrating it at boot.

With the split irqchip, the default, the guest has no PIT and no PIC, so it
depends on the TSC-deadline mode. Linux leaves the PIT unused when kvm-clock
gives it the TSC frequency, KVM's CPUID offers ARAT and the TSC-deadline bit is
set (`apic_needs_pit` in Linux 6.18). The 8259's ports read 0, so Linux's probe
finds no PIC and every interrupt goes through the IOAPIC.
[guest-images.md](guest-images.md#building-your-own) lists the kernel options
this needs.

With kvm-clock set up, a vCPU can tell the guest it was paused (section 5). A
vCPU that parked for a second or more, and the boot vCPU after a safe point
whose pauses add up to a second or more, call `KVM_KVMCLOCK_CTRL` before they
enter the guest again. Each call leaves a mark that resets the soft-lockup check
of its vCPU and the guest-wide RCU stall and hung-task checks, so the pause does
not look like a lockup. Shorter pauses are not marked, so frequent observations
leave those checks armed.

Only vCPU 0 is initialised. The APs are brought up by the guest itself, with
INIT-SIPI-SIPI serviced by the in-kernel LAPIC.

hvi appends `console=ttyS0` to the command line, spliced in before the first
standalone `--`, so arguments meant for `init` are not read by the kernel. The
devices are not on the command line. Each virtio-mmio device is an `LNRO0005`
entry in the ACPI DSDT with its range and its GSI, as on Firecracker. COM1 is
a `PNP0501` entry with its ports and its GSI. A guest that does not read ACPI
finds no virtio device, and finds COM1 at its legacy address.

## 4. Device model

hvi speaks **virtio-mmio** on every backend, x86 included, which avoids a PCI
host bridge and lets one set of device models serve all three.

```mermaid
sequenceDiagram
    participant G as Guest vCPU
    participant B as Backend run loop
    participant R as Bus
    participant T as virtio-mmio transport
    participant D as Device
    participant W as Device worker
    participant M as GuestRam
    G->>B: MMIO/PIO exit @ device range
    B->>R: read/write(address, data)
    R->>T: read/write(offset, data)
    T->>D: notify(queue) / configuration space
    D->>W: wake
    B->>G: resume
    W->>M: read/write descriptors + buffers
    W->>G: raise its interrupt (GIC SPI / IOAPIC GSI)
```

A disk, the NIC and the vsock device serve their queues on a worker thread, as
the diagram shows. On KVM a queue notification reaches the worker through the
queue's ioeventfd, with no exit to hvi. A macOS virtio-fs device is the
exception: the vCPU that notified a queue serves the quick requests itself, and
the device's worker serves the rest. See [The share's
worker](#the-shares-worker).

Every virtio device sits behind the virtio-mmio transport in
`devices/virtio/mmio.rs`, which decodes the common registers as virtio 1.2
specifies them: the feature words, the device status in the order a driver sets
it, the queue registers, and the interrupt status and its acknowledgment. It
offers `VIRTIO_F_VERSION_1` for every device. At DRIVER_OK it hands the device
its queues and its interrupt, and from then on passes it each queue
notification. On KVM a vhost-user export's notifications do not exit to hvi:
KVM signals the queue's eventfd, which the daemon reads. The device holds its
configuration space and serves its queues.

### Interrupt delivery

A virtio device's interrupt is edge-triggered, except with x86's in-kernel
irqchip, where it is level-triggered. It holds the status bits under a lock of
its own, so a vCPU reads and acknowledges the interrupt without the device's
lock. A raise triggers the interrupt only when its bit was clear. An
acknowledgment clears bits, and with a level-triggered interrupt it also lowers
the line once no bit is set, as a reset of the device does. A raise whose
trigger fails leaves its bit clear, so the next raise tries again. A legacy
device sets its line under its own lock, and only when the level changes. The
level is recorded only when the set succeeds, so a failed set is tried again.

An irqfd is an eventfd that KVM ties to a guest interrupt. A write to the
eventfd makes KVM deliver that interrupt, and hvi makes no further call. How an
interrupt reaches the guest is the one device-facing thing that differs by
backend.

**macOS/arm64.** `gic_set_spi(INTID, level)` on the in-kernel GICv3. A virtio
trigger sets the level to 1, which the GIC takes as one edge. The framework
delivers it from whichever thread set the level, and wakes a vCPU that waits in
WFI for it.

**Linux/arm64.** `vm.set_irq_line(spi_gsi(SPI), level)` for the console UART,
the same call for vGICv2 and vGICv3. A virtio trigger is a write to an eventfd
that KVM delivers as an irqfd on the SPI, and the vGIC latches the SPI as
pending. KVM takes an irqfd only once the vGIC is initialized, so the vGIC keeps
the eventfds until boot initializes it, after the devices are attached and
before any vCPU runs. A vhost-user export's call eventfds are irqfds on its SPI
too, so a daemon's completion reaches the guest with no hvi thread.

**x86, split irqchip** (the default). hvi serves the IOAPIC, and KVM runs the
local APICs. Each IOAPIC input, GSIs 0 to 23, has an irqfd, and its KVM route is
the MSI its redirection entry describes. A virtio trigger and a rise of the
console UART's line write the input's irqfd, and a fall does nothing. KVM
delivers an irqfd on an MSI route in the thread that writes it. The guest has no
PIC and no PIT (section 3.2).

While the guest has an input masked, the input holds one edge and sends it on
unmask. An input with no route holds its edge as a masked one does. hvi sets the
routes again only when an entry's MSI differs from its route. A write to the
high half of a masked entry sets none, so no route pairs the new destination
with the old vector while the guest writes the two halves. A vhost-user export's
call eventfds are further irqfds on its input. A daemon's completion then
reaches the guest with no hvi thread, also while the guest has the input masked.

**x86, in-kernel irqchip** (`--irqchip kernel`). KVM runs the IOAPIC, a PIC and
a PIT. A line is `vm.set_irq_line(GSI, level)`, GSIs 4 to 7 and 9 to 22. A
virtio interrupt is level-triggered here, as the DSDT says: a trigger raises the
pin, and the pin stays high until the guest has acknowledged every notification
or reset the device. KVM's IOAPIC delivers a level-triggered pin when the guest
unmasks it, and drops an edge that arrives while a pin is masked, as Linux masks
one to move its interrupt off a CPU that goes offline. A plain irqfd on an
IOAPIC pin raises the line and lowers it at once, which would lower a line a
trigger holds, and KVM delivers it from a kernel worker thread. So a vhost-user
export instead has an hvi thread per queue that reads its call eventfd and
triggers the interrupt.

A daemon's write to a call eventfd sets no status bit. So once a device has an
irqfd, its interrupt status reads `VIRTIO_MMIO_INT_VRING` from DRIVER_OK until
the next reset, beside any bit that is set, and reads 0 outside that time. A
configuration change still sets its bit and triggers the interrupt. The guest
scans its queues only when it reads `VIRTIO_MMIO_INT_VRING`, and the two bits
can reach it as one interrupt.

### Devices

- **virtio-blk** (`devices/virtio/block/`, id 2) backs `--disk`, one device per
  disk. It advertises `VIRTIO_BLK_F_FLUSH` and honors a flush with a real sync,
  adds `VIRTIO_BLK_F_RO` on a read-only disk, and answers `GET_ID` with the
  disk's serial. Other request types get `VIRTIO_BLK_S_UNSUPP`. It advertises
  `VIRTIO_BLK_F_SEG_MAX` with a `seg_max` of 254, the queue's 256 entries less a
  request's header and status byte, so a request can carry many pages. With
  `VIRTIO_RING_F_INDIRECT_DESC`, which it advertises too, such a request takes
  one entry of the queue. The image is locked while open, shared for a read-only
  disk and exclusive for a writable one. Each disk has a worker thread that
  serves its queue, one request at a time. See [The disk
  worker](#the-disk-worker).
- **virtio-net** (`devices/virtio/net/`, id 1) has three modes. See
  [networking.md](networking.md). It offers `VIRTIO_NET_F_MAC` and
  `VIRTIO_NET_F_STATUS`, and no offloads. Queue 0 is RX, queue 1 is TX. A worker
  thread of its own serves both queues and the backend. See [The NIC's
  worker](#the-nics-worker).
- **virtio-vsock** (`devices/virtio/vsock/`, id 19) is the exec channel. Host
  CID 2, guest CID 3, port 1024. A thread of its own serves the queues, the
  agent socket and every connection. See [The vsock worker](#the-vsock-worker).
- **virtio-fs** (`devices/virtio/fs/`, id 26) has one device per export, each
  with a hiprio queue and its request queues. On macOS (`fs/builtin/`) an export
  has one request queue, and the VMM answers the guest's FUSE messages itself.
  It advertises `VIRTIO_RING_F_INDIRECT_DESC`, so a request takes one entry of
  its queue. On Linux (`fs/vhost_user/`) the device is the vhost-user frontend
  of a daemon the caller runs, such as `virtiofsd`, with as many request queues
  as `num_queues=` asks for. The daemon is handed the rings and the memfd behind
  guest RAM and serves the requests in its own process. A thread per export
  sends the daemon's messages. The vCPU that set DRIVER_OK waits up to 5 seconds
  for it, and the one that reset the device waits with no limit. See
  [storage-and-sharing.md](storage-and-sharing.md).

A write of 0 to a device's STATUS register resets it: every queue returns to its
unprogrammed state, the interrupt status is cleared, and state the driver
created goes with them (vsock connections, the virtio-fs FUSE session). A driver
that binds again after that starts from a device in its boot state, apart from a
NIC that lost its backend, whose link stays down.

The serial console is a **PL011** on arm64 and a **16550** on x86. The x86 one
wraps `vm-superio`'s `Serial`. The UART sets COM1's line whenever its level
changes, under its lock. The guest programs the pin as edge-triggered, so the
line is high exactly when an IIR read would report an interrupt. To keep it so,
the wrapper tracks THR-empty itself and answers IIR reads. Both write guest
output to stdout through `terminal::ConsoleFilter`, which drops the escape
sequences that change host state or make the terminal answer (see
[security.md](security.md#what-the-guest-can-reach)).

### The disk worker

A disk's queue is served by a worker thread of its own, which runs under the
`block` seccomp filter and never takes the transport's device lock. On KVM a
notification of the disk does not exit to hvi: KVM signals the worker's eventfd.
On macOS the notification exits, and the device wakes the worker.

The worker takes a request off the ring and completes it under a lock it shares
with the device, and calls the backing file and a plugin's sink with no lock
held. A read or a write moves its data between the backing file and the
request's buffers in guest RAM with `preadv` and `pwritev`, so no host buffer is
sized by the guest. The worker raises the interrupt once per request, so a slow
flush does not hold back the requests before it.

The worker serves the ring in passes of at most a queue's worth of requests, and
it asks the driver for no notification while it serves the ring. After each pass
it ends the sink's batch and writes the pass's records to the ledger. A stop of
the run writes the records not in the ledger yet, since it can close the ledger
with the worker still in a slow request.

When a pass leaves the ring empty, the worker polls it for a short time before
it sleeps, still with no notification asked for, so a request that follows
closely costs the guest no notification and the worker no wake. The poll adapts
to the disk. It grows while the next request keeps coming within the limit, 32
microseconds unless the disk's `poll-max-us` sets another. It drops to zero once
requests come further apart.

The kernel writes a read's data into guest RAM during the call, so a reset waits
for the request in flight, which is its call to the backing file and then to a
plugin's sink, and no request of the reset device reaches guest RAM after the
STATUS write returns. The vCPUs' stop ends that wait.

### The NIC's worker

The NIC's two queues and its backend, which is the tap, the gateway's socket or
the built-in stack, are served by one worker thread. It runs under the `net`
seccomp filter and never takes the transport's device lock. Each queue has a
wake of its own. On KVM a notification of a queue does not exit to hvi: KVM
signals the queue's eventfd. On macOS the notification exits, and the device
signals the wake.

The worker waits in one `poll(2)` on the two wakes, the backend and the stop. It
asks for a readable backend only while the guest has a receive buffer, so a
frame the guest cannot take yet stays with the host. It asks for a writable one
only while it holds a frame the backend had no room for. It takes no more frames
from the guest until that one is sent, so a backend that stops reading holds up
the guest's outgoing traffic and nothing else.

A transmit chain is copied out of guest RAM once and goes back to the guest at
once, under the lock the worker shares with the device. The sink, the flow
record and the backend then get the copy with no lock held, so what is recorded
is what is sent. A receive buffer is filled under the same lock. The worker
touches guest RAM nowhere else, so once the STATUS write of a reset returns,
nothing of the reset device reaches guest RAM or a used ring. A reset and the
vCPUs' stop wait up to 100 ms for the worker to finish the frame it holds and
for its last transmit pass over the frames the guest made available before them.
A guest's last frames before it powers off are then still sent, when the backend
has room for them in that time. A frame the backend has no room for by then, and
the frames behind it, are dropped. A frame the gateway took a part of is still
finished after a reset, so the gateway's stream stays framed.

The worker raises the interrupt once per pass over a queue, and a queue's
notifications are off while it serves the queue.

A gateway or a tap that is gone does not end the worker. It says so once on
stderr, adds a `vmm.net_lost` record to the ledger, and takes the device's link
down with a configuration change notification. From then on it takes the guest's
frames, records them and drops them. See
[networking.md](networking.md#link-status).

### The vsock worker

`vsock/worker.rs` runs one thread for the device, under the `vsock` seccomp
filter. It serves the three queues, accepts on the agent socket and relays every
connection. On KVM a notification of a queue does not exit to hvi: KVM signals
the queue's eventfd. On macOS the notification exits, and the device signals the
queue's wake.

The worker waits in one poll (epoll on Linux, kqueue on macOS) on the stop, the
queues' wakes, the agent socket and every connection. Each connection is
registered once, and the poll reports a change of its state once. So the worker
keeps a list of the connections whose read it stopped early. It reads one that
ran out of credit or receive buffers again when the guest grants credit or posts
a buffer, and one that ended a burst in the next turn.

One turn takes the guest's packets and hands them to the muxer
(`vsock/muxer.rs`), which holds the connections and writes to the host sockets
without waiting. The turn then sends what the host sockets have room for,
accepts, and reads the host sockets into the guest's receive buffers. A turn
takes at most a queue's worth of packets and a bounded number of reads and
accepts, so no connection holds the others up.

The control packets that wait for a receive buffer are bounded. At most one
credit update waits for each connection, and a closed connection keeps its place
among the 1023 connections until the guest has been sent its packets. The device
refuses a connection request of the guest with a reset, and at most 256 of those
wait: a request past them gets none, and the guest's connect ends in its own
timeout.

The worker reads a host socket for the guest only when the guest has credit and
a receive buffer for the bytes. It reads into one buffer of its own and copies
the bytes from there into the guest's buffers. One read fills up to 16 of them.
What the guest cannot take stays in the host socket, so the host's writes back
up there. Once the guest has shut down both directions, the worker reads the
host's bytes and drops them.

The worker shares the queues with the device under one lock, as a disk's and the
NIC's workers do. It holds the lock only to copy between guest RAM and its own
memory, never across a call to a host socket, and it never takes the transport's
lock. A reset or the vCPUs' stop waits up to 100 ms for the worker to take the
packets the guest made available just before, so the last bytes of a connection
reach the host socket when it has room.

The worker listens on the agent socket only while the driver has the device
activated. It drops every connection when the device is reset, since the agent
that initializes the device again has never seen them. A client that connects in
between waits in the socket's backlog.

### The share's worker

A macOS export has a device (`fs/builtin/device.rs`), a FUSE server (`server/`
beside it), the code that serves its queues (`queues.rs`) and one worker thread
(`worker.rs`). The other devices leave every request to their worker. A share
does not, since a guest process that reads a file or walks a tree sends one
request and sleeps until the reply. A reply from another host thread costs that
process more than the host call it waited for. The vCPU that notified the queue
therefore serves up to 8 requests itself, in its exit.

The queues and the interrupt are in a state that the device, the vCPUs and the
worker share under one lock, held only to take a chain off a queue and to put
one on the used ring. The server has a lock of its own, which whoever serves a
request holds for the whole request. A vCPU only tries the server's lock. When
the worker has it, the vCPU wakes the worker and returns to the guest. The
worker takes the lock for one request at a time and serves until the queues are
empty, so a vCPU's request runs between two of the worker's. The transport's
lock on the device lets one vCPU serve at a time, and a second one that notifies
the share waits for the first.

A vCPU leaves the requests whose host work can take long to the worker, without
serving them: FSYNC, FSYNCDIR, SYNCFS, COPY_FILE_RANGE, a FALLOCATE that zeroes
a range, and a READDIRPLUS whose listing a readahead thread is still preparing.
The server keeps at most a queue's worth of them. The worker prepares such a
request under the server's lock, makes the host calls with no lock held, and
takes the lock again for the reply. The work holds the open files it uses, so
the guest can release a handle meanwhile. The vCPUs serve the share's other
requests in the meantime. Before each step of the work, the worker serves the
quick requests that a vCPU left on the queues. One COPY_FILE_RANGE copies at
most 64 MiB and returns the count, and the guest asks again for the rest. A
FALLOCATE zeroes its range 64 MiB at a time, and a SYNCFS syncs the open files
one at a time, with the server unlocked for each part.

A write that a vCPU serves while such work runs is not held back. While the
guest's driver waits for the reply to a FALLOCATE that zeroes a range, or to a
copy, it holds the lock of the file's inode, or of the destination's. Through
that inode it sends no write into the range and no truncation of the file. The
exceptions are an OPEN that truncates, which it sends without that lock unless
the writeback cache is on, and a CREATE that truncates the file through a name
the guest holds a negative entry for. While such work runs, an OPEN or a CREATE
that truncates opens its file without truncating it and reads the identity of
the descriptor. When that is the file being written, the request is left to the
worker, which serves it after the slow request. Any other file is truncated at
once, through the descriptor. One that opens for reading alone asks for no
descriptor to truncate through, and waits for the slow request whatever its
file. The driver does not protect the source of a copy, so a write to the source
can land between two parts of the copy.

The worker raises the interrupt for each request it completes, and a vCPU once
for the requests of its exit. The device does not suppress notifications. The
guest's driver queues a request that found the ring full and retries it only
when another request completes, so the device has to see every request the
driver adds.

A reset or a driver's FAILED takes the queues back, waits for the requests in
flight and wakes the worker. It does not wait for the rest of a slow request. It
waits for the step of host work in progress, and for what the worker does with
the server locked before and after that step, which is the serving of the quick
requests that wait and the preparing of the next step. A step is a copy of at
most 64 MiB, the zeroing of 64 MiB of a range, the sync of one file, the sync of
the export's volume, or a wait of up to 20 ms for a listing. Before each step
and after it, the worker abandons a request whose activation is over. An
abandoned request gets no reply, and the rest of its work is not done. The
worker then ends the FUSE session, with the host calls that closing the guest's
files takes, and begins the session of the next activation. A reset that the
VM's stop overtakes still has its session ended, before the worker exits. A
request served for one activation is never completed into the rings of another.

The vCPUs' stop takes the queues back too, and leaves the session as it is. It
does not wait for a slow request in progress. The worker abandons that request
in the same way, and a vCPU that waits in a reset is freed at once.

Before the vCPUs' stop takes the queues back, it waits up to 100 ms for the
worker to serve the requests the guest already made, as it does for the NIC and
the vsock device.

### Used-ring ordering

`Queue::add_used` writes the used element and then stores the index with release
ordering, through the `virtio-queue` crate: a plain store on x86, `stlr` on
arm64. Completions happen on worker threads while the guest runs on another
core. Without the release an arm64 guest observed the bumped index before the
element and broke its virtqueue with `id 65 is not a head!`.

`ordering_tests` in `devices/virtio/queue.rs` drives the real `add_used` against
a consumer that behaves like the driver. A pass is weak evidence, because the
race may not land within the test's budget, so it is `#[ignore]`d and run
weekly.

Every in-process device walks its descriptor chains through `DescriptorChain`,
which ends after as many descriptors as the largest size its queue takes, those
of an indirect table included, so a cycle runs out of budget. A chain in the
descriptor table ends at the size the driver programmed. Of the in-process
devices, virtio-blk and the macOS virtio-fs offer `VIRTIO_RING_F_INDIRECT_DESC`,
and a chain that uses a table on another one is followed within the same bound.
A chain that never reaches a descriptor without NEXT is incomplete. The device
completes it with a used length of 0, and on a receive queue the frame or packet
then goes to the next buffer. A receive buffer with less writable room than the
device's header goes back the same way. The replies to a transmit notification
go to the receive queue in one pass after the drain. A vsock receive pass
returns at most a queue's worth of malformed buffers, and the NIC drops a frame
once a queue's worth has gone back for it. A head outside the ring gets no used
entry. A queue becomes ready only with its rings aligned and in guest RAM and
its avail ring not at address 0. Re-programming any queue register makes it not
ready again.

## 5. Concurrency and failure

`hypervisor/quiesce.rs` parks every vCPU at a safe point so an observation sees
a still guest. `CpuHandle::pause()` requests the quiesce, kicks the other vCPUs,
and waits up to 500 ms for every other vCPU that has started to park. A stop
ends the wait at once, and the pause fails. The calling vCPU never parks itself.
Every KVM vCPU counts as started once its thread runs, since one the guest has
not brought up waits inside `KVM_RUN`, where a kick reaches it. On macOS a
secondary the guest has not brought up waits for `CPU_ON` outside the hypervisor
and is not waited for.

On every backend, the thread that called `boot` owns the stop. Once the vCPU
threads are spawned it waits in `run/supervisor.rs` on a pipe. A guard held by
each vCPU thread writes it when the thread exits, whatever ended the loop: a
guest-requested stop, a failed entry, an unhandled exit, a failed run, or a
panic. Each of these is reported to `Vcpus` as the run's outcome. A thread
`IoThreads` started, a plugin's among them, reports its panic there too and asks
for the stop. A stop request through a `StopHandle` or `VmHandle::request_stop`
writes the same pipe. `boot` returns the guest's `Stop`, or an error that names
the vCPU or thread and the failure. The first report is kept, except that a
failure replaces an earlier stop. A failure that is not kept is printed. With no
report, a request makes `boot` return `Stop::Requested`.

The loop then ends the VM through `Vcpus::stop` in `hypervisor/vcpus.rs`, which
clears the running flag, kicks the vCPUs out of the hypervisor, and then
releases the quiesce so no vCPU stays parked. It joins the vCPU threads and then
the I/O threads, each within one second, and leaves a thread still running at
its deadline and names it in the error. The kick is the backend's:
`hypervisor/kvm.rs` holds the one the two KVM backends share, and the macOS
backend kicks with `hv_vcpus_exit`. The vCPU threads are named `vcpu0`, `vcpu1`
and so on, so a panic report says which vCPU panicked.

hvi's binary aborts on a panic. Its panic hook, in `run/panic.rs`, stops the
vCPUs and writes the run's `vmm.stop` record with the report before the abort.
On a vCPU thread the report adds the vCPU's program counter and, once the vCPU
has run, its last exit. Each backend's loop provides both through
`report_on_panic` in `hypervisor/vcpus.rs`. Under the seccomp sandbox the report
carries no backtrace, since resolving one opens files and reads links, which the
filters do not allow. In a binary that unwinds, a panic that leaves the vCPU
thread is caught where the thread starts, and its message goes in the error. The
macOS backend catches it at the loop instead, to add the last exit and the
program counter.

A blocking lock is taken with `.lock().unwrap()`, so the next thread to take a
poisoned lock panics in turn. The panic hook can run on a thread that holds a
lock it needs, so it takes those locks with `try_lock`: the lock on the current
run, the run's outcome, the vCPU table it kicks through and, on macOS, the lock
a halted vCPU waits under. It skips a kick whose lock is held, and retries the
lock on the current run until its deadline. The virtio-fs statistics at the stop
skip a share whose server is busy or poisoned. A payload is serialized before
the ledger's lock is taken, so a panic in a plugin's `Serialize` cannot poison
it.

## 6. The event ledger

What the VMM sees at its own device models lands in one NDJSON stream
(`events.rs`), one compact JSON object per line, whose shape is pinned by
exact-string tests.

Because hvi *is* the virtio backend, these are observed rather than reported:
the guest cannot decline to be seen at a device it has to use. What the stream
is and is not, including its buffering and loss behaviour, is in
[observability.md](observability.md).

## 7. The extension seam

A VMM holds the guest's memory, can park its vCPUs, and is the other end of
every virtio request. `plugin/api.rs` offers those three things to a tool, in
four traits. The whole seam is optional: with no plugin the hooks cost one null
check per guest entry.

The contract, the hook ordering and the rules that fail quietly are in
[plugins.md](plugins.md).

## 8. Source map

Kept separate from the diagrams above on purpose: this is where to look, not
how it works.

| Area | Files |
| --- | --- |
| Crate root and backend selection | `lib.rs`, `arch/<arch>/mod.rs` |
| CLI and configuration | `main.rs`, `config.rs`, `limits.rs` |
| Backends | `arch/aarch64/hvf/`, `arch/aarch64/kvm/`, `arch/x86_64/kvm/`, `arch/aarch64/smoke.rs` |
| arm64 guest support | `arch/aarch64/`: `loader.rs`, `layout.rs`, `fdt.rs`, `esr.rs`, `psci.rs` |
| x86-64 guest support | `arch/x86_64/`: `loader.rs`, `layout.rs`, `mptable.rs`, `acpi.rs` |
| Guest memory | `memory/`: `guest.rs`, `shared.rs`, `region.rs`, `io.rs` |
| Devices | `devices/bus.rs`; `devices/virtio/`: `queue.rs`, `mmio.rs`, `block/device.rs`, `block/worker.rs`, `block/request.rs`, `block/store.rs`, `net/device.rs`, `net/stub.rs`, `net/flow.rs`, `net/packet.rs`, `net/gateway.rs`, `net/backend.rs`, `net/worker.rs`, `tap.rs`, `vsock/device.rs`, `vsock/worker.rs`, `vsock/muxer.rs`, `vsock/packet.rs`, `wake.rs`, `worker.rs`, `fs/builtin/device.rs`, `fs/builtin/server/`, `fs/builtin/budget.rs`, `fs/builtin/export.rs`, `fs/builtin/queues.rs`, `fs/builtin/worker.rs`, `fs/config_space.rs`, `fs/vhost_user/connection.rs`, `fs/vhost_user/device.rs`, `fs/vhost_user/export.rs`; `devices/legacy/`: `pl011.rs`, `uart16550.rs`, `rtc_cmos.rs`, `rtc_pl031.rs`, `acpi_pm.rs`, `i8042.rs`; `devices/irq.rs` |
| Host terminal | `terminal/`: `filter.rs`, `raw.rs`, `input.rs` |
| Confinement | `sandbox/seatbelt.rs` (macOS), `sandbox/seccomp/` (Linux): `mod.rs`, `allowlists.rs`, `selftest.rs` |
| Extension and observation | `plugin/mod.rs`, `plugin/api.rs`, `hypervisor/guest.rs`, `plugin/builtin.rs`, `events.rs`, `examples/watch_guest.rs` |
| Concurrency | `hypervisor/vcpus.rs`, `hypervisor/kvm.rs`, `run/supervisor.rs`, `run/stop.rs`, `run/spawn.rs`, `io_threads.rs`, `signal.rs`, `hypervisor/quiesce.rs`, `run/panic.rs`, `poll.rs`, `teardown.rs`, `devices/virtio/mmio.rs`, `devices/virtio/queue.rs` (`ordering_tests`) |

Feature bits, device ids, the virtio-mmio register map and the
`virtio_net_hdr_v1` layout come from `virtio-bindings`, which is bindgen
output from the kernel headers. The vsock op codes, packet header and CIDs are
hvi's own, because that crate has no vsock module.

## See also

- [testing.md](testing.md) for what CI runs and where.
- [limitations.md](limitations.md) for the known limits.
- [security.md](security.md) for the threat model.
