# Kernels and root filesystems

hvi boots an unmodified Linux kernel. It supplies no firmware and no
bootloader: it parses the kernel image itself, places it in guest RAM, and
enters it directly. A Unikraft unikernel boots the same way, because Unikraft
links its arm64 images with the same 64-byte Linux boot header.

That means the image format has to match the guest architecture exactly, and
the guest needs a root filesystem from somewhere.

## What image format

| Guest | Format | What hvi checks |
| --- | --- | --- |
| aarch64 | Uncompressed `Image` | The magic `0x644d5241` at offset 0x38, then `text_offset` and `image_size` from the 64-byte header. |
| x86-64 | `bzImage` | `0xAA55` at offset 0x1fe, `HdrS` at 0x202, a boot protocol of 2.00 or later and `LOADED_HIGH`, then the setup header. |
| x86-64 | Uncompressed `vmlinux` | The ELF magic at offset 0. Each segment loads at its physical address and the kernel is entered at `e_entry`. It skips the decompressor, so it boots without KASLR. |

A compressed `Image.gz` does not work on arm64. Decompress it first.

`hvi dump-fdt --kernel <Image>` parses the header and prints what it found
without needing a hypervisor, which is the quickest way to check an arm64
image is the right shape.

## Getting a kernel

### The one CI uses (arm64)

```sh
oras pull ghcr.io/nofireai/urunc-kernel:minimal -o target
```

That writes `target/Image`, a 6.12.95 arm64 kernel. The registry allows
anonymous pulls, so `curl` works too. See
[first-boot.md](first-boot.md#3-get-a-kernel).

### A distribution kernel (x86-64)

```sh
sudo apt-get install -y --no-install-recommends linux-image-virtual
ls /boot/vmlinuz-*
```

Debian and Ubuntu ship a `bzImage` at `/boot/vmlinuz-*`. Pass it directly. The
`vmlinux` from a kernel build tree also boots.

hvi's own x86-64 kernel is a pinned OCI asset. It is a plain manifest, so no
`--platform` is needed, and the bzImage lands in a file named `kernel`:

```sh
oras pull ghcr.io/brig-sh/kernel:amd64-6.12.95@sha256:2971e04828d9f68e123850889610778724a3906e25e22eb0699d3ca57886842e -o kernel-amd64
ls kernel-amd64   # config  kernel  KVER
```

### Building your own

A guest kernel needs the drivers for the devices hvi presents. Build them in,
not as modules, unless your initramfs carries the modules and loads them.

```text
CONFIG_VIRTIO=y
CONFIG_VIRTIO_MMIO=y
CONFIG_VIRTIO_BLK=y                 # --disk
CONFIG_VIRTIO_NET=y                 # --net-stub, --net-gateway, --net-tap
CONFIG_VSOCKETS=y                   # --agent-sock
CONFIG_VIRTIO_VSOCKETS=y
CONFIG_FUSE_FS=y                    # --fs
CONFIG_VIRTIO_FS=y
CONFIG_BLK_DEV_INITRD=y             # --initramfs
```

Per architecture:

```text
# aarch64
CONFIG_SERIAL_AMBA_PL011=y
CONFIG_SERIAL_AMBA_PL011_CONSOLE=y
CONFIG_ARM_PSCI_FW=y                # power off, and SMP bring-up
CONFIG_ARM_GIC_V3=y                 # or CONFIG_ARM_GIC for a GICv2 host
CONFIG_OF=y                         # hvi passes a devicetree
CONFIG_RTC_DRV_PL031=y              # the wall clock at boot
CONFIG_RTC_HCTOSYS=y                # set the system clock from it at boot
CONFIG_RTC_HCTOSYS_DEVICE="rtc0"
CONFIG_PTP_1588_CLOCK_KVM=y         # host time to the millisecond, KVM only

# x86-64
CONFIG_SERIAL_8250=y
CONFIG_SERIAL_8250_CONSOLE=y
CONFIG_RTC_DRV_CMOS=y               # not optional, see below
CONFIG_X86_MPPARSE=y                # the CPUs from the MP table, without ACPI
CONFIG_KVM_GUEST=y                  # kvm-clock, which the split irqchip needs
CONFIG_ACPI=y                       # power off, see below
CONFIG_SERIAL_8250_PNP=y            # COM1 from the DSDT, see below
# CONFIG_SERIAL_8250_DETECT_IRQ is not set   # 250 ms at boot, see below
```

hvi implements the CMOS real-time clock on x86-64 because a guest that reads
it cannot proceed without one. `read_persistent_clock64()` polls the
update-in-progress bit with interrupts disabled, and an unimplemented port
reads back `0xff`, so that bit never clears and the guest spins there forever,
before the console is up. hvi supplies the device, so this is a reason the
device exists rather than something you configure.

On arm64 hvi supplies a PL031 at `0x0c00_1000`, which is the guest's wall clock.
A kernel without `CONFIG_RTC_DRV_PL031` boots with the clock at 1970 and no
`/dev/rtc0`. A kernel with the driver but without `CONFIG_RTC_HCTOSYS` has
`/dev/rtc0` and still boots at 1970, until `hwclock -s` sets the system clock.
Both are configuration choices, not a hang. The RTC counts whole seconds, and
the kernel sets its clock half a second into the one it read, so the guest is
up to 0.5 s from the host after boot. Under KVM, `CONFIG_PTP_1588_CLOCK_KVM`
gives the guest `/dev/ptp0`, which reads the host's clock to the millisecond;
`phc2sys` or a `clock_settime` from it closes the gap. HVF has no equivalent.

The host's clock is authoritative, as it is for the x86-64 CMOS RTC. A write
to the RTC (`hwclock -w`, or the kernel's own write-back with
`CONFIG_RTC_SYSTOHC`) is accepted and ignored.

An x86-64 guest finds its devices and powers off through ACPI. hvi supplies a
DSDT that describes every virtio-mmio device, a FADT whose PM1 control register
is a port it serves, and a MADT that lists the same CPUs and IOAPIC as the MP
table. A kernel without `CONFIG_ACPI`, or booted with `acpi=off`, reads the MP
table instead: it finds its CPUs, but no virtio device, and it has no way to
power off: `poweroff` halts it, and hvi does not see the halt. The command
`reboot -f` ends the run either way, through the ACPI reset register or the
i8042's reset command.

With the split irqchip, the default, an x86-64 guest has no PIT and no PIC. Its
timer is the local APIC timer in TSC-deadline mode, which hvi offers in CPUID.
Linux leaves the PIT unused when it knows the TSC frequency, which kvm-clock
gives it, and when the TSC-deadline mode and ARAT are offered. So a Linux guest
needs `CONFIG_KVM_GUEST`. Without kvm-clock, as with `no-kvmclock`, Linux
calibrates the TSC against the PIT unless CPUID reports the frequency.
[architecture.md](architecture.md#32-x86-64-the-linux-64-bit-boot-protocol)
describes how the guest finds no PIC.

A guest that needs a PIT or a PIC stops early in its boot with the split irqchip
and prints no reason. It runs with the in-kernel irqchip, `--irqchip kernel`,
where KVM provides both. hvi's boot line names the irqchip in use (see
[cli.md](cli.md#startup-output)).

The DSDT also describes COM1, as a `PNP0501` device with its ports and its
line. The 8250 driver takes the port from there through
`CONFIG_SERIAL_8250_PNP`, which `x86_64_defconfig` builds in. Without it, or
with `acpi=off` or `pnpacpi=off`, the driver probes the legacy address. A
kernel built with `CONFIG_SERIAL_8250_DETECT_IRQ`, as `x86_64_defconfig` is,
then autodetects the line, which sleeps about 250 ms at boot. Leaving that
option unset covers those guests too.

There is no PCI at all. A kernel that expects to find its devices on a PCI bus
finds nothing.

## Unikernel guests (Unikraft)

A Unikraft/arm64 image is an arm64 `Image` as far as the loader is concerned,
so `--kernel` takes it unchanged. Two build options are not optional, and
neither is discoverable from a failure -- both kill the guest before it has a
console to complain with.

**GICv3.** Apple's `hv_gic` is GICv3 only. The stock `qemu-arm64` defconfig
sets `CONFIG_LIBUKINTCTLR_GICV2=y` and leaves v3 off, because
`plat/kvm/Config.uk` has `KVM_VMM_QEMU imply GICV2`. The two drivers are
independent bools and `uk_intctlr_probe()` matches on the devicetree
`compatible`, so building both is fine and the image still boots under QEMU.

**No PCI.** hvi has no PCI bus and emits no PCI node. Unikraft's arm64 PCI
driver probes a hardcoded ECAM window regardless of the device tree, and the
data abort lands in `arch_pci_probe` before the banner:

```text
CRIT: [libkvmplat] <traps_arm64.c @ 210> EL1 sync trap caught
CRIT: [libkvmplat] <traps_arm64.c @ 176>  FAR_EL1  : 0x0000000000008000
```

So, on top of a stock `defconfigs/qemu-arm64`:

```text
CONFIG_LIBUKINTCTLR_GICV3=y         # Apple's hv_gic is GICv3-only
# CONFIG_LIBVIRTIO_PCI is not set   # hvi is virtio-mmio only
# CONFIG_LIBUKBUS_PCI is not set
CONFIG_LWIP_DHCP=y                  # --net-stub answers DHCP
```

Then:

```bash
hvi boot --kernel httpreply_qemu-arm64 --mem-mib 256 --net-stub --cmdline httpreply
```

There is one more constraint on the hvi side, and it is why the device ranges
sit where they do. A Unikraft/arm64 build without `CONFIG_PAGING` enables the
MMU from a page table written at link time; the QEMU-virt one maps
`0x0800_0000`-`0x4000_0000` as device memory, which is the range that has to
hold for the guests here. Linux builds its early map from the devicetree and
accepts MMIO anywhere. Every hvi device range is inside it, so this
costs a Linux guest nothing (see `DEVICE_WINDOW_BASE` in
`src/arch/aarch64/layout.rs`).

## The kernel command line

The default is `earlycon console=ttyAMA0 panic=-1`, which names the arm64
console.

hvi appends `console=ttyS0`, and only on x86-64. The devices are described to
the guest out of band: by the devicetree on arm64, and by the ACPI DSDT on
x86-64, where each virtio-mmio device is an `LNRO0005` entry the kernel's
`virtio_mmio` driver binds to, and COM1 is a `PNP0501` entry.

Because hvi appends `console=ttyS0` itself, an x86-64 guest gets console
output even with the default. The default's `console=ttyAMA0` is simply inert
there. Pass `--cmdline "console=ttyS0 panic=-1"` anyway, so the line says what
it means and `earlycon` is not left pointing at a console that does not exist.

The append is spliced in **before** a bare `--` separator, so arguments meant
for `init` stay with `init` rather than being read by the kernel.

`panic=-1` makes the guest reboot immediately on panic. hvi does not reboot a
guest, so the run stops instead. Without it, a panicking guest sits there
until you kill it.

## Root filesystems

A guest needs one of three things, or it panics at `Unable to mount root fs`.

### An initramfs

The simplest. `tools/mk-initramfs.py` transcodes an Alpine aarch64 minirootfs
tarball straight into a newc cpio archive in memory. It needs no root and no
`cpio` command, because macOS cannot create device nodes without root and the
cpio format carries them as metadata anyway.

```sh
tools/mk-initramfs.py --out target/initramfs.cpio
```

It injects an `/init` that mounts the pseudo-filesystems, configures `eth0`
for the built-in network stack when there is one, prints a banner and drops to
a shell. When the shell exits, it powers off through PSCI.

| Flag | Effect |
| --- | --- |
| `--out <path>` | Output, default `target/initramfs.cpio`. |
| `--alpine-version <v>` | Default 3.20.10. |
| `--cache <dir>` | Where the tarball is cached. Defaults beside `--out`. |
| `--keep-alive <secs>` | Replace the shell with a `HVI-INITRAMFS-UP` line, a sleep, and a power off. For an unattended run. |
| `--net-static ADDR/PLEN,GW` | Replace the `eth0` block with a static address, a default route and three pings of the gateway. For a tap boot. |

CI uses `--keep-alive`, because a shell on a console with no input blocks
forever.

**It builds an arm64 initramfs only.** For x86-64, supply your own.

### A disk image

```sh
hvi boot --kernel <bzImage> --disk rootfs.img \
         --cmdline "console=ttyS0 root=/dev/vda rw panic=-1"
```

The guest sees the disk as `/dev/vda`. No partition table is required. More
disks attach in order, and there is no hotplug; see
[storage-and-sharing.md](storage-and-sharing.md).

### A virtio-fs share, on macOS

A share can carry a root filesystem, but the guest still needs an initramfs to
mount it, because the kernel cannot mount virtiofs as its own root without
help. Use a share for working data and an initramfs or a disk for root.

## Checking what the guest will be told, on arm64

`dump-fdt` runs the whole pre-boot pipeline and writes the devicetree hvi
would hand the kernel:

```sh
hvi dump-fdt --kernel target/Image --mem-mib 1024 --out target/fdt.dtb
dtc -I dtb -O dts target/fdt.dtb | head -40
```

`--initramfs`, `--mem-mib` and `--cmdline` all change the layout it describes,
so pass the same ones you would boot with.

It always builds a one-vCPU tree with no virtio devices, using the fixed QEMU
virt GIC layout. It shows you the placement arithmetic, not the device set a
real boot would describe.

## See also

- [first-boot.md](first-boot.md) for the whole sequence.
- [storage-and-sharing.md](storage-and-sharing.md) for disks and shares.
- [cli.md](cli.md) for the flags.
