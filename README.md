# hvi

[![CI](https://github.com/brig-sh/hvi-vmm/actions/workflows/main-build-and-publish.yml/badge.svg)](https://github.com/brig-sh/hvi-vmm/actions/workflows/main-build-and-publish.yml)
[![Coverage](https://codecov.io/gh/brig-sh/hvi-vmm/graph/badge.svg)](https://codecov.io/gh/brig-sh/hvi-vmm)
[![Rust](https://img.shields.io/badge/dynamic/toml?url=https%3A%2F%2Fraw.githubusercontent.com%2Fbrig-sh%2Fhvi-vmm%2Fmain%2Frust-toolchain.toml&query=%24.toolchain.channel&label=rust&color=orange)](rust-toolchain.toml)
[![License: Apache 2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

A small microVMM for Linux guests, and the substrate brig runs its sandboxes
on. hvi owns guest RAM and the vCPUs, and it is its own virtio backend, so a
guest gets the same device model on macOS and on Linux.

It is a command and a Rust library. Use the command to boot a guest. Link the
library to embed the VMM, or to attach a tool to a running guest through
[`src/plugin/`](src/plugin/).

## Platforms

The backend is chosen by target triple at compile time. There is no runtime
flag to select one.

| Guest | Host | Backend | Shares | Networking |
| --- | --- | --- | --- | --- |
| aarch64 | macOS, Apple silicon | Hypervisor.framework (`applevisor`) | virtio-fs | `--net-stub`, `--net-gateway` |
| aarch64 | Linux | KVM | virtio-fs, through a caller's daemon | `--net-stub`, `--net-gateway`, `--net-tap` |
| x86-64 | Linux | KVM | virtio-fs, through a caller's daemon | `--net-stub`, `--net-gateway`, `--net-tap` |
| x86-64 | Windows | WHP (exploratory) | virtio-fs, in-process | `--net-stub`, `--net-gateway` |

The three supported backends all carry virtio-blk, virtio-net and virtio-vsock.
virtio-fs is served in-process on macOS and Windows, and by a vhost-user daemon
the caller runs on Linux. CI boots each supported backend on real hardware: the
two arm64 lanes reach userspace, and the x86 lane reaches the userspace or
root-filesystem gate. No boot job attaches a disk or a vsock agent, so those devices are covered
by unit tests rather than by a live boot.

The Windows backend is exploratory. It carries virtio-blk, the built-in network
stack, the gateway, the in-process virtio-fs shares, and virtio-vsock with
`--agent-sock`. Its unit tests run on a hosted Windows runner in CI. No CI
runner boots a Windows guest: the smoke script in `tools/` does that on a WHP
host, and it passes on Windows Server 2025 in a nested KVM guest. A share keeps
the mode and owner in NTFS extended attributes only with `metadata=on`, which
no guest has used yet. [docs/windows-whp.md](docs/windows-whp.md) says what
ran where and what is missing. On any other target the build stops with a
compile error.

## Releases

A `vX.Y.Z` tag publishes one archive per target on the
[releases page](https://github.com/brig-sh/hvi-vmm/releases), and the same
binaries in GHCR as `ghcr.io/brig-sh/hvi-binaries:<target>-vX.Y.Z`. The Linux
archives hold a static musl build. The macOS one is signed with NOFire AI's
Developer ID and notarized, so it runs straight from a download.

```sh
tag=v0.1.0
target=aarch64-apple-darwin   # or {x86_64,aarch64}-unknown-linux-musl
gh release download "$tag" --repo brig-sh/hvi-vmm \
  --pattern "hvi-${tag#v}-$target.tar.gz"
tar xzf "hvi-${tag#v}-$target.tar.gz"
./hvi --version
```

A download is verified through the signature on its checksum file, and a GHCR
pull through the signature on the artifact:

```sh
gh release download "$tag" --repo brig-sh/hvi-vmm --pattern 'SHA256SUMS*'
cosign verify-blob SHA256SUMS \
  --bundle SHA256SUMS.cosign.bundle \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity-regexp \
    '^https://github\.com/brig-sh/hvi-vmm/\.github/workflows/tag-release\.yml@refs/tags/v'
sha256sum --check --ignore-missing SHA256SUMS

cosign verify "ghcr.io/brig-sh/hvi-binaries:$target-$tag" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity-regexp \
    '^https://github\.com/brig-sh/hvi-vmm/\.github/workflows/publish-binaries\.yml@refs/tags/v'
```

Every push to `main` also publishes development builds as `<target>-<sha>`,
signed from `@refs/heads/main`, with the macOS one signed ad-hoc (Gatekeeper
refuses it once downloaded). They are separate builds from the release of the
same commit; each manifest's `revision` names the commit.

`hvi --version` reports where a build sits: a release names the release
(`0.1.0`), a build past one adds the distance and the commit
(`0.1.0+15.gabc1234`), one with no release before it reports the commit alone
(`0.0.0+gabc1234`), and edited sources add `dirty`.

The release notes are generated from the commits since the previous release;
there is no changelog file.

## Build

There is no published crate. Build from source, or take a binary from a
release. The toolchain is pinned in
[`rust-toolchain.toml`](rust-toolchain.toml).

```sh
cargo build --release
```

On macOS you need macOS 15 or newer, because the backend uses the `hv_gic_*`
in-kernel interrupt controller calls introduced there. Hypervisor.framework
also refuses to start without the `com.apple.security.hypervisor` entitlement,
so sign the binary after every build:

```sh
codesign --sign - --entitlements hvi.entitlements --force \
         --options runtime target/release/hvi
```

An ad-hoc signature is enough. It works with SIP enabled and needs no
Developer ID and no terminal session. Each build writes a new unsigned binary,
which is why you sign after every build. Copying a signed binary keeps its
signature.

On Linux you need kernel 4.11 or newer and read and write access to `/dev/kvm`.
No signing applies.

## First boot

This boots an arm64 guest to an Alpine shell. It runs on macOS/Apple silicon
and on Linux/arm64. For x86-64, and for the full explanation, read
[docs/first-boot.md](docs/first-boot.md).

```sh
# The arm64 kernel Image that CI boots, published as an OCI artifact.
# Needs oras; docs/first-boot.md has a curl fallback that needs nothing.
oras pull ghcr.io/nofireai/urunc-kernel:minimal -o target

# An Alpine initramfs. Needs no root and no cpio.
tools/mk-initramfs.py --out target/initramfs.cpio

./target/release/hvi boot \
  --kernel target/Image \
  --initramfs target/initramfs.cpio \
  --mem-mib 1024 --cpus 2
```

The guest reaches a shell on the console:

```text
booting target/Image with 1024 MiB ...
[hvi] 2 vCPU(s)  GICD 0x8000000+0x10000  GICR 0x80a0000+0x2000000  UART 0xc000000
[hvi] seatbelt: on (deny default)
[    0.000000] Linux version 6.12.95 ...
[    0.094332] Run /init as init process

  ARM64 guest on hvi / hvf  --  interactive
```

Type `poweroff -f` to stop the guest. hvi prints `guest stopped: SystemOff`
and exits.

## More commands

```sh
hvi boot --kernel <Image> --disk disk.img --net-stub      # block device and a NIC
hvi boot --kernel <Image> --disk path=lo.img,readonly=on,serial=lower --disk up.img  # two disks
hvi boot --kernel <Image> --fs tag=code,path=./src,readonly=on   # a read-only share (macOS)
hvi boot --kernel <Image> --events ledger.ndjson          # record device I/O
hvi dump-fdt --kernel <Image>                             # arm64 devicetree, no hypervisor
hvi sandbox-selftest                                      # macOS, Windows: probe the profile or the lockdown
hvi seccomp-selftest                                      # Linux: probe the seccomp filters
hvi smoke [--shm]                                         # macOS: the Hypervisor.framework test
hvi version                                               # also --version, -V
```

There is no `--help`. [docs/cli.md](docs/cli.md) is the flag reference.

## Design

<img src="docs/img/guest-memory-arm64.svg" alt="arm64 guest physical address space: devices low, RAM at 1 GiB" width="720">

Every backend speaks virtio-mmio, which avoids a PCI host bridge and lets one
set of device models serve all four. The backend modules under `src/arch/`,
with the code the two KVM backends share in `src/hypervisor/kvm.rs`, hold the
hypervisor differences. The boot protocol differs too, and by more: arm64 uses
an `Image` header, a devicetree and PSCI, while x86-64 uses a `bzImage` or an
uncompressed `vmlinux` with `boot_params`, an e820 map, an MP table and ACPI
tables.

[docs/architecture.md](docs/architecture.md) describes the whole design.

## Status and limits

hvi is young. Read these before you build on it.

- **No egress from the built-in network stack.** `--net-stub` answers ARP for
  the gateway and DNS addresses, ICMP echo requests, and DHCP, all inside the
  VMM. TCP is seen but not forwarded. Real egress needs `--net-gateway`, or
  `--net-tap` on Linux.
- **The built-in stack resolves no DNS name.** It records the queried name and
  replies with no addresses in it. Name resolution needs `--net-gateway`, or
  `--net-tap` on Linux.
- **Disks and one NIC, attached at boot.** No hotplug, and no PCI at all.
- **virtio-fs** is served in-process on macOS and Windows. On Linux it is served by a
  vhost-user daemon the caller runs, such as `virtiofsd`. One request queue per
  share on macOS, no DAX window, and no file-level events on the Linux path.
- **8 vCPUs on a GICv2 arm64 host.** The guest interrupt controller follows
  the host, and GICv2 caps there.
- **507 vCPUs on a GICv3 arm64 Linux host.** Each vCPU adds a redistributor
  frame, and the frames must end below the UART.
- **254 vCPUs on x86-64.** Each vCPU gets a one-byte APIC id, and the IOAPIC
  the next one.
- **The event ledger is per packet and egress only.** It is not aggregated per
  flow, and it is not a tamper-proof record.
- **The arm64/KVM backend is only partly unit-tested.** The rest of that backend
  is cross-linted and booted.

[docs/limitations.md](docs/limitations.md) has the full list with the
consequences.

## Security

hvi assumes the guest is hostile. Its job is to keep that guest inside its own
VM, away from the host and from every other sandbox on the machine. The VMM
also confines itself before it runs a guest, with a Seatbelt profile on macOS
and seccomp-bpf filters on Linux, so a bug in a device backend does not start
with the host's full syscall surface behind it.

hvi has had no external security audit. Confinement narrows what the process
can ask the kernel for. It does not drop privilege, and it does not remove the
risk of an escape. [docs/security.md](docs/security.md) gives the threat model
and the residual risks. [SECURITY.md](SECURITY.md) explains how to report a
vulnerability.

## Documentation

[docs/README.md](docs/README.md) is the index. It covers first boot, guest
images, the CLI, storage and sharing, networking, observability, security,
architecture, embedding, benchmarking, and contributor testing.

## Licence and provenance

Apache-2.0, copyright NOFire AI. [NOTICE](NOTICE) names the modules that
follow Firecracker and records that the Linux seccomp filters are hvi's own.
Maintainers are in [`.github/CODEOWNERS`](.github/CODEOWNERS). The
[code of conduct](CODE_OF_CONDUCT.md), the [AI policy](AI_POLICY.md) and
[CONTRIBUTING.md](CONTRIBUTING.md) apply to every contribution.
