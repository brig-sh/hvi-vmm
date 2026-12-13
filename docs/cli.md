# Command reference

There is no `--help`. `hvi` with no argument prints one usage line to stderr
and exits 0. `hvi boot --help` is an error, because `--help` is not a flag:

```text
hvi: unknown boot arg "--help"
```

This page is the reference instead.

## Subcommands

Every subcommand is compiled on every supported host. A subcommand that does
not apply returns a named error rather than "unknown subcommand".

| Subcommand | Where it works | What it does |
| --- | --- | --- |
| `boot` | all three backends | Boot a Linux guest. |
| `dump-fdt` | aarch64 only | Build the arm64 devicetree and print the layout. No hypervisor needed. |
| `smoke` | macOS, Apple silicon | The Hypervisor.framework smoke test. `--shm` runs it over shared guest RAM. |
| `smoke-shm-verify <name> <hex>` | macOS, Apple silicon | The child half of `smoke --shm`. Not for direct use. |
| `sandbox-selftest` | macOS, Windows | Install the Seatbelt profile and probe it, or on Windows probe a fresh AppContainer and then enter the lockdown and probe it. |
| `seccomp-selftest` | Linux x86-64 and aarch64 | Install the seccomp filters in child processes and probe them. |
| `version`, `--version`, `-V` | everywhere | Print the version and the VMM core. |

```text
$ hvi version
hvi 0.1.0+15.gabc1234 (core 0.1.0+15.gabc1234)
```

The version comes from git: a release build names the release, a build past
one names it, the commits since and the commit, and a build from changed
sources adds `.dirty`. With no release tag in the history it is
`0.0.0+g<commit>`, and `HVI_VERSION` set at build time overrides it.

`smoke` dispatches on an exact match for `--shm`. Any other third argument,
including a typo, silently runs the plain test.

## `boot`

`--kernel` is the only required flag.

### Flag reference

| Flag | Default | Effect |
| --- | --- | --- |
| `--kernel <path>` | required | arm64 `Image`, x86-64 `bzImage` or uncompressed `vmlinux`, read whole into memory. |
| `--initramfs <path>` | none | Read whole into memory. |
| `--mem-mib <N>` | 512 | Guest RAM. On x86-64 it is split around the MMIO hole. |
| `--cpus <N>` | 1 | vCPUs. `0` becomes 1 silently. |
| `--irqchip split\|kernel` | `split` | Where an x86-64 guest's IOAPIC runs. `split` serves it in hvi over KVM's split irqchip, with no PIC and no PIT. `kernel` runs it, a PIC and a PIT in KVM. x86-64 only. |
| `--cmdline <string>` | `earlycon console=ttyAMA0 panic=-1` | Kernel command line. The default is arm64-flavoured on every backend. |
| `--disk <path>` | none | A writable virtio-blk disk. Repeatable. Each disk takes one of the interrupt lines every virtio device shares. A failure to open, or a lock another hvi holds on the image, fails the boot. |
| `--disk path=<path>[,readonly=on\|off][,serial=<id>][,poll-max-us=<n>]` | none | The same disk with options. `readonly=on` opens the image `O_RDONLY` and advertises `VIRTIO_BLK_F_RO`. `serial` is what the guest reads from `/sys/block/vdX/serial`, 1 to 20 printable ASCII bytes, `disk<N>` by default with `N` the disk's position. Two disks may not share one. `poll-max-us` is the longest, in microseconds, the disk's worker polls after a request: 32 by default, at most 1000, 0 for no poll. See [storage-and-sharing.md](storage-and-sharing.md#virtio-blk---disk-file-and---disk-pathfile). |
| `--fs tag=<tag>,path=<dir>[,readonly=on\|off][,cache=auto\|always\|none][,uid=<n>][,gid=<n>]` | none | virtio-fs export of `<dir>`, which hvi serves itself. Writable unless `readonly=on`; `cache` defaults to `auto`; `uid` and `gid` are the guest owner of the host user's files, 0 by default. Repeatable. macOS and Windows. |
| `--fs tag=<tag>,socket=<socket>[,num_queues=<n>][,queue_size=<size>]` | none | virtio-fs export served by the vhost-user daemon listening on `<socket>`, which the caller runs. The defaults are one request queue, at most one per vCPU, and a queue size of 1024, a power of two up to 32768. hvi waits up to 60 s for the socket to accept. Repeatable. Each export takes one of the interrupt lines every virtio device shares: 17 on x86-64, 222 on arm64. Linux only. |
| `--share-ro <dir> <tag> [cache=…]`, `--share-rw <dir> <tag> [cache=…]` | none | Deprecated: `--fs tag=<tag>,path=<dir>` with `readonly=on` or off. Each prints a note. macOS and Windows. |
| `--fs-uid <N>`, `--fs-gid <N>` | 0 | Deprecated: `uid=` and `gid=` on every `--share-ro`/`--share-rw` export. An `--fs` export keeps its own. Each prints a note. No effect on Linux. |
| `--max-open-files <N>` | 16384 | The most open files hvi holds for this VM, and the limit `hvi boot` sets for itself; see [Startup output](#startup-output). A host running several VMs keeps their sum under `kern.maxfiles`. No effect on Linux, where a value below 64 is still refused. On Windows it bounds the shares' handles alone, since there is no process limit to set. |
| `--net-stub` | off | The built-in stub stack: answers ARP, ICMP, DNS and DHCP, forwards nothing in either direction. `--net` is a deprecated alias. |
| `--net-gateway <socket>` | none | Relay to an external gvisor-tap process. |
| `--net-tap <dev>` | none | Attach to an existing tap. Linux only. |
| `--net-mac <mac>` | none | Guest MAC. Honoured on every backend and mode. |
| `--agent-sock <path>` | none | Host Unix socket bridged to the guest agent over vsock. |
| `--events <path>` | none | Write the `RawEvent` NDJSON ledger to this file. An existing file is emptied when the run writes its first record, so a refused boot leaves it as it was. hvi refuses anything that is not a regular file, such as `/dev/null` or a FIFO. It also refuses a locked file, such as another run's ledger or disk, and a symbolic link as the last component of the path, such as `/dev/fd/N` on Linux. |
| `--sandbox-id <string>` | `hvi` | Written into every ledger record. |
| `--dump-memory <path>` | none | Attach the memory dumper. |
| `--dump-after <secs>` | none | Dump automatically after this long. Needs `--dump-memory`. `0` becomes 1. |
| `--trace-io <path>` | none | Attach the I/O tracer. |
| `--no-sandbox` | off | Boot unconfined. For debugging the profile or the filters. |

### Parsing behaviour

Three things about the parser are worth knowing, because none of them warns.

**Repeating a flag is last-wins.** Only `--fs`, `--share-ro`, `--share-rw` and
`--disk` accumulate. Each `--disk` adds a disk, in command-line order, until the
guest's virtio device slots run out (see [limitations.md](limitations.md)).
Before hvi had more than one disk slot, a second `--disk` replaced the first
without a word; a caller that relied on that now gets two disks.

**A value-taking flag at the end of the line silently takes none.** These
flags accept a missing value as "not set" rather than erroring: `--kernel`,
`--initramfs`, `--net-gateway`, `--net-tap`, `--events`, `--agent-sock`,
`--dump-memory`, `--trace-io`. So `hvi boot --kernel Image --events` boots with
no ledger. `--net-mac` and `--disk` are not among them: a missing or malformed
value fails the boot.

`--kernel` is the one where that matters, because it is required. It is not
caught by the parser. A trailing `hvi boot --kernel` parses to "not set" and
then fails the later required check, with the same message as omitting the
flag altogether:

```text
hvi: boot needs --kernel <Image>
```

The rest do error at parse time: `--mem-mib`, `--cmdline`, `--fs-uid`,
`--fs-gid`, `--share-ro`, `--share-rw`, `--fs`, `--max-open-files`,
`--sandbox-id`, `--cpus`, `--irqchip`, `--dump-after`.

**A bad number reports the raw parse error, without the flag name.**

```text
hvi: invalid digit found in string
```

### Ignored, refused, or acted on

Which flags a platform honours is the most common source of surprise. There
are three behaviours, not two.

| Flag | macOS | Linux arm64 | Linux x86-64 |
| --- | --- | --- | --- |
| `--fs path=`, `--share-ro`, `--share-rw` | acted on | **refused**, boot fails | **refused**, boot fails |
| `--fs socket=` | **refused**, boot fails | acted on | acted on |
| `--fs-uid`, `--fs-gid` | acted on | **ignored**, with a note | **ignored**, with a note |
| `--max-open-files` | acted on | **ignored**, with a note; below 64 still **refused** | **ignored**, with a note; below 64 still **refused** |
| `--net-tap` | **refused**, boot fails | acted on | acted on |
| `--irqchip` | **refused**, boot fails | **refused**, boot fails | acted on |
| `--dump-memory` | acted on, but see below | acted on | acted on |
| everything else | acted on | acted on | acted on |

Those errors appear **after** `booting <kernel> with <N> MiB ...` has printed,
because they are raised inside the backend rather than at parse time:
`--net-tap` and `--fs socket=` on macOS, `--fs path=`, `--share-ro` and
`--share-rw` on either Linux backend, and `--irqchip` on macOS and Linux arm64.

```text
booting Image with 512 MiB ...
hvi: --net-tap tap0: no /dev/net/tun on macOS; use --net-gateway
```

On x86-64 the default, `--irqchip split`, needs `KVM_CAP_SPLIT_IRQCHIP`. A host
whose KVM lacks it fails the boot, and `--irqchip kernel` runs there:

```text
hvi: enabling the split irqchip: this host's KVM lacks KVM_CAP_SPLIT_IRQCHIP; --irqchip kernel boots without it
```

Unknown flags are the one class caught before anything prints.

On Windows the Windows Hypervisor Platform backend is exploratory. On Windows
Server 2025, in a KVM guest with nested virtualization, it boots Linux guests
with 1, 2 and 4 vCPUs, serves a share, relays gateway frames and serves the
agent socket. CI runs its unit tests, and no CI runner boots a Windows guest;
the [Windows backend page](windows-whp.md#1-status) lists what ran.
`BootConfig::check` refuses, before any guest starts,
`--fs tag=<tag>,socket=<socket>`, `--net-tap` and `--irqchip kernel`. The
message names the feature (for a socket export, the virtio-fs tag). `main`
refuses `--dump-memory` before it boots. `--net-gateway`, `--agent-sock`,
`--share-ro`, `--share-rw` and `--fs tag=<tag>,path=<dir>` are accepted; the
shares are served in-process, and the agent socket is an AF_UNIX listener on
Winsock whose socket file gets a DACL for the user and SYSTEM. Keep the socket
paths in a directory only you can write, such as one under `%LOCALAPPDATA%`.
The sandbox default on Windows is the process lockdown in an AppContainer made
for the run, granted the paths the command line names. `--no-sandbox` leaves
both off, and `HVI_APPCONTAINER=0` the container alone. `--net` gives the built-in stack, as `--net-stub` does.
The [Windows backend page](windows-whp.md) says what each refusal is waiting on.

### Networking precedence

`--net-tap`, then `--net-gateway`, then `--net-stub`. The first that matches
wins and the rest are ignored with no message. See
[networking.md](networking.md).

An unreachable `--net-gateway` fails the boot, and so does an unopenable
`--net-tap`.

### Parse-time validation

```text
hvi: boot needs --kernel <Image>
hvi: virtio-fs tag must be 1..=36 bytes and contain no NUL
hvi: duplicate virtio-fs tag "dup"
hvi: virtio-fs export /path/to/missing: No such file or directory (os error 2)
hvi: virtio-fs export is not a directory: /path/to/file
hvi: unknown cache policy "bogus"; expected auto, always or none
hvi: unknown irqchip "on"; expected split or kernel
hvi: --dump-after needs --dump-memory <path>
hvi: unknown boot arg "--nope"
```

## `dump-fdt`

Runs the whole arm64 pre-boot pipeline with no hypervisor, no entitlement and
no `/dev/kvm`.

```sh
hvi dump-fdt --kernel Image --mem-mib 1024 --out fdt.dtb
```

| Flag | Default |
| --- | --- |
| `--kernel <Image>` | required |
| `--initramfs <cpio>` | none, only its length is used |
| `--mem-mib <N>` | 512 |
| `--cmdline <string>` | `earlycon console=ttyAMA0 panic=-1` |
| `--out <file>` | none, print only |

The blob it writes carries a fresh random `rng-seed` and `kaslr-seed`, as a
boot's would. Neither is printed, and no boot uses them.

It always builds a **one-vCPU devicetree with no virtio devices**, using the
fixed QEMU virt GIC layout rather than whatever a host would negotiate. It has
no `--cpus`, `--disk` or `--net-stub`. Use it to check the kernel header, the
guest layout and the placement arithmetic. It cannot show you the device set
a real boot would describe.

## Environment variables

| Variable | Read by | Effect |
| --- | --- | --- |
| `HVI_SECCOMP=log` | Linux | Install the same allowlists, but let an off-list syscall run and be recorded instead of killing the process. **This turns enforcement off.** A glibc build still refuses an open, without a record. |
| `HVI_X86_TRACE` | x86-64 | Any value. Print the guest's CPUID leaf 1 and `0x4000_0001` at boot, log the first 80 I/O and MMIO exits of each vCPU, dump registers on shutdown, and kick vcpu0 four times at two-second intervals so a stuck guest still dumps its registers. |
| `HVI_BLK_TRACE` | all | Any value. Log every virtio-blk request to stderr. Off by default: one synchronous write per request. |
| `HVI_NET_TRACE` | all | Any value. Log the built-in stub stack's UDP, TCP, ICMP echo, DHCP and DNS packets to stderr. Off by default: one synchronous write per packet. |
| `HVI_MMIO_TRACE` | all | Any value. Log an MMIO access to an address no device claims, with its address, width and program counter, at most 10 at once and then one every 500 ms. Off by default: the line is written on the vCPU. |
| `RUST_BACKTRACE` | all | A value other than `0` prints a backtrace after a panic's line, and `full` prints every frame. Under the seccomp sandbox on Linux hvi prints none, and under `HVI_SECCOMP=log` a glibc build prints the frames unresolved on the threads hvi filters. |

There are no others at run time. `HVI_BLOCK_DEV` appears only inside a test
module and is not read by the VMM.

An embedder inherits these from the process environment. They are not part of
`BootConfig`.

## Stopping a guest

| Path | Result |
| --- | --- |
| The guest powers off | `guest stopped: SystemOff`, exit 0. |
| The guest resets | `guest stopped: SystemReset`, exit 0. |
| A vCPU fails | `hvi: <what failed>`, exit 1. |
| hvi panics | `[hvi] <thread>: panicked (<message>) at <file:line:column>`, and the process ends by `SIGABRT`. |
| `SIGTERM`, `SIGINT` or `SIGHUP` | `guest stopped: Requested`, or `hvi: <what failed>` if the run failed, and then the process ends by that signal. |
| An x86-64 guest halts, or powers off without ACPI | The run does not end. |

A vCPU fails on an exit hvi does not service or on an error from the hypervisor.
On macOS, an access to an address no device answers is such an exit. The line
names the vCPU and the failure.

A panic anywhere in hvi ends the process by `SIGABRT`, which a shell reports as
status 134, with a core dump where the system writes one. Before the abort, hvi
stops the vCPUs and writes a `vmm.stop` record to the ledger, with reason
`failed` and the line's text. It waits at most one second in all for the vCPUs
to exit and for the record to be written. On a vCPU thread the line adds the
vCPU's program counter and, once the vCPU has run, its last exit. A backtrace
follows the line when `RUST_BACKTRACE` asks for one (see [Environment
variables](#environment-variables)). Under the seccomp sandbox on Linux hvi
prints none, since resolving one opens files and reads links, which the filters
do not allow. Under the macOS sandbox, and under `HVI_SECCOMP=log` on the
threads a glibc build filters, the frames stay unresolved for the same reason.

An x86-64 guest powers off through ACPI, so a kernel without ACPI cannot power
off; see [guest-images.md](guest-images.md). `reboot -f` ends the run either
way, as `SystemReset`.

**hvi never reboots a guest.** `SystemReset` ends the process exactly as
`SystemOff` does. Nothing loops around `hvi::boot`. An integration that wants a
reboot calls it again, within the limits the sandbox sets, which
[embedding.md](embedding.md#stopping-a-run-from-the-host) describes.

### Signals and the terminal

`SIGTERM`, `SIGINT` and `SIGHUP` stop the run. hvi stops the vCPUs, joins its
threads, closes the ledger and restores the terminal, and then ends by the
signal it received, so a shell reports status 128 plus the signal number and a
service manager sees the process end by that signal. The guest is not asked to
shut down first. If the stop does not complete, another of these signals, one
second or more after the first, restores the terminal and ends hvi at once by
that signal, and the ledger loses the records not written yet. One that arrives
sooner, such as a copy a wrapper script forwards, has no effect. A signal hvi
starts with ignored, such as `SIGHUP` under `nohup`, stays ignored.

In raw mode the terminal sends Ctrl-C to the guest as a byte, so `SIGINT`
reaches hvi only from `kill` or when stdin is not a TTY.

hvi uses one signal internally, `SIGRTMIN` on Linux and `SIGUSR1` on macOS. It
breaks a vCPU out of `KVM_RUN` on the Linux backends and ends the console
reader's read of stdin when the run stops. It is not a control interface.

hvi puts the terminal into raw mode when stdin is a TTY and restores it when the
boot returns. The restore discards input the guest did not read. hvi also
restores the terminal when any other signal ends the process, such as a crash,
an abort, a syscall the seccomp filter refuses or `SIGQUIT`. The process then
ends by that signal, with a core dump where that signal's default makes one and
the core size limit (`ulimit -c`) allows it.

On Linux the core dump leaves out guest RAM. It can still hold data a device
copied out of guest RAM into hvi's own buffers, such as disk blocks and network
frames. On macOS a binary signed without `get-task-allow` writes no core dump,
and `hvi.entitlements` does not grant that entitlement. A build that carries it
writes a core dump holding all of guest RAM when it runs with `--no-sandbox` or
crashes before it enters the sandbox. Once hvi has entered the sandbox, the
sandbox refuses the write. A crash still leaves a report with each thread's
stack in `~/Library/Logs/DiagnosticReports`, or in
`/Library/Logs/DiagnosticReports` for hvi run as root.

CAUTION: `SIGKILL` cannot be handled. If hvi is killed with it, the terminal is
left in raw mode. Run `stty sane` or `reset` to recover it.

### Console output

The guest's console output reaches stdout through a filter. It passes text and
the C0 controls a console uses, except ENQ. Of the escape sequences, it passes:

- cursor movement and position, saving and restoring the cursor, and the
  cursor's style;
- erasing, inserting and deleting characters and lines, scrolling, the scrolling
  region, moving by tab stops, repeat and insert mode;
- colors and attributes (SGR);
- the G0 to G3 character sets (ASCII, UK and DEC line drawing) and the keypad
  mode;
- the DEC private modes for cursor keys, reverse video, origin, autowrap, cursor
  blink and visibility, the alternate screen and bracketed paste;
- the soft reset (DECSTR).

`csi_allowed` and `DEC_MODES` in `src/terminal/filter.rs` are the full
definition. The filter drops every other escape sequence, every OSC, DCS, APC,
PM and SOS string, every C1 control, and ENQ. That includes the hard reset
(RIS), erasing the scrollback (`CSI 3 J`) and setting or clearing tab stops
(HTS, TBC), which would change the terminal after hvi exits. Bytes that are not
valid UTF-8 are shown as U+FFFD.

A guest therefore cannot set the window title, write the clipboard, draw a
hyperlink or enable mouse reporting. A guest program that asks the terminal a
question, such as a cursor position report or its device attributes, gets no
answer. When hvi restores the terminal at exit, it discards the input the guest
did not read.

### Ctrl-]

`Ctrl-]` (0x1d) is the plugin request key, and it is intercepted **only when a
plugin is attached**. With no plugin it is sent to the guest as an ordinary
byte.

Only `--dump-memory` acts on it. With `--trace-io` alone the key is
intercepted and nothing happens, because `IoTrace` does not implement the
`on_request` hook.

## Startup output

Every backend logs what it set up on stderr before the guest runs. On macOS:

```text
booting Image with 1024 MiB ...
[hvi] 2 vCPU(s)  GICD 0x8000000+0x10000  GICR 0x80a0000+0x2000000  UART 0xc000000
[hvi] virtio-blk[0]: /path/to/disk.img (rw, serial disk0)
[hvi] virtio-net: built-in stub stack (guest 10.0.2.15, gw 10.0.2.2, DHCP; no egress, no inbound)
[hvi] open-file limit: 16384
[hvi] virtio-fs: the exports may hold 16178 of the VM's 16384 open files together; hvi reserves 206 for itself
[hvi] virtio-fs[0]: /path/to/share as "code" (read-only)
[hvi] event ledger: /path/to/ledger.ndjson
[hvi] seatbelt: on (deny default)
```

`[hvi] open-file limit:` appears only on macOS, and only when at least one share
is configured, because the first share's setup prints it. The number is what the
process can really hold: the soft `RLIMIT_NOFILE` or the kernel's
`kern.maxfilesperproc`, whichever is lower. `hvi boot` sets its soft and hard
limits to `--max-open-files` before it boots, so the number is no more than
that.

The line after it gives the budget of open files that the VM's shares draw on
together: the VM's open-file limit, less what hvi reserves for itself. The
reserve covers hvi's own descriptors, those of each disk and each share, and
those of the vsock worker and of the connections the agent socket may relay.
When the process's limit is smaller than the reserve and 64 for the shares,
another line says so, and the shares get 64 anyway. When `--max-open-files`
itself is that small, the boot fails before it sets anything up and names the
least value that works. A VM with no share fails the same way below the reserve.

On a clean stop, macOS reports each share's peak handle count, and repeats the
budget:

```text
[hvi] virtio-fs[0]: peak 1 guest handles; the VM's exports may hold 16178 open files together
guest stopped: SystemOff
```

On Linux x86-64 the line after `booting` names the irqchip, `split` or `kernel`,
the kernel's format and its entry point:

```text
booting bzImage with 1024 MiB ...
[hvi] 2 vCPU(s)  irqchip split  bzImage entry@0x100200
```

## vCPU limits

hvi has three caps. On Linux/arm64 a vGICv2 host takes at most 8 vCPUs:

```text
this host offers only vGICv2, which supports at most 8 vCPUs (asked for 16)
```

A vGICv3 host takes at most 507, since each vCPU adds a redistributor frame from
a fixed base and the frames must end below the UART:

```text
512 vCPUs would push the GIC redistributors into the UART at 0xc000000; at most 507 fit
```

An x86-64 guest takes at most 254, since the MP table and the ACPI tables give
each vCPU a one-byte APIC id and the IOAPIC the next one:

```text
x86-64 supports at most 254 vCPUs (asked for 300)
```

macOS has no hvi-side cap. An over-large `--cpus` there spawns that many
threads, and the run then fails with exit 1 and `hvi: vcpuN: vcpu_create
failed`. The absence of a cap is not unlimited capacity.

## See also

- [first-boot.md](first-boot.md) for the sequence.
- [storage-and-sharing.md](storage-and-sharing.md), [networking.md](networking.md),
  [observability.md](observability.md) for what each group of flags does.
- [embedding.md](embedding.md) for the same surface as a `BootConfig`.
