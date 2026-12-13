# Security model

To report a vulnerability, read [SECURITY.md](../SECURITY.md). This page
describes what hvi defends, how, and what it leaves open.

## The boundary

hvi assumes the guest is hostile. The boundary it is built to hold is the one
around the guest: keep it inside its own VM, away from the host, and away from
every other sandbox on the same machine.

Two mechanisms hold that boundary, and they are not the same thing.

**VM isolation** is the hypervisor's. The guest runs at EL1 or in VMX
non-root, reaches only the memory hvi mapped for it, and every device access
leaves the guest.

**Process confinement** is hvi's own. The VMM confines itself before it
services guest I/O, so a bug in a device backend does not start with the
host's full syscall surface behind it. This is defence in depth. It narrows
the consequences of a bug in hvi. It does not prevent one.

## What the guest can reach

Everything a hostile guest can touch, it touches through hvi:

| Surface | Exposure |
| --- | --- |
| virtio device registers | Parsed on the vCPU thread, from guest-controlled memory. |
| Descriptor chains and buffers | Guest-controlled indices and lengths, bounds-checked against guest RAM. A disk's chains are parsed on its worker thread, the NIC's on the NIC's worker thread and the vsock device's on its worker thread. |
| IOAPIC registers (x86-64, split irqchip) | Parsed on the vCPU thread. A redirection entry whose MSI changes becomes a `KVM_SET_GSI_ROUTING` call. |
| virtio-blk backing file | Whatever `--disk` names. |
| virtio-fs shares | The exported tree, read-only or read-write. |
| Network frames | Parsed by the built-in stack, or relayed without the guest's virtio-net header. |
| vsock | Bytes relayed to whatever listens on `--agent-sock`. |
| Serial console | Bytes written to hvi's stdout, often the operator's terminal. |

A writable share and the agent socket are the two that hand the guest reach
into host state on purpose. Choose both deliberately.

The console reaches the operator's terminal, and a terminal acts on escape
sequences. Some of them write the clipboard, draw hyperlinks or set the window
title. Others make the terminal answer on its input side, which hvi forwards to
the guest, and an answer still queued at exit would reach the operator's shell.
hvi writes console output through a filter that passes text and an allowlist of
escape sequences for the display, and drops the rest. When it restores the
terminal at exit, it discards the input the guest did not read. The allowlist
is in [cli.md](cli.md#console-output).

## Confinement

On by default. `--no-sandbox` turns it off, for debugging a run the profile or
the filters break. On Windows the confinement is a lockdown of the process
(`sandbox::lockdown`): a job object that allows one process and no
user-interface objects (the process limit alone when hvi already runs in a
job that refuses a nested one with UI limits), a token with every privilege
but `SeChangeNotifyPrivilege` removed, protected DACLs on the process, its
threads and the token's default DACL, and mitigation policies that disable
the win32k system calls, child processes, dynamic code, extension point DLLs
and images that are remote or not signed by Microsoft. The run logs
`[hvi] lockdown: on`. `hvi sandbox-selftest` proves each refusal on Windows;
see [windows-whp.md](windows-whp.md).

The DACLs let another process of the user wait for hvi, read its image name
and exit code, and end it, which is what hull needs, and nothing else: it
cannot read or write hvi's memory, start a thread in it, take its handles or
change a thread's registers. An OWNER RIGHTS ACE keeps the user from
rewriting the DACL. Two hvi sandboxes of one user are therefore closed to each
other.

The lockdown alone leaves file, registry and socket access at what the user's
token allows, and the process can open other processes of the user. So on
Windows `hvi boot` also runs in an AppContainer made for the run
(`sandbox::appcontainer`). The outer hvi creates the profile, grants the
container's SID access to each path the command line names and to nothing
else, starts the same command line in it with the `hypervisorPlatform`
capability (which the hypervisor device's DACL admits), waits for it, and
revokes the grants and deletes the profile when the copy exits. The run logs
`[hvi] appcontainer: <profile>` and the lockdown line says the run is in an
AppContainer. `HVI_APPCONTAINER=0` boots with the lockdown alone; so does a
Windows whose hypervisor admits no container, and so does a run whose
standard handles include a console, and the log says which. The copy gets a
console of its own and never the user's: a process attached to a console can
put keystrokes into its input buffer, which the user's shell would read. What
the container changes:

- A file or registry key is reachable only when its DACL names the container,
  or every container (`ALL APPLICATION PACKAGES`, as most of `C:\Windows`
  does). The grants are the kernel and initramfs (read), each disk (read, or
  read and write), each export (the tree), the gateway's socket file, and the
  ledger and trace files, which the outer hvi creates. None is on a directory
  the run would add files to: the outer binds the agent socket, and the copy
  inherits the listening socket.
- Other processes of the user are closed to it, since their default DACLs do
  not name the container: a compromised hvi cannot read their memory or start
  a thread in them.
- It holds no network capability. The gateway it joins is an AF_UNIX socket
  file, which is a file grant.
- An elevated run keeps the Administrators group and High integrity, which no
  longer widen its access: an object has to name the container as well.

A grant is an ACE in the path's DACL. An export's is propagated to every entry
below it, at start and again at the revoke, which costs about 0.3 ms a file
(6 s for 20,000 files). A run that is killed before it revokes leaves its
grants and its profile; the record it wrote first, in
`%LOCALAPPDATA%\hvi\appcontainer`, lets the next run revoke them. `hvi
sandbox-selftest` proves, in a fresh container, that a file of the user's that
was not granted cannot be read, a file cannot be created beside it, and the
process that started it cannot be opened for `PROCESS_VM_READ`, while the
granted file can be read; that the probe's job ends it with its last handle;
and that the revoke leaves no ACE for the container on the granted file.

On Windows a socket file that hvi binds (`--agent-sock`) gets a protected DACL
for the user and SYSTEM before the listen, and hvi refuses to connect to a
`--net-gateway` socket file that is not owned by the user, Administrators or
SYSTEM. Neither holds against a user who can replace files in the socket's
directory, so keep the sockets in a directory only you can write, such as one
under `%LOCALAPPDATA%`.

Once a run turns it on, it stays on for the life of the
process, since a Seatbelt profile cannot be left and a seccomp filter cannot be
removed from a thread. A process that embeds hvi and runs a sandboxed guest
cannot run a later one with the sandbox off: `boot` refuses that run. On macOS
the profile also refuses what a later sandboxed run sets up, so `boot` refuses
every later run there.

Each backend prints what it installed, so a host where confinement did not
happen says so:

```text
[hvi] seatbelt: on (deny default)
[hvi] seatbelt: OFF (--no-sandbox); the VMM keeps full host authority
```

### macOS: Seatbelt

One process-wide profile, entered once every host resource is open and before
the first I/O thread or vCPU starts. It is deny-default, with one static allow
rule for `file-ioctl` on `/dev/tty`, plus one rule per virtio-fs export by
resolved root path: `file-read*` for a read-only share, `file-read* file-write*`
for a writable one.

A writable export adds one more: `system-fsctl` for the single command
`FSIOC_SYNC_VOLUME`, which is how SYNCFS writes out the export's volume
(`fsync_volume_np(3)` on the export root's descriptor). It is a command
filter, not a path filter, so the process can ask any mounted volume to write
out what it already holds, whatever its file grants. Seatbelt checks this
fsctl per mount, so a path filter on the rule denies every call. The process
can issue no other fsctl command number, and the grant is absent when every
export is read-only. The rule matches the command's group and number only,
so every encoding of `('A', 1)` reaches the filesystem. APFS answers `ENOTTY`
for the ones that are not the sync.

Because it is process-wide and goes up before any vCPU exists, no thread
touches guest data unconfined.

### Linux: seccomp-bpf

An allowlist per kind of thread, in `src/sandbox/seccomp/allowlists.rs`,
installed by each thread for itself:

| Filter | Covers |
| --- | --- |
| `vcpu` | the vCPU threads, which serve the guest's MMIO and port exits |
| `block` | each disk's worker thread, which parses the disk's descriptors and runs its requests |
| `net` | the NIC's worker thread, which parses the guest's frames and moves them to and from the tap, the gateway or the built-in stack |
| `vsock` | the vsock device's worker thread, which parses the guest's packets, accepts the connections on the agent socket and relays each |
| `vmm` | the thread that calls `boot`, the other host-side I/O threads, the threads a plugin starts with `VmHandle::spawn`, the stop-signal thread and the ledger writer |

The stop-signal thread starts in the first run after a call to
`hvi::signal::stop_on_signals`, once that run's filters are armed, and installs
the `vmm` filter as its first act. It outlives the run and stays filtered. When
that first run has the sandbox off, the thread starts unfiltered, and installs
the filter the first time a stop signal wakes it in a later run with the sandbox
on.

The ledger writer starts when `boot` opens the `--events` file, before the
filters are armed. Before each write it checks whether they are armed, and
installs the `vmm` filter once they are, so only a write under way as they are
armed runs unfiltered. The `vmm.start` record wakes it before any vCPU thread
starts.

`vcpu` is a strict subset of `vmm`. The vCPU thread parses MMIO, and a disk's
requests run on the disk's worker, so `vcpu` allows no read or write at an
offset, no seek and no file sync. `block` is a subset of `vmm` too, apart from
`preadv` and `pwritev`, with which a worker reads and writes a request's data
straight between the backing file and guest RAM. `net` allows nothing `vmm` does
not, and no write to a file at an offset, no connection and no thread. `vsock`
adds only the calls of its poll to what `vmm` allows, and allows no thread, no
new socket and no descriptor passing. No list allows `clone` or `clone3`: every
thread of a run exists before the first filter goes in. Tests check these rules.
Every filter uses a default action of `trap`, so an off-list syscall raises
`SIGSYS` and kills the process.

`block`, `net` and `vsock` allow `ioctl` only for the requests a worker makes:
`FIONBIO` on `vsock`, which puts an accepted connection in non-blocking mode,
`KVM_IRQ_LINE` on x86-64, which raises the device's interrupt with the in-kernel
irqchip, and `TCGETS`, `TCSETS`, `TCGETS2`, `TCSETS2` and `TCFLSH`, which the
fatal-signal handler and the panic hook make from whichever thread they run on
to restore the terminal. Which of `TCGETS`, `TCSETS`, `TCGETS2` and `TCSETS2` a
restore makes depends on the libc. The rule matches the request number, not the
descriptor. A syscall with a rule per request counts once in the table.

No list carries an open syscall (`openat`, `openat2`, and on x86-64 `open`). A
glibc build also installs, on every filtered thread and before the allowlist, a
filter that fails those with `EPERM`, and adds them to the allowlist it
compiles. glibc's malloc opens `/proc/sys/vm/overcommit_memory`,
`/sys/devices/system/cpu/online` and `/proc/stat` on its own, from whichever
thread is allocating or freeing, and copes with each open failing. The open is
refused rather than trapped, and the process still opens nothing. A musl build,
whose malloc opens no file, installs the allowlist alone.

In the `vmm` and `vcpu` lists the `ioctl` rule refuses `TIOCSTI` and `TIOCLINUX`
on any descriptor, and a refused request traps like an off-list syscall.
`block`, `net` and `vsock` allow neither. Each request can push bytes into a
terminal's input, and the process shares the operator's terminal. The kernel's
own checks vary by host. Its `TIOCSTI` check depends on
`dev.tty.legacy_tiocsti`, and neither check applies to a caller with
`CAP_SYS_ADMIN`.

Each filter serves both architectures. `poll` and `epoll_wait` are the syscalls
that differ, because aarch64 has neither. x86-64 has `poll` and `ppoll`, and
aarch64 has `ppoll` alone. `vsock` has `epoll_wait` on x86-64 only, beside
`epoll_pwait`. The `KVM_IRQ_LINE` rules of `block`, `net` and `vsock` are on
x86-64 only.

Failure behaviour differs by install site, and all three fail closed:

- A list that will not compile refuses the boot, before any thread is spawned.
- A worker thread that cannot install its filter prints `[hvi] FATAL` and
  aborts the process.
- The thread that calls `boot` installs its own filter after the vCPUs are
  running, so a failure there stops the guest, waits for every thread and
  returns the error from `boot`.

### `HVI_SECCOMP=log` turns enforcement off

The variable changes every filter's mismatch action to `log`. The kernel then
**permits** the off-list syscall and records it. This is not a softer
enforcement mode. It is no enforcement, with logging. A glibc build still
refuses an open under it, without a record.

Use it to find a syscall a distribution needs, by reading `dmesg` or the audit
log while the VMM keeps running. Never run a workload with it set. The
seccomp selftest refuses to run under it, because every denial would become a
log line and the test would prove nothing.

`--no-sandbox` and `HVI_SECCOMP=log` are both out of scope for a
vulnerability report.

## The selftests

```sh
hvi sandbox-selftest    # macOS
hvi seccomp-selftest    # Linux
```

The Linux selftest runs its `KVM_IRQ_LINE` probes, one for `block` and one for
`net`, on x86-64 only. A glibc build expects the open probes, one per filter, to
fail with `EPERM`, and a musl build expects every denial to raise `SIGSYS`.

Both install the profile or the filters that actually ship and check both
directions: what a confined thread must keep, and what it must lose. Neither
needs a hypervisor or privileges, so a runner that cannot boot a guest can
still fail a bad list.

```text
  [ok  ] want denied   open an outbound TCP socket    refused (permission denied)
  [ok  ] want allowed  write to a file opened before entry    succeeded
sandbox selftest: every probe matched the profile
```

These are checks of specific allowed and denied actions. A passing selftest
says those probes behaved as the profile says. It is not proof that the
sandbox is secure.

## What confinement does not do

- **It does not drop privilege.** There is no uid, gid or capability change
  anywhere in hvi. The process keeps the identity it was started with.
  Confinement narrows what it may ask the kernel for, nothing else.
- **It does not cover a thread a plugin starts outside `VmHandle::spawn`.** Such
  a thread starts in `on_attach`, before the Linux filters are armed, and stays
  unfiltered. A thread started with `VmHandle::spawn` installs the `vmm` filter
  as it begins, as the memory-dump plugin's `--dump-after` timer does.
- **It constrains syscall arguments only for `ioctl`.** The `block`, `net` and
  `vsock` filters limit `ioctl` to the requests their threads make. The `vmm`
  and `vcpu` filters refuse `TIOCSTI` and `TIOCLINUX` and allow every other
  `ioctl` request. `sendmsg` is unconstrained under `vmm` and `vcpu`. Every
  `ioctl` request that is allowed, in any filter, reaches every descriptor the
  process already holds.
- **It does not remove the risk of an escape.** It reduces what an escape
  reaches first.

## Out of scope

- A guest that wastes or hangs **its own VM**. The guest owns what it was
  given.
- Host resource exhaustion that follows from limits the operator chose, such
  as running many VMs with no bound on memory.
- Anything under `--no-sandbox` or `HVI_SECCOMP=log`.
- A local user who can open the `--events` file. The ledger's lock is advisory,
  so such a user can hold it and refuse the next run at that path, and can read
  what the guest did. Keep the file where only trusted readers can open it, as
  [observability.md](observability.md#the-event-ledger) says.
- Side channels that come from sharing microarchitecture, such as speculative
  execution and cache timing. They are real, and they are the platform's to
  mitigate.

## Maturity

hvi has had no external security audit, and no part of it has been through
formal verification. CI boots every backend on real hardware and runs the
confinement selftests on both hosts. That is testing, not assurance.

Weigh that before you put something valuable behind it.

## See also

- [limitations.md](limitations.md) for the known limits, including the ones
  with security consequences.
- [storage-and-sharing.md](storage-and-sharing.md) before exporting a writable
  directory.
- [seccomp-allowlists.md](seccomp-allowlists.md) to change an allowlist.
