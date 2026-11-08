# hvi seccomp-bpf allowlists

The lists are constants in `src/sandbox/seccomp/allowlists.rs`, compiled into
filters by `src/sandbox/seccomp/mod.rs` and installed per thread. The reasoning
behind the design lives in the module docs of `mod.rs`; this file covers what
you need to change a list safely.

## How a list is written

A list is an array of rules. A rule takes the syscall's number from libc's
constant, under a comment that says why the call is there:

```rust
// The ledger writer.
Rule::syscall(libc::SYS_pwrite64),
```

A rule can also match the request of an `ioctl`. In a release build no other
rule matches an argument. Each `ioctl` rule of `block`, `net` and `vsock` allows one request,
which comes from libc's constant, or is built as the header builds it where libc
has none:

```rust
// The terminal restore of the fatal-signal handler and of the panic hook:
// tcsetattr.
Rule::ioctl(libc::TCSETS),
```

The one `ioctl` rule of `vmm` and `vcpu` allows every request but `TIOCSTI` and
`TIOCLINUX`:

```rust
Rule::ioctl_except(TERMINAL_INPUT),
```

A request is compared in its low 32 bits. The module docs of `mod.rs` say why.

The rules of one syscall are joined, so the syscall is allowed when any of them
matches. A call that matches no rule traps like an off-list syscall. A list
states a syscall once, or once per request it allows, and a test holds that.

A thread's filter allows the base and the list of its kind of thread. The base
is the calls a thread makes whatever it serves: those of the Rust runtime and
the allocator, of the locks, of the signal handlers and of the panic hook.
`ioctl` is not in it, since each list states which requests it allows, and
neither are `read` and `close`, which a thread makes on what it serves. Where a
kind of thread has a reason of its own for a call of the base, or the call is
only a safety net for it, the doc comment of its list says so.

The base and each list serve both architectures. An entry only one of them has
is behind a `cfg`. `poll` and `epoll_wait` are the syscalls that differ, because
aarch64 has neither. x86-64 has `poll` and `ppoll`, and aarch64 has `ppoll`
alone. `vsock` has `epoll_wait` on x86-64 only, beside `epoll_pwait`. The
`KVM_IRQ_LINE` rules of `block`, `net` and `vsock` are the other entries behind
a `cfg`, on x86-64 only.

A filter per kind of thread:

- `vcpu` is the tight one, for the vCPU threads. A vCPU thread serves its MMIO
  and port exits, so the virtio-mmio transport, the vhost-user handover and the
  legacy devices run there. A disk's requests run on the disk's worker, so
  `vcpu` allows no read or write at an offset, no seek and no file sync.
- `block` covers each disk's worker thread, which parses the disk's descriptors
  and runs its requests against the backing file. It alone allows `preadv` and
  `pwritev`, which move a request's data between the backing file and guest RAM.
- `net` covers the NIC's worker thread, which parses the guest's frames and
  moves them to and from the tap, the gateway's socket or the built-in stack. It
  allows nothing `vmm` does not, and no write to a file at an offset, no
  connection and no thread.
- `vsock` covers the vsock device's worker thread, which parses the guest's
  packets, accepts the connections on the agent socket and relays each. Beside
  what `vmm` allows it has only the calls of its poll, `epoll_ctl` and the wait.
  It allows no thread, no new socket, no eventfd and no descriptor passing.
- `vmm` covers the thread that calls `boot`, the other host-side I/O threads,
  the threads a plugin starts with `VmHandle::spawn`, the stop-signal thread and
  the ledger's writer. Every thread of a run is started before the filters go
  in, so `vmm`, like every list, allows neither `clone` nor `clone3`. Only a
  disk's worker makes `preadv` and `pwritev`, so `vmm` does not allow them. It
  keeps `fdatasync` and `fsync`, which only a worker calls, so that `block`
  stays within it apart from those two.

Each list serves both x86-64 irqchip modes. The `KVM_IRQ_LINE` rules of `block`,
`net` and `vsock` serve the in-kernel irqchip only: with the split irqchip, a
worker raises its device's interrupt with a `write` to an irqfd, as it does on
arm64.

## Why these are not Firecracker's lists

Vendoring Firecracker's filters wholesale, with their copyright header, was the
obvious first move. They were measured instead, and that is a deliberate
deviation rather than an oversight.

Firecracker ships `x86_64-unknown-linux-musl.json` and
`aarch64-unknown-linux-musl.json`, musl only, and drives its devices with epoll
and io_uring. hvi's lists were measured on a glibc build. Their lists carry
`epoll_*` for every thread, while only hvi's vsock worker waits with epoll. They
also carry `io_uring_*`, and on x86-64 `open` and `stat`, which hvi never calls.
They omit `statx` and `sched_getaffinity`, without which a glibc Rust binary
does not reach `main`. Copying them would have been simultaneously too loose and
fatally too tight, so no code or list of theirs is included here and no
attribution is owed.

What does transfer is their production experience about the rare paths a single
trace never shows. Entries our own trace did not produce have a comment that
starts with `Safety net:`, and most of those came from reading their lists.

The musl build shares the lists. musl can reach a different syscall than glibc
for the same library call, so `hvi seccomp-selftest` run on the musl binary is
the check for that.

## The files glibc opens by itself

No list carries an open syscall (`openat`, `openat2`, and on x86-64 `open`).
glibc's malloc opens two files on its own, from whichever thread is allocating
or freeing at the time: `/proc/sys/vm/overcommit_memory` the first time the heap
of a thread's arena shrinks, and `/sys/devices/system/cpu/online`, falling back
to `/proc/stat`, when a thread needs a new arena while more than eight exist. It
copes with each open failing, so a glibc build installs, on every thread and
before the allowlist, a second filter that fails those open syscalls with
`EPERM`, and adds them to the allowlist it compiles. The kernel takes the
strictest answer of a thread's filters, so an open is refused rather than
trapped, and the process still opens nothing. musl's malloc opens no file, so a
musl build installs the allowlist alone.

## What a debug build adds

std's debug build calls `fcntl(fd, F_GETFD)` before it closes an `OwnedFd`, to
assert the descriptor is open. A vCPU thread closes descriptors when it stops,
and each worker closes what it serves as it exits, so a debug build adds one
rule, `DESCRIPTOR_CHECK`, to `vcpu`, `block`, `net` and `vsock`, under
`cfg(debug_assertions)`: `fcntl` with `F_GETFD` as argument 1. Any other command
traps, and `vmm` already allows `fcntl` whatever the command. A release build
installs none of it, and the list tests leave it out of what they count.

## Changing a list

Adding a syscall is granting a right to a process that parses guest-controlled
data, so the bar is a demonstrated need, not a suspicion:

1. Reproduce the need. `HVI_SECCOMP=log hvi boot ...` installs these same
   filters with the mismatch action changed to `log`, so the kernel lets the
   off-list syscall run and records it (`dmesg`, `auditctl`) while the VMM
   keeps running. That names the syscall. It also means enforcement is off for
   that run, so it is a diagnostic and never a way to operate. A glibc build
   still refuses an open under it, without a record.
2. Add it to the narrowest list that needs it, under a comment that says which
   code path calls it. The base is for a call every thread makes for the same
   reason, and a call added there is granted to the vCPU threads too.
3. `cargo test` -- the unit tests check that every list compiles for the target
   arch, that `vcpu` stays a strict subset of `vmm`, and that `block` does too
   apart from `preadv` and `pwritev`, which only a disk's worker makes, that
   `net` allows nothing `vmm` does not, and that `vsock` adds only the calls of
   its poll. They also check that no list ever gains `open*`, `socket`,
   `connect`, `execve`, `seccomp` or `prctl`, each of which would undo the
   reason the filters go in after setup, and that no list allows `clone` or
   `clone3`. They check that `vcpu` gains no positioned read or write, seek or
   file sync, and which `ioctl` requests `block`, `net` and `vsock` allow. The
   opens a glibc build adds are compiled in by the code, behind the filter that
   refuses them. One more runs the `vmm` and `vcpu` `ioctl` rules of the test's
   own architecture over the refused requests and a few allowed ones, and
   another runs every list's `fcntl` over `F_GETFD` and other commands, which
   tells a debug build from a release one.
4. `hvi seccomp-selftest` -- installs the real filters in child processes and
   checks what survives.
