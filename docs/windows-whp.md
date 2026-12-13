# Windows Hypervisor Platform backend

An exploratory backend runs an x86-64 Linux guest on a Windows host through
the Windows Hypervisor Platform (WHP). This page says what has run where, how
the port is built, and what is missing, with an estimate for each gap.

For the shared design, read [architecture.md](architecture.md). For the limits
of the supported backends, read [limitations.md](limitations.md).

## 1. Status

The backend has run on two hosts.

- **Windows Server 2025 (build 26100)**, in a KVM guest with nested
  virtualization. This is where the current tree runs. A guest boots to
  userspace with 1, 2 and 4 vCPUs. `tools/windows-smoke.ps1` passes its five
  stages: the boot, two vCPUs, the network gateway, a virtio-fs share and the
  agent socket over vsock. `hvi sandbox-selftest` passes every AppContainer
  and lockdown probe. The Windows unit tests pass, the NTFS tests that need a
  real volume among them. A share on `C:` refuses another case of a stored
  name and an 8.3 alias.
- **Windows 11 Home (build 26300)**, bare metal, Intel Core i7-1250U, through
  hull and brig. A run boots in its AppContainer, serves the project share
  both ways, refuses a name that differs from a stored one only in case,
  reaches the network through the gateway, runs `hull exec` through the agent
  socket, and leaves no grant behind after `brig rm`. These runs predate the
  removal of the PIC and the PIT (section 2) and the move to the device
  worker threads. The current tree has not run there.

The first runs found defects that no compile or lint showed: register values
at the wrong alignment, a guest that could not calibrate its TSC, a rename the
Win32 call refused, and, on Windows Server 2025 only, an AppContainer that may
not resolve a share's path to its drive letter (see the AppContainer item in
section 2). Each is fixed and was run again.

CI runs the Windows unit tests on GitHub's `windows-latest`
(`build-and-test.yml`, `test-windows`). They create no partition, so they need
no WHP. The end to end stays on a WHP host, through the smoke script.

What has not run:

- An AMD host, Windows 10, and the current tree on Windows 11.
- `.github/workflows/whp-probe.yml`. Whether a GitHub-hosted Windows runner
  exposes WHP is unknown.
- A real console window for hvi's raw console and `hull exec -t`. The runs
  above were driven over SSH or by hull, with no console.
- `metadata=on` from a guest, ReFS, a cloud or WOF placeholder, and
  `sync_volume` on a real volume. Section 3 has a row for each.

## 2. How the port is built

- **Partition.** `whp/partition.rs` creates one partition with the processor
  count and local APIC emulation in xAPIC mode, so WHP serves the local APICs
  and the IPIs between them. `X64CpuidExit` is on for the leaves in
  `whp/cpuid.rs`. Guest RAM is mapped with `WHvMapGpaRange`.
- **vCPUs.** `Partition::new` creates every vCPU after `WHvSetupPartition` and
  before any thread runs, so an interrupt or a kick never targets a processor
  that does not exist yet. Each vCPU runs on its own thread, through the run
  loop HVF shares (`hypervisor/vcpus.rs`). The boot vCPU is put in long mode
  on the boot thread, before the spawn. The page tables, the GDT and the
  entry registers are the shared ones (`arch/x86_64/longmode.rs` and
  `regs.rs`). `whp/regs.rs` adds what WHP does not set itself, as OpenVMM's
  Linux loader does (`vm/loader/src/linux.rs`): EFER `0xd01` (LME, LMA, SCE
  and NXE), PAT `0x0007040600070406`, and MTRR default type `0xc00` with both
  fixed-range registers set to write-back. APs stay in WHP's reset state for
  the guest's INIT-SIPI.
- **Kick.** `whp/kick.rs` sets a per-vCPU pending flag and calls
  `WHvCancelRunVirtualProcessor`, unless the caller is that vCPU's thread. The
  run loop takes the flag before each entry.
- **Interrupts.** The guest gets the interrupt controllers of KVM's split
  irqchip. WHP's xAPIC emulation serves the local APICs. hvi serves the
  IOAPIC: `devices/legacy/ioapic.rs` is one register file for KVM's split
  irqchip and WHP, generic over `MsiRouting`. On WHP the routing
  (`whp/ioapic.rs`) requests each route as an edge with `WHvRequestInterrupt`,
  fixed or lowest priority, physical or logical. Every line is edge-triggered,
  so the IOAPIC keeps no remote IRR and WHP reports no EOI.
- **No PIC, PIT or PM timer.** The ACPI tables and the MP table are KVM's,
  built by `setup::load_guest`. The MADT has no `PCAT_COMPAT` flag and no
  override for ISA IRQ 0, and the FADT declares no PM timer. `ports::NoPic`
  reads the 8259 ports as 0, so Linux logs `Using NULL legacy PIC`. The guest
  calibrates nothing against a timer it lacks: CPUID gives it the clocks.
- **CPUID.** The partition exits on leaves 0, 1, 6 and 0xe to 0x16, and
  `whp/cpuid.rs` changes WHP's default answer:
  - Leaf 1 gets the hypervisor bit (`cpuid::patch`, shared with KVM). The
    TSC-deadline bit stays as WHP reports it, clear. WHP's xAPIC has no
    TSC-deadline mode, and a guest told it has one writes MSR 0x6e0 and hangs.
  - Leaf 6 gets ARAT, so the APIC timer needs no broadcast.
  - Leaf 0x15 gives the APIC timer's clock
    (`WHvPartitionPropertyCodeInterruptClockFrequency`, 200 MHz on the test
    rig) as the crystal, with the ratio that gives the TSC rate
    (`ProcessorClockFrequency`). The numerator is capped so that the crystal
    in kHz times it fits 32 bits. Linux presets the APIC timer period from it.
  - Leaf 0x16 gives the base and the maximum MHz.
  - Leaf 0 is raised to 0x16 at least, so the guest reads the two leaves.
- **`tsc_early_khz`.** hvi does not pass it on WHP. It makes Linux skip leaf
  0x15, and the guest is then left with no timer. The boot logs
  `[hvi] TSC <khz> kHz, APIC timer <hz> Hz: told to the guest in CPUID leaf
  0x15`, and warns when the command line sets `tsc_early_khz`. hull boots its
  WHP guests without it too, and relies on leaf 0x15.
- **Exits.** Port I/O that is not a string or `rep` access is decoded from the
  exit context and served from the port bus. String and `rep` port I/O and all
  MMIO go through the instruction emulator in `WinHvEmulation.dll`
  (`whp/emulator.rs`), whose callbacks reach the port and MMIO buses through
  the dispatch KVM shares (`hypervisor/guest.rs`). A triple fault is a guest
  reset, which is how Linux reboots when nothing else works. An invalid
  register state fails the run and prints one line with the register dump of
  the stopped vCPU. A field that cannot be read prints `?`. The shape is:

      vcpu0: invalid register state: rip=0x1000000 rsp=0x8ff0 cr0=0x80050033 cr3=0x9000 cr4=0x20 efer=0xd01 cs=0x8/0x0/0xffffffff/0xa09b rflags=0x2

  `HVI_X86_TRACE=1` prints the same line for a triple fault.
- **Host layer.** `src/win32.rs` holds the Win32 pieces the host layer
  shares, one copy each: errors, wide strings, waits, events, job objects, the
  process token, SIDs and the open of an existing file. The parts that differ
  by OS are submodules, as the sandbox's are: `teardown/`, `signal/`,
  `terminal/raw/`, `poll/`, `unix_socket/` and `memory/windows.rs`. Stop, wake
  and run wakers are events in place of eventfds and pipes. A console control
  handler replaces signals, `CancelSynchronousIo` replaces `pthread_kill` for
  the console reader, and console modes replace termios.
- **Waits.** A Windows `Poll` waits with `WaitForMultipleObjects` on handles
  that stay signaled until reset. A Winsock socket is in it by the event its
  network events are selected for. Before each look the poll resets the event
  and asks `WSAPoll` what the socket is ready for, so a socket is ready for as
  long as its state says, as under `poll(2)`. The vsock worker reads each
  socket's recorded events after its wait, as the edges mio reports on Unix
  (`unix_socket::Watch`).
- **Guest RAM.** `SharedRam` is a delete-on-close temp file in `%TEMP%`,
  mapped through vm-memory's Windows `MmapRegion`, which maps private
  anonymous memory or a file. The file is opened with a share mode of 0, so no
  other open by its name succeeds, and is shareable only by handle. It is
  marked sparse before it is sized, so a boot does not take `--mem` of free
  space on the temporary volume. A volume without sparse files still does. A
  file has no sealing. Its pages belong to a file-backed section, so under
  memory pressure guest pages are written to the file on the temporary volume
  rather than to the page file, and a host crash leaves the file behind. A
  pagefile-backed section (`CreateFileMappingW` on `INVALID_HANDLE_VALUE`)
  avoids both and is shareable by handle too. It needs an `MmapRegion`
  constructor from a section handle in vm-memory, and it charges the whole
  length to the commit limit at boot.
- **vm-memory.** vm-memory 0.18.0 stops any Windows build that has its
  default `rawfd` feature on, and three crates ask for it. `[patch.crates-io]`
  takes it from the NOFireAI fork of rust-vmm, pinned by commit: upstream main
  with rust-vmm/rust-vmm#223, `rawfd` on Windows through file handles, and
  #207, which maps a file region's extent and releases a view with
  `UnmapViewOfFile`. A guest of 4608 MiB, with RAM above the MMIO gap, boots
  with it. The patch goes once a vm-memory release carries both.
- **Refusals.** What is not ported is refused up front with a message that
  names the option: vhost-user, `--net-tap`, `--irqchip kernel` (in
  `BootConfig::check`) and `--dump-memory` (in `main.rs`). The seccomp and
  Seatbelt arms are compiled out on Windows.
- **Lockdown.** `sandbox::lockdown` (`sandbox/windows/lockdown.rs`) stands in
  for the seccomp allowlists. Once the run holds everything it opens by name,
  and before the first I/O thread starts, the process enters a job object
  (one active process, no user-interface objects), removes every privilege
  but `SeChangeNotifyPrivilege` from its token, closes itself to other
  processes, and sets the mitigation policies that disable the win32k system
  calls, child process creation, dynamic code, extension point DLLs, and
  images that are remote, low-integrity or not signed by Microsoft. None of it
  can be undone, and a second `enter` in the process returns what the first
  one put in place. When hvi already runs in a job, as it does under hull, and
  the nested job with UI limits is refused, a job with the process limit alone
  is used and the log line says so.

  To close itself, the process sets the token's default DACL, then puts a
  protected DACL on the process object and on each thread it has. The user
  gets `SYNCHRONIZE`, `PROCESS_QUERY_LIMITED_INFORMATION` and
  `PROCESS_TERMINATE` on the process, which is what hull uses to identify,
  wait for and stop hvi. On a thread the user gets `SYNCHRONIZE` with
  `THREAD_QUERY_LIMITED_INFORMATION`. An OWNER RIGHTS ACE with the same rights
  takes the owner's implicit `WRITE_DAC` away, and SYSTEM keeps full access.
  This keeps a compromised hvi out of another hvi of the same user. It does
  not keep this process out of other processes of the user; the AppContainer
  below does. The default DACL also reaches a file a guest creates on a share
  whose directory passes no inheritable ACE down: that file grants the user no
  file rights, and hvi cannot reopen it. An ordinary NTFS tree always passes
  ACEs down.

  `hvi sandbox-selftest` probes each of these before and after the lockdown,
  and the probes pass on Windows Server 2025. With the privileges gone, a
  symlink a guest creates on a share is a WSL-style one, which Win32 programs
  on the host do not follow. An elevated run keeps the Administrators group
  and High integrity with no privileges, and its log line says so. hvi needs
  no elevation.
- **AppContainer.** `sandbox::appcontainer` narrows what the lockdown leaves
  open. `hvi boot` with the sandbox on starts itself again in an AppContainer
  profile made for the run (`hvi.run.<pid>.<start time>`), holding the
  `hypervisorPlatform` capability, which the DACL of `\Device\VidExo` admits
  so the copy can create a partition. Before it does, the outer hvi grants the
  container's SID the paths the command line names: its own image, the kernel
  and the initramfs to read, each disk to read or read and write, each export
  as a tree, the gateway's socket file, and the ledger and the trace files,
  which it creates first. No grant is on a directory the copy would create
  files in. The outer binds the agent socket and the copy inherits the
  listening socket.

  The copy gets a console of its own with no window, never the user's. A
  process attached to a console can put keystrokes into its input buffer for
  the user's shell to read. So a run whose standard handles include a
  console, one in a terminal, boots with the lockdown alone and says so.
  hull's detached runs, which brig uses, have none.

  The outer writes the grants to
  `%LOCALAPPDATA%\hvi\appcontainer\<profile>.json` first. It keeps the copy in
  a job that ends it when the outer hvi ends, and turns a console control
  event (Ctrl+C, Ctrl+Break, `hull stop`'s) into an event the copy waits on.
  Once the copy exits, it revokes every grant, deletes the profile and the
  record, and exits with the copy's code. A run that starts sweeps the records
  of runs that were killed. The grants and revokes of every hvi of the user
  take turns on a lock file in that directory, since each rewrites a whole
  DACL. A path whose DACL the user cannot change, such as a file under
  `C:\Program Files`, is left as it is, and the run opens it only if the DACL
  admits every container. A console close, a logoff or a shutdown is held back
  up to 4.5 s while the copy stops and the grants go. `HVI_APPCONTAINER=0`
  boots with the lockdown alone.

  Windows Server 2025 refuses an AppContainer the drive letter of a volume,
  which `std::fs::canonicalize` asks for. The copy therefore names an export's
  root by its NT path below `\\?\GLOBALROOT` (`config::resolve_export`).
  Windows 11 at build 26300 answers the drive letter.
- **Gateway socket.** `--net-gateway` connects an AF_UNIX stream socket,
  built with socket2 (`Domain::UNIX`) as OpenVMM's `support/unix_socket` does.
  The NIC's worker polls it as it polls a descriptor on Unix (see Waits). The
  connect first opens the socket file as the reparse point and refuses it
  unless it is an AF_UNIX socket file owned by the user, Administrators (the
  owner of what an elevated process of the user creates) or SYSTEM. Smoke
  stage 3 runs it against gvproxy.
- **Agent socket.** `--agent-sock` binds an AF_UNIX stream listener. A stale
  socket file is removed before the bind only if it is a reparse point with
  the AF_UNIX tag and not a directory; any other file stays and the bind fails
  on it. The path is UTF-8, at most 107 bytes, with no NUL. A bind takes no
  security descriptor, and Windows checks a connect against the socket file's
  DACL. So between the bind and the listen the listener gives its socket file
  a protected DACL for the user and SYSTEM, and the bind fails when that
  fails. Winsock reports a half-close as a close, see section 3. Smoke stage 5
  runs it.
- **Shared folder.** `--share-ro`, `--share-rw` and `--fs tag=,path=` are
  served by the in-process virtio-fs server that macOS uses, through a host
  seam in `src/devices/virtio/fs/host/mod.rs`. The macOS arm is
  `host/macos.rs`. The Windows arm is `host/ntfs/`: `open.rs` (the opens and
  the name check), `dir.rs` (listings), `attr.rs` (stat, setattr and the EAs),
  `link.rs` (links, unlink and rename), and `rules.rs`, the host-independent
  rules those apply. It opens every entry with `NtCreateFile` relative to a
  directory handle, and `nt_open` is the only `NtCreateFile` call in the
  crate. A guest path is resolved one component at a time from a directory
  handle, never as a full path below the export root. A component opened for
  no-follow carries `FILE_OPEN_REPARSE_POINT` and `OBJ_DONT_REPARSE`, so the
  host does not follow a reparse point there. The follow reopen of an
  in-place tag (a cloud or WOF placeholder, say) and the root open do not
  carry `OBJ_DONT_REPARSE`, since they must let the in-place tag through. The
  file identity of the follow reopen is compared with the first open, and a
  mismatch is `ELOOP`. The policy that differs by host, such as when a rename
  retries, sits behind hooks in the arms, so `server.rs` carries none of it.

  On NTFS the inode is the low 64 bits of the 128-bit file id, the file
  reference, as lxutil `readdir.rs` 126-129 takes it. Only the file system's
  invalid id (all ones) is refused, per entry, with `EOPNOTSUPP`; the refusal
  is hvi's own addition, since lxutil's `fs.rs` 749 and 771 only copy the id.
  virtio-blk takes the same rule for a disk's identity. On any other file
  system, ReFS and a Dev Drive among them, the low half is not unique per
  file, and the server keys a node by device and inode, so a collision would
  make two files one node. There each 128-bit id goes through a per-volume
  table (`rules::IdTable`). The table gives an id its low 64 bits when no
  other id holds that number, and otherwise the next free number counting
  down from `u64::MAX - 1`. The table only grows, about 48 bytes per entry
  seen on such a volume, since forgetting an id the guest may still hold would
  renumber the file. Which rule a volume gets is decided once per volume from
  its file system name, and a volume whose name cannot be read gets the table.

  Names are escaped, not refused, with lxutil's convention. A character NTFS
  cannot hold (`"`, `*`, `:`, `<`, `>`, `?`, `\`, `|` and the control
  characters) becomes one code point in U+F000 to U+F0FF, and a trailing dot or
  space becomes U+F02E or U+F020, since Win32 on the host drops them. One
  function maps the names both ways, so a guest name round-trips. A guest name
  that would read back as another name is refused: one that already holds a
  code point an escape produces (U+F03A, which stands for `:`, say), or that
  ends in U+F02E or U+F020. Any other code point in that range is stored as
  itself. So no two guest names share a host name, and an on-disk name that
  does not round-trip is not listed. A rooted (`\tools`) or drive-relative
  (`C:tools`) NT symlink target reads as `EPERM`, as an absolute one does. A
  reserved device name (`CON`, `aux.c`) is still refused: NT-relative opens do
  not parse DOS device names, so the host could not use the entry from Win32.
  A lookup of such a name, or of bytes that are not UTF-8, is answered as for
  an absent name (`ENOENT`, or a negative entry under a caching policy), and so
  is a symlink walk through one. Creating, renaming to or linking such a name
  is `EINVAL`. A host component that unescapes to `.`, `..` or a name with a
  NUL (U+F02E, U+F02E U+F02E, U+F000) is not listed, and an NT symlink target
  with such a component reads as `EINVAL`.

  Names are exact, as on Linux. NTFS matches a name without regard to case
  and by its 8.3 short name, and a default Windows forces the case-insensitive
  match on every open, so `xt_connmark.h` would open `xt_CONNMARK.h` and
  `FOO~1.C` a file listed as `foo.config`. Every component open of an entry
  that was already there is therefore followed by a
  `FileNormalizedNameInformation` query, the name NTFS stores (long names, the
  case on disk). A last component that is not the guest's name, unit for unit
  after escaping, closes the handle with `ENOENT` for an open and `EEXIST` for
  an open that may create. A new entry needs no query: NTFS refuses a name
  that collides with any spelling of another entry with
  `STATUS_OBJECT_NAME_COLLISION`, so `O_EXCL`, `mkdir`, `mknod`, `symlink` and
  `link` answer `EEXIST`. A rename checks its new name itself (below). So
  unpacking a Linux tree with two names that differ in case only fails loudly
  on the second with `EEXIST`. The check does not rely on
  `FileCaseSensitiveInformation`, which hvi does not set. A volume that does
  not know the normalized class is asked `FileNameInformation`, the name as
  opened, which is weaker there. The cost is on the hot path: a LOOKUP of an
  existing entry is an open, the name query, two stat queries and a close,
  where the by-name stat (`NtQueryInformationByName`) was one call. A LOOKUP
  of an absent name is still one call, the failed open. The by-name stat is
  kept for names a listing reported, the READDIRPLUS and readahead stats,
  since those are stored exactly so. That the normalized name of a
  hard-linked file is the link it was opened by is unverified.

  Symbolic links are read and created as Linux (LX) reparse points or as
  relative NT symbolic links. An absolute NT symbolic link answers `EPERM`:
  hvi has no `/mnt/<drive>` namespace, and mapping an absolute host path into
  the share would name the wrong entry. On creation, a confined walk opens
  each component with no follow and types the link: a directory target gets
  an NT directory link, a file target an NT file link, and anything else an LX
  link. An NT link needs `SeCreateSymbolicLinkPrivilege` or developer mode.
  When the NT set fails for any reason, the device sets an LX buffer on the
  same entry, so an LX link is never left as a directory. The host never
  follows a link; the guest resolves the target it reads back. Hard links go
  through `FileLinkInformation`, and a directory answers `EPERM`, as `link(2)`
  does.

  Deletes and renames use POSIX semantics where the volume supports them. A
  probe of `FILE_SUPPORTS_POSIX_UNLINK_RENAME` runs once per volume, and a
  remote device counts as unsupported, since SMB reports the flag and refuses
  the operation. A pending delete is `ENOENT` and an entry that cannot be
  deleted `EACCES`.

  A rename opens its new name first, as it is, and applies `rename(2)`'s
  rules, which NTFS does not. An entry stored under another spelling is
  `EEXIST`, since NTFS would replace it, while the source's own name in
  another case (`mv foo Foo`) is a case-only rename. The source itself, or a
  hard link of it, is nothing to do. A directory onto a file is `ENOTDIR` and
  a file onto a directory `EISDIR`. A directory onto an empty directory
  removes that one and then moves, two steps that are not atomic, and onto a
  non-empty one is `ENOTEMPTY`. That probe adds an open, two stat queries, one
  or two name queries and a close to each rename. Before a rename that moves
  a directory the device gives back what it keeps open beneath either end:
  cached directory handles, descriptors parked after RELEASE for every node
  below, and readahead workers reading there, which it waits up to 500 ms for.
  If NTFS still answers `EACCES` or `EBUSY`, every parked descriptor and
  cached directory handle is dropped and the rename is tried once more. A
  handle the guest itself holds open below the directory still fails the
  rename.

  The guest caches attributes for 1 s on a writable share and 60 s on a
  read-only one, so a change made on the host can take longer than that to
  show in the guest (section 3). One second is virtiofsd's `--cache=auto`
  window, chosen because a Windows editor's save is the common host-side
  change. Unix hosts keep 5 s.

  Metadata mode (`--fs tag=,path=,metadata=on`, off by default) keeps the
  guest's mode, uid and gid per entry in WSL's extended attributes `$LXMOD`,
  `$LXUID` and `$LXGID`, each a native-endian 32-bit value, in the layout
  lxutil writes (`fs.rs`, `util.rs`, `xattr.rs`). No handle the server holds
  has EA access, so each read or write reopens the entry with `FILE_READ_EA`
  (and `FILE_WRITE_EA` for a write) through `nt_open`, with an empty object
  name and the entry's own handle as root, as lxutil's `reopen_file` does. No
  guest name is involved. The EA names are fixed constants, and user xattrs
  stay `EOPNOTSUPP`. `$LXMOD` never carries set-user-id or set-group-id: WSL
  reads these EAs on its DrvFs mounts of the same volume, and a guest that
  sets `04755` and owner 0 there could otherwise hand a setuid-root binary to
  a WSL distribution of the host that honors the bit. The guest's whole mode
  is also written to hvi's own EA, `HVI.MODE`, and the two bits are read back
  from it only while its other bits equal `$LXMOD`, so a mode WSL changed
  since does not regain them. From Win32 the four EAs show with `fsutil file
  queryea <path>`. The share's volume must keep EAs, or attach refuses
  `metadata=on` and names the volume. The read-only attribute still follows
  the owner write bit. The EA round trip through the reopen runs in the
  Windows unit tests on an NTFS temp file. No guest has run with
  `metadata=on`. macOS always keeps the mode and owner in its own xattr, so
  `metadata=on` is refused there.

## 3. Gaps

Estimates are engineer-days for one engineer who knows the code, as a range,
and each states the assumption it rests on. Items marked unverified need a
Windows host first, and their estimate covers finding out and fixing what the
first run shows. The Kind column is as in [limitations.md](limitations.md):
Design is a choice, Defect is something that should work and has not been
shown to, Platform is imposed from outside hvi.

| Gap | What is missing | Estimate | Kind |
| --- | --- | --- | --- |
| TSC unstable with 2 or more vCPUs | With 2 or 4 vCPUs Linux marks the TSC unstable and falls back to `refined-jiffies`; with 1 vCPU it keeps `tsc`. Seen on the nested Server 2025 rig, so it may be nested-only. Next: a bare-metal check, and the Hyper-V reference TSC page as the guest's clocksource. | 2-5 days, assuming the reference page is enough and WHP serves it without the rest of the Hyper-V set | Defect |
| Half-close on the agent socket | Winsock reports a host's half-close of an AF_UNIX socket as a full close: `WSAPoll` sets the hangup for both, and a read gives 0 for both. So a client that shuts down its write side and then waits for the guest's reply gets `OP_RST` and no reply. Close the connection only once the reply is read. `a_half_close_reads_as_a_close` in `unix_socket/windows.rs` pins this. | none in hvi; it would need a Windows release that reports the two apart | Platform |
| Symbolic links and hard links from a guest | `symlink_at` writes an NT symbolic link, or an LX link when the privilege is missing, and `host_link` creates a hard link through `FileLinkInformation`. An NT link needs `SeCreateSymbolicLinkPrivilege` or developer mode, and without either the guest gets an LX link that Win32 does not follow. A target with an empty or `.` piece (`./a`, `d/`, `a//b`) is always an LX link, so `readlink` returns the bytes the guest wrote. LX version 1 links (target in the file data) are refused with `EIO`. No guest has made either kind on Windows. | 1-3 days to drive them from a guest, assuming the privilege and the LX fallback behave as the reparse rules say | Design |
| Modes and owners (`metadata=on`); user xattrs stay `EOPNOTSUPP` | With `metadata=on` the mode, uid and gid live in WSL's `$LXMOD`, `$LXUID` and `$LXGID` EAs, read and written through a reopen with `FILE_READ_EA` and `FILE_WRITE_EA`. Set-user-id and set-group-id are kept out of `$LXMOD`, in hvi's `HVI.MODE`. The EA round trip runs in the unit tests; no guest has used it. Without it only the read-only bit is stored and the owner is the share's `uid=`/`gid=`. User extended attributes are `EOPNOTSUPP`, and `listxattr` is empty. | 1-3 days to run it from a guest and fix what that shows | Design |
| `mknod` | `mkfifo_at` answers `EOPNOTSUPP`, so a guest cannot create a FIFO, a device node or a socket on a share. | 1-2 days, assuming the refusal is the intended answer | Design |
| File locks | Locks are guest-local. INIT negotiates the lock flags off on the NTFS arm (`HOST_LOCKS` is false), so `flock` and `fcntl` locks are not offered. Two guests on one share do not see each other's locks. | 4-7 days, assuming `LockFileEx` on a byte range is enough to back `SETLKW` | Design |
| `SEEK_DATA` and `SEEK_HOLE` | `lseek_hole` answers `ENOSYS` for both, and the guest falls back to a generic seek that treats the whole file as data. | 1-2 days, assuming the generic fallback is correct for every file the guest opens | Design |
| Names that differ only in case | Every open of an existing entry checks the name NTFS stores against the guest's, so another case or an 8.3 short name is `ENOENT` to an open and `EEXIST` to a create or a write. A share on `C:` runs this from a guest. Left: two names that differ only in case cannot both exist in one directory, since `FileCaseSensitiveInformation` is not set; a LOOKUP of an existing entry costs an open and three queries where it was one by-name query; and that the normalized name follows the hard link a handle was opened by is unverified. | 1-2 days to measure the lookup cost | Design |
| Share cache staleness | A change made on the host to a file in a share, such as a Windows editor's save, shows in the guest only when the attribute cache expires: 1 s on a writable share, 60 s on a read-only one, and up to twice that for a prepared stat (`server.rs`). `cache=none` on `--fs` turns the cache off, at the cost of a round trip per call. | 1 day to measure the delay on a real volume | Design |
| ReFS (unverified) | A volume that is not NTFS has its 128-bit file ids mapped to unique inodes through a per-volume table, so a low half two ids share does not make them one node. The table grows with the entries seen and is never pruned. Not run on a ReFS volume or a Dev Drive. | 1-2 days to confirm on a ReFS volume | Platform |
| Cloud and WOF placeholders | A cloud-files or WOF placeholder is a reparse point whose tag puts the data in place. It is reopened and its identity checked, and the hydration that the open triggers has not been tried on a real provider. | 2-3 days to find out what the first run shows | Defect |
| Rename and rmdir of a directory with open descendants | NTFS refuses to rename or remove a directory while a file below it is open, so the guest sees `EBUSY`, `ENOTEMPTY` or `EACCES` (`STATUS_ACCESS_DENIED`) where Linux would succeed. Before a directory rename the device gives back its own handles below either end and retries once after dropping every kept handle. A handle the guest holds open is not evicted, and rmdir does none of this. | 2-4 days, assuming the request layer can defer the rename, or the guest tolerates the error | Platform |
| `sync_volume` reach (unverified) | `syncfs` reaches the volume only through `sync_volume`, a flush of the export root's handle. A guest that depends on `syncfs` for durability may see the wrong ordering. | 1-2 days to check against a real volume | Defect |
| vhost-user | Linux-only: the daemon's socket is a Unix socket and the guest memory is shared by fd. Needs AF_UNIX plus a way to hand the daemon the RAM section. | 8-12 days, assuming a daemon exists for Windows; none is known | Platform |
| Confinement of file, process and object access | `hvi boot` starts itself again in an AppContainer made for the run, granted the paths its command line names. Left: an export's grant is propagated through its tree at start and revoked the same way at the end (about 0.3 ms a file); a run that is killed leaves its grants until the next run revokes them; the job has no memory or handle limits. | 2-3 days for a grant per export that persists, if the propagation cost is not accepted | Design |
| tap | `--net-tap` is refused. Needs wintun or an HCN endpoint, and a frame loop beside the Linux one. | 6-10 days, assuming wintun and its signed driver may be shipped | Platform |
| `--dump-memory` and RAM sharing with out-of-process plugins | `VmHandle::ram_fd` and `MemoryDump` are unix-only, since a plugin maps the RAM object by fd. On Windows the object is a delete-on-close file, and a second process needs a duplicated handle or a named section. | 5-8 days, assuming handle inheritance into a spawned plugin process is enough | Design |
| Pause notices (unverified) | Partition time is suspended while the vCPUs are parked for a pause and resumed with them (`Kick::guest_paused`, once per transition), so the guest's TSC and reference time do not jump. `WHvSuspendPartitionTime` needs Windows 10 1903 or newer; an older Windows logs one failure and the run goes on. Modeled on OpenVMM's `set_time_frozen` (`vmm_core/virt_whp/src/lib.rs`). No pause has run on Windows. | 1-2 days to confirm | Design |
| Hyper-V enlightenments (open, product decision) | WHP serves the Hyper-V leaves and frequency MSRs when the partition sets `WHvPartitionPropertyCodeSyntheticProcessorFeaturesBanks` (OpenVMM `lib.rs` 1634-1712). Linux would then detect `Microsoft Hv` and take its clocks from the Hyper-V MSRs. It also carries the reference TSC page of the first row. | 2-4 days once decided | Design |
| An own instruction emulator in place of WinHvEmulation.dll | String and `rep` port I/O and MMIO go through `WinHvEmulation.dll` (section 2). A decoder owned by hvi would drop the dependency on the DLL's coverage and its callback shape. Not started. Plain 32-bit MMIO moves without the emulator are a follow-up on their own. | 10-15 days, assuming the decoder covers the instructions the virtio-mmio drivers and the serial console use | Design |
| Cancel outside a run | `WHvCancelRunVirtualProcessor` called while the vCPU is not inside `WHvRunVirtualProcessor` is documented to cancel the next run, which nothing here has verified. The kick relies on the pending flag being read before each entry, with a short window between that read and the entry. | 2-4 days, assuming the window needs a re-check or a timed run, not a redesign | Defect |
| Console events in the raw reader (unverified) | The wait on stdin fires for non-key events, which the one-byte `ReadFile` then absorbs. Ctrl+Break after raw mode and a window resize have not been seen. | 1-2 days, assuming `PeekConsoleInput` filtering is enough | Defect |
| Terminal restore on crash | The console mode is restored by Drop, the control handler and `libc::signal` handlers for SIGABRT, SIGFPE, SIGILL and SIGSEGV. A vectored exception handler restores it on a hardware fault. A kill from outside still leaves the console raw. | 1 day to check from a real console | Defect |
| A Windows runner for a live boot | No CI runner boots a Windows guest. Needs a Windows host with nested virtualization or bare metal, and WHP enabled. | 3-5 days, assuming a cloud VM size with nested virtualization is available | Platform |
| The e2e suite | `e2e/` boots on Linux and macOS only, and the sandbox tests are gated off Windows. A Windows lane needs the serial console boot, a stop, and the refusal tests run for real. | 5-8 days, assuming the live runner above | Design |

## 4. The smoke script

`tools/windows-smoke.ps1` boots a guest once per stage and passes all five on
Windows Server 2025 with the current tree. `.github/workflows/whp-probe.yml`
has never run, and whether a GitHub-hosted Windows runner exposes WHP is
unknown. Stage 5 needs a guest kernel with the vsock transport; the kernel
hull boots has it.

### Prerequisites

1. Windows 11, or Windows 10 1803 or later (AF_UNIX), on bare metal or with
   nested virtualization. A share needs an NTFS volume. ReFS is served
   through a table of its 128-bit file ids, unverified. `metadata=on` needs a
   volume that keeps extended attributes.
2. The Windows Hypervisor Platform feature, then a reboot:
   `Enable-WindowsOptionalFeature -Online -FeatureName HypervisorPlatform`.
3. Rust with the `x86_64-pc-windows-msvc` target and the Visual Studio build
   tools: `cargo build --release --target x86_64-pc-windows-msvc`. A
   cross-build from Linux with `cargo xwin` and
   `RUSTFLAGS="-C target-feature=+crt-static"` gives a binary that needs no
   Visual C++ runtime on the host.
4. hvi's own x86-64 kernel, recommended over Alpine's `vmlinuz-virt`. The
   asset is a plain OCI manifest (no index, so no `--platform`):

       oras pull ghcr.io/brig-sh/kernel:amd64-6.12.95@sha256:2971e04828d9f68e123850889610778724a3906e25e22eb0699d3ca57886842e -o kernel-amd64

   It writes the bzImage as `kernel-amd64\kernel` (the file is named
   `kernel`, not `bzImage`), plus `config` and `KVER`. The `config` layer
   builds in virtio-mmio, virtio-blk, virtio-net, virtiofs and vsock, and IP
   autoconfiguration, so `ip=dhcp` works. It does not set IKCONFIG, so the
   guest has no `/proc/config.gz`. e2e/assets.toml pins the same digest.
5. An initramfs. Alpine's netboot `initramfs-virt` is the source of the
   shell:
   `https://dl-cdn.alpinelinux.org/alpine/latest-stable/releases/x86_64/netboot/initramfs-virt`
   (`tools/mk-initramfs.py` builds aarch64 only). It carries `/bin/busybox`
   and `/bin/sh` and nothing else, and the guest script installs the applets.
6. For stage 3, a gvisor-tap-vsock `gvproxy.exe` as the gateway peer. A plain
   `gvproxy.exe -listen-qemu unix:///D:/path/gw.sock` serves 192.168.127.0/24:
   the gateway is .1, the guest .2 and the host .254. It does not serve
   10.87.0.0/24.

### Run it

    tools\windows-smoke.ps1 -All -Hvi target\x86_64-pc-windows-msvc\release\hvi.exe -Kernel kernel-amd64\kernel -Initramfs initramfs-virt -Gvproxy $env:LOCALAPPDATA\hvi\gvproxy.exe

Use Windows PowerShell 5.1, the one that ships with Windows. `-Stage1` to
`-Stage5` run a subset. `-Out <dir>` names the folder, by default
`hvi-smoke-<date>` in the current directory. Run it from a directory only you
can write, such as `$env:LOCALAPPDATA\hvi`, since the folder holds the stage
sockets; see [By hand](#by-hand) for why. `-Cmdline` appends to the guest
command line, and `-TimeoutSec` bounds each stage (default 120).

The script prints one `STAGE <n> PASS|FAIL|SKIP <reason>` line per stage and
exits 0 if none failed, 1 if one did, 2 if a prerequisite failed. A stage that
was not selected, and stage 3 without `-Gvproxy`, print SKIP. The script does
not need an elevated shell: without one it only notes that it could not query
the HypervisorPlatform feature, and `WHvGetCapability` decides. On a FAIL it
echoes hvi's stderr. It appends a small cpio entry, `/hvi-smoke.sh`, to a copy
of the initramfs and boots it with `rdinit=/hvi-smoke.sh`, so nothing types
into the console.

| Stage | What it proves | What a FAIL means |
| --- | --- | --- |
| 1 | The guest boots to a shell under WHP and prints `HVI-SMOKE boot ok`. | hvi or the guest stopped early. The stderr echo holds the `vcpuN: ...` line if a vCPU failed. |
| 2 | `--cpus 2` brings both CPUs up (`HVI-SMOKE cpus 2`). | The AP start-up path, the APIC, or the timer on a second CPU. |
| 3 | `--net-gateway` plus gvproxy: the guest gets an address and pings 192.168.127.1. | The gvproxy spelling of the socket, the Winsock stream, or the guest driver. |
| 4 | `--fs`: the guest reads a nonce the host wrote and the host reads the nonce the guest wrote. | The share, its attach, or the cache window. See `fsutil-volumeinfo.txt`. |
| 5 | `--agent-sock`: a host client connects and the bridge closes it, which means the bridge, the device and the guest vsock stack all took part. | The listener, the `FD_ACCEPT` wait, or the guest vsock driver (`HVI-SMOKE vsock absent`). |

Stage 1 also prints the `HVI-SMOKE dmesg` lines for hypervisor, clocksource,
tsc, virtio, fuse and vsock. The clocksource and `tsc` lines show the TSC item
of section 3.

### What to attach

The output folder holds `prereqs.txt`, `commands.txt` (the exact command
lines), `hvi-stage<n>.stdout` and `.stderr`, `gvproxy.out`, `winver.txt`,
`systeminfo-hyperv.txt` and `fsutil-volumeinfo.txt`. Attach the folder, or a
zip of it.

## By hand

The script does the following itself. Use this section when the script does
not run, or to chase one step. The commands are for `cmd.exe`, which expands
`%LOCALAPPDATA%`; in PowerShell write `$env:LOCALAPPDATA`. `<you>` is your
user name.

Keep the sockets, the share and gvproxy.exe in a directory only you can
write, such as `%LOCALAPPDATA%\hvi` (`mkdir %LOCALAPPDATA%\hvi\share`). A
directory made directly under `C:\` is not one. It inherits Modify for
Authenticated Users from `C:\`, so every local user could connect to an agent
socket there and reach the guest agent. They could also replace `gw.sock` with
a listener of their own before gvproxy binds it and see every guest frame,
read and change the share, and replace gvproxy.exe. hvi gives a socket it
binds a DACL for you and SYSTEM, and refuses a gateway socket file another
user owns, but neither holds against someone who can replace files in the
directory. A socket path holds at most 107 bytes of UTF-8, which a path under
`%LOCALAPPDATA%` leaves room for.

The guest needs an address on that network. `ip=dhcp` in `--cmdline` takes one
from gvproxy's DHCP. Without it, `ip addr add 192.168.127.2/24` and a default
route through 192.168.127.1 do the same by hand.

gvproxy.exe takes the socket as `unix:///` followed by the path with forward
slashes. Start gvproxy first so that the socket exists, then hvi. The sandbox
is on by default: the run logs `[hvi] appcontainer: hvi.run.<pid>.<start time>
(...)` and then `[hvi] lockdown: on (...; in an AppContainer: ...)`. The share
is `%LOCALAPPDATA%\hvi\share`. hvi canonicalizes the host path, so its stderr
prints the `\\?\` form.

    gvproxy.exe -listen-qemu unix:///C:/Users/<you>/AppData/Local/hvi/gw.sock
    hvi.exe boot --kernel kernel-amd64\kernel --initramfs initramfs-virt --cmdline "console=ttyS0 ip=dhcp" --net-gateway %LOCALAPPDATA%\hvi\gw.sock --fs tag=work,path=%LOCALAPPDATA%\hvi\share

Expected on hvi's stderr, with the `[hvi]` prefix:

    [hvi] virtio-fs[0]: \\?\C:\Users\<you>\AppData\Local\hvi\share as "work" (read-write)
    [hvi] TSC <khz> kHz, APIC timer <hz> Hz: told to the guest in CPUID leaf 0x15

If a vCPU enters an invalid register state, hvi stops the run and prints one
`vcpuN: ...` line (the shape is in section 2). Capture it with the console:
the guest is already stopped, and the line is the only record of the register
state.

In the guest, run `modprobe virtiofs` if the module is not built in, then:

    mount -t virtiofs work /mnt
    ls /mnt                          # the host files in %LOCALAPPDATA%\hvi\share
    echo from-guest > /mnt/hello     # the file appears in %LOCALAPPDATA%\hvi\share
    ln -s hello /mnt/hello.link      # an NT or an LX link

On the host, `dir` in `%LOCALAPPDATA%\hvi\share` shows an NT file link as
`<SYMLINK>` and an NT directory link as `<SYMLINKD>`. An LX link appears as a
reparse file with its data length, since Win32 does not follow it.
`fsutil reparsepoint query <entry>` shows the tag and, for an NT link, the
substitute name; an LX link shows tag `0xa000001d`. An NT link made without
the privilege is an LX link, so the tag tells the two apart. An absolute
symlink made on the host reads as `EPERM` in the guest, by design.

With `--fs tag=work,path=%LOCALAPPDATA%\hvi\share,readonly=on` in place of the
`--fs` above, `touch /mnt/x` prints `Read-only file system`. The guest's
`ip a` shows 192.168.127.2/24 on the gateway interface.

A change made on the host, such as a save in a Windows editor, can take 1 s to
show in the guest on a writable share and 60 s on a read-only one, and up to
twice that for a prepared stat. That is the attribute cache, not a lost write.
To rule it out, add `cache=none` to `--fs`, which turns the cache off at the
cost of a round trip per call:

    --fs tag=work,path=%LOCALAPPDATA%\hvi\share,cache=none

Not expected, and a finding if seen: a refusal that names virtio-fs or
`--net-gateway`, an entry refused because its file id is the invalid all-ones
id, `ELOOP` on every entry, an empty listing of a non-empty directory, or
`ln -s` failing with `EPERM` on a relative target.

On failure capture the full console output, the hvi stderr lines that start
with the `[hvi]` prefix, the gvproxy output, `dmesg | grep -i -e virtio -e fuse`
in the guest, `fsutil fsinfo volumeinfo C:` for the share's volume,
`fsutil reparsepoint query <entry>` for a misbehaving entry, `winver`, and the
result of `Get-WindowsOptionalFeature -Online -FeatureName HypervisorPlatform`.
