# netbench

Boots guests under one `hvi` binary and prints what their network costs. It runs
on Linux and macOS, on the built-in stub and a gvisor-tap-vsock gateway by
default, and on Linux also on a tap when `--backend tap` asks for one.

The NIC's unit tests drive its worker with no guest. They check correctness but
not speed, and they cannot show a stall that needs a running guest. This
benchmark boots a guest, so it measures the speed and shows such a stall.

## Running it

From the repository root:

```sh
tools/netbench/run.sh --label after
```

That measures this tree's binary, which the e2e suite's setup builds in release
mode and, on macOS, signs. To measure another binary, name it first:

```sh
tools/netbench/run.sh --hvi ./hvi-before --label before
```

The guest, its kernel and the gateway are the e2e suite's, so the first run
fetches them as `cargo nextest run` in `e2e/` does. The tap backend needs the
tap [`e2e/tools/provision.sh`](../../e2e/tools/provision.sh) makes.

| Option | Default | Meaning |
| --- | --- | --- |
| `--label NAME` | required | The word each line carries, to tell two runs apart. |
| `--backend B` | `stub`, `gateway` | `stub`, `gateway` or `tap`. Repeat it for more than one. |
| `--samples N` | 1 | Boots for each backend. |
| `--mib N` | 64 | The size of a TCP stream. Pick one that runs for seconds on the host. |
| `--pings N` | 1000 | The pings of the ping row. The `both-ways` row takes a quarter of them. |
| `--cpus N` | 1 | The guest's vCPUs. |
| `--host-cpu N` | none | Hold every thread of hvi to one host CPU. Linux. |
| `--ledger` | off | Have hvi write a ledger. |
| `--trace-io` | off | Attach the I/O tracer, so each frame feeds a sink. |
| `--env KEY=VALUE` | none | Set a variable in hvi's environment. |
| `--row NAME` | all | Run this row alone. Repeat it for more than one. |
| `--pace-mbit N` | none | Hold each stream of the `both-ways` row to this rate, to compare two builds at the same load. |

An x86-64 host takes `HVI_E2E_IRQCHIP=split|kernel`, as the suite does.

## What it prints

One `BENCH <label> <backend> <row> key=value...` line for each row, for each
boot.

| Row | Backends | What runs |
| --- | --- | --- |
| `ping` | all | Pings 2 ms apart to the backend's own address. `ping_median_us` and `ping_p99_us` are the round trip. |
| `tcp-up`, `tcp-down` | gateway, tap | One TCP stream from the guest to the host, then one back. `mbit` is timed on the host from the first byte to the end of the stream. |
| `both-ways` | gateway, tap | A stream each way while the guest sends a quarter of `--pings` pings, 10 ms apart. |
| `small-frames` | all | The guest sends UDP for three seconds at an MTU of 68, so each datagram leaves as fragments of at most 82 bytes and only the NIC holds the guest back. `kfps` is thousands of frames a second, from the guest's own counter. |

The `both-ways` streams start half a second before the first ping and end with
the last, so every ping has both beside it. Its `down_mbit` counts the bytes the
host's socket accepted and its `up_mbit` the bytes the host received, so compare
each between builds and not with the other.

Every row also carries what it cost for each frame on the guest's interface:

| Field | Meaning |
| --- | --- |
| `frames` | The frames the guest's interface sent and received during the row. |
| `irq_per_frame` | Interrupts on the NIC's own line in the guest. |
| `exits_per_frame`, `mmio_exits_per_frame` and the like | KVM's exit counts for the VM. Linux, with `NETBENCH_KVM_STATS` set. |
| `halt_exits_per_frame`, `halt_wakeup_per_frame` and the like | KVM's counts of the vCPU going idle and being woken. Linux, with `NETBENCH_KVM_STATS` set. |
| `cpu_all_ns_per_frame`, `cpu_vcpu_...`, `cpu_net_...`, `cpu_other_...` | hvi's CPU time outside the guest, by kind of thread. Linux. |
| `cpu_guest_ns_per_frame` | The time the vCPUs spent in the guest, counted in 10 ms ticks. Linux. |
| `cpu_with_guest_ns_per_frame` | hvi's CPU time, the guest's included, at the 10 ms resolution of `ps`. macOS. |
| `load` | The host's one-minute load average at the end of the row. Linux. |

A row whose command fails or is still running after a minute prints
`failed=<why>` in place of its fields, and the boot ends there.

With `--ledger`, each boot ends with a `ledger` line: `net_records` is the
number of flow records the ledger holds, and `dropped_records` the number it
dropped because the guest sent faster than its writer writes.

KVM keeps its exit counts in debugfs, which root alone reads. To count exits,
make `/sys/kernel/debug/kvm` readable to the run and name it in
`NETBENCH_KVM_STATS`.

## Comparing two builds

One boot is one sample, and a host's samples differ by more than a small change
does. Run each build many times, alternate the builds so neither has the warmer
host, and compare medians with their spread:

```sh
for round in $(seq 15); do
    tools/netbench/run.sh --hvi ./hvi-before --label before >> lines
    tools/netbench/run.sh --hvi ./hvi-after --label after >> lines
done
grep '^BENCH' lines | sort -k2,4
```

Counts for each frame move less than times do. A change to how the device wakes
or interrupts shows in `irq_per_frame` and the exit counts at once, and in the
times only past the noise.
