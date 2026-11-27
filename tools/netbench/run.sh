#!/usr/bin/env bash
# Boots guests under one hvi binary and reports what their network costs: a
# ping's round trip, a TCP stream each way, both ways at once and a stream of
# the smallest frames, each with the NIC's interrupts, hvi's CPU time and, where
# the host shows them, the VM's exits for each frame.
#
# Usage:
#   tools/netbench/run.sh [--hvi <binary>] --label <name> [options]
#
# --hvi names the binary to measure. Without it, the script measures this
# tree's, which the e2e suite's setup builds in release mode and, on macOS,
# signs.
#
# Every other option goes to the benchmark:
#   --label NAME      the word each line carries, to tell two runs apart
#   --backend B       stub, gateway or tap; repeat it for more than one
#                     (default: stub and gateway)
#   --samples N       boots for each backend (default 1)
#   --mib N           the size of a TCP stream (default 64)
#   --pings N         the pings of the ping row, a quarter of them for both-ways
#                     (default 1000)
#   --cpus N          the guest's vCPUs (default 1)
#   --host-cpu N      hold every thread of hvi to one host CPU (Linux)
#   --ledger          have hvi write a ledger
#   --trace-io        attach the I/O tracer, so each frame feeds a sink
#   --env KEY=VALUE   set a variable in hvi's environment
#   --row NAME        run this row alone; repeat it for more than one
#   --pace-mbit N     hold each stream of the both-ways row to this rate
#
# The guest, its kernel and the gateway are the e2e suite's, and the tap backend
# needs the tap e2e/tools/provision.sh makes. An x86-64 host takes
# HVI_E2E_IRQCHIP=split|kernel as the suite does.
#
# Set NETBENCH_KVM_STATS to KVM's debugfs directory, usually
# /sys/kernel/debug/kvm, to count exits. It is readable by root alone.
set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

HVI=""
if [ "${1:-}" = "--hvi" ]; then
	HVI=$2
	shift 2
fi
case "${1:-}" in
-h | --help | "") sed -n '2,/^set -euo/{/^set -euo/!p;}' "$0"; exit 0 ;;
esac

# The suite's setup builds hvi and the guest's agent, fetches the kernel, the
# root filesystem and the gateway, and prints where each is.
vars=$(cargo run --quiet --manifest-path "$REPO/e2e/Cargo.toml" --bin setup)
while IFS= read -r line; do
	export "${line?}"
done <<<"$vars"
if [ -n "$HVI" ]; then
	export HVI_E2E_HVI="$HVI"
fi

echo "# hvi    : $HVI_E2E_HVI"
echo "# kernel : $HVI_E2E_KERNEL"
exec cargo run --quiet --manifest-path "$REPO/e2e/Cargo.toml" --bin netbench -- "$@"
