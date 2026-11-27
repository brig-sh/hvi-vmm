// Copyright (c) 2026, NOFire AI
//
// Licensed under the Apache License, Version 2.0 (the "License"); you may not
// use this file except in compliance with the License. You may obtain a copy of
// the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS, WITHOUT
// WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the
// License for the specific language governing permissions and limitations under
// the License.

//! A benchmark of a guest's network through hvi, which prints a `BENCH` line
//! for each row of each boot.
//!
//! It needs the variables the setup binary prints. The rows are a ping round
//! trip, a TCP stream each way, both ways at once with a ping beside them, and
//! a stream of the smallest frames. Each row also counts, over its length, the
//! interrupts of the guest's NIC, the frames on the guest's interface, hvi's
//! CPU time outside the guest by kind of thread and, where the host shows them,
//! the VM's exits.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, Shutdown, TcpListener, UdpSocket};
use std::process::ExitCode;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use hvi_e2e::{accept_guest, Gateway, Suite, Vm};

/// The address the built-in stack answers a ping at.
const STUB_GATEWAY: Ipv4Addr = Ipv4Addr::new(10, 0, 2, 2);
/// The smallest MTU IPv4 allows, which the row of small frames sets.
const SMALL_MTU: u32 = 68;
/// How long the row of small frames sends for, in seconds.
const SMALL_SECONDS: u32 = 3;
/// The share of the ping row's pings that may go unanswered.
const MAX_PING_LOSS: f64 = 0.01;
/// How long a row's command may run in the guest.
const ROW_TIMEOUT: Duration = Duration::from_secs(60);

/// What carries the guest's frames in a run.
#[derive(Clone, Copy, PartialEq)]
enum Backend {
    Stub,
    Gateway,
    Tap,
}

impl Backend {
    fn name(self) -> &'static str {
        match self {
            Self::Stub => "stub",
            Self::Gateway => "gateway",
            Self::Tap => "tap",
        }
    }
}

/// What the benchmark was asked for.
struct Options {
    /// The word each line carries, which tells one build or setting of hvi from
    /// another.
    label: String,
    backends: Vec<Backend>,
    samples: u32,
    /// The size of a TCP stream, in MiB.
    mib: u64,
    /// The pings of the ping row.
    pings: u32,
    cpus: u32,
    /// The host CPU hvi is held to, when it is held to one.
    host_cpu: Option<usize>,
    /// Whether hvi writes a ledger.
    ledger: bool,
    /// Whether the I/O tracer is attached, so each frame feeds a sink.
    trace_io: bool,
    /// Variables set in hvi's environment.
    envs: Vec<(String, String)>,
    /// The rows to run, or none for all of them.
    rows: Vec<String>,
    /// The rate each stream of the both-ways row is held to, in Mbit/s.
    pace_mbit: Option<f64>,
}

impl Options {
    fn has_row(&self, name: &str) -> bool {
        self.rows.is_empty() || self.rows.iter().any(|row| row == name)
    }
}

fn usage() -> ExitCode {
    eprintln!(
        "usage: netbench --label NAME [--backend stub|gateway|tap]... [--samples N] \
         [--mib N] [--pings N] [--cpus N] [--host-cpu N] [--ledger] [--trace-io] \
         [--env KEY=VALUE]... [--row NAME]... [--pace-mbit N]"
    );
    ExitCode::from(2)
}

fn options() -> Option<Options> {
    let mut options = Options {
        label: String::new(),
        backends: Vec::new(),
        samples: 1,
        mib: 64,
        pings: 1000,
        cpus: 1,
        host_cpu: None,
        ledger: false,
        trace_io: false,
        envs: Vec::new(),
        rows: Vec::new(),
        pace_mbit: None,
    };
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        let mut value = || args.next();
        match arg.as_str() {
            "--label" => options.label = value()?,
            "--backend" => options.backends.push(match value()?.as_str() {
                "stub" => Backend::Stub,
                "gateway" => Backend::Gateway,
                "tap" => Backend::Tap,
                _ => return None,
            }),
            "--samples" => options.samples = value()?.parse().ok()?,
            "--mib" => options.mib = value()?.parse().ok()?,
            "--pings" => options.pings = value()?.parse().ok()?,
            "--cpus" => options.cpus = value()?.parse().ok()?,
            "--host-cpu" => options.host_cpu = Some(value()?.parse().ok()?),
            "--ledger" => options.ledger = true,
            "--trace-io" => options.trace_io = true,
            "--row" => options.rows.push(value()?),
            "--pace-mbit" => options.pace_mbit = Some(value()?.parse().ok()?),
            "--env" => {
                let value = value()?;
                let (key, value) = value.split_once('=')?;
                options.envs.push((key.into(), value.into()));
            }
            _ => return None,
        }
    }
    if options.label.is_empty() || options.label.contains(char::is_whitespace) {
        return None;
    }
    if options.backends.is_empty() {
        options.backends = vec![Backend::Stub, Backend::Gateway];
    }
    Some(options)
}

/// The counts a row is measured between.
struct Counts {
    /// The interrupts of the guest's NIC.
    interrupts: u64,
    /// The frames the guest's interface sent and received.
    frames: u64,
    /// hvi's CPU time in nanoseconds by kind of thread outside the guest, and
    /// the vCPUs' time in it under `guest`.
    cpu: BTreeMap<&'static str, u64>,
    /// The VM's exits by kind, where the host shows them.
    exits: BTreeMap<String, u64>,
}

impl Counts {
    fn read(vm: &Vm) -> Self {
        // The interrupt line of the NIC ends in the name of its virtio device,
        // or on a PCI transport in that name and a queue's.
        let guest = vm
            .sh("nic=$(basename $(readlink /sys/class/net/eth0/device)); \
                 grep -E \"[ -]$nic(-[a-z0-9.]+)?\\$\" /proc/interrupts; echo ---; \
                 cat /sys/class/net/eth0/statistics/tx_packets \
                     /sys/class/net/eth0/statistics/rx_packets")
            .assert_success()
            .stdout;
        let (lines, packets) = guest
            .split_once("---")
            .expect("the guest's output should hold the separator");
        assert!(!lines.trim().is_empty(), "the NIC has no interrupt line");
        let interrupts = lines
            .lines()
            .flat_map(|line| {
                line.split_whitespace()
                    .skip(1)
                    .map_while(|field| field.parse::<u64>().ok())
            })
            .sum();
        let frames = packets
            .split_whitespace()
            .map(|count| count.parse::<u64>().expect("a packet count should parse"))
            .sum();
        Self {
            interrupts,
            frames,
            cpu: cpu_by_thread(vm.pid()),
            exits: exits(vm.pid()),
        }
    }
}

/// Returns the kind of thread a thread of hvi named `name` is.
#[cfg(target_os = "linux")]
fn kind(name: &str) -> &'static str {
    if name.starts_with("vcpu") {
        "vcpu"
    } else if name.contains("net") || name.contains("relay") {
        // A build before the NIC's worker names its frame threads `gateway
        // relay` and `tap relay`.
        "net"
    } else {
        "other"
    }
}

/// Returns the CPU time process `pid` spent outside its guest in nanoseconds,
/// by kind of thread, and the vCPUs' time in the guest under `guest`.
#[cfg(target_os = "linux")]
fn cpu_by_thread(pid: u32) -> BTreeMap<&'static str, u64> {
    // The index of `guest_time` among the fields of a `stat` file that follow
    // the thread's name, and the length of the tick it is counted in.
    const GUEST_TIME: usize = 40;
    const TICK_NS: u64 = 10_000_000;
    let mut cpu = BTreeMap::new();
    let Ok(tasks) = std::fs::read_dir(format!("/proc/{pid}/task")) else {
        return cpu;
    };
    for task in tasks.flatten() {
        let read = |file: &str| std::fs::read_to_string(task.path().join(file)).unwrap_or_default();
        let ran = read("schedstat")
            .split_whitespace()
            .next()
            .and_then(|ns| ns.parse::<u64>().ok())
            .unwrap_or(0);
        let stat = read("stat");
        let in_guest = stat
            .rsplit_once(')')
            .and_then(|(_, fields)| fields.split_whitespace().nth(GUEST_TIME))
            .and_then(|ticks| ticks.parse::<u64>().ok())
            .unwrap_or(0)
            * TICK_NS;
        let outside = ran.saturating_sub(in_guest);
        *cpu.entry(kind(read("comm").trim())).or_default() += outside;
        *cpu.entry("all").or_default() += outside;
        *cpu.entry("guest").or_default() += in_guest;
    }
    cpu
}

/// Returns the CPU time of process `pid` in nanoseconds, at the hundredth of a
/// second that `ps` prints.
///
/// It is one total that includes the guest's time, since macOS does not split
/// another process's time by thread or the guest's time from hvi's.
#[cfg(target_os = "macos")]
fn cpu_by_thread(pid: u32) -> BTreeMap<&'static str, u64> {
    let mut cpu = BTreeMap::new();
    let ps = std::process::Command::new("ps")
        .args(["-o", "time=", "-p", &pid.to_string()])
        .output();
    let Ok(ps) = ps else {
        return cpu;
    };
    // The time reads `minutes:seconds.hundredths`, with hours before them on a
    // long run.
    let seconds = String::from_utf8_lossy(&ps.stdout)
        .trim()
        .split(':')
        .try_fold(0.0, |total, part| {
            Some(total * 60.0 + part.parse::<f64>().ok()?)
        });
    if let Some(seconds) = seconds {
        cpu.insert("with_guest", (seconds * 1e9) as u64);
    }
    cpu
}

/// Returns the exit counts of the VM of process `pid` by name, from KVM's
/// debugfs directory when `NETBENCH_KVM_STATS` names one this process can read.
fn exits(pid: u32) -> BTreeMap<String, u64> {
    let mut counts = BTreeMap::new();
    let Some(stats) = std::env::var_os("NETBENCH_KVM_STATS") else {
        return counts;
    };
    let Some(vm) = std::fs::read_dir(stats).ok().and_then(|vms| {
        vms.flatten().find(|vm| {
            vm.file_name()
                .to_string_lossy()
                .starts_with(&format!("{pid}-"))
        })
    }) else {
        return counts;
    };
    for name in [
        "exits",
        "mmio_exits",
        "io_exits",
        "mmio_exit_user",
        "mmio_exit_kernel",
        "halt_exits",
        "wfi_exit_stat",
        "halt_wakeup",
        "halt_successful_poll",
        "halt_attempted_poll",
        "irq_exits",
        "irq_injections",
    ] {
        let count = std::fs::read_to_string(vm.path().join(name))
            .ok()
            .and_then(|count| count.trim().parse().ok());
        if let Some(count) = count {
            counts.insert(name.to_string(), count);
        }
    }
    counts
}

/// Returns the host's one-minute load average, or an empty string where the
/// host has no `/proc/loadavg`.
fn load() -> String {
    std::fs::read_to_string("/proc/loadavg")
        .ok()
        .and_then(|load| load.split_whitespace().next().map(String::from))
        .unwrap_or_default()
}

/// Runs `script` with the guest's `sh -c` and returns what it printed.
///
/// # Errors
///
/// Errors if the guest does not answer, or the script fails or is still running
/// at the row's timeout.
fn try_sh(vm: &Vm, script: &str) -> Result<String, String> {
    let ended = vm
        .connect_agent()
        .run("sh", &["-c", script], Suite::get().timeout(ROW_TIMEOUT))
        .map_err(|e| format!("no-answer({})", e.kind()))?;
    if ended.timed_out {
        return Err("timed-out".into());
    }
    if !ended.is_success() {
        return Err(format!("exit-{}", ended.code.unwrap_or(-1)));
    }
    Ok(ended.stdout)
}

/// Runs `row` and prints its line.
///
/// The line holds what `row` returns, then the counts over its length for each
/// frame. A row that fails prints why instead.
///
/// # Errors
///
/// Errors if the row failed. The guest may then be stuck.
fn measure(
    options: &Options,
    backend: Backend,
    name: &str,
    vm: &Vm,
    row: impl FnOnce() -> Result<String, String>,
) -> Result<(), ()> {
    let before = Counts::read(vm);
    let fields = match row() {
        Ok(fields) => fields,
        Err(cause) => {
            println!(
                "BENCH {} {} {name} failed={cause} load={}",
                options.label,
                backend.name(),
                load()
            );
            return Err(());
        }
    };
    let after = Counts::read(vm);
    let frames = after.frames - before.frames;
    let each = |count: u64| count as f64 / frames.max(1) as f64;
    let mut line = format!(
        "BENCH {} {} {name} {fields} frames={frames} irq_per_frame={:.3}",
        options.label,
        backend.name(),
        each(after.interrupts - before.interrupts)
    );
    for (name, count) in &after.exits {
        let count = count - before.exits.get(name).copied().unwrap_or(0);
        line.push_str(&format!(" {name}_per_frame={:.3}", each(count)));
    }
    for (kind, ran) in &after.cpu {
        let ran = ran.saturating_sub(before.cpu.get(kind).copied().unwrap_or(0));
        line.push_str(&format!(" cpu_{kind}_ns_per_frame={:.0}", each(ran)));
    }
    line.push_str(&format!(" load={}", load()));
    println!("{line}");
    Ok(())
}

/// Returns how many of a ping's packets came back, and the fields of its line:
/// that count, and the median and 99th percentile round trip in microseconds.
fn ping_fields(sent: u32, ping: &str) -> (usize, String) {
    let mut times: Vec<f64> = ping
        .lines()
        .filter_map(|line| {
            line.split_once("time=")?
                .1
                .split_whitespace()
                .next()?
                .parse::<f64>()
                .ok()
        })
        .map(|ms| ms * 1000.0)
        .collect();
    times.sort_by(f64::total_cmp);
    let at = |quantile: f64| {
        times
            .get(((times.len() as f64 * quantile) as usize).min(times.len().saturating_sub(1)))
            .copied()
            .unwrap_or(f64::NAN)
    };
    let fields = format!(
        "ping_sent={sent} ping_back={} ping_median_us={:.1} ping_p99_us={:.1}",
        times.len(),
        at(0.5),
        at(0.99)
    );
    (times.len(), fields)
}

/// Returns a listener on `address`, and its port.
fn listen(address: Ipv4Addr) -> (TcpListener, u16) {
    let listener = TcpListener::bind((address, 0)).expect("a listener should bind");
    let port = listener
        .local_addr()
        .expect("a bound listener should have an address")
        .port();
    (listener, port)
}

/// A stream's size, and its length from its first byte to its end.
struct Stream {
    bytes: u64,
    elapsed: Duration,
}

impl Stream {
    fn mbit(&self) -> f64 {
        self.bytes as f64 * 8.0 / 1e6 / self.elapsed.as_secs_f64()
    }
}

/// Sleeps until the `bytes` sent since `start` stay within `pace` Mbit/s, when
/// a pace is given.
fn hold_pace(pace: Option<f64>, bytes: u64, start: Instant) {
    if let Some(mbit) = pace {
        let due = Duration::from_secs_f64(bytes as f64 * 8.0 / 1e6 / mbit);
        std::thread::sleep(due.saturating_sub(start.elapsed()));
    }
}

/// Spawns a thread that reads what the guest sends on its connection to
/// `listener`, no faster than `pace` when one is given, up to the end of the
/// stream or to `limit` bytes, and then closes the connection.
fn spawn_sink(listener: TcpListener, pace: Option<f64>, limit: Option<u64>) -> JoinHandle<Stream> {
    std::thread::spawn(move || {
        let mut stream = accept_guest(&listener);
        let mut buf = vec![0u8; 1 << 16];
        let mut bytes = 0;
        let mut start = None;
        while limit.is_none_or(|limit| bytes < limit) {
            let room = limit.map_or(buf.len() as u64, |limit| limit - bytes);
            let part = room.min(buf.len() as u64) as usize;
            match stream.read(&mut buf[..part]) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    let start = *start.get_or_insert_with(Instant::now);
                    bytes += n as u64;
                    hold_pace(pace, bytes, start);
                }
            }
        }
        Stream {
            bytes,
            elapsed: start.map_or(Duration::ZERO, |start| start.elapsed()),
        }
    })
}

/// Spawns a thread that sends `bytes` zeros on the guest's connection to
/// `listener`, no faster than `pace` when one is given, and waits for the guest
/// to close the connection, which it does once it has read them all.
fn spawn_source(listener: TcpListener, bytes: u64, pace: Option<f64>) -> JoinHandle<Stream> {
    std::thread::spawn(move || {
        let mut stream = accept_guest(&listener);
        let mut buf = vec![0u8; 1 << 16];
        let start = Instant::now();
        let mut left = bytes;
        while left > 0 {
            let part = left.min(buf.len() as u64) as usize;
            if stream.write_all(&buf[..part]).is_err() {
                break;
            }
            left -= part as u64;
            hold_pace(pace, bytes - left, start);
        }
        let _ = stream.shutdown(Shutdown::Write);
        while matches!(stream.read(&mut buf), Ok(n) if n > 0) {}
        Stream {
            bytes: bytes - left,
            elapsed: start.elapsed(),
        }
    })
}

/// The addresses of a stream between the guest and the host.
struct Streams {
    /// The address the guest connects to.
    host: Ipv4Addr,
    /// The address the host listens on.
    listen: Ipv4Addr,
}

impl Streams {
    /// Returns the fields of a row that sends `bytes` from the guest to the
    /// host.
    fn up(&self, vm: &Vm, bytes: u64) -> Result<String, String> {
        let (listener, port) = listen(self.listen);
        let received = spawn_sink(listener, None, Some(bytes));
        // The guest sends zeros until the host has its bytes and closes. `nc`
        // reads them from /dev/zero itself, since a pipe would cost the guest's
        // vCPU more than the NIC does.
        try_sh(
            vm,
            &format!(
                "nc -w 20 {} {port} < /dev/zero > /dev/null 2>&1; true",
                self.host
            ),
        )?;
        let received = received.join().expect("the sink thread should not panic");
        if received.bytes != bytes {
            return Err(format!("short-stream({})", received.bytes));
        }
        Ok(format!(
            "seconds={:.3} mbit={:.1}",
            received.elapsed.as_secs_f64(),
            received.mbit()
        ))
    }

    /// Returns the fields of a row that sends `bytes` from the host to the
    /// guest.
    fn down(&self, vm: &Vm, bytes: u64) -> Result<String, String> {
        let (listener, port) = listen(self.listen);
        let sent = spawn_source(listener, bytes, None);
        // The guest discards the stream: a pipe to a counter would cost the
        // guest's vCPU more than the NIC does.
        try_sh(vm, &format!("nc -w 20 {} {port} > /dev/null", self.host))?;
        let sent = sent.join().expect("the source thread should not panic");
        if sent.bytes != bytes {
            return Err(format!("short-stream({})", sent.bytes));
        }
        Ok(format!(
            "seconds={:.3} mbit={:.1}",
            sent.elapsed.as_secs_f64(),
            sent.mbit()
        ))
    }

    /// Returns the fields of a row that runs a stream each way for as long as
    /// `pings` pings to `target` take, each held to `pace` when one is given.
    ///
    /// The streams start half a second before the ping and end with it, so
    /// every ping has both beside it.
    fn both_ways(
        &self,
        vm: &Vm,
        target: Ipv4Addr,
        pings: u32,
        pace: Option<f64>,
    ) -> Result<String, String> {
        // More than a stream can carry before the ping ends.
        const ENDLESS: u64 = 1 << 44;
        let (up, up_port) = listen(self.listen);
        let (down, down_port) = listen(self.listen);
        let received = spawn_sink(up, pace, None);
        let sent = spawn_source(down, ENDLESS, pace);
        let ping = try_sh(
            vm,
            &format!(
                "nc -w 20 {host} {up_port} < /dev/zero > /dev/null 2>&1 & \
                 nc -w 20 {host} {down_port} > /dev/null 2>&1 & \
                 sleep 0.5; ping -c {pings} -i 0.01 -W 1 {target}; \
                 killall nc 2>/dev/null; wait; true",
                host = self.host
            ),
        )?;
        let received = received.join().expect("the sink thread should not panic");
        let sent = sent.join().expect("the source thread should not panic");
        Ok(format!(
            "up_mbit={:.1} down_mbit={:.1} {}",
            received.mbit(),
            sent.mbit(),
            ping_fields(pings, &ping).1
        ))
    }
}

/// Returns the fields of a row that sends UDP datagrams from the guest to
/// `target` for a few seconds at the smallest MTU.
///
/// Each datagram goes out as fragments of at most 82 bytes on the wire, and
/// nothing holds the guest back but its NIC.
fn small_frames(vm: &Vm, target: Ipv4Addr, port: u16) -> Result<String, String> {
    let out = try_sh(
        vm,
        &format!(
            "ip link set dev eth0 mtu {SMALL_MTU} || exit 1; \
             s=/sys/class/net/eth0/statistics/tx_packets; \
             a=$(cat $s); t=$(cut -d' ' -f1 /proc/uptime); \
             timeout {SMALL_SECONDS} nc -u {target} {port} < /dev/zero > /dev/null 2>&1; \
             echo $(($(cat $s) - a)) $t $(cut -d' ' -f1 /proc/uptime); \
             ip link set dev eth0 mtu 1500"
        ),
    )?;
    let fields: Vec<f64> = out
        .split_whitespace()
        .map(|field| field.parse().expect("the guest should print numbers"))
        .collect();
    let [frames, start, end] = fields[..] else {
        panic!("the guest printed {out:?}");
    };
    Ok(format!(
        "seconds={:.2} kfps={:.1}",
        end - start,
        frames / (end - start) / 1000.0
    ))
}

/// Boots a guest on `backend`, runs its rows and powers it off.
fn run(options: &Options, backend: Backend) {
    let mut builder = Vm::builder().cpus(options.cpus);
    if !options.ledger {
        builder = builder.no_ledger();
    }
    if let Some(cpu) = options.host_cpu {
        builder = builder.host_cpu(cpu);
    }
    if options.trace_io {
        builder = builder
            .arg("--trace-io")
            .arg(hvi_e2e::scratch_dir().join("io-trace"));
    }
    for (key, value) in &options.envs {
        builder = builder.env(key, value);
    }
    let gateway;
    let (vm, target, streams) = match backend {
        Backend::Stub => {
            let vm = builder.net_stub().boot();
            vm.dhcp();
            (vm, STUB_GATEWAY, None)
        }
        Backend::Gateway => {
            gateway = Gateway::start();
            let vm = builder.net_gateway(&gateway).boot();
            vm.dhcp();
            let streams = Streams {
                host: Gateway::HOST,
                listen: Ipv4Addr::LOCALHOST,
            };
            (vm, Gateway::ADDRESS, Some(streams))
        }
        Backend::Tap => {
            let tap = Suite::get().tap();
            let vm = builder.net_tap(&tap.name).boot();
            tap.configure_guest(&vm);
            let streams = Streams {
                host: tap.host,
                listen: tap.host,
            };
            (vm, tap.host, Some(streams))
        }
    };
    // The first ping resolves the target's MAC, outside every row.
    vm.sh(&format!("ping -c 1 -W 2 {target}")).assert_success();

    // A socket on the host takes the small frames' datagrams. Without it, the
    // host would answer each with an ICMP error.
    let udp = streams
        .as_ref()
        .map(|streams| UdpSocket::bind((streams.listen, 0)).expect("a UDP socket should bind"));
    let port = udp.as_ref().map_or(9, |udp| {
        udp.local_addr()
            .expect("a bound socket should have an address")
            .port()
    });
    let small_target = streams.as_ref().map_or(target, |streams| streams.host);
    let pings = options.pings;
    let rows = || -> Result<(), ()> {
        if options.has_row("ping") {
            measure(options, backend, "ping", &vm, || {
                let ping = try_sh(&vm, &format!("ping -c {pings} -i 0.002 -W 1 {target}"))?;
                let (back, fields) = ping_fields(pings, &ping);
                if (back as f64) < f64::from(pings) * (1.0 - MAX_PING_LOSS) {
                    return Err(format!("lost-pings({back}/{pings})"));
                }
                Ok(fields)
            })?;
        }
        if let Some(streams) = &streams {
            let bytes = options.mib << 20;
            if options.has_row("tcp-up") {
                measure(options, backend, "tcp-up", &vm, || streams.up(&vm, bytes))?;
            }
            if options.has_row("tcp-down") {
                measure(options, backend, "tcp-down", &vm, || {
                    streams.down(&vm, bytes)
                })?;
            }
            if options.has_row("both-ways") {
                measure(options, backend, "both-ways", &vm, || {
                    streams.both_ways(&vm, target, pings / 4, options.pace_mbit)
                })?;
            }
        }
        if options.has_row("small-frames") {
            measure(options, backend, "small-frames", &vm, || {
                small_frames(&vm, small_target, port)
            })?;
        }
        Ok(())
    };
    if rows().is_err() {
        // The guest may be stuck in the failed row's command.
        vm.kill();
        return;
    }
    if !options.ledger {
        vm.power_off();
        return;
    }
    // A guest can send faster than the ledger's writer writes, and the ledger
    // then drops records and counts them. That is a result here, where the
    // suite's own check of an ended run takes it for a failure.
    let ended = vm.power_off_allowing_drops();
    let dropped = ended
        .ledger
        .stop_record()
        .and_then(|stop| stop["dropped"].as_u64())
        .unwrap_or(0);
    println!(
        "BENCH {} {} ledger net_records={} dropped_records={dropped}",
        options.label,
        backend.name(),
        ended.ledger.records_from("net").count()
    );
}

fn main() -> ExitCode {
    let Some(options) = options() else {
        return usage();
    };
    for _ in 0..options.samples {
        for &backend in &options.backends {
            run(&options, backend);
        }
    }
    ExitCode::SUCCESS
}
