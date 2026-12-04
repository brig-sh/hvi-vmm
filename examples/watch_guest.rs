// Copyright (c) 2026, NOFire AI
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! A complete, minimal hvi extension: counts device I/O, and once a second
//! records where the boot vCPU is.
//!
//! This is the smallest thing that uses every rule a real plugin has to follow,
//! so it is the file to copy from rather than the two in
//! `src/plugin/builtin.rs`, which are bigger because they do something useful.
//!
//! Build and run it (macOS / Apple silicon shown; re-sign after every build):
//!
//! ```sh
//! cargo build --release --example watch_guest
//! codesign --sign - --entitlements hvi.entitlements --force \
//!          --options runtime target/release/examples/watch_guest
//! target/release/examples/watch_guest <kernel> [initramfs]
//! ```
//!
//! On Linux the signing step does not apply; the binary needs `/dev/kvm`.
//!
//! It demonstrates the rules that fail quietly:
//!
//! 1. `on_safepoint` runs between guest entries, so the nothing-to-do case is
//!    one atomic load and a return.
//! 2. A `pause()` that returns `true` owes exactly one `resume()`, on *every*
//!    path out, including the error paths.
//! 3. A thread of your own sets its flag and *then* calls [`VmHandle::kick`].
//!    An idle guest sits in WFI or HLT and never reaches `on_safepoint` on its
//!    own.
//! 4. An [`IoSink`] must not block. The guest waits for [`IoSink::on_block`]
//!    and [`IoSink::on_net`] to return, on a thread that depends on the device
//!    and the networking mode, so do not assume one. Count in the sink. A write
//!    that can block waits for the safe point. One that cannot, such as an
//!    eventfd write that wakes a reader, goes in [`IoSink::on_batch_end`],
//!    which runs with no lock held.
//! 5. `on_request` runs on the console thread, which the stop waits for, so it
//!    sets a flag and returns.
//! 6. A thread of your own starts from `on_attach` with [`VmHandle::spawn`], so
//!    it runs under the VMM's seccomp filter and is joined when the run stops.
//!    It returns once its stop token fires.

// This example reads the kernel and initramfs it is given, which are the
// caller's own paths rather than a guest's.
#![allow(clippy::disallowed_methods)]

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;

use hvi::config::{BootConfig, KernelImage};
use hvi::plugin::{CpuHandle, IoSink, Plugin, VmHandle};

/// The counts of what crosses the devices.
///
/// The device threads share it, so every field is an atomic and no method takes
/// a lock.
#[derive(Default)]
struct Counters {
    block_requests: AtomicU64,
    block_bytes: AtomicU64,
    net_frames: AtomicU64,
}

/// Follows rule 4 with two relaxed adds and nothing else: no allocation, no
/// `write(2)`, no lock.
///
/// `on_block` is called before the disk's request completes, from that disk's
/// worker thread. `on_net` is called with the device lock held, from a vCPU
/// thread or from a tap or gateway reader thread depending on the mode.
impl IoSink for Counters {
    fn on_block(&self, _sector: u64, length: u64, _disk_id: u64, _write: bool) {
        self.block_requests.fetch_add(1, Ordering::Relaxed);
        self.block_bytes.fetch_add(length, Ordering::Relaxed);
    }

    fn on_net(&self, frame: &[u8], _egress: bool) {
        let _ = frame;
        self.net_frames.fetch_add(1, Ordering::Relaxed);
    }
}

/// What this plugin writes into the ledger, once per sample.
#[derive(serde::Serialize)]
struct Sample {
    pc: u64,
    block_requests: u64,
    block_bytes: u64,
    net_frames: u64,
}

struct WatchGuest {
    counters: Arc<Counters>,
    /// Set by the timer thread, consumed at the next safe point.
    pending: Arc<AtomicBool>,
}

impl WatchGuest {
    fn new() -> Self {
        WatchGuest {
            counters: Arc::new(Counters::default()),
            pending: Arc::new(AtomicBool::new(false)),
        }
    }
}

impl Plugin for WatchGuest {
    /// Installs the counters as the block and net sinks and starts the timer.
    fn on_attach(&self, vmm: Arc<dyn VmHandle>) -> std::io::Result<()> {
        eprintln!(
            "[watch] attached to sandbox {:?}, guest arch {:?}, {} RAM region(s)",
            vmm.sandbox_id(),
            vmm.arch(),
            vmm.ram_regions().len()
        );

        // Installing a sink on a device that is not there is a no-op, so asking
        // first is only to keep the log honest.
        if vmm.has_block() {
            vmm.set_block_sink(Arc::clone(&self.counters) as Arc<dyn IoSink>);
        }
        if vmm.has_net() {
            vmm.set_net_sink(Arc::clone(&self.counters) as Arc<dyn IoSink>);
        }

        // Rule 3: flag, then kick. Reversing these two lines is the bug that
        // only shows up against an idle guest. Rule 6: the timer sleeps on its
        // stop token, so it ends with the run.
        let pending = Arc::clone(&self.pending);
        let timer = Arc::clone(&vmm);
        vmm.spawn(
            "watch timer",
            Box::new(move |stop| {
                while let Ok(true) = stop.sleep(std::time::Duration::from_secs(1)) {
                    pending.store(true, Ordering::SeqCst);
                    timer.kick();
                }
            }),
        )
    }

    /// Takes a sample and writes it to the ledger, when one was asked for.
    fn on_safepoint(&self, cpu: &dyn CpuHandle) {
        // Rule 1: the hot path is one atomic swap and a return.
        if !self.pending.swap(false, Ordering::SeqCst) {
            return;
        }

        // Rule 2: from here to the matching resume(), every path out owes
        // exactly one resume(), so take it before anything that can fail.
        if !cpu.pause() {
            // A failed pause has already released the quiesce. Nothing owed.
            return;
        }
        let sample = Sample {
            pc: cpu.regs().pc,
            block_requests: self.counters.block_requests.load(Ordering::Relaxed),
            block_bytes: self.counters.block_bytes.load(Ordering::Relaxed),
            net_frames: self.counters.net_frames.load(Ordering::Relaxed),
        };
        cpu.resume();

        // Deliberately after the resume: the guest does not need to stay parked
        // while a record is serialized and written.
        if let Err(e) = cpu
            .ledger()
            .emit_payload("boundary", "watch-guest", &sample)
        {
            eprintln!("[watch] writing the sample: {e}");
        }
        eprintln!(
            "[watch] pc={:#x} blk={} ({} bytes) net={}",
            sample.pc, sample.block_requests, sample.block_bytes, sample.net_frames
        );
    }

    /// Asks for a sample at the next safe point, through the timer's flag.
    ///
    /// It does not kick, since every backend kicks right after it calls this.
    fn on_request(&self) {
        self.pending.store(true, Ordering::SeqCst);
    }
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().collect();
    let Some(kernel) = args.get(1) else {
        return Err(format!("usage: {} <kernel> [initramfs]", args[0]).into());
    };

    let cfg = BootConfig {
        kernel: KernelImage::open(kernel)?,
        initramfs: args.get(2).map(std::fs::read).transpose()?,
        mem_bytes: 512 << 20,
        cmdline: String::from("earlycon console=ttyAMA0 panic=-1"),
        disks: Vec::new(),
        fs_shares: Vec::new(),
        fs: Vec::new(),
        max_open_files: None,
        net: true,
        net_gateway: None,
        net_tap: None,
        net_mac: None,
        events: None,
        sandbox_id: String::from("watch-guest"),
        vcpus: 1,
        irqchip: None,
        agent_sock: None,
        plugin: Some(Arc::new(WatchGuest::new())),
        sandbox: true,
        stop: None,
    };

    let stop = hvi::boot(cfg)?;
    eprintln!("[watch] guest stopped: {stop:?}");
    Ok(())
}

fn main() {
    // The example builds with the crate's profiles, which abort on a panic, so
    // it installs the hook that restores the terminal and records the panic.
    hvi::run::set_panic_hook();
    if let Err(e) = run() {
        eprintln!("watch_guest: {e}");
        std::process::exit(1);
    }
}
