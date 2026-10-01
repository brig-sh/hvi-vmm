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

//! Tools that attach to a running guest through [`crate::plugin`].
//!
//! Two ship with the VMM, and between them they use every part of the seam:
//!
//! - [`MemoryDump`] writes guest RAM to a file, with the vCPUs parked so no
//!   guest code runs during the write. Post-mortem debugging, and the thing you
//!   want when a guest wedges and the console has stopped answering.
//! - [`IoTrace`] logs every virtio-blk request, and every virtio-net frame the
//!   guest sends or takes, as it crosses the device. The ledger already
//!   aggregates flows; this is the unaggregated version, for when the aggregate
//!   is what you distrust.
//!
//! [`Chain`] runs several at once, since a boot takes one plugin.
//!
//! These are also the worked examples of two rules in `docs/plugins.md` that
//! fail quietly. A pause you win, you owe: see `MemoryDump::on_safepoint`. Set
//! a flag, then kick: see the timer thread that `MemoryDump::on_attach` starts.
//! Without its kick an idle guest never reaches the safe point that takes the
//! dump.
// The host-path ban in clippy.toml is aimed at the virtio-fs device, where
// every component of a path comes from the guest. The paths here are this
// VMM's own.
#![allow(clippy::disallowed_methods)]

use std::fs::File;
use std::io::{BufWriter, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use crate::memory::GuestRamView;
use crate::plugin::{CpuHandle, IoSink, Plugin, RamRegion, VmHandle};
use crate::LOG_PREFIX;

/// Runs several plugins as one, in order.
///
/// A boot takes a single plugin, so this is how a caller attaches more than
/// one. Each hook is forwarded to every member; a plugin that has nothing to
/// do at a given hook costs the default no-op.
#[derive(Default)]
pub struct Chain(Vec<Arc<dyn Plugin>>);

impl Chain {
    #[must_use]
    pub fn new() -> Self {
        Chain(Vec::new())
    }

    /// Adds a plugin to the end of the chain.
    #[must_use]
    pub fn with(mut self, obs: Arc<dyn Plugin>) -> Self {
        self.0.push(obs);
        self
    }

    /// Whether the chain is empty, so a caller can pass `None` rather than an
    /// plugin that does nothing.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl Plugin for Chain {
    fn on_attach(&self, vmm: Arc<dyn VmHandle>) -> std::io::Result<()> {
        for o in &self.0 {
            o.on_attach(Arc::clone(&vmm))?;
        }
        Ok(())
    }

    fn on_safepoint(&self, cpu: &dyn CpuHandle) {
        for o in &self.0 {
            o.on_safepoint(cpu);
        }
    }

    fn on_request(&self) {
        for o in &self.0 {
            o.on_request();
        }
    }
}

/// Writes guest RAM to a file, with the vCPUs parked.
///
/// Triggered by the console's interrupt key, or on a timer with
/// [`MemoryDump::after`]. The dump is raw guest-physical memory, one region
/// after another in ascending address order; [`MemoryDump::regions`] reports
/// what went where, since a guest with an MMIO hole is not one contiguous span.
pub struct MemoryDump {
    path: String,
    /// Set by a trigger, consumed at the next safe point. One relaxed swap is
    /// the whole cost of the hook when nothing is pending.
    pending: Arc<AtomicBool>,
    /// Seconds after attach to dump automatically, for unattended runs.
    after: Option<u64>,
    /// A read-only mapping of guest RAM, made at attach.
    view: Mutex<Option<GuestRamView>>,
}

impl MemoryDump {
    /// Dumps to `path` when asked (console key).
    #[must_use]
    pub fn new(path: &str) -> Self {
        MemoryDump {
            path: path.to_string(),
            pending: Arc::new(AtomicBool::new(false)),
            after: None,
            view: Mutex::new(None),
        }
    }

    /// Also dumps once, `secs` after the guest starts. For unattended runs,
    /// where there is no console to press a key on.
    #[must_use]
    pub fn after(mut self, secs: u64) -> Self {
        self.after = Some(secs);
        self
    }

    /// The regions this dump covers, in file order, once attached.
    #[must_use]
    pub fn regions(&self) -> Vec<RamRegion> {
        self.view
            .lock()
            .unwrap()
            .as_ref()
            .map(GuestRamView::regions)
            .unwrap_or_default()
    }

    fn write_dump(&self) -> std::io::Result<u64> {
        let guard = self.view.lock().unwrap();
        let Some(view) = guard.as_ref() else {
            return Err(std::io::Error::new(
                std::io::ErrorKind::NotConnected,
                "memory dump was never attached",
            ));
        };
        let mut out = crate::private_file::create(std::path::Path::new(&self.path))?;
        let mut written = 0u64;
        // Written straight from the mapping in 1 MiB slices, one call per
        // slice. macOS refuses a single write longer than `INT_MAX` bytes, so a
        // region over 2 GiB cannot go in one call.
        const SLICE: u64 = 1 << 20;
        for region in view.regions() {
            let mut offset = 0;
            while offset < region.size {
                let len = usize::try_from((region.size - offset).min(SLICE))
                    .expect("a slice fits in usize");
                view.write_to(region.gpa + offset, len, &mut out)?;
                written += len as u64;
                offset += len as u64;
            }
        }
        Ok(written)
    }
}

impl Plugin for MemoryDump {
    /// Maps its own read-only view of guest RAM and, if asked, starts the
    /// timer.
    ///
    /// The view maps `PROT_READ` pages of the object the VMM runs the guest
    /// from, through a type with no write accessor, so nothing the dump does
    /// through it can write the guest.
    fn on_attach(&self, vmm: Arc<dyn VmHandle>) -> std::io::Result<()> {
        let file = Arc::new(File::from(vmm.ram_fd().try_clone_to_owned()?));
        let regions: Vec<_> = vmm
            .ram_regions()
            .into_iter()
            .map(|region| (Arc::clone(&file), region))
            .collect();
        let view = GuestRamView::map(&regions)?;
        *self.view.lock().unwrap() = Some(view);

        if let Some(secs) = self.after {
            let pending = Arc::clone(&self.pending);
            let kicker = Arc::clone(&vmm);
            vmm.spawn(
                "memory dump timer",
                Box::new(move |stop| {
                    // A stop before the timer fires ends the wait, and there is
                    // no dump to take.
                    if !matches!(
                        stop.sleep(std::time::Duration::from_secs(secs.max(1))),
                        Ok(true)
                    ) {
                        return;
                    }
                    pending.store(true, Ordering::SeqCst);
                    // Without this the flag is never seen: an idle guest sits
                    // in WFI/HLT and the safe point is only reached between
                    // guest entries.
                    kicker.kick();
                }),
            )?;
        }
        Ok(())
    }

    /// Parks the vCPUs and writes the dump.
    ///
    /// The vCPUs are stopped for the whole write, which for a large guest on a
    /// slow disk is a visible stall. That is the deliberate choice: a dump
    /// taken while the vCPUs run is torn, and a torn memory image is worse than
    /// a slow one, because nothing about it says so. The pause parks the vCPUs
    /// only. A disk's worker and a shared folder's server still complete the
    /// requests the guest made before it, and the NIC's worker sends the frames
    /// the guest made available before it and delivers the frames that arrive,
    /// so the image can hold part of a read that was in flight.
    fn on_safepoint(&self, cpu: &dyn CpuHandle) {
        if !self.pending.swap(false, Ordering::SeqCst) {
            return;
        }
        if !cpu.pause() {
            stderrln!("{LOG_PREFIX} dump: vCPUs did not park; skipping (image would be torn)");
            return;
        }
        // Every path from here owes exactly one resume().
        let result = self.write_dump();
        cpu.resume();

        match result {
            Ok(n) => stderrln!(
                "{LOG_PREFIX} dumped {n} bytes of guest RAM to {}",
                self.path
            ),
            Err(e) => stderrln!("{LOG_PREFIX} dump to {} failed: {e}", self.path),
        }
    }

    fn on_request(&self) {
        self.pending.store(true, Ordering::SeqCst);
    }
}

/// Logs every virtio-blk request, and every virtio-net frame the guest sends or
/// takes, as it crosses the device.
///
/// One line per event, which on a busy guest is a lot of lines -- that is the
/// point of it. The ledger's `net` records are per-flow and its `block` records
/// carry no device identity; this is what the device actually saw, in order.
pub struct IoTrace {
    out: Arc<Mutex<BufWriter<File>>>,
    /// Set by the sink, cleared by the flush at the next safe point.
    ///
    /// Without this the trace is buffered and never flushed until drop, so a
    /// VMM that is killed -- which is how most traced runs end -- loses
    /// everything it recorded. Flushing on the device path instead would put a
    /// write(2) on the guest's I/O path, which is the one place it must not go.
    dirty: Arc<AtomicBool>,
}

impl IoTrace {
    /// Traces to `path`, opened through [`crate::private_file::create`].
    ///
    /// # Errors
    ///
    /// Errors if the file cannot be created, or if `create` refuses what is
    /// at `path`.
    pub fn new(path: &str) -> std::io::Result<Self> {
        let file = crate::private_file::create(std::path::Path::new(path))
            .map_err(|e| std::io::Error::new(e.kind(), format!("opening the trace {path}: {e}")))?;
        Ok(IoTrace {
            out: Arc::new(Mutex::new(BufWriter::new(file))),
            dirty: Arc::new(AtomicBool::new(false)),
        })
    }
}

impl Plugin for IoTrace {
    fn on_attach(&self, vmm: Arc<dyn VmHandle>) -> std::io::Result<()> {
        let sink: Arc<dyn IoSink> = Arc::new(TraceSink {
            out: Arc::clone(&self.out),
            dirty: Arc::clone(&self.dirty),
        });
        if vmm.has_block() {
            vmm.set_block_sink(Arc::clone(&sink));
        }
        if vmm.has_net() {
            vmm.set_net_sink(sink);
        }
        Ok(())
    }

    /// Flushes what the devices buffered since the last safe point.
    ///
    /// This is the right place for it: the safe point is where slow things are
    /// allowed, and it is reached often enough that a `kill` loses at most the
    /// last few events rather than the whole trace.
    fn on_safepoint(&self, _cpu: &dyn CpuHandle) {
        if !self.dirty.swap(false, Ordering::SeqCst) {
            return;
        }
        let _ = self.out.lock().unwrap().flush();
    }
}

/// The sink half of [`IoTrace`], separate because the devices hold it directly.
struct TraceSink {
    out: Arc<Mutex<BufWriter<File>>>,
    dirty: Arc<AtomicBool>,
}

impl IoSink for TraceSink {
    fn on_block(&self, sector: u64, length: u64, disk_id: u64, write: bool) {
        // Called on the disk's worker thread before the request completes:
        // buffered, never flushed here, and a failed write is dropped rather
        // than propagated. A trace that stalls the guest it is tracing is not
        // a trace.
        let rw = if write { 'w' } else { 'r' };
        let _ = writeln!(
            self.out.lock().unwrap(),
            "blk {rw} disk={disk_id:#x} sector={sector} len={length}"
        );
        self.dirty.store(true, Ordering::SeqCst);
    }

    fn on_net(&self, frame: &[u8], egress: bool) {
        let dir = if egress { "tx" } else { "rx" };
        let _ = writeln!(self.out.lock().unwrap(), "net {dir} len={}", frame.len());
        self.dirty.store(true, Ordering::SeqCst);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::memory::{GuestRam, SharedRam};
    use std::os::fd::AsFd;

    /// A chain forwards each hook to every member, in order.
    #[test]
    fn chain_forwards_to_every_member() {
        #[derive(Default)]
        struct Counter(AtomicBool);
        impl Plugin for Counter {
            fn on_request(&self) {
                self.0.store(true, Ordering::SeqCst);
            }
        }
        let a = Arc::new(Counter::default());
        let b = Arc::new(Counter::default());
        let chain = Chain::new()
            .with(a.clone() as Arc<dyn Plugin>)
            .with(b.clone() as Arc<dyn Plugin>);
        assert!(!chain.is_empty());
        chain.on_request();
        assert!(a.0.load(Ordering::SeqCst) && b.0.load(Ordering::SeqCst));
    }

    /// An empty chain is distinguishable, so a caller passes `None` instead of
    /// attaching a plugin that would do nothing.
    #[test]
    fn an_empty_chain_says_so() {
        assert!(Chain::new().is_empty());
    }

    /// Dumping before attach reports it rather than writing a truncated file:
    /// an empty dump that looks like a dump is the worst outcome here.
    #[test]
    fn dumping_before_attach_is_an_error() {
        let path = std::env::temp_dir().join(format!("hvi-dump-{}.raw", std::process::id()));
        let d = MemoryDump::new(path.to_str().unwrap());
        assert!(d.regions().is_empty());
        let e = d.write_dump().expect_err("must not write without a view");
        assert_eq!(e.kind(), std::io::ErrorKind::NotConnected);
        assert!(!path.exists(), "no file should be left behind");
    }

    // The dump is the regions' bytes back to back in address order, written in
    // slices; a region larger than one slice must come out whole.
    #[test]
    fn dump_writes_the_regions_in_address_order() {
        const ALIGN: u64 = RamRegion::ALIGN;
        let ram = SharedRam::new(3 * ALIGN as usize).expect("ram");
        let regions = [
            RamRegion {
                gpa: 0,
                size: ALIGN,
                file_offset: 0,
            },
            RamRegion {
                gpa: 0x1_0000_0000,
                size: 2 * ALIGN,
                file_offset: ALIGN,
            },
        ];
        let writable = GuestRam::new(&ram, &regions).expect("writable side");
        writable.write(ALIGN - 4, b"LOW!").expect("write");
        writable
            .write(0x1_0000_0000 + 2 * ALIGN - 4, b"HIGH")
            .expect("write");

        let file = Arc::new(File::from(ram.as_fd().try_clone_to_owned().expect("dup")));
        let view = GuestRamView::map(&[
            (Arc::clone(&file), regions[0]),
            (Arc::clone(&file), regions[1]),
        ])
        .expect("map");
        let path = std::env::temp_dir().join(format!("hvi-dump-{}-order.raw", std::process::id()));
        let dump = MemoryDump::new(path.to_str().unwrap());
        *dump.view.lock().unwrap() = Some(view);
        assert_eq!(dump.regions(), regions);

        let written = dump.write_dump().expect("dump");
        let image = std::fs::read(&path).expect("read the dump");
        let _ = std::fs::remove_file(&path);
        assert_eq!(written, 3 * ALIGN);
        assert_eq!(image.len() as u64, 3 * ALIGN);
        let low_end = ALIGN as usize;
        assert_eq!(&image[low_end - 4..low_end], b"LOW!");
        assert_eq!(&image[image.len() - 4..], b"HIGH");
    }

    #[test]
    fn trace_is_private_to_its_user() {
        use std::os::unix::fs::PermissionsExt;

        let path = std::env::temp_dir().join(format!("hvi-trace-{}-mode.log", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let t = IoTrace::new(path.to_str().unwrap()).expect("trace");
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        drop(t);
        let _ = std::fs::remove_file(&path);
        assert_eq!(mode & 0o077, 0, "trace mode {mode:o}");
    }

    /// A trace writes one line per event, in the order the device saw them.
    #[test]
    fn a_trace_records_each_event_in_order() {
        let path = std::env::temp_dir().join(format!("hvi-trace-{}.log", std::process::id()));
        let p = path.to_str().unwrap();
        {
            let t = IoTrace::new(p).expect("trace");
            let sink = TraceSink {
                out: Arc::clone(&t.out),
                dirty: Arc::clone(&t.dirty),
            };
            sink.on_block(2048, 4096, 0x11, true);
            sink.on_net(&[0u8; 64], true);
            sink.on_block(8, 512, 0x11, false);
        }
        let text = std::fs::read_to_string(p).unwrap();
        let _ = std::fs::remove_file(p);
        let lines: Vec<_> = text.lines().collect();
        assert_eq!(
            lines,
            vec![
                "blk w disk=0x11 sector=2048 len=4096",
                "net tx len=64",
                "blk r disk=0x11 sector=8 len=512",
            ]
        );
    }
}
