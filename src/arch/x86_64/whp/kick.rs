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

//! The kick of WHP vCPUs.
//!
//! A kick sets the vCPU's pending flag, then cancels its run with
//! `WHvCancelRunVirtualProcessor`, unless the caller is that vCPU's own thread.
//! The vCPU loop takes the flag before it reads the running flag and again just
//! before it enters the guest, so a kick that lands between the two is seen
//! without a run. The window left between the second take and the run relies
//! on WHP keeping a cancel issued outside a run for the next run, which its
//! documentation says and nothing here has verified.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use super::partition::Cancel;
use crate::hypervisor::vcpus::Kick;
use crate::LOG_PREFIX;

/// The [`Kick`] implementation for WHP vCPUs.
pub(super) struct Kicker {
    /// What cancels a run, the partition outside tests.
    cancel: Arc<dyn Cancel>,
    /// Each vCPU's pending kick, indexed by vCPU id.
    pending: Vec<AtomicBool>,
    /// Whether a cancel of each vCPU has failed and been logged.
    cancel_failed: Vec<AtomicBool>,
    /// Whether suspending the partition's time has failed and been logged.
    suspend_failed: AtomicBool,
    /// Whether resuming the partition's time has failed and been logged.
    resume_failed: AtomicBool,
}

impl Kicker {
    /// Returns a kicker for `count` vCPUs that cancels through `cancel`, with
    /// no vCPU registered and no kick pending.
    pub(super) fn new(cancel: Arc<dyn Cancel>, count: u32) -> Self {
        Self {
            cancel,
            pending: (0..count).map(|_| AtomicBool::new(false)).collect(),
            cancel_failed: (0..count).map(|_| AtomicBool::new(false)).collect(),
            suspend_failed: AtomicBool::new(false),
            resume_failed: AtomicBool::new(false),
        }
    }

    /// Records `cpu` as the calling thread's own vCPU, so a kick from this
    /// thread sets the flag and sends no cancel. The returned guard clears the
    /// record when it drops.
    pub(super) fn register(&self, cpu: u32) -> Registration {
        OWN_VCPU.with(|own| own.set(Some(cpu)));
        Registration
    }
}

/// The calling thread's record as a vCPU's thread, cleared when dropped.
pub(super) struct Registration;

impl Drop for Registration {
    fn drop(&mut self) {
        OWN_VCPU.with(|own| own.set(None));
    }
}

impl Kick for Kicker {
    /// Sets vCPU `cpu`'s pending flag, then cancels its run unless the caller
    /// is its thread. A failed cancel is logged once per vCPU.
    fn kick(&self, cpu: u32) {
        let Some(flag) = self.pending.get(cpu as usize) else {
            return;
        };
        // The flag goes first, so a vCPU that is between its takes sees it.
        flag.store(true, Ordering::SeqCst);
        if OWN_VCPU.with(std::cell::Cell::get) == Some(cpu) {
            return;
        }
        if let Err(e) = self.cancel.cancel(cpu) {
            if !self.cancel_failed[cpu as usize].swap(true, Ordering::Relaxed) {
                stderrln!("{LOG_PREFIX} vcpu{cpu}: cancelling the run failed: {e}");
            }
        }
    }

    fn kick_all(&self) {
        for cpu in 0..self.pending.len() as u32 {
            self.kick(cpu);
        }
    }

    fn take_pending(&self, cpu: u32) -> bool {
        self.pending
            .get(cpu as usize)
            .is_some_and(|flag| flag.swap(false, Ordering::SeqCst))
    }

    /// Suspends the partition's time when the vCPUs park for a pause and
    /// resumes it when they are released, so the guest's TSC and reference
    /// time do not jump. A failure is logged once per direction and the run
    /// goes on.
    ///
    /// `notify_guest_paused` stays the default no-op on WHP: there is no
    /// kvm-clock to tell the guest through, and suspended time is the whole
    /// remedy. hvi does not copy OpenVMM's suspend-at-creation (virt_whp
    /// lib.rs 1732): a partition's time runs from the first vCPU run.
    fn guest_paused(&self, paused: bool) {
        let (result, failed, what) = if paused {
            (
                self.cancel.suspend_time(),
                &self.suspend_failed,
                "suspending",
            )
        } else {
            (self.cancel.resume_time(), &self.resume_failed, "resuming")
        };
        if let Err(e) = result {
            if !failed.swap(true, Ordering::Relaxed) {
                stderrln!("{LOG_PREFIX} {what} the partition's time failed: {e}");
            }
        }
    }

    /// Kicks every vCPU. A kick takes no lock, so every kick goes out.
    fn try_kick_all(&self) -> bool {
        self.kick_all();
        true
    }
}

thread_local! {
    /// The vCPU id of this thread's vCPU, so a kick from it sends no cancel.
    static OWN_VCPU: std::cell::Cell<Option<u32>> = const { std::cell::Cell::new(None) };
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io;
    use std::sync::Mutex;

    /// A cancel that records the vCPUs it was asked to cancel.
    #[derive(Default)]
    struct Recording(Mutex<Vec<u32>>);

    impl Cancel for Recording {
        fn cancel(&self, cpu: u32) -> io::Result<()> {
            self.0.lock().unwrap().push(cpu);
            Ok(())
        }

        fn suspend_time(&self) -> io::Result<()> {
            Ok(())
        }

        fn resume_time(&self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn a_kick_sets_the_flag_and_cancels_only_from_another_thread() {
        let recording = Arc::new(Recording::default());
        let kicker = Arc::new(Kicker::new(Arc::clone(&recording) as Arc<dyn Cancel>, 2));
        {
            let _registration = kicker.register(0);
            kicker.kick(0);
            assert!(kicker.take_pending(0), "the own-thread kick sets the flag");
            assert!(!kicker.take_pending(0), "the take clears it");
            assert!(
                recording.0.lock().unwrap().is_empty(),
                "and cancels nothing"
            );
        }
        let other = Arc::clone(&kicker);
        std::thread::spawn(move || other.kick(1)).join().unwrap();
        assert!(kicker.take_pending(1));
        assert_eq!(*recording.0.lock().unwrap(), [1]);
    }
}
