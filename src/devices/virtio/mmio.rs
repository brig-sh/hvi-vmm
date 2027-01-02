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

//! The virtio-mmio transport, which serves a device's common registers.
//!
//! [`Transport`] decodes the common registers below [`CONFIG`] for one
//! [`virtio::Device`], as virtio 1.2 section 4.2.2 specifies them: the feature
//! words, the device status and the order the driver sets it in, the queue
//! registers and the interrupt registers. It passes configuration space
//! accesses, activation, queue notifications and reset to the device.
//! [`Interrupt`] holds the interrupt status and the trigger, which the
//! transport and the device share.
//!
//! The offsets come from `virtio-bindings`, which bindgen generates from the
//! kernel headers. They are `u64`, the offset type an MMIO dispatch matches on.
//! The second and third ring registers take the spec's names, *driver* and
//! *device*, where the kernel header names them *avail* and *used*.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use virtio_bindings::virtio_config::{
    VIRTIO_CONFIG_S_ACKNOWLEDGE as ACKNOWLEDGE, VIRTIO_CONFIG_S_DRIVER as DRIVER,
    VIRTIO_CONFIG_S_DRIVER_OK as DRIVER_OK, VIRTIO_CONFIG_S_FAILED as FAILED,
    VIRTIO_CONFIG_S_FEATURES_OK as FEATURES_OK, VIRTIO_CONFIG_S_NEEDS_RESET as NEEDS_RESET,
    VIRTIO_F_VERSION_1,
};
use virtio_bindings::virtio_mmio::*;
#[cfg(target_os = "linux")]
use vmm_sys_util::eventfd::EventFd;

use crate::config::Stop;
use crate::devices::bus;
use crate::devices::irq;
use crate::devices::virtio::{self, Queue, QueueConfig};
use crate::memory::GuestRam;
use crate::LOG_PREFIX;

/// The size of one device's register range, which holds the common registers
/// below `0x100` and the device's configuration space from there.
pub(crate) const RANGE_SIZE: u64 = 0x200;

pub(crate) const MAGIC: u64 = VIRTIO_MMIO_MAGIC_VALUE as u64;
const VERSION: u64 = VIRTIO_MMIO_VERSION as u64;
const DEVICE_ID: u64 = VIRTIO_MMIO_DEVICE_ID as u64;
const VENDOR_ID: u64 = VIRTIO_MMIO_VENDOR_ID as u64;
const DEVICE_FEATURES: u64 = VIRTIO_MMIO_DEVICE_FEATURES as u64;
const DEVICE_FEATURES_SEL: u64 = VIRTIO_MMIO_DEVICE_FEATURES_SEL as u64;
const DRIVER_FEATURES: u64 = VIRTIO_MMIO_DRIVER_FEATURES as u64;
const DRIVER_FEATURES_SEL: u64 = VIRTIO_MMIO_DRIVER_FEATURES_SEL as u64;
pub(crate) const QUEUE_SEL: u64 = VIRTIO_MMIO_QUEUE_SEL as u64;
pub(crate) const QUEUE_NUM_MAX: u64 = VIRTIO_MMIO_QUEUE_NUM_MAX as u64;
const QUEUE_NUM: u64 = VIRTIO_MMIO_QUEUE_NUM as u64;
pub(crate) const QUEUE_READY: u64 = VIRTIO_MMIO_QUEUE_READY as u64;
const QUEUE_NOTIFY: u64 = VIRTIO_MMIO_QUEUE_NOTIFY as u64;
pub(crate) const INTERRUPT_STATUS: u64 = VIRTIO_MMIO_INTERRUPT_STATUS as u64;
pub(crate) const INTERRUPT_ACK: u64 = VIRTIO_MMIO_INTERRUPT_ACK as u64;
pub(crate) const STATUS: u64 = VIRTIO_MMIO_STATUS as u64;
const QUEUE_DESC_LOW: u64 = VIRTIO_MMIO_QUEUE_DESC_LOW as u64;
const QUEUE_DESC_HIGH: u64 = VIRTIO_MMIO_QUEUE_DESC_HIGH as u64;
const QUEUE_DRIVER_LOW: u64 = VIRTIO_MMIO_QUEUE_AVAIL_LOW as u64;
const QUEUE_DRIVER_HIGH: u64 = VIRTIO_MMIO_QUEUE_AVAIL_HIGH as u64;
const QUEUE_DEVICE_LOW: u64 = VIRTIO_MMIO_QUEUE_USED_LOW as u64;
const QUEUE_DEVICE_HIGH: u64 = VIRTIO_MMIO_QUEUE_USED_HIGH as u64;
// Shared memory regions (virtio 1.2).
const SHM_LEN_LOW: u64 = VIRTIO_MMIO_SHM_LEN_LOW as u64;
const SHM_LEN_HIGH: u64 = VIRTIO_MMIO_SHM_LEN_HIGH as u64;
const SHM_BASE_LOW: u64 = VIRTIO_MMIO_SHM_BASE_LOW as u64;
const SHM_BASE_HIGH: u64 = VIRTIO_MMIO_SHM_BASE_HIGH as u64;
#[cfg(test)]
const SHM_SEL: u64 = VIRTIO_MMIO_SHM_SEL as u64;

const CONFIG_GENERATION: u64 = VIRTIO_MMIO_CONFIG_GENERATION as u64;
const CONFIG: u64 = VIRTIO_MMIO_CONFIG as u64;

/// The magic value, "virt" little-endian.
const MAGIC_VALUE: u32 = 0x7472_6976;
/// The vendor ID every hvi device reports, "NOIF" little-endian.
const VENDOR_ID_VALUE: u32 = 0x4649_4f4e;
/// The `VIRTIO_F_VERSION_1` feature bit, which the transport offers for every
/// device, since it is a version 2 transport.
const F_VERSION_1: u64 = 1 << VIRTIO_F_VERSION_1;

/// The device status after each step of a driver's initialization, in the order
/// virtio 1.2 section 3.1.1 lists them.
const STATUS_STEPS: [u32; 4] = [
    ACKNOWLEDGE,
    ACKNOWLEDGE | DRIVER,
    ACKNOWLEDGE | DRIVER | FEATURES_OK,
    ACKNOWLEDGE | DRIVER | FEATURES_OK | DRIVER_OK,
];

/// Returns each eventfd of `device`'s
/// [`notify_fds`](virtio::Device::notify_fds) with the address and the value of
/// the guest write that notifies its queue, for a transport at `base`.
///
/// A driver notifies queue N with a 4-byte write of N to `QueueNotify`, so the
/// value is a `u32`.
#[cfg(target_os = "linux")]
pub(crate) fn notify_ioeventfds(
    device: &impl virtio::Device,
    base: u64,
) -> impl Iterator<Item = (&EventFd, u64, u32)> {
    (0..)
        .zip(device.notify_fds())
        .map(move |(queue, fd)| (fd, base + QUEUE_NOTIFY, queue))
}

/// The device status field, which a driver sets one step at a time as it
/// initializes a device.
///
/// The bits are the `VIRTIO_CONFIG_S_*` values.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct DeviceStatus(u32);

impl DeviceStatus {
    /// Returns the status whose bits are `bits`.
    const fn from_bits(bits: u32) -> Self {
        Self(bits)
    }

    /// Returns the bits of the status.
    const fn to_bits(self) -> u32 {
        self.0
    }

    /// Returns whether every bit of `bits` is set.
    const fn contains(self, bits: u32) -> bool {
        self.0 & bits == bits
    }

    /// Returns whether no bit of `bits` is set.
    const fn is_disjoint(self, bits: u32) -> bool {
        self.0 & bits == 0
    }

    /// Sets the bits of `bits`.
    fn insert(&mut self, bits: u32) {
        self.0 |= bits;
    }
}

/// The interrupt of one virtio device, with the interrupt status the guest
/// reads.
///
/// A raise triggers the interrupt only when the raised bit was clear. A raise
/// of a bit already set needs no trigger, since the guest has not read the
/// status yet, or it acknowledges the bit before it drains the queues. An
/// acknowledgment clears bits, and clears the trigger once none is set, as a
/// reset does. An error from the trigger there is dropped, since a register
/// write cannot report it.
///
/// The status, the generation and `enabled` change under one lock, and every
/// call to the trigger is made inside it, so the trigger takes its calls in the
/// order the status changed. A raise that has passed the `enabled` check then
/// cannot set its bit after a reset has cleared the status. Such a bit would
/// outlive the reset, and the first raise after the next DRIVER_OK would find
/// it set and send no trigger. The lock is separate from the transport state
/// lock and the device lock, so an interrupt status read or an acknowledgment
/// never waits for a device that is serving its queues.
///
/// On Linux an eventfd can deliver the interrupt in the kernel, for a writer
/// outside hvi such as a vhost-user daemon. Such a write sets no status bit, so
/// once one is registered the status the guest reads always has
/// `VIRTIO_MMIO_INT_VRING` while the interrupt is enabled.
pub(crate) struct Interrupt {
    /// The state behind the lock.
    state: Mutex<InterruptState>,
    /// Whether a device's thread marked the device as needing a reset.
    ///
    /// It is an atomic outside `state`, so a read of it does not take that
    /// lock.
    needs_reset: AtomicBool,
}

/// The state behind [`Interrupt`].
struct InterruptState {
    /// The pending `VIRTIO_MMIO_INT_*` bits.
    status: u32,
    /// The configuration generation, which each configuration change
    /// increments.
    config_generation: u32,
    /// Whether notifications are taken, from the DRIVER_OK write until the next
    /// reset.
    enabled: bool,
    /// Whether an irqfd is registered.
    irqfd_registered: bool,
    /// The trigger a raise calls.
    trigger: Arc<dyn irq::Trigger>,
}

impl Interrupt {
    /// Returns an interrupt that calls `trigger`.
    pub(crate) fn new(trigger: Arc<dyn irq::Trigger>) -> Self {
        Self {
            state: Mutex::new(InterruptState {
                status: 0,
                config_generation: 0,
                enabled: false,
                irqfd_registered: false,
                trigger,
            }),
            needs_reset: AtomicBool::new(false),
        }
    }

    /// Makes every write to `fd` deliver the interrupt in the kernel, as
    /// [`irq::Trigger::register_irqfd`] describes.
    ///
    /// The irqfd stays registered across a reset.
    ///
    /// # Errors
    ///
    /// Errors as the trigger's `register_irqfd` does, with
    /// [`ErrorKind::Unsupported`](std::io::ErrorKind::Unsupported) if it cannot
    /// take an eventfd.
    #[cfg(target_os = "linux")]
    pub(crate) fn register_irqfd(&self, fd: &EventFd) -> std::io::Result<()> {
        let mut state = self.state.lock().unwrap();
        state.trigger.register_irqfd(fd)?;
        state.irqfd_registered = true;
        Ok(())
    }

    /// Raises a used-buffer notification.
    pub(crate) fn signal_used_buffer(&self) {
        self.raise(VIRTIO_MMIO_INT_VRING);
    }

    /// Raises a configuration change notification.
    ///
    /// The configuration generation is incremented whether or not the interrupt
    /// is enabled, since the configuration changed either way.
    pub(crate) fn signal_config_change(&self) {
        let mut state = self.state.lock().unwrap();
        state.config_generation = state.config_generation.wrapping_add(1);
        state.raise(VIRTIO_MMIO_INT_CONFIG);
    }

    /// Marks the device as needing a reset and raises a configuration change
    /// notification, as a failed activation does.
    ///
    /// It takes the interrupt's lock alone, so it does not wait for a vCPU that
    /// holds the transport's state. A reset clears the mark.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) fn signal_needs_reset(&self) {
        self.needs_reset.store(true, Ordering::SeqCst);
        self.signal_config_change();
    }

    /// Returns whether a device's thread marked the device as needing a reset.
    fn needs_reset(&self) -> bool {
        self.needs_reset.load(Ordering::SeqCst)
    }

    /// Clears the mark a device's thread set.
    fn clear_needs_reset(&self) {
        self.needs_reset.store(false, Ordering::SeqCst);
    }

    /// Raises the notification `bit`.
    fn raise(&self, bit: u32) {
        self.state.lock().unwrap().raise(bit);
    }

    /// Returns the notification bits the guest reads.
    ///
    /// With an irqfd registered, the status has `VIRTIO_MMIO_INT_VRING` while
    /// the interrupt is enabled, even when `VIRTIO_MMIO_INT_CONFIG` is set. A
    /// configuration change and an irqfd write can reach the guest as one
    /// interrupt, and the guest scans its queues only when it reads
    /// `VIRTIO_MMIO_INT_VRING`.
    fn status(&self) -> u32 {
        let state = self.state.lock().unwrap();
        if state.irqfd_registered && state.enabled {
            state.status | VIRTIO_MMIO_INT_VRING
        } else {
            state.status
        }
    }

    /// Returns whether a notification is pending.
    #[cfg(all(test, target_os = "macos"))]
    pub(crate) fn is_raised(&self) -> bool {
        self.status() != 0
    }

    /// Clears the notification `bits`, when the interrupt is enabled, and the
    /// trigger once none is set.
    fn acknowledge(&self, bits: u32) {
        let mut state = self.state.lock().unwrap();
        if state.enabled {
            state.status &= !bits;
            if state.status == 0 {
                let _ = state.trigger.clear();
            }
        }
    }

    /// Returns the configuration generation.
    pub(crate) fn config_generation(&self) -> u32 {
        self.state.lock().unwrap().config_generation
    }

    /// Enables the interrupt, so notifications are raised and acknowledged.
    fn enable(&self) {
        self.state.lock().unwrap().enabled = true;
    }

    /// Disables the interrupt.
    ///
    /// The pending notifications are dropped and the trigger is cleared. The
    /// configuration generation is kept.
    fn reset(&self) {
        let mut state = self.state.lock().unwrap();
        state.enabled = false;
        state.status = 0;
        let _ = state.trigger.clear();
    }
}

impl InterruptState {
    /// Sets the notification `bit`, when the interrupt is enabled.
    ///
    /// It triggers the interrupt if the bit was clear. A clear bit is set only
    /// once the trigger succeeds, so the next raise of it tries again after a
    /// failure.
    fn raise(&mut self, bit: u32) {
        if !self.enabled {
            return;
        }
        if self.status & bit == 0 && self.trigger.trigger().is_err() {
            return;
        }
        self.status |= bit;
    }
}

/// The virtio-mmio transport of one device, which serves the bus accesses to
/// its register range.
///
/// The transport state and the device each have a lock, taken in that order and
/// never the reverse. The state lock is released before a queue notification or
/// a configuration space access reaches the device, so a vCPU's register access
/// does not wait for another vCPU's queue work. It is held across activation
/// and reset, so two STATUS writes cannot leave the device activated under a
/// transport that reset.
pub(crate) struct Transport<D> {
    /// The device.
    device: Arc<Mutex<D>>,
    /// The device's interrupt.
    interrupt: Arc<Interrupt>,
    /// What the driver has programmed.
    state: Mutex<TransportState>,
    /// The device type, read once from the device.
    device_type: u32,
    /// The features the device offers, read once from it, with
    /// `VIRTIO_F_VERSION_1` added.
    device_features: u64,
    /// The largest size of each queue, read once from the device.
    queue_max_sizes: Vec<u16>,
    /// The guest RAM the queues are in.
    ram: Arc<GuestRam>,
}

/// What the driver has programmed into a [`Transport`].
struct TransportState {
    /// The device status.
    status: DeviceStatus,
    /// The feature word `DEVICE_FEATURES` reads.
    device_features_select: u32,
    /// The feature word `DRIVER_FEATURES` writes.
    driver_features_select: u32,
    /// The features the driver accepted.
    driver_features: u64,
    /// The queue the queue registers address.
    queue_select: u32,
    /// Each queue's programming, until the device is activated.
    queues: Vec<QueueConfig>,
    /// Whether each queue was ready when the device was activated with it.
    ready_at_activation: Vec<bool>,
}

impl TransportState {
    /// Returns the state of a new or reset device, with a fresh queue of each
    /// size.
    ///
    /// A queue kept from before the reset would stay ready, and the driver's
    /// probe refuses a ready queue.
    fn new(queue_max_sizes: &[u16]) -> Self {
        Self {
            status: DeviceStatus::default(),
            device_features_select: 0,
            driver_features_select: 0,
            driver_features: 0,
            queue_select: 0,
            queues: queue_max_sizes
                .iter()
                .map(|&max| QueueConfig::new(max))
                .collect(),
            ready_at_activation: Vec::new(),
        }
    }

    /// Returns whether DRIVER_OK is set without FAILED or NEEDS_RESET.
    fn is_live(&self) -> bool {
        self.status.contains(DRIVER_OK) && self.status.is_disjoint(FAILED | NEEDS_RESET)
    }

    /// Returns whether queue `index` is ready, or `false` when the device has
    /// no such queue.
    fn is_queue_ready(&self, index: usize) -> bool {
        match self.queues.get(index) {
            Some(queue) => queue.is_ready(),
            None => self
                .ready_at_activation
                .get(index)
                .copied()
                .unwrap_or(false),
        }
    }

    /// Applies a write to a feature, selector or queue register.
    ///
    /// The driver features are taken between DRIVER and FEATURES_OK, a word at
    /// a time: a write replaces the selected word with the value masked by what
    /// the device offers. The queue registers are taken between FEATURES_OK and
    /// DRIVER_OK, for a queue the device has.
    fn write_register(&mut self, offset: u64, value: u32, device_features: u64, ram: &GuestRam) {
        match offset {
            DEVICE_FEATURES_SEL => self.device_features_select = value,
            DRIVER_FEATURES_SEL => self.driver_features_select = value,
            DRIVER_FEATURES
                if self.status.contains(DRIVER)
                    && self.status.is_disjoint(FEATURES_OK | FAILED | NEEDS_RESET) =>
            {
                let shift = match self.driver_features_select {
                    0 => 0,
                    1 => 32,
                    _ => return,
                };
                let word_mask = u64::from(u32::MAX) << shift;
                let accepted = (u64::from(value) << shift) & device_features;
                self.driver_features = (self.driver_features & !word_mask) | accepted;
            }
            QUEUE_SEL => self.queue_select = value,
            _ if self.status.contains(FEATURES_OK)
                && self.status.is_disjoint(DRIVER_OK | FAILED) =>
            {
                let select = self.queue_select as usize;
                let Some(queue) = self.queues.get_mut(select) else {
                    return;
                };
                match offset {
                    QUEUE_NUM => queue.set_num(value),
                    QUEUE_READY => queue.set_ready(value, ram),
                    QUEUE_DESC_LOW => queue.set_desc_lo(value),
                    QUEUE_DESC_HIGH => queue.set_desc_hi(value),
                    QUEUE_DRIVER_LOW => queue.set_avail_lo(value),
                    QUEUE_DRIVER_HIGH => queue.set_avail_hi(value),
                    QUEUE_DEVICE_LOW => queue.set_used_lo(value),
                    QUEUE_DEVICE_HIGH => queue.set_used_hi(value),
                    _ => {}
                }
            }
            _ => {}
        }
    }
}

impl<D: virtio::Device> Transport<D> {
    /// Returns the transport of `device`, which raises `interrupt` and serves
    /// queues in `ram`.
    pub(crate) fn new(
        device: &Arc<Mutex<D>>,
        interrupt: &Arc<Interrupt>,
        ram: &Arc<GuestRam>,
    ) -> Self {
        let (device_type, device_features, queue_max_sizes) = {
            let device = device.lock().unwrap();
            (
                device.device_type(),
                device.features() | F_VERSION_1,
                device.queue_max_sizes().to_vec(),
            )
        };
        Self {
            device: Arc::clone(device),
            interrupt: Arc::clone(interrupt),
            state: Mutex::new(TransportState::new(&queue_max_sizes)),
            device_type,
            device_features,
            queue_max_sizes,
            ram: Arc::clone(ram),
        }
    }

    /// Returns the value of the common register at `offset`.
    fn read_register(&self, offset: u64) -> u32 {
        match offset {
            MAGIC => MAGIC_VALUE,
            VERSION => 2,
            DEVICE_ID => self.device_type,
            VENDOR_ID => VENDOR_ID_VALUE,
            INTERRUPT_STATUS => self.interrupt.status(),
            CONFIG_GENERATION => self.interrupt.config_generation(),
            // No device has a shared memory region, and virtio 1.2 gives a
            // missing region a length and a base of all ones. A guest built
            // with FUSE_DAX fails its probe on a zero length.
            SHM_LEN_LOW | SHM_LEN_HIGH | SHM_BASE_LOW | SHM_BASE_HIGH => u32::MAX,
            _ => {
                let state = self.state.lock().unwrap();
                match offset {
                    DEVICE_FEATURES => match state.device_features_select {
                        0 => self.device_features as u32,
                        1 => (self.device_features >> 32) as u32,
                        _ => 0,
                    },
                    QUEUE_NUM_MAX => self
                        .queue_max_sizes
                        .get(state.queue_select as usize)
                        .map_or(0, |&size| u32::from(size)),
                    QUEUE_READY => u32::from(state.is_queue_ready(state.queue_select as usize)),
                    STATUS if self.interrupt.needs_reset() => state.status.to_bits() | NEEDS_RESET,
                    STATUS => state.status.to_bits(),
                    _ => 0,
                }
            }
        }
    }

    /// Applies a write of `value` to the common register at `offset`.
    fn write_register(&self, offset: u64, value: u32) {
        match offset {
            INTERRUPT_ACK => self.interrupt.acknowledge(value),
            QUEUE_NOTIFY => self.notify(value),
            STATUS => self.set_status(value),
            _ => self.state.lock().unwrap().write_register(
                offset,
                value,
                self.device_features,
                &self.ram,
            ),
        }
    }

    /// Passes a notification of `queue` to the device, when the device is live
    /// and has the queue.
    fn notify(&self, queue: u32) {
        let live = self.state.lock().unwrap().is_live() && !self.interrupt.needs_reset();
        let Some(queue) = u16::try_from(queue)
            .ok()
            .filter(|&queue| usize::from(queue) < self.queue_max_sizes.len())
        else {
            return;
        };
        if live {
            self.access_device(|device, ram| device.notify(ram, queue));
        }
    }

    /// Applies a STATUS write.
    ///
    /// A write of 0 resets the device, and one with FAILED sets FAILED. Any
    /// other write is taken only as the next step of the initialization. The
    /// step to FEATURES_OK is refused without `VIRTIO_F_VERSION_1` or when the
    /// device does not accept the features, and the step to DRIVER_OK activates
    /// the device. The queues ready at activation are then notified once, since
    /// a notification before DRIVER_OK was dropped.
    fn set_status(&self, value: u32) {
        let replay = {
            let mut state = self.state.lock().unwrap();
            let step = STATUS_STEPS.iter().position(|&step| step == value);
            let previous =
                step.map(|step| step.checked_sub(1).map_or(0, |prior| STATUS_STEPS[prior]));
            if value == 0 {
                self.reset(&mut state);
                Vec::new()
            } else if value & FAILED != 0 {
                // A driver can write FAILED again, and a device's
                // `driver_failed` may queue work on each call.
                if state.status.is_disjoint(FAILED) {
                    state.status.insert(FAILED);
                    self.device.lock().unwrap().driver_failed();
                }
                Vec::new()
            } else if previous != Some(state.status.to_bits()) {
                Vec::new()
            } else if value & DRIVER_OK != 0 {
                self.activate(&mut state)
            } else {
                if value & FEATURES_OK == 0 || self.accepts_features(state.driver_features) {
                    state.status = DeviceStatus::from_bits(value);
                }
                Vec::new()
            }
        };
        for queue in replay {
            self.notify(queue);
        }
    }

    /// Returns whether `driver_features` include `VIRTIO_F_VERSION_1` and the
    /// device accepts them.
    fn accepts_features(&self, driver_features: u64) -> bool {
        driver_features & F_VERSION_1 != 0
            && self
                .device
                .lock()
                .unwrap()
                .accepts_features(driver_features)
    }

    /// Activates the device with the queues the driver made ready.
    ///
    /// Returns the indexes of the queues that were ready. When the device
    /// refuses, STATUS gets NEEDS_RESET, a configuration change is raised and
    /// no index is returned. STATUS gets DRIVER_OK only once the device is
    /// activated, so a notification is passed only to an activated device.
    fn activate(&self, state: &mut TransportState) -> Vec<u32> {
        let configs = std::mem::take(&mut state.queues);
        state.ready_at_activation = configs.iter().map(QueueConfig::is_ready).collect();
        let ready = (0u32..)
            .zip(&state.ready_at_activation)
            .filter(|&(_, &ready)| ready)
            .map(|(index, _)| index)
            .collect();
        self.interrupt.enable();
        let queues = configs
            .into_iter()
            .map(|config| Queue::new(config, &self.ram, state.driver_features))
            .collect();
        let activated = self.device.lock().unwrap().activate(
            &self.ram,
            state.driver_features,
            queues,
            Arc::clone(&self.interrupt),
        );
        match activated {
            Ok(()) => {
                state.status.insert(DRIVER_OK);
                ready
            }
            Err(e) => {
                stderrln!("{LOG_PREFIX} {e}");
                state.status.insert(NEEDS_RESET);
                self.interrupt.signal_config_change();
                Vec::new()
            }
        }
    }

    /// Resets the interrupt, the device and the transport state.
    fn reset(&self, state: &mut TransportState) {
        self.interrupt.reset();
        self.device.lock().unwrap().reset();
        // A device's thread can mark a failure up to the end of the device's
        // reset, which waits for it.
        self.interrupt.clear_needs_reset();
        *state = TransportState::new(&self.queue_max_sizes);
    }

    /// Returns the result of `serve` run on the device.
    fn access_device<R>(&self, serve: impl FnOnce(&mut D, &GuestRam) -> R) -> R {
        let mut device = self.device.lock().unwrap();
        serve(&mut device, &self.ram)
    }
}

impl<D: virtio::Device> bus::Device for Transport<D> {
    // A common register takes a 4-byte access only, and any other width reads
    // 0. Configuration space takes any width.
    fn read(&self, offset: u64, data: &mut [u8]) {
        if offset >= CONFIG {
            self.device
                .lock()
                .unwrap()
                .read_config(offset - CONFIG, data);
        } else if data.len() == 4 {
            data.copy_from_slice(&self.read_register(offset).to_le_bytes());
        } else {
            data.fill(0);
        }
    }

    // A configuration space write is taken once DRIVER is set and before
    // FAILED. A common register write of any width but 4 is ignored.
    fn write(&self, offset: u64, data: &[u8]) -> Option<Stop> {
        if offset >= CONFIG {
            let status = self.state.lock().unwrap().status;
            if status.contains(DRIVER) && status.is_disjoint(FAILED) {
                self.device
                    .lock()
                    .unwrap()
                    .write_config(offset - CONFIG, data);
            }
        } else if let Ok(bytes) = <[u8; 4]>::try_from(data) {
            self.write_register(offset, u32::from_le_bytes(bytes));
        }
        None
    }
}

/// Helpers for the device tests, among them a guest driver of one device.
#[cfg(test)]
pub(crate) mod testing {
    use std::sync::atomic::{AtomicU32, Ordering};

    use super::*;
    use crate::devices::bus::Device as _;
    use crate::devices::virtio::Queue;

    /// A trigger that counts the interrupts it delivered and the times it was
    /// cleared.
    #[derive(Default)]
    pub(crate) struct CountingTrigger {
        /// The number of interrupts delivered.
        triggers: AtomicU32,
        /// The number of times the trigger was cleared.
        clears: AtomicU32,
    }

    impl CountingTrigger {
        /// Returns the number of interrupts delivered.
        pub(crate) fn count(&self) -> u32 {
            self.triggers.load(Ordering::SeqCst)
        }

        /// Returns the number of times the trigger was cleared.
        pub(crate) fn clears(&self) -> u32 {
            self.clears.load(Ordering::SeqCst)
        }
    }

    impl irq::Trigger for CountingTrigger {
        fn trigger(&self) -> std::io::Result<()> {
            self.triggers.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }

        fn clear(&self) -> std::io::Result<()> {
            self.clears.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    }

    /// A trigger that takes irqfds, and counts the interrupts it delivered and
    /// the irqfds registered on it.
    #[cfg(target_os = "linux")]
    #[derive(Default)]
    pub(crate) struct IrqfdTrigger {
        /// The interrupts delivered through the trigger.
        triggers: CountingTrigger,
        /// The number of irqfds registered.
        irqfds: AtomicU32,
    }

    #[cfg(target_os = "linux")]
    impl IrqfdTrigger {
        /// Returns the number of interrupts delivered through the trigger.
        pub(crate) fn count(&self) -> u32 {
            self.triggers.count()
        }

        /// Returns the number of irqfds registered.
        pub(crate) fn irqfds(&self) -> u32 {
            self.irqfds.load(Ordering::SeqCst)
        }
    }

    #[cfg(target_os = "linux")]
    impl irq::Trigger for IrqfdTrigger {
        fn trigger(&self) -> std::io::Result<()> {
            self.triggers.trigger()
        }

        fn register_irqfd(&self, _fd: &EventFd) -> std::io::Result<()> {
            self.irqfds.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    }

    /// A device of two queues whose notifications signal an eventfd per queue.
    #[cfg(target_os = "linux")]
    pub(crate) struct EventfdDevice {
        /// The eventfd of each queue.
        pub(crate) fds: [EventFd; 2],
    }

    #[cfg(target_os = "linux")]
    impl virtio::Device for EventfdDevice {
        fn device_type(&self) -> u32 {
            virtio_bindings::virtio_ids::VIRTIO_ID_FS
        }

        fn features(&self) -> u64 {
            0
        }

        fn queue_max_sizes(&self) -> &[u16] {
            &[8, 8]
        }

        fn read_config(&self, _offset: u64, _data: &mut [u8]) {}

        fn activate(
            &mut self,
            _ram: &GuestRam,
            _driver_features: u64,
            _queues: Vec<Option<Queue>>,
            _interrupt: Arc<Interrupt>,
        ) -> std::io::Result<()> {
            Ok(())
        }

        fn notify(&mut self, _ram: &GuestRam, queue: u16) {
            let _ = self.fds[usize::from(queue)].write(1);
        }

        fn notify_fds(&self) -> Vec<&EventFd> {
            self.fds.iter().collect()
        }

        fn reset(&mut self) {}
    }

    /// The size and the ring addresses of one queue.
    #[derive(Clone, Copy)]
    pub(crate) struct Rings {
        /// The queue size.
        pub(crate) size: u32,
        /// The guest address of the descriptor table.
        pub(crate) desc_table: u64,
        /// The guest address of the avail ring.
        pub(crate) avail_ring: u64,
        /// The guest address of the used ring.
        pub(crate) used_ring: u64,
    }

    /// Returns a queue of up to `max_size` descriptors, programmed at `rings`
    /// and ready, as a transport hands it over at activation to a device whose
    /// driver accepted no feature.
    pub(crate) fn ready_queue(max_size: u16, rings: Rings, ram: &GuestRam) -> Queue {
        Queue::new(ready_config(max_size, rings, ram), ram, 0)
            .expect("the rings should fit in guest RAM")
    }

    /// Returns the config of a queue of up to `max_size` descriptors,
    /// programmed at `rings` and ready.
    pub(crate) fn ready_config(max_size: u16, rings: Rings, ram: &GuestRam) -> QueueConfig {
        let mut config = QueueConfig::new(max_size);
        config.set_num(rings.size);
        config.set_desc_lo(rings.desc_table as u32);
        config.set_desc_hi((rings.desc_table >> 32) as u32);
        config.set_avail_lo(rings.avail_ring as u32);
        config.set_avail_hi((rings.avail_ring >> 32) as u32);
        config.set_used_lo(rings.used_ring as u32);
        config.set_used_hi((rings.used_ring >> 32) as u32);
        config.set_ready(1, ram);
        config
    }

    /// Returns an enabled interrupt and its trigger.
    pub(crate) fn enabled_interrupt() -> (Arc<Interrupt>, Arc<CountingTrigger>) {
        let trigger = Arc::new(CountingTrigger::default());
        let interrupt = Arc::new(Interrupt::new(Arc::clone(&trigger) as Arc<dyn irq::Trigger>));
        interrupt.enable();
        (interrupt, trigger)
    }

    /// Checks the common registers a driver probes on the transport of
    /// `device`, with queue 0 programmed at `rings`.
    ///
    /// A missing shared memory region reads a length and a base of all ones,
    /// which Linux `vm_get_shm_region` takes as no region. A feature word past
    /// the second reads 0. A queue past the device's last reads a size of 0 and
    /// not ready, since Linux `vm_setup_vq` refuses a queue whose `QUEUE_READY`
    /// reads non-zero. It takes no write.
    pub(crate) fn assert_common_registers<D: virtio::Device>(
        device: D,
        ram: &Arc<GuestRam>,
        rings: Rings,
    ) {
        let driver = Driver::new(device, ram);
        driver.write(SHM_SEL, 0);
        for register in [SHM_LEN_LOW, SHM_LEN_HIGH, SHM_BASE_LOW, SHM_BASE_HIGH] {
            assert_eq!(driver.read(register), u32::MAX, "register {register:#x}");
        }
        for word in 2..5 {
            driver.write(DEVICE_FEATURES_SEL, word);
            assert_eq!(driver.read(DEVICE_FEATURES), 0, "feature word {word}");
        }
        let missing = driver.transport.queue_max_sizes.len() as u32;
        driver.negotiate();
        driver.program_queue(0, rings);
        driver.write(QUEUE_SEL, missing);
        assert_eq!(driver.read(QUEUE_NUM_MAX), 0, "the size of queue {missing}");
        assert_eq!(
            driver.read(QUEUE_READY),
            0,
            "queue {missing} reads not ready"
        );
        driver.write(QUEUE_NUM, 8);
        driver.write(QUEUE_SEL, 0);
        assert_eq!(driver.read(QUEUE_READY), 1, "queue 0 kept its programming");
    }

    /// A guest driver of one device, which programs its transport in the order
    /// Linux's `virtio_mmio` driver does.
    pub(crate) struct Driver<D, T = CountingTrigger> {
        /// The transport the driver accesses.
        pub(crate) transport: Transport<D>,
        /// The device behind the transport.
        pub(crate) device: Arc<Mutex<D>>,
        /// The device's trigger.
        pub(crate) trigger: Arc<T>,
        /// The features the driver does not accept.
        declined: u64,
    }

    impl<D: virtio::Device> Driver<D> {
        /// Returns a driver of `device`, whose queues are in `ram`.
        pub(crate) fn new(device: D, ram: &Arc<GuestRam>) -> Self {
            Self::with_trigger(device, ram, Arc::default())
        }
    }

    impl<D: virtio::Device, T: irq::Trigger + 'static> Driver<D, T> {
        /// Returns a driver of `device`, whose queues are in `ram` and whose
        /// interrupt calls `trigger`.
        pub(crate) fn with_trigger(device: D, ram: &Arc<GuestRam>, trigger: Arc<T>) -> Self {
            let device = Arc::new(Mutex::new(device));
            let interrupt = Arc::new(Interrupt::new(Arc::clone(&trigger) as Arc<dyn irq::Trigger>));
            Self {
                transport: Transport::new(&device, &interrupt, ram),
                device,
                trigger,
                declined: 0,
            }
        }

        /// Returns a 4-byte read of the register at `offset`.
        pub(crate) fn read(&self, offset: u64) -> u32 {
            let mut data = [0; 4];
            self.transport.read(offset, &mut data);
            u32::from_le_bytes(data)
        }

        /// Writes `value` to the register at `offset`.
        pub(crate) fn write(&self, offset: u64, value: u32) {
            self.transport.write(offset, &value.to_le_bytes());
        }

        /// Leaves `features` out of those the driver accepts when it
        /// negotiates, besides any declined before.
        pub(crate) fn decline(&mut self, features: u64) {
            self.declined |= features;
        }

        /// Sets ACKNOWLEDGE and DRIVER, accepts every feature the device offers
        /// that the driver did not [`decline`](Self::decline), and sets
        /// FEATURES_OK.
        pub(crate) fn negotiate(&self) {
            self.write(STATUS, STATUS_STEPS[0]);
            self.write(STATUS, STATUS_STEPS[1]);
            for word in 0..2 {
                self.write(DEVICE_FEATURES_SEL, word);
                let offered = self.read(DEVICE_FEATURES);
                self.write(DRIVER_FEATURES_SEL, word);
                self.write(
                    DRIVER_FEATURES,
                    offered & !((self.declined >> (32 * word)) as u32),
                );
            }
            self.write(STATUS, STATUS_STEPS[2]);
        }

        /// Programs queue `index` at `rings`, with READY last.
        pub(crate) fn program_queue(&self, index: u32, rings: Rings) {
            self.write(QUEUE_SEL, index);
            self.write(QUEUE_NUM, rings.size);
            for (low, high, address) in [
                (QUEUE_DESC_LOW, QUEUE_DESC_HIGH, rings.desc_table),
                (QUEUE_DRIVER_LOW, QUEUE_DRIVER_HIGH, rings.avail_ring),
                (QUEUE_DEVICE_LOW, QUEUE_DEVICE_HIGH, rings.used_ring),
            ] {
                self.write(low, address as u32);
                self.write(high, (address >> 32) as u32);
            }
            self.write(QUEUE_READY, 1);
        }

        /// Sets DRIVER_OK, which activates the device.
        pub(crate) fn driver_ok(&self) {
            self.write(STATUS, STATUS_STEPS[3]);
        }

        /// Negotiates, programs each queue at its entry of `queues` and sets
        /// DRIVER_OK.
        pub(crate) fn start(&self, queues: &[Rings]) {
            self.negotiate();
            for (index, rings) in (0u32..).zip(queues) {
                self.program_queue(index, *rings);
            }
            self.driver_ok();
        }

        /// Notifies queue `index`.
        pub(crate) fn notify(&self, index: u32) {
            self.write(QUEUE_NOTIFY, index);
        }

        /// Resets the device.
        pub(crate) fn reset(&self) {
            self.write(STATUS, 0);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::time::{Duration, Instant};

    use super::testing::{self, Driver, Rings};
    use super::*;
    use crate::devices::bus::Device as _;
    use crate::devices::virtio::{read_config_bytes, Queue};

    /// The activation state of a device, with the interrupt it raises while
    /// active.
    enum DeviceState {
        /// The state from build or reset until a successful activation.
        Inactive,
        /// The state after a successful activation, with the interrupt the
        /// device raises.
        Active(Arc<Interrupt>),
    }

    impl DeviceState {
        /// Returns whether the device serves its queues.
        fn is_active(&self) -> bool {
            matches!(self, Self::Active(_))
        }

        /// Raises a used-buffer notification, when the device is active.
        fn signal_used_buffer(&self) {
            if let Self::Active(interrupt) = self {
                interrupt.signal_used_buffer();
            }
        }
    }

    const BASE: u64 = 0x4000_0000;
    /// The feature bits the stub offers besides `VIRTIO_F_VERSION_1`, one in
    /// each word.
    const OFFERED: u64 = 1 << 5 | 1 << 35;
    /// Queue 0 of the stub, inside guest RAM.
    const RINGS: Rings = Rings {
        size: 8,
        desc_table: BASE,
        avail_ring: BASE + 0x1000,
        used_ring: BASE + 0x2000,
    };

    /// A trigger that refuses the first time it is called, and counts the
    /// interrupts it delivered after that.
    #[derive(Default)]
    struct RefusesFirst {
        /// Whether the trigger has already refused once.
        refused: AtomicBool,
        /// The number of interrupts delivered.
        count: AtomicUsize,
    }

    impl irq::Trigger for RefusesFirst {
        fn trigger(&self) -> io::Result<()> {
            if !self.refused.swap(true, Ordering::SeqCst) {
                return Err(io::Error::other("refused"));
            }
            self.count.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    }

    /// A trigger whose clear waits a moment for a trigger call, and records
    /// whether one came meanwhile.
    #[derive(Default)]
    struct SlowClear {
        /// Whether a clear is in progress.
        clearing: AtomicBool,
        /// Whether a trigger call came during a clear.
        overlapped: AtomicBool,
        /// The number of interrupts delivered.
        count: AtomicUsize,
    }

    impl irq::Trigger for SlowClear {
        fn trigger(&self) -> io::Result<()> {
            if self.clearing.load(Ordering::SeqCst) {
                self.overlapped.store(true, Ordering::SeqCst);
            }
            self.count.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }

        fn clear(&self) -> io::Result<()> {
            self.clearing.store(true, Ordering::SeqCst);
            let deadline = Instant::now() + Duration::from_millis(100);
            while Instant::now() < deadline && !self.overlapped.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(1));
            }
            self.clearing.store(false, Ordering::SeqCst);
            Ok(())
        }
    }

    /// A device with two queues, of 256 and 16 descriptors, that records what
    /// the transport hands it.
    struct Stub {
        /// The queues the stub was last activated with.
        queues: Vec<Option<Queue>>,
        /// The features the stub was last activated with.
        driver_features: u64,
        /// The activation state, with the interrupt once active.
        state: DeviceState,
        /// The queues notified, in order.
        notified: Vec<u16>,
        /// Whether activation fails.
        refuse_activation: bool,
        /// The configuration space writes, as offset and data.
        config_writes: Vec<(u64, Vec<u8>)>,
        /// The resets since the stub was built.
        resets: usize,
        /// The times the transport said the driver had failed.
        failures: usize,
        /// Whether the stub offers `VIRTIO_RING_F_EVENT_IDX` too.
        event_idx: bool,
    }

    impl Stub {
        /// Returns a stub nothing has driven.
        fn new() -> Self {
            Self {
                queues: Vec::new(),
                driver_features: 0,
                state: DeviceState::Inactive,
                notified: Vec::new(),
                refuse_activation: false,
                config_writes: Vec::new(),
                resets: 0,
                failures: 0,
                event_idx: false,
            }
        }
    }

    impl virtio::Device for Stub {
        fn device_type(&self) -> u32 {
            42
        }

        fn features(&self) -> u64 {
            if self.event_idx {
                OFFERED | 1 << virtio_bindings::virtio_ring::VIRTIO_RING_F_EVENT_IDX
            } else {
                OFFERED
            }
        }

        fn queue_max_sizes(&self) -> &[u16] {
            &[256, 16]
        }

        fn read_config(&self, offset: u64, data: &mut [u8]) {
            read_config_bytes(b"configuration", offset, data);
        }

        fn write_config(&mut self, offset: u64, data: &[u8]) {
            self.config_writes.push((offset, data.to_vec()));
        }

        fn activate(
            &mut self,
            _ram: &GuestRam,
            driver_features: u64,
            queues: Vec<Option<Queue>>,
            interrupt: Arc<Interrupt>,
        ) -> io::Result<()> {
            if self.refuse_activation {
                return Err(io::Error::other("stub: activating: refused"));
            }
            self.queues = queues;
            self.driver_features = driver_features;
            self.state = DeviceState::Active(interrupt);
            Ok(())
        }

        // A notification completes a buffer, as a served request does.
        fn notify(&mut self, _ram: &GuestRam, queue: u16) {
            self.notified.push(queue);
            self.state.signal_used_buffer();
        }

        fn reset(&mut self) {
            self.resets += 1;
            self.queues.clear();
            self.state = DeviceState::Inactive;
        }

        fn driver_failed(&mut self) {
            self.failures += 1;
        }
    }

    /// Returns a driver of a fresh stub, in 16 KiB of guest RAM.
    fn driver() -> Driver<Stub> {
        let ram = Arc::new(GuestRam::from_ranges(&[(BASE, 0x4000)]));
        Driver::new(Stub::new(), &ram)
    }

    #[test]
    fn probe_registers_identify_the_device() {
        let driver = driver();
        assert_eq!(&driver.read(MAGIC).to_le_bytes(), b"virt");
        assert_eq!(driver.read(VERSION), 2);
        assert_eq!(driver.read(DEVICE_ID), 42);
        assert_eq!(&driver.read(VENDOR_ID).to_le_bytes(), b"NOIF");
    }

    // virtio 1.2 section 4.2.2: word `sel` carries bits `sel * 32` to `sel * 32
    // + 31`.
    #[test]
    fn device_features_carry_version_1() {
        let driver = driver();
        let words: Vec<u32> = (0..2)
            .map(|word| {
                driver.write(DEVICE_FEATURES_SEL, word);
                driver.read(DEVICE_FEATURES)
            })
            .collect();
        assert_eq!(words, [1 << 5, 1 << 3 | 1]);
    }

    #[test]
    fn driver_features_are_masked_by_the_offer_and_replaced_per_word() {
        let driver = driver();
        driver.write(STATUS, STATUS_STEPS[0]);
        driver.write(STATUS, STATUS_STEPS[1]);
        driver.write(DRIVER_FEATURES_SEL, 0);
        driver.write(DRIVER_FEATURES, u32::MAX);
        driver.write(DRIVER_FEATURES_SEL, 1);
        driver.write(DRIVER_FEATURES, 1 << 3 | 1);
        driver.write(DRIVER_FEATURES, 1);
        driver.write(DRIVER_FEATURES_SEL, 2);
        driver.write(DRIVER_FEATURES, 0);
        driver.write(STATUS, STATUS_STEPS[2]);
        driver.driver_ok();
        assert_eq!(
            driver.device.lock().unwrap().driver_features,
            1 << 5 | F_VERSION_1
        );
    }

    #[test]
    fn driver_features_outside_driver_and_features_ok_are_ignored() {
        let driver = driver();
        driver.write(DRIVER_FEATURES_SEL, 1);
        driver.write(DRIVER_FEATURES, 1);
        driver.write(STATUS, STATUS_STEPS[0]);
        driver.write(STATUS, STATUS_STEPS[1]);
        driver.write(STATUS, STATUS_STEPS[2]);
        assert_eq!(
            driver.read(STATUS),
            STATUS_STEPS[1],
            "VIRTIO_F_VERSION_1 written before DRIVER was not taken"
        );
        driver.write(DRIVER_FEATURES, 1);
        driver.write(STATUS, STATUS_STEPS[2]);
        driver.write(DRIVER_FEATURES_SEL, 0);
        driver.write(DRIVER_FEATURES, 1 << 5);
        driver.driver_ok();
        assert_eq!(driver.device.lock().unwrap().driver_features, F_VERSION_1);
    }

    #[test]
    fn features_ok_is_refused_without_version_1() {
        let driver = driver();
        driver.write(STATUS, STATUS_STEPS[0]);
        driver.write(STATUS, STATUS_STEPS[1]);
        driver.write(DRIVER_FEATURES_SEL, 0);
        driver.write(DRIVER_FEATURES, 1 << 5);
        driver.write(STATUS, STATUS_STEPS[2]);
        assert_eq!(driver.read(STATUS), STATUS_STEPS[1]);
    }

    #[test]
    fn status_steps_out_of_order_are_ignored() {
        let driver = driver();
        driver.write(STATUS, STATUS_STEPS[1]);
        assert_eq!(driver.read(STATUS), 0, "DRIVER before ACKNOWLEDGE");
        driver.write(STATUS, STATUS_STEPS[0]);
        driver.write(STATUS, STATUS_STEPS[2]);
        assert_eq!(
            driver.read(STATUS),
            STATUS_STEPS[0],
            "FEATURES_OK before DRIVER"
        );
        driver.write(STATUS, STATUS_STEPS[1]);
        driver.write(STATUS, STATUS_STEPS[3]);
        assert_eq!(
            driver.read(STATUS),
            STATUS_STEPS[1],
            "DRIVER_OK before FEATURES_OK"
        );
        assert!(!driver.device.lock().unwrap().state.is_active());
    }

    #[test]
    fn failed_is_taken_in_any_status() {
        let driver = driver();
        driver.write(STATUS, STATUS_STEPS[0]);
        driver.write(STATUS, FAILED);
        assert_eq!(driver.read(STATUS), STATUS_STEPS[0] | FAILED);
        driver.write(STATUS, STATUS_STEPS[1]);
        assert_eq!(
            driver.read(STATUS),
            STATUS_STEPS[0] | FAILED,
            "no step after FAILED"
        );
    }

    #[test]
    fn device_is_told_of_failed_once_until_a_reset() {
        let driver = driver();
        driver.start(&[RINGS]);
        for _ in 0..3 {
            driver.write(STATUS, STATUS_STEPS[3] | FAILED);
        }
        assert_eq!(driver.device.lock().unwrap().failures, 1);
        driver.reset();
        driver.write(STATUS, FAILED);
        assert_eq!(driver.device.lock().unwrap().failures, 2);
    }

    #[test]
    fn reset_after_failed_lets_the_device_start_again() {
        let driver = driver();
        driver.start(&[RINGS]);
        driver.write(STATUS, STATUS_STEPS[3] | FAILED);
        assert_eq!(driver.read(STATUS), STATUS_STEPS[3] | FAILED);
        driver.reset();
        assert_eq!(driver.read(STATUS), 0, "a reset clears FAILED");
        driver.start(&[RINGS]);
        assert_eq!(driver.read(STATUS), STATUS_STEPS[3]);
        let device = driver.device.lock().unwrap();
        assert!(device.state.is_active());
        assert_eq!(device.resets, 1);
        assert_eq!(device.queues.len(), 2);
    }

    #[test]
    fn queue_num_max_reads_the_largest_size_of_each_queue() {
        let driver = driver();
        let sizes: Vec<u32> = (0..3)
            .map(|queue| {
                driver.write(QUEUE_SEL, queue);
                driver.read(QUEUE_NUM_MAX)
            })
            .collect();
        assert_eq!(sizes, [256, 16, 0], "a missing queue reads 0");
    }

    // virtio 1.2 section 4.2.2: `QUEUE_READY` reads the last value written.
    #[test]
    fn queue_registers_read_back_after_driver_ok() {
        let driver = driver();
        driver.start(&[RINGS]);
        let read = |queue: u32| {
            driver.write(QUEUE_SEL, queue);
            (driver.read(QUEUE_NUM_MAX), driver.read(QUEUE_READY))
        };
        assert_eq!([read(0), read(1), read(2)], [(256, 1), (16, 0), (0, 0)]);
        driver.reset();
        assert_eq!(read(0), (256, 0), "a reset clears READY");
    }

    #[test]
    fn common_registers_follow_virtio_1_2() {
        let ram = Arc::new(GuestRam::from_ranges(&[(BASE, 0x4000)]));
        testing::assert_common_registers(Stub::new(), &ram, RINGS);
    }

    #[test]
    fn queue_writes_before_features_ok_are_ignored() {
        let driver = driver();
        driver.write(STATUS, STATUS_STEPS[0]);
        driver.write(STATUS, STATUS_STEPS[1]);
        driver.program_queue(0, RINGS);
        assert_eq!(driver.read(QUEUE_READY), 0);
    }

    // 0x10000 is non-zero as a u32 and zero as a u16. Taken as the size, it
    // would make a notification divide by zero.
    #[test]
    fn queue_size_past_the_largest_is_refused() {
        let driver = driver();
        driver.negotiate();
        for (queue, size) in [(0, 0x10000), (0, 512), (0, 3), (1, 32)] {
            driver.program_queue(queue, Rings { size, ..RINGS });
            assert_eq!(driver.read(QUEUE_READY), 0, "queue {queue} size {size}");
        }
        driver.program_queue(1, Rings { size: 16, ..RINGS });
        assert_eq!(driver.read(QUEUE_READY), 1);
    }

    // A descriptor table of 256 entries is 4 KiB, so the first runs off the end
    // of guest RAM, and the second starts below its base.
    #[test]
    fn rings_outside_guest_ram_are_refused() {
        let driver = driver();
        driver.negotiate();
        for desc_table in [BASE + 0x3800, BASE - 0x1000] {
            driver.program_queue(
                0,
                Rings {
                    size: 256,
                    desc_table,
                    ..RINGS
                },
            );
            assert_eq!(
                driver.read(QUEUE_READY),
                0,
                "descriptor table at {desc_table:#x}"
            );
        }
        driver.program_queue(0, Rings { size: 256, ..RINGS });
        assert_eq!(driver.read(QUEUE_READY), 1);
    }

    // Every write that feeds the bounds check clears READY, so a driver cannot
    // pass the check on one set of addresses and be served on another. Each
    // value is one the register accepts. The QUEUE_NUM value is non-zero,
    // because a queue of size 0 reads not ready even with READY set.
    #[test]
    fn reprogramming_a_ready_queue_clears_ready() {
        for (register, value) in [
            (QUEUE_NUM, 128),
            (QUEUE_DESC_LOW, 0),
            (QUEUE_DESC_HIGH, 0),
            (QUEUE_DRIVER_LOW, 0),
            (QUEUE_DRIVER_HIGH, 0),
            (QUEUE_DEVICE_LOW, 0),
            (QUEUE_DEVICE_HIGH, 0),
        ] {
            let driver = driver();
            driver.negotiate();
            driver.program_queue(0, RINGS);
            driver.write(register, value);
            assert_eq!(
                driver.read(QUEUE_READY),
                0,
                "writing {register:#05x} clears READY"
            );
        }
    }

    #[test]
    fn activation_hands_the_device_its_queues() {
        let driver = driver();
        driver.start(&[RINGS]);
        assert_eq!(driver.read(STATUS), STATUS_STEPS[3]);
        let device = driver.device.lock().unwrap();
        assert!(device.state.is_active());
        let ready: Vec<bool> = device.queues.iter().map(Option::is_some).collect();
        assert_eq!(ready, [true, false]);
    }

    // A queue asks for its first notification as the driver reads it: in
    // `avail_event`, after the used ring's 8 entries, once the driver accepted
    // `VIRTIO_RING_F_EVENT_IDX`, and in the ring's flags otherwise. The driver
    // left a value in each, and the flags are cleared either way.
    #[test]
    fn queues_ask_for_notifications_by_the_features_accepted() {
        for event_idx in [false, true] {
            let ram = Arc::new(GuestRam::from_ranges(&[(BASE, 0x4000)]));
            let avail_event = RINGS.used_ring + 4 + 8 * 8;
            ram.write_u16(RINGS.used_ring, 1).unwrap();
            ram.write_u16(avail_event, 7).unwrap();
            let mut stub = Stub::new();
            stub.event_idx = event_idx;
            let driver = Driver::new(stub, &ram);

            driver.start(&[RINGS]);

            let flags = ram.read_u16(RINGS.used_ring).unwrap();
            let published = ram.read_u16(avail_event).unwrap();
            if event_idx {
                assert_eq!((flags, published), (0, 0));
            } else {
                assert_eq!((flags, published), (0, 7));
            }
        }
    }

    // A device's thread reports a failure that comes after DRIVER_OK.
    #[test]
    fn device_marked_as_needing_a_reset_reports_it_until_a_reset() {
        let driver = driver();
        driver.start(&[RINGS]);
        driver.transport.interrupt.signal_needs_reset();
        assert_ne!(driver.read(STATUS) & NEEDS_RESET, 0, "NEEDS_RESET is set");
        let notified = driver.device.lock().unwrap().notified.len();
        driver.notify(0);
        assert_eq!(driver.device.lock().unwrap().notified.len(), notified);
        assert_ne!(driver.read(INTERRUPT_STATUS) & VIRTIO_MMIO_INT_CONFIG, 0);
        driver.reset();
        assert_eq!(driver.read(STATUS), 0, "a reset clears NEEDS_RESET");
    }

    #[test]
    fn notify_before_driver_ok_is_replayed_at_activation() {
        let driver = driver();
        driver.negotiate();
        driver.program_queue(0, RINGS);
        driver.notify(0);
        assert!(driver.device.lock().unwrap().notified.is_empty());
        driver.driver_ok();
        assert_eq!(driver.device.lock().unwrap().notified, [0]);
    }

    #[test]
    fn notify_of_a_missing_queue_is_dropped() {
        let driver = driver();
        driver.start(&[RINGS]);
        driver.device.lock().unwrap().notified.clear();
        driver.notify(2);
        driver.notify(0x1_0001);
        driver.notify(1);
        assert_eq!(driver.device.lock().unwrap().notified, [1]);
    }

    #[test]
    fn refused_activation_needs_a_reset() {
        let driver = driver();
        driver.device.lock().unwrap().refuse_activation = true;
        driver.start(&[RINGS]);
        assert_eq!(driver.read(STATUS), STATUS_STEPS[2] | NEEDS_RESET);
        assert_eq!(driver.read(INTERRUPT_STATUS), VIRTIO_MMIO_INT_CONFIG);
        assert_eq!(driver.read(CONFIG_GENERATION), 1);
        assert_eq!(driver.trigger.count(), 1);

        driver.device.lock().unwrap().refuse_activation = false;
        driver.driver_ok();
        driver.notify(0);
        assert!(!driver.device.lock().unwrap().state.is_active());
        assert!(driver.device.lock().unwrap().notified.is_empty());

        driver.reset();
        driver.start(&[RINGS]);
        assert_eq!(
            driver.read(STATUS),
            STATUS_STEPS[3],
            "a reset clears NEEDS_RESET"
        );
    }

    #[test]
    fn reset_clears_the_device_and_keeps_the_generation() {
        let driver = driver();
        driver.write(DEVICE_FEATURES_SEL, 1);
        driver.start(&[RINGS]);
        driver.transport.interrupt.signal_config_change();

        driver.reset();
        assert_eq!(driver.read(STATUS), 0);
        assert_eq!(driver.read(INTERRUPT_STATUS), 0);
        assert_eq!(driver.read(CONFIG_GENERATION), 1);
        assert_eq!(driver.read(DEVICE_FEATURES), 1 << 5, "word 0 is selected");
        driver.write(QUEUE_SEL, 0);
        assert_eq!(driver.read(QUEUE_READY), 0);
        assert_eq!(driver.device.lock().unwrap().resets, 1);
        assert!(!driver.device.lock().unwrap().state.is_active());
    }

    #[test]
    fn raise_triggers_only_when_its_bit_is_clear() {
        let driver = driver();
        driver.start(&[RINGS]);
        assert_eq!(driver.trigger.count(), 1, "the replayed notify");
        driver.transport.interrupt.signal_used_buffer();
        assert_eq!(driver.trigger.count(), 1, "VRING was still set");
        driver.write(INTERRUPT_ACK, VIRTIO_MMIO_INT_VRING);
        assert_eq!(driver.read(INTERRUPT_STATUS), 0);
        assert_eq!(
            driver.trigger.count(),
            1,
            "an acknowledgment triggers nothing"
        );
        driver.transport.interrupt.signal_used_buffer();
        assert_eq!(driver.trigger.count(), 2, "VRING was acknowledged");
    }

    // The guest acknowledges only the bits it read, as Linux's `vm_interrupt`
    // does. A configuration change raised between its read and its
    // acknowledgment sets a clear bit, so it triggers the interrupt again.
    #[test]
    fn config_change_between_status_read_and_acknowledgment_triggers() {
        let driver = driver();
        driver.start(&[RINGS]);
        let read = driver.read(INTERRUPT_STATUS);
        assert_eq!(read, VIRTIO_MMIO_INT_VRING, "the replayed notify");
        driver.transport.interrupt.signal_config_change();
        driver.write(INTERRUPT_ACK, read);
        assert_eq!(driver.trigger.count(), 2);
        assert_eq!(driver.read(INTERRUPT_STATUS), VIRTIO_MMIO_INT_CONFIG);
        driver.transport.interrupt.signal_used_buffer();
        assert_eq!(driver.trigger.count(), 3, "VRING was acknowledged");
    }

    #[test]
    fn trigger_is_cleared_once_no_bit_is_set() {
        let driver = driver();
        driver.start(&[RINGS]);
        driver.transport.interrupt.signal_config_change();
        assert_eq!(
            driver.read(INTERRUPT_STATUS),
            VIRTIO_MMIO_INT_VRING | VIRTIO_MMIO_INT_CONFIG
        );
        driver.write(INTERRUPT_ACK, VIRTIO_MMIO_INT_VRING);
        assert_eq!(driver.trigger.clears(), 0, "CONFIG is set");
        driver.write(INTERRUPT_ACK, VIRTIO_MMIO_INT_CONFIG);
        assert_eq!(driver.trigger.clears(), 1);
        driver.transport.interrupt.signal_used_buffer();
        driver.reset();
        assert_eq!(driver.trigger.clears(), 2, "the reset dropped VRING");
    }

    // A trigger that holds a line lowers it at a clear. A raise that reached
    // the trigger while an acknowledgment's clear was in progress would have
    // its line lowered with its bit set, and no later raise would trigger.
    #[test]
    fn raise_waits_for_a_clear_in_progress() {
        let ram = Arc::new(GuestRam::from_ranges(&[(BASE, 0x4000)]));
        let driver = Driver::with_trigger(Stub::new(), &ram, Arc::<SlowClear>::default());
        driver.start(&[RINGS]);
        let interrupt = Arc::clone(&driver.transport.interrupt);
        let trigger = Arc::clone(&driver.trigger);
        interrupt.signal_used_buffer();
        std::thread::scope(|scope| {
            scope.spawn(|| {
                while !trigger.clearing.load(Ordering::SeqCst) {
                    std::thread::yield_now();
                }
                interrupt.signal_used_buffer();
            });
            driver.write(INTERRUPT_ACK, VIRTIO_MMIO_INT_VRING);
        });
        assert!(!trigger.overlapped.load(Ordering::SeqCst));
        assert_eq!(
            trigger.count.load(Ordering::SeqCst),
            2,
            "the raise followed"
        );
    }

    #[test]
    fn interrupt_before_driver_ok_is_dropped() {
        let driver = driver();
        driver.transport.interrupt.signal_used_buffer();
        driver.transport.interrupt.signal_config_change();
        assert_eq!(driver.read(INTERRUPT_STATUS), 0);
        assert_eq!(driver.trigger.count(), 0);
        assert_eq!(driver.read(CONFIG_GENERATION), 1, "the change is counted");
    }

    #[test]
    fn interrupt_after_reset_is_dropped() {
        let driver = driver();
        driver.start(&[RINGS]);
        driver.reset();
        driver.transport.interrupt.signal_used_buffer();
        driver.transport.interrupt.signal_config_change();
        assert_eq!(driver.read(INTERRUPT_STATUS), 0);
        assert_eq!(driver.trigger.count(), 1, "the replayed notify alone");
    }

    // A device thread can raise the interrupt while the guest resets the
    // device, as a vhost-user relay does. No queue is ready, so the activation
    // replays no notification and the thread is the only one raising.
    #[test]
    fn raise_during_a_reset_does_not_suppress_the_next_trigger() {
        let driver = driver();
        let interrupt = Arc::clone(&driver.transport.interrupt);
        let done = AtomicBool::new(false);
        let failure = std::thread::scope(|scope| {
            scope.spawn(|| {
                while !done.load(Ordering::SeqCst) {
                    interrupt.signal_used_buffer();
                }
            });
            let failure = (0..1000).find_map(|round| {
                driver.reset();
                driver.negotiate();
                let status = driver.read(INTERRUPT_STATUS);
                if status != 0 {
                    return Some(format!("round {round}: status {status} before DRIVER_OK"));
                }
                let before = driver.trigger.count();
                driver.driver_ok();
                let deadline = std::time::Instant::now() + Duration::from_secs(5);
                while driver.read(INTERRUPT_STATUS) == 0 {
                    if std::time::Instant::now() > deadline {
                        return Some(format!("round {round}: no raise set a bit"));
                    }
                    std::thread::yield_now();
                }
                (driver.trigger.count() == before)
                    .then(|| format!("round {round}: the first raise sent no trigger"))
            });
            done.store(true, Ordering::SeqCst);
            failure
        });
        assert_eq!(failure, None);
    }

    /// Returns a driver of a fresh stub, in 16 KiB of guest RAM, whose
    /// interrupt has an irqfd.
    #[cfg(target_os = "linux")]
    fn driver_with_irqfd() -> Driver<Stub, testing::IrqfdTrigger> {
        let ram = Arc::new(GuestRam::from_ranges(&[(BASE, 0x4000)]));
        let driver = Driver::with_trigger(Stub::new(), &ram, Arc::default());
        driver
            .transport
            .interrupt
            .register_irqfd(&EventFd::new(0).unwrap())
            .unwrap();
        driver
    }

    // No queue is ready at DRIVER_OK, so no replayed notification sets a bit,
    // as none does on a vhost-user device.
    #[cfg(target_os = "linux")]
    #[test]
    fn irqfd_status_reads_vring_only_while_enabled() {
        let driver = driver_with_irqfd();
        assert_eq!(driver.trigger.irqfds(), 1);
        assert_eq!(driver.read(INTERRUPT_STATUS), 0, "before DRIVER_OK");
        driver.start(&[]);
        assert_eq!(driver.read(INTERRUPT_STATUS), VIRTIO_MMIO_INT_VRING);
        driver.write(INTERRUPT_ACK, VIRTIO_MMIO_INT_VRING);
        assert_eq!(
            driver.read(INTERRUPT_STATUS),
            VIRTIO_MMIO_INT_VRING,
            "after the acknowledgment"
        );
        driver.reset();
        assert_eq!(driver.read(INTERRUPT_STATUS), 0, "after the reset");
        driver.start(&[]);
        assert_eq!(
            driver.read(INTERRUPT_STATUS),
            VIRTIO_MMIO_INT_VRING,
            "after the next DRIVER_OK"
        );
        assert_eq!(driver.trigger.count(), 0);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn config_change_with_an_irqfd_triggers_and_reads_beside_vring() {
        let driver = driver_with_irqfd();
        driver.start(&[]);
        driver.transport.interrupt.signal_config_change();
        assert_eq!(driver.trigger.count(), 1);
        let read = driver.read(INTERRUPT_STATUS);
        assert_eq!(read, VIRTIO_MMIO_INT_CONFIG | VIRTIO_MMIO_INT_VRING);
        driver.write(INTERRUPT_ACK, read);
        assert_eq!(driver.read(INTERRUPT_STATUS), VIRTIO_MMIO_INT_VRING);
        driver.transport.interrupt.signal_config_change();
        assert_eq!(driver.trigger.count(), 2, "CONFIG was acknowledged");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn unsupported_irqfd_adds_no_vring_to_the_status() {
        let driver = driver();
        let refused = driver
            .transport
            .interrupt
            .register_irqfd(&EventFd::new(0).unwrap())
            .unwrap_err();
        assert_eq!(refused.kind(), io::ErrorKind::Unsupported);
        driver.start(&[]);
        assert_eq!(driver.read(INTERRUPT_STATUS), 0);
    }

    #[test]
    fn refused_trigger_is_tried_again() {
        let trigger = Arc::new(RefusesFirst::default());
        let interrupt = Interrupt::new(Arc::clone(&trigger) as Arc<dyn irq::Trigger>);
        interrupt.enable();
        interrupt.signal_used_buffer();
        assert_eq!(interrupt.status(), 0, "the refused raise set no bit");
        interrupt.signal_used_buffer();
        assert_eq!(interrupt.status(), VIRTIO_MMIO_INT_VRING);
        assert_eq!(trigger.count.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn interrupt_status_is_served_while_the_device_is_held() {
        let driver = driver();
        driver.start(&[RINGS]);
        let held = driver.device.lock().unwrap();
        let (done, finished) = std::sync::mpsc::channel();
        std::thread::scope(|scope| {
            scope.spawn(|| {
                let status = driver.read(INTERRUPT_STATUS);
                driver.write(INTERRUPT_ACK, status);
                done.send(status).unwrap();
            });
            let status = finished.recv_timeout(Duration::from_secs(5));
            drop(held);
            assert_eq!(status, Ok(VIRTIO_MMIO_INT_VRING));
        });
        assert_eq!(driver.read(INTERRUPT_STATUS), 0);
    }

    #[test]
    fn configuration_space_takes_any_width_and_writes_after_driver() {
        let driver = driver();
        let mut byte = [0; 1];
        driver.transport.read(CONFIG + 1, &mut byte);
        assert_eq!(&byte, b"o");
        let mut past = [0xff; 2];
        driver.transport.read(CONFIG + 12, &mut past);
        assert_eq!(&past, b"n\0");

        driver.transport.write(CONFIG, &[1]);
        driver.write(STATUS, STATUS_STEPS[0]);
        driver.write(STATUS, STATUS_STEPS[1]);
        driver.transport.write(CONFIG + 4, &[2, 3]);
        assert_eq!(
            driver.device.lock().unwrap().config_writes,
            [(4, vec![2, 3])]
        );
    }

    #[test]
    fn common_register_access_of_another_width_is_ignored() {
        let driver = driver();
        let mut half = [0xff; 2];
        driver.transport.read(MAGIC, &mut half);
        assert_eq!(half, [0, 0]);
        driver.transport.write(STATUS, &[1, 0]);
        assert_eq!(driver.read(STATUS), 0);
    }
}
