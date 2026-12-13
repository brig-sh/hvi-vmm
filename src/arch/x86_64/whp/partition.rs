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

//! The WHP partition and its virtual processors.
//!
//! [`Partition`] owns the partition handle. It is set up with one processor
//! per vCPU, the xAPIC emulated by WHP, and CPUID exits for the leaves in
//! `cpuid::EXIT_LEAVES`. It maps guest RAM, delivers interrupts, cancels runs
//! and reads and writes the registers of its processors. [`Vcpu`] owns one
//! virtual processor and the exit context its runs fill. Every call returns
//! `io::Result`, with the WHP call's name and its `HRESULT` in the error.

use std::io;
use std::sync::Arc;

use windows_sys::Win32::Foundation::WHV_E_VP_DOES_NOT_EXIST;

pub(super) use crate::win32::check_hresult as check;

use super::cpuid::EXIT_LEAVES;
use windows_sys::Win32::System::Hypervisor::{
    WHvCancelRunVirtualProcessor, WHvCreatePartition, WHvCreateVirtualProcessor,
    WHvDeletePartition, WHvDeleteVirtualProcessor, WHvGetPartitionProperty,
    WHvGetVirtualProcessorRegisters, WHvMapGpaRange, WHvMapGpaRangeFlagExecute,
    WHvMapGpaRangeFlagRead, WHvMapGpaRangeFlagWrite, WHvPartitionPropertyCodeCpuidExitList,
    WHvPartitionPropertyCodeExtendedVmExits, WHvPartitionPropertyCodeInterruptClockFrequency,
    WHvPartitionPropertyCodeLocalApicEmulationMode,
    WHvPartitionPropertyCodeProcessorClockFrequency, WHvPartitionPropertyCodeProcessorCount,
    WHvRequestInterrupt, WHvResumePartitionTime, WHvRunVirtualProcessor, WHvSetPartitionProperty,
    WHvSetVirtualProcessorRegisters, WHvSetupPartition, WHvSuspendPartitionTime, WHvTranslateGva,
    WHvX64LocalApicEmulationModeXApic, WHV_EXTENDED_VM_EXITS, WHV_INTERRUPT_CONTROL,
    WHV_PARTITION_HANDLE, WHV_PARTITION_PROPERTY_CODE, WHV_REGISTER_NAME, WHV_REGISTER_VALUE,
    WHV_RUN_VP_EXIT_CONTEXT, WHV_TRANSLATE_GVA_FLAGS, WHV_TRANSLATE_GVA_RESULT,
    WHV_TRANSLATE_GVA_RESULT_CODE,
};

/// What ends a vCPU's run from another thread.
///
/// [`Partition`] implements it with `WHvCancelRunVirtualProcessor`, and a test
/// with a recording stand-in, so the kick logic is testable without WHP.
pub(super) trait Cancel: Send + Sync {
    /// Ends the current run of virtual processor `cpu`, or its next one.
    ///
    /// # Errors
    ///
    /// Errors when the cancel is refused.
    fn cancel(&self, cpu: u32) -> io::Result<()>;

    /// Stops the partition's time, so the guest's TSC and reference time do
    /// not advance while its vCPUs are parked.
    ///
    /// # Errors
    ///
    /// Errors when WHP refuses the call, for instance on a Windows older than
    /// 10 1903.
    fn suspend_time(&self) -> io::Result<()>;

    /// Starts the partition's time again after
    /// [`suspend_time`](Self::suspend_time).
    ///
    /// # Errors
    ///
    /// Errors when WHP refuses the call.
    fn resume_time(&self) -> io::Result<()>;
}

/// A WHP partition, set up and ready for virtual processors.
///
/// The handle is a plain value that WHP takes from any thread, so the
/// partition is `Send` and `Sync` as it is. Dropping it deletes the partition,
/// so every [`Vcpu`] holds an `Arc` of it.
pub(super) struct Partition {
    /// The partition handle, from `WHvCreatePartition`.
    handle: WHV_PARTITION_HANDLE,
}

/// A register value at the 16-byte alignment WHP reads and writes it with.
///
/// The C header declares `WHV_REGISTER_VALUE` with `DECLSPEC_ALIGN(16)`, and
/// WHP moves the values with aligned SSE instructions. The windows-sys union
/// is `repr(C)` with the 8-byte alignment of its widest scalar, so an array
/// of them on the stack can sit at an odd multiple of 8, and the call then
/// faults inside WHP (an access violation at address -1).
#[repr(C, align(16))]
#[derive(Clone, Copy)]
struct AlignedValue(WHV_REGISTER_VALUE);

const _: () = assert!(size_of::<AlignedValue>() == size_of::<WHV_REGISTER_VALUE>());
const _: () = assert!(align_of::<AlignedValue>() == 16);

/// How many register values [`with_aligned`] keeps on the stack.
const STACK_REGS: usize = 16;

/// Runs `f` on `len` zeroed, aligned register values: on the stack for up to
/// [`STACK_REGS`] of them, else on the heap.
fn with_aligned<R>(len: usize, f: impl FnOnce(&mut [AlignedValue]) -> R) -> R {
    // SAFETY: the register value is plain data, for which all zeroes is valid.
    let zero = AlignedValue(unsafe { std::mem::zeroed::<WHV_REGISTER_VALUE>() });
    if len <= STACK_REGS {
        let mut values = [zero; STACK_REGS];
        f(&mut values[..len])
    } else {
        let mut values = vec![zero; len];
        f(&mut values)
    }
}

// SAFETY: the handle is an opaque value that the WHP calls take from any
// thread; they serialize on the partition themselves. The one restriction WHP
// states is that a virtual processor runs on one thread at a time, which
// `Vcpu` keeps by being `&mut` for a run.
unsafe impl Send for Partition {}
// SAFETY: as above; no call here touches memory owned by the partition.
unsafe impl Sync for Partition {}

/// `WHV_EXTENDED_VM_EXITS` bit 0: `X64CpuidExit`.
const EXIT_X64_CPUID: u64 = 1;

impl Partition {
    /// Creates and sets up a partition for `vcpus` processors.
    ///
    /// It sets the processor count, the xAPIC emulation mode, the CPUID exit
    /// in the extended VM exits and `cpuid::EXIT_LEAVES` as the exiting
    /// leaves, then calls `WHvSetupPartition`. It then creates every virtual
    /// processor, in order, so that each exists before any thread, kick or
    /// interrupt can name it.
    ///
    /// # Errors
    ///
    /// Errors with the call that failed, such as `WHvCreatePartition` on a host
    /// without the Windows Hypervisor Platform feature. Processors created
    /// before a failure are dropped first, then the partition.
    pub(super) fn new(vcpus: u32) -> io::Result<(Arc<Self>, Vec<Vcpu>)> {
        let mut handle: WHV_PARTITION_HANDLE = 0;
        // SAFETY: `handle` is a live out-pointer for the new handle.
        check(
            unsafe { WHvCreatePartition(&mut handle) },
            "WHvCreatePartition",
        )?;
        // From here the partition's drop deletes the handle on an early
        // return.
        let partition = Self { handle };
        partition.set_property(
            WHvPartitionPropertyCodeProcessorCount,
            &vcpus,
            "WHvSetPartitionProperty(ProcessorCount)",
        )?;
        let mode: i32 = WHvX64LocalApicEmulationModeXApic;
        partition.set_property(
            WHvPartitionPropertyCodeLocalApicEmulationMode,
            &mode,
            "WHvSetPartitionProperty(LocalApicEmulationMode)",
        )?;
        let exits = WHV_EXTENDED_VM_EXITS {
            AsUINT64: EXIT_X64_CPUID,
        };
        partition.set_property(
            WHvPartitionPropertyCodeExtendedVmExits,
            &exits,
            "WHvSetPartitionProperty(ExtendedVmExits)",
        )?;
        partition.set_property(
            WHvPartitionPropertyCodeCpuidExitList,
            &EXIT_LEAVES,
            "WHvSetPartitionProperty(CpuidExitList)",
        )?;
        // SAFETY: the handle is the live partition created above.
        check(
            unsafe { WHvSetupPartition(partition.handle) },
            "WHvSetupPartition",
        )?;
        let partition = Arc::new(partition);
        let mut created = Vec::with_capacity(vcpus as usize);
        for index in 0..vcpus {
            // An error drops `created` first (each Vcpu holds an Arc), then
            // the partition.
            created.push(partition.create_vcpu(index)?);
        }
        Ok((partition, created))
    }

    /// Sets the partition property `code` to `value`, a plain value of the
    /// property's type.
    fn set_property<T>(
        &self,
        code: WHV_PARTITION_PROPERTY_CODE,
        value: &T,
        what: &str,
    ) -> io::Result<()> {
        // SAFETY: `value` points at `size_of::<T>()` readable bytes, and the
        // handle is live.
        let hr = unsafe {
            WHvSetPartitionProperty(
                self.handle,
                code,
                std::ptr::from_ref(value).cast(),
                size_of::<T>() as u32,
            )
        };
        check(hr, what)
    }

    /// Reads the partition property `code` as a plain value of type `T`.
    ///
    /// # Errors
    ///
    /// Errors when the call fails or writes fewer bytes than `T` holds.
    fn get_property<T: Copy>(
        &self,
        code: WHV_PARTITION_PROPERTY_CODE,
        what: &str,
    ) -> io::Result<T> {
        // SAFETY: the property types read here are plain integers, for which
        // all-zero is a valid value.
        let mut value: T = unsafe { std::mem::zeroed() };
        let mut written = 0u32;
        // SAFETY: `value` is `size_of::<T>()` writable bytes, `written` a live
        // out-pointer, and the handle is live.
        let hr = unsafe {
            WHvGetPartitionProperty(
                self.handle,
                code,
                std::ptr::from_mut(&mut value).cast(),
                size_of::<T>() as u32,
                &mut written,
            )
        };
        check(hr, what)?;
        if (written as usize) < size_of::<T>() {
            return Err(io::Error::other(format!(
                "{what}: {written} of {} bytes",
                size_of::<T>()
            )));
        }
        Ok(value)
    }

    /// The processor clock frequency the partition reports, in Hz: the guest
    /// TSC rate (OpenVMM `vm/whp` reads the same property).
    ///
    /// # Errors
    ///
    /// Errors when `WHvGetPartitionProperty` fails.
    pub(super) fn processor_clock_frequency(&self) -> io::Result<u64> {
        self.get_property(
            WHvPartitionPropertyCodeProcessorClockFrequency,
            "WHvGetPartitionProperty(ProcessorClockFrequency)",
        )
    }

    /// The clock of the local APIC timer the partition reports, in Hz.
    ///
    /// # Errors
    ///
    /// Errors when `WHvGetPartitionProperty` fails.
    pub(super) fn interrupt_clock_frequency(&self) -> io::Result<u64> {
        self.get_property(
            WHvPartitionPropertyCodeInterruptClockFrequency,
            "WHvGetPartitionProperty(InterruptClockFrequency)",
        )
    }

    /// Maps `len` bytes of host memory at `host` into the guest at `gpa`,
    /// readable, writable and executable.
    ///
    /// # Errors
    ///
    /// Errors when `WHvMapGpaRange` fails.
    pub(super) fn map_ram(&self, host: *mut u8, gpa: u64, len: usize) -> io::Result<()> {
        // SAFETY: the handle is live; WHP validates the range, and the caller
        // keeps the host memory mapped for as long as the partition.
        let hr = unsafe {
            WHvMapGpaRange(
                self.handle,
                host.cast_const().cast(),
                gpa,
                len as u64,
                WHvMapGpaRangeFlagRead | WHvMapGpaRangeFlagWrite | WHvMapGpaRangeFlagExecute,
            )
        };
        check(hr, "WHvMapGpaRange")
    }

    /// Creates virtual processor `index`, as `new` does for each in turn.
    ///
    /// # Errors
    ///
    /// Errors when `WHvCreateVirtualProcessor` fails.
    fn create_vcpu(self: &Arc<Self>, index: u32) -> io::Result<Vcpu> {
        // SAFETY: the handle is live; the flags are reserved and zero.
        check(
            unsafe { WHvCreateVirtualProcessor(self.handle, index, 0) },
            "WHvCreateVirtualProcessor",
        )?;
        // SAFETY: the exit context is plain data, for which all zeroes is
        // valid; the run overwrites it.
        let exit = Box::new(unsafe { std::mem::zeroed::<WHV_RUN_VP_EXIT_CONTEXT>() });
        Ok(Vcpu {
            partition: Arc::clone(self),
            index,
            exit,
        })
    }

    /// Requests the interrupt `control` describes.
    ///
    /// # Errors
    ///
    /// Errors when `WHvRequestInterrupt` fails.
    pub(super) fn request_interrupt(&self, control: &WHV_INTERRUPT_CONTROL) -> io::Result<()> {
        // SAFETY: the handle is live and `control` is a valid request of the
        // size passed.
        let hr = unsafe {
            WHvRequestInterrupt(
                self.handle,
                control,
                size_of::<WHV_INTERRUPT_CONTROL>() as u32,
            )
        };
        check(hr, "WHvRequestInterrupt")
    }

    /// Returns the values of the registers `names` of processor `index`.
    ///
    /// # Errors
    ///
    /// Errors when `WHvGetVirtualProcessorRegisters` fails.
    pub(super) fn get_regs(
        &self,
        index: u32,
        names: &[WHV_REGISTER_NAME],
    ) -> io::Result<Vec<WHV_REGISTER_VALUE>> {
        // SAFETY: the register value is plain data, for which all zeroes is
        // valid.
        let mut values = vec![unsafe { std::mem::zeroed::<WHV_REGISTER_VALUE>() }; names.len()];
        self.get_regs_into(index, names, &mut values)?;
        Ok(values)
    }

    /// Reads the registers `names` of processor `index` into `values`, which
    /// holds one entry per name.
    ///
    /// Up to [`STACK_REGS`] registers go through a buffer on the stack, so
    /// the exit paths, which read one to a few, allocate nothing.
    ///
    /// # Errors
    ///
    /// Errors when the two slices differ in length or
    /// `WHvGetVirtualProcessorRegisters` fails.
    pub(super) fn get_regs_into(
        &self,
        index: u32,
        names: &[WHV_REGISTER_NAME],
        values: &mut [WHV_REGISTER_VALUE],
    ) -> io::Result<()> {
        if names.len() != values.len() {
            return Err(io::Error::other(format!(
                "WHvGetVirtualProcessorRegisters: {} names for {} values",
                names.len(),
                values.len()
            )));
        }
        with_aligned(names.len(), |aligned| {
            // SAFETY: the handle is live, both arrays hold `names.len()`
            // entries, and an `AlignedValue` is a register value at the
            // alignment WHP needs.
            let hr = unsafe {
                WHvGetVirtualProcessorRegisters(
                    self.handle,
                    index,
                    names.as_ptr(),
                    names.len() as u32,
                    aligned.as_mut_ptr().cast::<WHV_REGISTER_VALUE>(),
                )
            };
            check(hr, "WHvGetVirtualProcessorRegisters")?;
            for (value, read) in values.iter_mut().zip(aligned.iter()) {
                *value = read.0;
            }
            Ok(())
        })
    }

    /// Sets the registers `names` of processor `index` to `values`, in one
    /// call.
    ///
    /// # Errors
    ///
    /// Errors when the two slices differ in length or
    /// `WHvSetVirtualProcessorRegisters` fails.
    pub(super) fn set_regs(
        &self,
        index: u32,
        names: &[WHV_REGISTER_NAME],
        values: &[WHV_REGISTER_VALUE],
    ) -> io::Result<()> {
        if names.len() != values.len() {
            return Err(io::Error::other(format!(
                "WHvSetVirtualProcessorRegisters: {} names for {} values",
                names.len(),
                values.len()
            )));
        }
        // The caller's slice may sit on the stack at an 8-byte boundary, so
        // the values are copied to where WHP can take them.
        with_aligned(names.len(), |aligned| {
            for (slot, value) in aligned.iter_mut().zip(values) {
                *slot = AlignedValue(*value);
            }
            // SAFETY: the handle is live, both arrays hold `names.len()`
            // entries, and an `AlignedValue` is a register value at the
            // alignment WHP needs.
            let hr = unsafe {
                WHvSetVirtualProcessorRegisters(
                    self.handle,
                    index,
                    names.as_ptr(),
                    names.len() as u32,
                    aligned.as_ptr().cast::<WHV_REGISTER_VALUE>(),
                )
            };
            check(hr, "WHvSetVirtualProcessorRegisters")
        })
    }

    /// Translates the guest-virtual address `gva` of processor `index`.
    ///
    /// Returns the result code and the guest-physical address, which holds
    /// only when the code is `WHvTranslateGvaResultSuccess`.
    ///
    /// # Errors
    ///
    /// Errors when `WHvTranslateGva` fails.
    pub(super) fn translate_gva(
        &self,
        index: u32,
        gva: u64,
        flags: WHV_TRANSLATE_GVA_FLAGS,
    ) -> io::Result<(WHV_TRANSLATE_GVA_RESULT_CODE, u64)> {
        let mut result = WHV_TRANSLATE_GVA_RESULT {
            ResultCode: 0,
            Reserved: 0,
        };
        let mut gpa = 0u64;
        // SAFETY: the handle is live, and the two out-pointers are live.
        let hr = unsafe { WHvTranslateGva(self.handle, index, gva, flags, &mut result, &mut gpa) };
        check(hr, "WHvTranslateGva")?;
        Ok((result.ResultCode, gpa))
    }
}

impl Cancel for Partition {
    fn cancel(&self, cpu: u32) -> io::Result<()> {
        // SAFETY: the handle is live; the flags are reserved and zero. WHP
        // takes the call from any thread.
        let hr = unsafe { WHvCancelRunVirtualProcessor(self.handle, cpu, 0) };
        // A vCPU whose thread has ended is deleted, and the stop kicks every
        // vCPU, the ended ones too. There is no run left to cancel, so this
        // is not a failure.
        if hr == WHV_E_VP_DOES_NOT_EXIST {
            return Ok(());
        }
        check(hr, "WHvCancelRunVirtualProcessor")
    }

    fn suspend_time(&self) -> io::Result<()> {
        // SAFETY: the handle is live.
        let hr = unsafe { WHvSuspendPartitionTime(self.handle) };
        check(hr, "WHvSuspendPartitionTime")
    }

    fn resume_time(&self) -> io::Result<()> {
        // SAFETY: the handle is live.
        let hr = unsafe { WHvResumePartitionTime(self.handle) };
        check(hr, "WHvResumePartitionTime")
    }
}

impl Drop for Partition {
    fn drop(&mut self) {
        // SAFETY: the handle is live, and every `Vcpu` that used it has
        // dropped, as each holds an `Arc` of the partition. A failure leaves
        // nothing to do.
        let _ = unsafe { WHvDeletePartition(self.handle) };
    }
}

/// A virtual processor of a [`Partition`], with the exit context its runs
/// fill.
///
/// It is created with the partition and moved to its vCPU's thread, which
/// runs it; it is `Send` because the partition handle is shared through an
/// `Arc` and the exit context is plain data. Dropping it deletes the
/// processor, always before the partition, since it holds an `Arc` to it.
pub(super) struct Vcpu {
    /// The partition the processor belongs to.
    partition: Arc<Partition>,
    /// The processor's index, the vCPU id.
    index: u32,
    /// The exit context of the last run.
    exit: Box<WHV_RUN_VP_EXIT_CONTEXT>,
}

impl Vcpu {
    /// Runs the processor until its next exit, and returns the exit context.
    ///
    /// # Errors
    ///
    /// Errors when `WHvRunVirtualProcessor` fails.
    pub(super) fn run(&mut self) -> io::Result<&WHV_RUN_VP_EXIT_CONTEXT> {
        let size = size_of::<WHV_RUN_VP_EXIT_CONTEXT>() as u32;
        // SAFETY: the handle is live, and `exit` is a writable context of the
        // size passed.
        let hr = unsafe {
            WHvRunVirtualProcessor(
                self.partition.handle,
                self.index,
                std::ptr::from_mut(&mut *self.exit).cast(),
                size,
            )
        };
        check(hr, "WHvRunVirtualProcessor")?;
        Ok(&self.exit)
    }

    /// Returns the values of the registers `names`, as
    /// [`Partition::get_regs`] does for this processor.
    ///
    /// # Errors
    ///
    /// Errors as [`Partition::get_regs`] does.
    pub(super) fn get_regs(
        &self,
        names: &[WHV_REGISTER_NAME],
    ) -> io::Result<Vec<WHV_REGISTER_VALUE>> {
        self.partition.get_regs(self.index, names)
    }

    /// Reads the registers `names` into `values`, as
    /// [`Partition::get_regs_into`] does for this processor.
    ///
    /// # Errors
    ///
    /// Errors as [`Partition::get_regs_into`] does.
    pub(super) fn get_regs_into(
        &self,
        names: &[WHV_REGISTER_NAME],
        values: &mut [WHV_REGISTER_VALUE],
    ) -> io::Result<()> {
        self.partition.get_regs_into(self.index, names, values)
    }

    /// Sets the registers `names` to `values`, as [`Partition::set_regs`]
    /// does for this processor.
    ///
    /// # Errors
    ///
    /// Errors as [`Partition::set_regs`] does.
    pub(super) fn set_regs(
        &self,
        names: &[WHV_REGISTER_NAME],
        values: &[WHV_REGISTER_VALUE],
    ) -> io::Result<()> {
        self.partition.set_regs(self.index, names, values)
    }

    /// Returns the processor's index.
    pub(super) fn index(&self) -> u32 {
        self.index
    }

    /// Returns the partition the processor belongs to.
    pub(super) fn partition(&self) -> &Arc<Partition> {
        &self.partition
    }
}

impl Drop for Vcpu {
    fn drop(&mut self) {
        // SAFETY: the handle is live, as this `Vcpu` holds an `Arc` of the
        // partition. A failure leaves nothing to do.
        let _ = unsafe { WHvDeleteVirtualProcessor(self.partition.handle, self.index) };
    }
}
