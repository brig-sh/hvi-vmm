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

//! The instruction emulator of `WinHvEmulation.dll`, which serves the exits
//! hvi does not decode itself: every MMIO access, and a string or `rep` port
//! access.
//!
//! [`Emulator`] owns one emulator, and each vCPU thread has its own. An
//! emulation hands WHP a [`CallbackState`] that the five callbacks cast their
//! context pointer back to: they reach the port bus and the MMIO bus through
//! the guest's dispatch, the vCPU's registers, and the guest's page tables
//! through WHP's address translation. A stop a callback's write asks for is
//! kept in the state and ends the run once the emulator returns.

use std::cell::Cell;
use std::ffi::c_void;
use std::io;
use std::ops::ControlFlow;

use windows_sys::core::HRESULT;
use windows_sys::Win32::Foundation::{E_FAIL, S_OK};
use windows_sys::Win32::System::Hypervisor::{
    WHvEmulatorCreateEmulator, WHvEmulatorDestroyEmulator, WHvEmulatorTryIoEmulation,
    WHvEmulatorTryMmioEmulation, WHvX64RegisterRip, WHV_EMULATOR_CALLBACKS,
    WHV_EMULATOR_IO_ACCESS_INFO, WHV_EMULATOR_MEMORY_ACCESS_INFO, WHV_EMULATOR_STATUS,
    WHV_REGISTER_NAME, WHV_REGISTER_VALUE, WHV_RUN_VP_EXIT_CONTEXT, WHV_TRANSLATE_GVA_FLAGS,
    WHV_TRANSLATE_GVA_RESULT_CODE, WHV_X64_IO_PORT_ACCESS_CONTEXT,
};

use super::kick::Kicker;
use super::partition::{check, Vcpu};
use crate::config::Stop;
use crate::hypervisor::guest::Guest;
use crate::hypervisor::vcpus::Outcome;

/// The instruction emulator of `WinHvEmulation.dll`, with hvi's callbacks.
pub(super) struct Emulator {
    /// The emulator handle.
    handle: *mut c_void,
}

impl Emulator {
    /// Creates an emulator with the five callbacks below.
    ///
    /// # Errors
    ///
    /// Errors when `WHvEmulatorCreateEmulator` fails.
    pub(super) fn new() -> io::Result<Self> {
        let callbacks = WHV_EMULATOR_CALLBACKS {
            Size: size_of::<WHV_EMULATOR_CALLBACKS>() as u32,
            Reserved: 0,
            WHvEmulatorIoPortCallback: Some(io_port_callback),
            WHvEmulatorMemoryCallback: Some(memory_callback),
            WHvEmulatorGetVirtualProcessorRegisters: Some(get_registers_callback),
            WHvEmulatorSetVirtualProcessorRegisters: Some(set_registers_callback),
            WHvEmulatorTranslateGvaPage: Some(translate_gva_callback),
        };
        let mut handle: *mut c_void = std::ptr::null_mut();
        // SAFETY: `callbacks` is a live table of the size it states, which the
        // call copies, and `handle` a live out-pointer.
        let hr = unsafe { WHvEmulatorCreateEmulator(&callbacks, &mut handle) };
        check(hr, "WHvEmulatorCreateEmulator")?;
        Ok(Self { handle })
    }

    /// Emulates the string or `rep` port access `io` of `exit` on vCPU
    /// `cpu_id` of `guest`, and returns how the run goes on, as
    /// [`CallbackState::finish`] says.
    pub(super) fn port(
        &self,
        vcpu: &Vcpu,
        guest: &Guest<Kicker>,
        cpu_id: u32,
        exit: &WHV_RUN_VP_EXIT_CONTEXT,
        io: &WHV_X64_IO_PORT_ACCESS_CONTEXT,
    ) -> ControlFlow<Outcome> {
        let state = CallbackState::new(vcpu, guest, cpu_id);
        let mut status = WHV_EMULATOR_STATUS::default();
        // SAFETY: the emulator is live; `state` outlives the call and is what
        // the callbacks cast their context back to; the exit context and `io`
        // come from the exit being served.
        let hr = unsafe {
            WHvEmulatorTryIoEmulation(
                self.handle,
                std::ptr::from_ref(&state).cast(),
                &exit.VpContext,
                io,
                &mut status,
            )
        };
        let emulated = check(hr, "WHvEmulatorTryIoEmulation")
            .and_then(|()| check_status(status, "WHvEmulatorTryIoEmulation"));
        state.finish(emulated)
    }

    /// Emulates the MMIO access of the memory access exit `exit` on vCPU
    /// `cpu_id` of `guest`, and returns how the run goes on, as
    /// [`CallbackState::finish`] says.
    pub(super) fn mmio(
        &self,
        vcpu: &Vcpu,
        guest: &Guest<Kicker>,
        cpu_id: u32,
        exit: &WHV_RUN_VP_EXIT_CONTEXT,
    ) -> ControlFlow<Outcome> {
        let state = CallbackState::new(vcpu, guest, cpu_id);
        let mut status = WHV_EMULATOR_STATUS::default();
        // SAFETY: as in `port`; a memory access exit fills the `MemoryAccess`
        // arm.
        let hr = unsafe {
            WHvEmulatorTryMmioEmulation(
                self.handle,
                std::ptr::from_ref(&state).cast(),
                &exit.VpContext,
                &exit.Anonymous.MemoryAccess,
                &mut status,
            )
        };
        let emulated = check(hr, "WHvEmulatorTryMmioEmulation")
            .and_then(|()| check_status(status, "WHvEmulatorTryMmioEmulation"));
        state.finish(emulated)
    }
}

impl Drop for Emulator {
    fn drop(&mut self) {
        // SAFETY: the handle is the live emulator `new` created. A failure
        // leaves nothing to do.
        let _ = unsafe { WHvEmulatorDestroyEmulator(self.handle) };
    }
}

/// Returns an error unless the emulator's `status` says it completed the
/// instruction. Bit 0 of the status is `EmulationSuccessful`.
fn check_status(status: WHV_EMULATOR_STATUS, what: &str) -> io::Result<()> {
    // SAFETY: `AsUINT32` is the whole word the bitfield arm overlays.
    let bits = unsafe { status.AsUINT32 };
    if bits & 1 == 0 {
        return Err(io::Error::other(format!(
            "{what}: the emulator could not complete the instruction (status {bits:#x})"
        )));
    }
    Ok(())
}

/// What the emulator's callbacks reach, behind the context pointer WHP hands
/// back to them.
struct CallbackState<'a> {
    /// The vCPU whose instruction is emulated.
    vcpu: &'a Vcpu,
    /// The guest, whose buses and RAM the accesses reach.
    guest: &'a Guest<Kicker>,
    /// The vCPU id.
    cpu_id: u32,
    /// The stop a write asked for, which ends the run once the emulator
    /// returns.
    stop: Cell<Option<Stop>>,
}

impl<'a> CallbackState<'a> {
    /// Returns the state of one emulation on `vcpu`, with no stop asked for.
    fn new(vcpu: &'a Vcpu, guest: &'a Guest<Kicker>, cpu_id: u32) -> Self {
        Self {
            vcpu,
            guest,
            cpu_id,
            stop: Cell::new(None),
        }
    }

    /// Returns how the run goes on after an emulation that returned
    /// `emulated`: failed when the emulator failed, stopped when a write asked
    /// for a stop, and on otherwise.
    fn finish(self, emulated: io::Result<()>) -> ControlFlow<Outcome> {
        if let Err(e) = emulated {
            return ControlFlow::Break(Outcome::Failed(format!("vcpu{}: {e}", self.cpu_id)));
        }
        match self.stop.take() {
            Some(stop) => ControlFlow::Break(Outcome::Stopped(stop)),
            None => ControlFlow::Continue(()),
        }
    }
}

/// Returns `vcpu`'s RIP, or `None` when it cannot be read.
fn rip(vcpu: &Vcpu) -> Option<u64> {
    let values = vcpu.get_regs(&[WHvX64RegisterRip]).ok()?;
    // SAFETY: RIP is a 64-bit register, which WHP returns in `Reg64`.
    Some(unsafe { values.first()?.Reg64 })
}

/// The emulator's port callback: an access through the guest's port dispatch,
/// [`Guest::pio_read`] and [`Guest::pio_write`].
///
/// A write's stop goes in the state's `stop`.
///
/// # Safety
///
/// `context` is the `CallbackState` the emulator call was given, and `access`
/// a live access the emulator owns.
unsafe extern "system" fn io_port_callback(
    context: *const c_void,
    access: *mut WHV_EMULATOR_IO_ACCESS_INFO,
) -> HRESULT {
    // SAFETY: the caller's contract.
    let (state, access) = unsafe { (&*context.cast::<CallbackState<'_>>(), &mut *access) };
    let size = usize::from(access.AccessSize).min(4);
    let mut data = access.Data.to_le_bytes();
    if access.Direction == 0 {
        state.guest.pio_read(access.Port, &mut data[..size]);
        access.Data = u32::from_le_bytes(data);
    } else if let Some(stop) = state.guest.pio_write(access.Port, &data[..size]) {
        state.stop.set(Some(stop));
    }
    S_OK
}

/// The emulator's memory callback: an access to guest RAM or on the MMIO bus,
/// through [`Guest::mem_or_mmio_read`] and [`Guest::mem_or_mmio_write`].
///
/// The emulator reads and writes the RAM side of a string or `rep`
/// instruction through this callback, and fetches instruction bytes through it
/// when the exit carries none. An address inside guest RAM is served from the
/// RAM mapping, and only the rest goes to the MMIO bus, as QEMU's
/// `whpx_emu_mmio_callback` does.
///
/// # Safety
///
/// `context` is the `CallbackState` the emulator call was given, and `access`
/// a live access the emulator owns.
unsafe extern "system" fn memory_callback(
    context: *const c_void,
    access: *mut WHV_EMULATOR_MEMORY_ACCESS_INFO,
) -> HRESULT {
    // SAFETY: the caller's contract.
    let (state, access) = unsafe { (&*context.cast::<CallbackState<'_>>(), &mut *access) };
    let size = usize::from(access.AccessSize).min(access.Data.len());
    let pc = || rip(state.vcpu);
    let data = &mut access.Data[..size];
    if access.Direction == 0 {
        state
            .guest
            .mem_or_mmio_read(state.cpu_id, access.GpaAddress, data, pc);
    } else if let Some(stop) =
        state
            .guest
            .mem_or_mmio_write(state.cpu_id, access.GpaAddress, data, pc)
    {
        state.stop.set(Some(stop));
    }
    S_OK
}

/// The emulator's register read callback.
///
/// # Safety
///
/// `context` is the `CallbackState` the emulator call was given, and the two
/// arrays hold `count` entries.
unsafe extern "system" fn get_registers_callback(
    context: *const c_void,
    names: *const WHV_REGISTER_NAME,
    count: u32,
    values: *mut WHV_REGISTER_VALUE,
) -> HRESULT {
    // An empty read has nothing to fill, and its arrays may be null.
    if count == 0 {
        return S_OK;
    }
    // SAFETY: the caller's contract.
    let (state, names) = unsafe {
        (
            &*context.cast::<CallbackState<'_>>(),
            std::slice::from_raw_parts(names, count as usize),
        )
    };
    // SAFETY: the caller's contract: `values` holds `count` entries, which the
    // emulator lends for the call.
    let values = unsafe { std::slice::from_raw_parts_mut(values, count as usize) };
    match state.vcpu.get_regs_into(names, values) {
        Ok(()) => S_OK,
        Err(_) => E_FAIL,
    }
}

/// The emulator's register write callback.
///
/// # Safety
///
/// `context` is the `CallbackState` the emulator call was given, and the two
/// arrays hold `count` entries.
unsafe extern "system" fn set_registers_callback(
    context: *const c_void,
    names: *const WHV_REGISTER_NAME,
    count: u32,
    values: *const WHV_REGISTER_VALUE,
) -> HRESULT {
    // An empty write has nothing to set, and its arrays may be null, which
    // `from_raw_parts` does not allow.
    if count == 0 {
        return S_OK;
    }
    // SAFETY: the caller's contract.
    let (state, names, values) = unsafe {
        (
            &*context.cast::<CallbackState<'_>>(),
            std::slice::from_raw_parts(names, count as usize),
            std::slice::from_raw_parts(values, count as usize),
        )
    };
    match state.vcpu.set_regs(names, values) {
        Ok(()) => S_OK,
        Err(_) => E_FAIL,
    }
}

/// The emulator's address translation callback.
///
/// # Safety
///
/// `context` is the `CallbackState` the emulator call was given, and `result`
/// and `gpa` are live.
unsafe extern "system" fn translate_gva_callback(
    context: *const c_void,
    gva: u64,
    flags: WHV_TRANSLATE_GVA_FLAGS,
    result: *mut WHV_TRANSLATE_GVA_RESULT_CODE,
    gpa: *mut u64,
) -> HRESULT {
    // SAFETY: the caller's contract.
    let state = unsafe { &*context.cast::<CallbackState<'_>>() };
    match state
        .vcpu
        .partition()
        .translate_gva(state.vcpu.index(), gva, flags)
    {
        Ok((code, address)) => {
            // SAFETY: `result` and `gpa` are live out-pointers.
            unsafe {
                *result = code;
                *gpa = address;
            }
            S_OK
        }
        Err(_) => E_FAIL,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_empty_register_access_touches_no_pointer() {
        let null = std::ptr::null();
        // SAFETY: with a count of 0 the callbacks return before they read the
        // context or either array, which is what the test checks.
        unsafe {
            assert_eq!(
                set_registers_callback(null, null.cast(), 0, null.cast()),
                S_OK
            );
            assert_eq!(
                get_registers_callback(null, null.cast(), 0, std::ptr::null_mut()),
                S_OK
            );
        }
    }

    #[test]
    fn an_incomplete_emulation_is_an_error() {
        let done = WHV_EMULATOR_STATUS { AsUINT32: 1 };
        assert!(check_status(done, "WHvEmulatorTryMmioEmulation").is_ok());
        let failed = WHV_EMULATOR_STATUS { AsUINT32: 0x4 };
        let error = check_status(failed, "WHvEmulatorTryMmioEmulation").unwrap_err();
        assert_eq!(
            error.to_string(),
            "WHvEmulatorTryMmioEmulation: the emulator could not complete the instruction \
             (status 0x4)"
        );
    }
}
