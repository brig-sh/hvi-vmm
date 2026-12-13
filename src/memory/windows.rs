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

//! Guest RAM on Windows, and the positioned I/O between a host file and it.
//!
//! On Windows the object is a file. vm-memory's Windows `MmapRegion` maps
//! either private anonymous memory or a file, and of the two only a file can
//! be mapped a second time, so guest RAM is a file in the temporary
//! directory. It is opened with these:
//!
//! - A share mode of 0, so every other open of the file by its name fails with
//!   a sharing violation for as long as hvi holds it, whatever the directory's
//!   ACL grants. hvi maps the file only through the handle it holds, and a
//!   plugin gets a duplicate of that handle.
//! - `FILE_FLAG_DELETE_ON_CLOSE`, so the system deletes the file when the last
//!   handle closes. A power loss or a bugcheck closes no handle, and then the
//!   file stays behind with the guest's pages in it.
//! - `FILE_ATTRIBUTE_TEMPORARY`, a hint that keeps the pages in memory where
//!   the cache manager can.
//!
//! The file is marked sparse before it is sized, so it takes no clusters on
//! the temporary volume up front, and a guest page takes disk space only once
//! it is written out. A volume that has no sparse files, such as FAT, allocates
//! the whole length, and a boot then needs that much free space.
//!
//! It still costs what an anonymous object does not. The pages belong to a
//! file-backed section, so under memory pressure the memory manager writes
//! guest pages to this file on the temporary volume rather than to the page
//! file, secrets included, and a sparse file that runs out of disk space fails
//! that write. Nothing stops a holder of a handle from resizing the file. A
//! pagefile-backed section (`CreateFileMappingW` on `INVALID_HANDLE_VALUE`)
//! would keep the pages off any named file and is still shareable by handle;
//! it needs an `MmapRegion` constructor from a section handle in vm-memory,
//! and it charges the whole length to the system commit limit when it is
//! created.
//!
//! Windows has no `preadv` or `pwritev`, so a vectored read or write moves
//! each slice in turn with a positioned `ReadFile` or `WriteFile` at the
//! running offset.
// The host-path ban in clippy.toml is aimed at the virtio-fs device, where
// every component of a path comes from the guest. The paths here are this
// VMM's own.
#![allow(clippy::disallowed_methods)]

use std::fs::File;
use std::io;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::{AsHandle, AsRawHandle, BorrowedHandle, RawHandle};
use std::sync::atomic::{AtomicU32, Ordering};

use vm_memory::{FileOffset, MmapRegion, VolatileSlice};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_ATTRIBUTE_TEMPORARY, FILE_FLAG_DELETE_ON_CLOSE,
};

use super::SharedRam;

/// Creates the guest RAM file, sized to `len`, as the module documentation
/// says.
///
/// # Errors
///
/// Errors if the file cannot be created, marked sparse or sized.
pub(super) fn create_ram_file(len: usize) -> io::Result<File> {
    // The name is unique per process, per allocation and per instant,
    // and `create_new` refuses a stale file of the same name.
    static SEQ: AtomicU32 = AtomicU32::new(0);
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let path = std::env::temp_dir().join(format!("hvi-ram-{}-{seq}-{nanos}", std::process::id()));
    // Share mode 0: no other open by name succeeds while this handle
    // is open. See the module documentation.
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .share_mode(0)
        .custom_flags(FILE_FLAG_DELETE_ON_CLOSE)
        .attributes(FILE_ATTRIBUTE_TEMPORARY)
        .open(&path)?;
    set_sparse(&file)?;
    file.set_len(len as u64)?;
    Ok(file)
}

/// Marks `file` sparse, so that sizing it allocates no clusters.
///
/// A file system without sparse files refuses the request as a function it
/// does not have. The file then stays as it is and its length is allocated in
/// full when it is sized, as the module documentation says.
///
/// # Errors
///
/// Errors when the request fails for any other reason.
fn set_sparse(file: &File) -> io::Result<()> {
    use windows_sys::Win32::Foundation::{ERROR_INVALID_FUNCTION, ERROR_NOT_SUPPORTED};
    use windows_sys::Win32::System::Ioctl::FSCTL_SET_SPARSE;
    use windows_sys::Win32::System::IO::DeviceIoControl;
    let mut returned = 0u32;
    // SAFETY: `file` is open for writing. No input buffer means "set sparse",
    // there is no output buffer, `returned` is live, and the call is
    // synchronous.
    let ok = unsafe {
        DeviceIoControl(
            file.as_raw_handle(),
            FSCTL_SET_SPARSE,
            std::ptr::null(),
            0,
            std::ptr::null_mut(),
            0,
            &mut returned,
            std::ptr::null_mut(),
        )
    };
    if ok != 0 {
        return Ok(());
    }
    let error = io::Error::last_os_error();
    match error.raw_os_error() {
        Some(code)
            if code == ERROR_INVALID_FUNCTION as i32 || code == ERROR_NOT_SUPPORTED as i32 =>
        {
            Ok(())
        }
        _ => Err(io::Error::new(
            error.kind(),
            format!("marking the guest RAM file sparse: {error}"),
        )),
    }
}

impl AsHandle for SharedRam {
    fn as_handle(&self) -> BorrowedHandle<'_> {
        self.file().as_handle()
    }
}

impl AsRawHandle for SharedRam {
    fn as_raw_handle(&self) -> RawHandle {
        self.file().as_raw_handle()
    }
}

/// Maps `size` bytes of `file` at its offset as one shared, read-write view.
///
/// vm-memory's Windows `MmapRegion` takes no protection, so the view is
/// read-write, and a `GuestRamView` is read-only by its API alone there. A
/// view at a non-zero offset needs `from_file` to size the file mapping to the
/// whole file. The vm-memory that Cargo.toml patches in does that (see its
/// `[patch.crates-io]` note).
///
/// # Errors
///
/// Errors if `CreateFileMappingA` or `MapViewOfFile` fails.
pub(super) fn map_file(file: FileOffset, size: usize) -> io::Result<MmapRegion<()>> {
    MmapRegion::from_file(file, size).map_err(io::Error::other)
}

/// The most buffers one call takes on Windows, where each is a call of its
/// own. The bound keeps a request's work in step with the other hosts'.
pub(crate) const IOV_MAX: usize = 1024;

/// Which way [`transfer_at`] copies.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Direction {
    /// From the file into the buffer.
    Read,
    /// From the buffer into the file.
    Write,
}

/// Reads or writes `len` bytes at `ptr` from or to `file` at `offset`, and
/// returns how many moved; a read at or past the end returns 0.
///
/// The bytes are guest memory, which the guest may change at any moment, so
/// they are handed to `ReadFile` or `WriteFile` as a raw pointer: a `&[u8]`
/// or `&mut [u8]` over them would claim no other writer, which the guest
/// breaks. One call moves at most `u32::MAX` bytes; the caller reads a
/// shorter count as a short transfer.
///
/// # Safety
///
/// `ptr` must be valid for `len` bytes of reads (for a write) or writes (for
/// a read) for the length of the call.
unsafe fn transfer_at(
    file: &File,
    ptr: *mut u8,
    len: usize,
    offset: u64,
    direction: Direction,
) -> io::Result<usize> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Foundation::ERROR_HANDLE_EOF;
    use windows_sys::Win32::Storage::FileSystem::{ReadFile, WriteFile};
    use windows_sys::Win32::System::IO::OVERLAPPED;

    let len = u32::try_from(len).unwrap_or(u32::MAX);
    // SAFETY: all-zero is a valid OVERLAPPED. On a handle opened without
    // FILE_FLAG_OVERLAPPED its offset makes the call positioned and the call
    // completes before it returns.
    let mut at: OVERLAPPED = unsafe { std::mem::zeroed() };
    at.Anonymous.Anonymous.Offset = offset as u32;
    at.Anonymous.Anonymous.OffsetHigh = (offset >> 32) as u32;
    let mut moved = 0u32;
    let handle = file.as_raw_handle();
    // SAFETY: the caller guarantees `ptr` for `len` bytes; `moved` and `at`
    // live for the call.
    let ok = unsafe {
        match direction {
            Direction::Read => ReadFile(handle, ptr, len, &mut moved, &mut at),
            Direction::Write => WriteFile(handle, ptr.cast_const(), len, &mut moved, &mut at),
        }
    };
    if ok == 0 {
        let e = io::Error::last_os_error();
        if direction == Direction::Read && e.raw_os_error() == Some(ERROR_HANDLE_EOF as i32) {
            return Ok(0);
        }
        return Err(e);
    }
    Ok(moved as usize)
}

/// Reads from `file` at `offset` into `bufs` in order, one `ReadFile` per
/// buffer, as [`vectored_at`] describes.
///
/// # Errors
///
/// Errors with what the first failing read returned, when no byte was read
/// before it.
pub(crate) fn read_vectored_at_volatile(
    file: &File,
    bufs: &[VolatileSlice<'_>],
    offset: u64,
) -> io::Result<usize> {
    vectored_at(file, bufs, offset, Direction::Read)
}

/// Writes `bufs` in order to `file` at `offset`, one `WriteFile` per buffer,
/// as [`vectored_at`] describes.
///
/// # Errors
///
/// Errors with what the first failing write returned, when no byte was
/// written before it.
pub(crate) fn write_vectored_at_volatile(
    file: &File,
    bufs: &[VolatileSlice<'_>],
    offset: u64,
) -> io::Result<usize> {
    vectored_at(file, bufs, offset, Direction::Write)
}

/// Moves `bufs` in order between them and `file` at `offset`, in `direction`,
/// and returns the number of bytes moved.
///
/// It stops at the first short transfer, and at an error once a byte has
/// moved. It takes the first [`IOV_MAX`] buffers at most. An empty `bufs`
/// moves nothing.
fn vectored_at(
    file: &File,
    bufs: &[VolatileSlice<'_>],
    offset: u64,
    direction: Direction,
) -> io::Result<usize> {
    let mut done = 0usize;
    for buf in bufs.iter().take(IOV_MAX) {
        if buf.is_empty() {
            continue;
        }
        let at = offset
            .checked_add(done as u64)
            .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
        // The guest may change the bytes concurrently, which the OS copy
        // tolerates, and no Rust reference to them is made.
        let (moved, len) = match direction {
            Direction::Read => {
                let guard = buf.ptr_guard_mut();
                // SAFETY: the guard keeps the bytes mapped and valid for
                // writes for `guard.len()` bytes.
                let n = unsafe { transfer_at(file, guard.as_ptr(), guard.len(), at, direction) };
                (n, guard.len())
            }
            Direction::Write => {
                let guard = buf.ptr_guard();
                let ptr = guard.as_ptr().cast_mut();
                // SAFETY: the guard keeps the bytes mapped and valid for
                // reads for `guard.len()` bytes.
                let n = unsafe { transfer_at(file, ptr, guard.len(), at, direction) };
                (n, guard.len())
            }
        };
        match moved {
            Ok(n) => {
                done += n;
                if n < len {
                    break;
                }
            }
            Err(e) if done == 0 => return Err(e),
            Err(_) => break,
        }
    }
    Ok(done)
}

#[cfg(test)]
mod windows_tests {
    use super::*;
    use crate::memory::{GuestRam, RamRegion, SharedRam};

    #[test]
    fn allocates_and_reads_back_through_a_second_view() {
        const BASE: u64 = 0x4000_0000;
        let len = RamRegion::ALIGN as usize;
        let ram = SharedRam::new(len).expect("allocate");
        assert_eq!(ram.len(), len);
        let first = GuestRam::new(&ram, &[ram.region_at(BASE)]).expect("map");
        first.write(BASE + 128, b"HVI-SHARED").expect("write");
        let second = GuestRam::new(&ram, &[ram.region_at(BASE)]).expect("map");
        let mut back = [0u8; 10];
        second.read(BASE + 128, &mut back).expect("read");
        assert_eq!(&back, b"HVI-SHARED");
    }

    /// Returns the path of the file behind `file`, as Windows names it.
    fn path_of(file: &File) -> std::path::PathBuf {
        use std::os::windows::ffi::OsStringExt as _;
        use windows_sys::Win32::Storage::FileSystem::GetFinalPathNameByHandleW;
        let mut buffer = vec![0u16; 1024];
        // SAFETY: `file` is open and the buffer holds the length passed.
        let len = unsafe {
            GetFinalPathNameByHandleW(
                file.as_raw_handle(),
                buffer.as_mut_ptr(),
                buffer.len() as u32,
                0,
            )
        } as usize;
        assert!(len > 0 && len < buffer.len(), "GetFinalPathNameByHandleW");
        std::ffi::OsString::from_wide(&buffer[..len]).into()
    }

    // The negative test for the share mode: the live guest RAM file does not
    // open by its name. The positive control shows that a file in the same
    // directory with the default share mode does, so the refusal is the share
    // mode's and not the directory's.
    #[test]
    fn the_guest_ram_file_does_not_open_by_its_name() {
        use windows_sys::Win32::Foundation::ERROR_SHARING_VIOLATION;
        let ram = SharedRam::new(RamRegion::ALIGN as usize).expect("allocate");
        let path = path_of(ram.file());

        let control = path.with_file_name(format!("hvi-ram-control-{}", std::process::id()));
        let held = File::create(&control).expect("a control file");
        let reopened = File::open(&control);
        drop(held);
        let _ = std::fs::remove_file(&control);
        reopened.expect("a file with the default share mode opens by name");

        for write in [false, true] {
            let err = std::fs::OpenOptions::new()
                .read(true)
                .write(write)
                .open(&path)
                .expect_err("guest RAM opened by its name");
            assert_eq!(
                err.raw_os_error(),
                Some(ERROR_SHARING_VIOLATION as i32),
                "{err}"
            );
        }
    }

    // The file is sparse, so its length takes no clusters up front. A
    // temporary directory on a volume without sparse files fails this test.
    #[test]
    fn the_guest_ram_file_is_sparse_and_allocates_nothing_up_front() {
        use std::os::windows::fs::MetadataExt as _;
        use windows_sys::Win32::Storage::FileSystem::{
            FileStandardInfo, GetFileInformationByHandleEx, FILE_ATTRIBUTE_SPARSE_FILE,
            FILE_STANDARD_INFO,
        };
        let len = 64 * RamRegion::ALIGN as usize;
        let ram = SharedRam::new(len).expect("allocate");
        let attributes = ram.file().metadata().expect("metadata").file_attributes();
        assert_ne!(
            attributes & FILE_ATTRIBUTE_SPARSE_FILE,
            0,
            "{attributes:#x}"
        );
        // SAFETY: plain data, for which all zeroes is valid.
        let mut info: FILE_STANDARD_INFO = unsafe { std::mem::zeroed() };
        // SAFETY: `info` is writable and its size is passed.
        let ok = unsafe {
            GetFileInformationByHandleEx(
                ram.file().as_raw_handle(),
                FileStandardInfo,
                (&raw mut info).cast(),
                size_of::<FILE_STANDARD_INFO>() as u32,
            )
        };
        assert_ne!(ok, 0, "GetFileInformationByHandleEx");
        assert_eq!(info.EndOfFile as usize, len);
        assert!(
            (info.AllocationSize as usize) < len,
            "{} bytes allocated for {len}",
            info.AllocationSize
        );
    }
}

// The host-path ban in clippy.toml is aimed at the virtio-fs device, where
// every component of a path comes from the guest. This test makes its own
// file.
#[cfg(test)]
#[allow(clippy::disallowed_methods)]
mod io_tests {
    use super::*;
    use crate::memory::GuestRam;

    const BASE: u64 = 0x1000_0000;

    #[test]
    fn read_fills_the_buffers_in_order() {
        let path = std::env::temp_dir().join(format!("hvi-io-{}.img", std::process::id()));
        std::fs::write(&path, b"0123456789").unwrap();
        let file = File::open(&path).unwrap();
        let ram = GuestRam::from_ranges(&[(BASE, 0x1000)]);
        let bufs = [
            ram.slice(BASE + 0x100, 3).unwrap(),
            ram.slice(BASE, 0).unwrap(),
            ram.slice(BASE + 0x10, 4).unwrap(),
        ];
        assert_eq!(read_vectored_at_volatile(&file, &bufs, 2).unwrap(), 7);
        drop(file);
        std::fs::remove_file(&path).unwrap();

        let mut got = [0; 4];
        ram.read(BASE + 0x100, &mut got[..3]).unwrap();
        assert_eq!(&got[..3], b"234");
        ram.read(BASE + 0x10, &mut got).unwrap();
        assert_eq!(&got, b"5678");
    }
}
