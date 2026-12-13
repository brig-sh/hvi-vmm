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

//! What changes the names of a directory: symlinks, hard links, unlink and
//! rename, with the volume's POSIX delete and rename semantics.

use std::ffi::c_void;
use std::os::windows::io::{AsRawHandle, OwnedHandle, RawHandle};
use std::ptr::{null, null_mut};
use std::sync::Mutex;

use windows_sys::Wdk::Storage::FileSystem::{
    FileFsDeviceInformation, FileLinkInformation, FileRenameInformation, FileRenameInformationEx,
    NtSetInformationFile, FILE_CREATE, FILE_DIRECTORY_FILE, FILE_NON_DIRECTORY_FILE,
    FILE_OPEN_REPARSE_POINT, FILE_RENAME_INFORMATION, FILE_RENAME_REPLACE_IF_EXISTS,
    FILE_SYNCHRONOUS_IO_NONALERT,
};
use windows_sys::Wdk::System::SystemServices::FILE_FS_DEVICE_INFORMATION;
use windows_sys::Win32::Storage::FileSystem::{
    FileDispositionInfo, FileDispositionInfoEx, DELETE, FILE_DISPOSITION_INFO,
    FILE_DISPOSITION_INFO_EX, FILE_WRITE_ATTRIBUTES, MAXIMUM_REPARSE_DATA_BUFFER_SIZE,
};
use windows_sys::Win32::System::Ioctl::{FSCTL_GET_REPARSE_POINT, FSCTL_SET_REPARSE_POINT};
use windows_sys::Win32::System::IO::{DeviceIoControl, IO_STATUS_BLOCK};

use crate::devices::virtio::fs::fuse::{EACCES, EBUSY, EINVAL, ENOENT, EXDEV};

use super::super::{note_host_op, AsHostDir, Kept};
use super::attr::{volume_attributes, Stat};
use super::open::{
    entry_open, entry_options, nt_create, nt_open, open_dir_nofollow_at, open_raw, stored_path,
    ATTRIBUTES_ACCESS,
};
use super::rules::{self, EntryKind};
use super::{
    cached, last_errno, query_volume, set_info, HostDir, HostDirRef, Name, NtName, NtObjectName,
};

/// Judges one component of a symlink target the walk resolves, by the NTFS
/// structural rules ([`rules::check_guest_name`]).
///
/// A device name or invalid UTF-8 cannot be stored on the host, so a target
/// that walks through one names nothing and is `ENOENT`, as a lookup of that
/// name answers; creating such a name stays `EINVAL`. Nothing else is
/// special: an absolute NT symlink answers `EPERM` in the reparse parser
/// before it reaches a walk, a relative NT target arrives already unescaped
/// and `/`-joined, and a WSL target is the Linux path the guest wrote, so
/// `C:/x` is the two names `C:` and `x`.
///
/// # Errors
///
/// `ENOENT` for a component the structural check refuses.
pub(crate) fn check_link_component(name: &[u8]) -> Result<(), i32> {
    rules::check_guest_name(name)
        .map(|_| ())
        .map_err(|_| ENOENT)
}

/// Renames a directory, or onto one, through `rename`, with what the request
/// layer keeps open out of the way.
///
/// NTFS answers `STATUS_ACCESS_DENIED` (or a sharing violation) for a rename
/// of a directory with a handle open anywhere beneath it, so the request
/// layer first gives back what it keeps at and below both ends
/// ([`Kept::Below`]). A refusal after that comes from a handle the first
/// eviction did not reach, and everything the request layer keeps on its own
/// account is given back ([`Kept::All`]) and the rename tried once more. A
/// handle the guest holds open is the guest's, and a refusal it causes is the
/// answer.
pub(crate) fn rename_moving_dirs(
    rename: impl Fn() -> Result<(), i32>,
    mut give_back: impl FnMut(Kept),
) -> Result<(), i32> {
    give_back(Kept::Below);
    match rename() {
        Err(EACCES | EBUSY) => {
            give_back(Kept::All);
            rename()
        }
        other => other,
    }
}

/// Reads a symlink below a directory handle.
///
/// Both symlink tags are read: a relative NT target comes back unescaped and
/// `/`-separated, a WSL target verbatim, and an absolute NT target is `EPERM`;
/// see [`rules::parse_symlink_reparse`]. An entry that is not a symlink is
/// `EINVAL`, as `readlink` answers. The control is issued on a handle opened
/// with `FILE_READ_ATTRIBUTES` only, which is what the documentation asks of
/// it; no Windows host has confirmed that.
pub(crate) fn read_link_at(dir: HostDirRef<'_>, name: &Name) -> Result<Vec<u8>, i32> {
    let (handle, stat) = entry_open(dir, name, ATTRIBUTES_ACCESS)?;
    if !stat.is_symlink() {
        return Err(EINVAL);
    }
    let mut buffer = vec![0u8; MAXIMUM_REPARSE_DATA_BUFFER_SIZE as usize];
    let mut returned = 0u32;
    note_host_op();
    // SAFETY: `handle` is open for the call; the buffer is the length passed
    // with it, there is no input buffer, and the call is synchronous because
    // the handle was opened without overlapped I/O.
    let ok = unsafe {
        DeviceIoControl(
            handle.as_raw_handle(),
            FSCTL_GET_REPARSE_POINT,
            null(),
            0,
            buffer.as_mut_ptr().cast::<c_void>(),
            buffer.len() as u32,
            &mut returned,
            null_mut(),
        )
    };
    if ok == 0 {
        return Err(last_errno());
    }
    buffer.truncate(returned as usize);
    rules::parse_symlink_reparse(&buffer)
}

/// What a new symlink is made as.
#[derive(Clone, Copy, PartialEq, Eq)]
enum LinkKind {
    /// A WSL symlink: a file whose reparse data holds the guest's bytes.
    Lx,
    /// A relative NT symlink to a file.
    NtFile,
    /// A relative NT symlink to a directory.
    NtDirectory,
}

/// Types a symlink the way lxutil's `determine_symlink_type` does, without
/// resolving anything on the host.
///
/// A target that is absolute, climbs with `..`, has an empty or `.` piece
/// (so would not read back as written), or has a component the host cannot
/// hold is WSL. Otherwise the components are walked below `dir`, one
/// single-component relative open each that follows nothing: the directories
/// on the way are opened with [`open_dir_nofollow_at`], the last entry with
/// [`open_raw`]. A directory is an NT directory link, a file an NT file link,
/// and a symlink, a refused entry or a failed open is WSL. Returns the kind
/// and the escaped components.
fn link_kind(target: &[u8], dir: HostDirRef<'_>) -> (LinkKind, Vec<Name>) {
    let parts: Vec<Name> = match rules::plan_link_target(target) {
        rules::LinkPlan::Lx => return (LinkKind::Lx, Vec::new()),
        rules::LinkPlan::Pieces(pieces) => pieces.into_iter().map(NtName).collect(),
    };
    let Some((last, intermediate)) = parts.split_last() else {
        return (LinkKind::Lx, Vec::new());
    };
    let mut held: Option<HostDir> = None;
    for part in intermediate {
        let current = held.as_ref().map_or(dir, |handle| handle.as_host_dir());
        match open_dir_nofollow_at(Some(current), part) {
            Ok(next) => held = Some(next),
            Err(_) => return (LinkKind::Lx, parts),
        }
    }
    let current = held.as_ref().map_or(dir, |handle| handle.as_host_dir());
    let kind = match open_raw(current, last, ATTRIBUTES_ACCESS) {
        Ok((_, stat)) => match stat.kind {
            EntryKind::Directory => LinkKind::NtDirectory,
            EntryKind::File => LinkKind::NtFile,
            EntryKind::Symlink | EntryKind::Refused => LinkKind::Lx,
        },
        Err(_) => LinkKind::Lx,
    };
    (kind, parts)
}

/// Sets reparse data on an open handle with `FSCTL_SET_REPARSE_POINT`.
pub(super) fn set_reparse_point(handle: RawHandle, buffer: &[u8]) -> Result<(), i32> {
    let mut returned = 0u32;
    note_host_op();
    // SAFETY: `handle` is open for the call and the input buffer is the
    // length passed with it; there is no output buffer, and the call is
    // synchronous because the handle was opened without overlapped I/O.
    let ok = unsafe {
        DeviceIoControl(
            handle,
            FSCTL_SET_REPARSE_POINT,
            buffer.as_ptr().cast::<c_void>(),
            buffer.len() as u32,
            null_mut(),
            0,
            &mut returned,
            null_mut(),
        )
    };
    if ok == 0 {
        return Err(last_errno());
    }
    Ok(())
}

/// Creates the new entry of a symlink, which must not exist, as a directory
/// or as a file, opened for the reparse control and for its own removal.
fn create_link_entry(
    dir: HostDirRef<'_>,
    name: &Name,
    directory: bool,
) -> Result<OwnedHandle, i32> {
    let open = rules::NtOpen {
        access: FILE_WRITE_ATTRIBUTES | DELETE | ATTRIBUTES_ACCESS,
        share: rules::FILE_SHARE_ALL,
        disposition: FILE_CREATE,
        options: FILE_OPEN_REPARSE_POINT
            | FILE_SYNCHRONOUS_IO_NONALERT
            | if directory {
                FILE_DIRECTORY_FILE
            } else {
                FILE_NON_DIRECTORY_FILE
            },
    };
    nt_open(Some(dir), NtObjectName::Component(name), open)
}

/// Creates a symlink to `target` named `name` below `dir`.
///
/// [`link_kind`] types it. A relative NT symlink is tried first for a target
/// that resolves to an entry; when the volume or the process cannot make one
/// (a symlink privilege is usually missing), or the target is not of that
/// kind, a WSL symlink is made, which needs no privilege. An LX link is
/// always a file: a directory-typed entry whose NT set failed is removed and
/// recreated as a file. The new entry is removed again on any failure. The
/// host follows nothing; the guest resolves what it reads back.
pub(crate) fn symlink_at(target: &[u8], dir: HostDirRef<'_>, name: &Name) -> Result<(), i32> {
    let (kind, parts) = link_kind(target, dir);
    let lx = rules::lx_symlink_reparse(target)?;
    let first = create_link_entry(dir, name, kind == LinkKind::NtDirectory)?;
    // The new entry is on its parent's volume, so one serial serves the
    // fallback and the cleanup below.
    let serial = Stat::of_handle(first.as_raw_handle())?.dev;
    // An `Option` so the fallback can close the old entry before it creates
    // the new one.
    let mut slot = Some(first);
    let result = (|| {
        let handle = slot.as_ref().map_or(null_mut(), |h| h.as_raw_handle());
        if kind != LinkKind::Lx {
            let mut units = Vec::new();
            for (i, part) in parts.iter().enumerate() {
                if i > 0 {
                    units.push(u16::from(b'\\'));
                }
                units.extend_from_slice(&part.0);
            }
            let nt = rules::nt_symlink_reparse(&units)?;
            if set_reparse_point(handle, &nt).is_ok() {
                return Ok(());
            }
            if kind == LinkKind::NtDirectory {
                // An LX link is never a directory: recreate it as a file.
                let posix = volume_has_posix_semantics(handle, serial);
                mark_deleted(handle, posix)?;
                // Close the old entry first: without POSIX semantics its name
                // stays delete-pending until the last handle goes.
                slot = None;
                slot = Some(create_link_entry(dir, name, false)?);
            }
        }
        let handle = slot.as_ref().map_or(null_mut(), |h| h.as_raw_handle());
        set_reparse_point(handle, &lx)
    })();
    if let Err(errno) = result {
        // Best effort: the entry is not a link and must not stay.
        if let Some(handle) = slot.as_ref() {
            let handle = handle.as_raw_handle();
            let posix = volume_has_posix_semantics(handle, serial);
            let _ = mark_deleted(handle, posix);
        }
        return Err(errno);
    }
    Ok(())
}

/// Gives the entry open as `handle` the name `name` below `root`, with
/// `NtSetInformationFile` and `class`.
///
/// `class` is `FileLinkInformation`, `FileRenameInformation` or
/// `FileRenameInformationEx`. All three take the `FILE_RENAME_INFORMATION`
/// layout, built in an 8-aligned buffer with `flags` in its union.
/// `ReplaceIfExists` is the low byte of `flags`, so 0 and 1 serve the two
/// classes that take it.
fn set_name_info(
    handle: RawHandle,
    class: i32,
    flags: u32,
    root: RawHandle,
    name: &NtName,
) -> Result<(), i32> {
    let name_bytes = name.0.len() * 2;
    let total = std::mem::size_of::<FILE_RENAME_INFORMATION>() + name_bytes;
    let mut buffer = vec![0u64; total.div_ceil(8)];
    let info = buffer.as_mut_ptr().cast::<FILE_RENAME_INFORMATION>();
    // SAFETY: the buffer is 8-aligned and `total` bytes long, which holds a
    // `FILE_RENAME_INFORMATION` and the name after its `FileName` member, and
    // `FILE_RENAME_INFORMATION` is plain data.
    unsafe {
        (*info).Anonymous.Flags = flags;
        (*info).RootDirectory = root;
        (*info).FileNameLength = name_bytes as u32;
        let target = std::ptr::addr_of_mut!((*info).FileName).cast::<u16>();
        std::ptr::copy_nonoverlapping(name.0.as_ptr(), target, name.0.len());
    }
    let mut status_block = IO_STATUS_BLOCK::default();
    // SAFETY: `handle` is open for the call, and the buffer is `total` bytes
    // and holds the structure built above.
    let status = unsafe {
        NtSetInformationFile(
            handle,
            &mut status_block,
            buffer.as_ptr().cast::<c_void>(),
            total as u32,
            class,
        )
    };
    if status < 0 {
        return Err(rules::ntstatus_errno(status));
    }
    Ok(())
}

/// Gives a file a second name, `new` below `new_dir`.
///
/// The old entry is opened with `FILE_WRITE_ATTRIBUTES` and linked as itself,
/// without following a symlink, as `linkat` without `AT_SYMLINK_FOLLOW` does.
/// Anything with the directory attribute, a directory or an NT directory
/// symlink, is `EPERM`, never `EISDIR`; a refused entry is `ENOENT`. NTFS
/// answers the rest: `EXDEV` across volumes, `EEXIST` for a taken name. No
/// probe for hard-link support runs first, since a refusal maps to its errno.
/// The call is compile-checked only; no Windows host has run it.
pub(crate) fn host_link(
    old_dir: HostDirRef<'_>,
    old: &Name,
    new_dir: HostDirRef<'_>,
    new: &Name,
) -> Result<(), i32> {
    let (handle, stat) = open_raw(old_dir, old, FILE_WRITE_ATTRIBUTES | ATTRIBUTES_ACCESS)?;
    rules::link_check(stat.kind, stat.attributes)?;
    // `ReplaceIfExists` is false, so an existing name is `EEXIST`.
    set_name_info(
        handle.as_raw_handle(),
        FileLinkInformation,
        0,
        new_dir.as_raw_handle(),
        new,
    )
}

/// Marks an open handle for deletion, so the name goes at once and an open
/// handle elsewhere does not keep it.
///
/// With `posix` (see [`volume_has_posix_semantics`]) the call is
/// `FileDispositionInfoEx` with [`rules::delete_disposition`]. Otherwise it is
/// the plain `FileDispositionInfo`, which has neither POSIX semantics nor the
/// read-only override. The class is chosen up front and a failure is reported
/// as it is: no error retries the other class.
fn mark_deleted(handle: RawHandle, posix: bool) -> Result<(), i32> {
    let result = if posix {
        let extended = FILE_DISPOSITION_INFO_EX {
            Flags: rules::delete_disposition(),
        };
        set_info(handle, FileDispositionInfoEx, &extended)
    } else {
        let plain = FILE_DISPOSITION_INFO { DeleteFile: true };
        set_info(handle, FileDispositionInfo, &plain)
    };
    result.map_err(rules::win32_errno)
}

/// The volumes already probed, by serial, with whether each takes the POSIX
/// classes.
static VOLUMES: Mutex<Vec<(u64, bool)>> = Mutex::new(Vec::new());

/// Returns whether the volume with `serial`, which `handle` is on, takes the
/// POSIX forms of delete and rename.
///
/// Asked once per volume and cached under the serial, as lxutil does
/// (`fs.rs` 133-175): `FILE_SUPPORTS_POSIX_UNLINK_RENAME` (0x400, pinned to
/// windows-sys at compile time) in the file system attributes, and not a
/// remote device, for [`rules::posix_unlink_rename_supported`]. A failed query
/// answers `false` and is cached, so the plain classes are used.
fn volume_has_posix_semantics(handle: RawHandle, serial: u64) -> bool {
    cached(&VOLUMES, serial, || probe_posix_semantics(handle))
}

/// Queries the two volume information classes behind
/// [`volume_has_posix_semantics`].
fn probe_posix_semantics(handle: RawHandle) -> bool {
    let Some(attributes) = volume_attributes(handle) else {
        return false;
    };
    let Ok(device) = query_volume::<FILE_FS_DEVICE_INFORMATION>(handle, FileFsDeviceInformation)
    else {
        return false;
    };
    rules::posix_unlink_rename_supported(attributes, device.Characteristics)
}

/// Removes an entry below a directory handle.
///
/// The entry is opened with `DELETE` and no directory option, so what it is
/// can be asked first: [`rules::unlink_check`] decides before anything is
/// marked, because NTFS deletes a directory through the same call as a file.
pub(crate) fn unlink_at(dir: HostDirRef<'_>, name: &Name, directory: bool) -> Result<(), i32> {
    let (handle, stat) = open_raw(dir, name, DELETE | ATTRIBUTES_ACCESS)?;
    rules::unlink_check(stat.kind, directory)?;
    let posix = volume_has_posix_semantics(handle.as_raw_handle(), stat.dev);
    mark_deleted(handle.as_raw_handle(), posix)
}

/// Finds what the new name of a rename reaches, for [`rules::rename_plan`].
///
/// The name is opened as it is, without [`nt_open`]'s spelling check, since
/// an entry under another spelling is exactly what must be found: NTFS would
/// replace it. It is opened with `DELETE` when the ACL and the other opens
/// allow, so an empty directory there can be removed through the handle
/// returned with the answer; a handle without `DELETE` is not returned. The
/// stored path tells an exact name from another spelling, and the source's
/// stored path, asked only then, tells a case-only rename of the source (`foo`
/// to `Foo`) from another entry. An entry on another volume than the source is
/// `EXDEV`, as the rename would answer. Costs an open, the stat and name
/// queries and a close on top of the rename.
fn rename_target(
    source: RawHandle,
    source_stat: &Stat,
    dir: HostDirRef<'_>,
    name: &Name,
) -> Result<(rules::RenameTarget, Option<OwnedHandle>), i32> {
    let component = NtObjectName::Component(name);
    let opened = match nt_create(
        Some(dir),
        component,
        entry_options(DELETE | ATTRIBUTES_ACCESS),
    ) {
        // Refused by the ACL, or by an open elsewhere that does not share
        // delete: an attribute-only open is subject to neither, and the move
        // itself then answers for the entry.
        Err(EACCES | EBUSY) => nt_create(Some(dir), component, entry_options(ATTRIBUTES_ACCESS))
            .map(|(h, _)| (h, false)),
        other => other.map(|(h, _)| (h, true)),
    };
    let (handle, deletable) = match opened {
        Err(ENOENT) => return Ok((rules::RenameTarget::Absent, None)),
        other => other?,
    };
    let stat = Stat::of_handle(handle.as_raw_handle())?;
    if stat.dev != source_stat.dev {
        return Err(EXDEV);
    }
    let stored = stored_path(handle.as_raw_handle())?;
    let exact = rules::spelled_as_requested(&name.0, &stored);
    let same_link = !exact && stored_path(source)? == stored;
    let target = rules::rename_target_of(
        exact,
        same_link,
        rules::same_identity((stat.dev, stat.id), (source_stat.dev, source_stat.id)),
        stat.kind,
    );
    Ok((target, deletable.then_some(handle)))
}

/// Renames an entry, with the FUSE `flags`.
///
/// The old entry is opened with `DELETE`, by its exact name. The new name is
/// judged before anything moves ([`rename_target`], [`rules::rename_plan`]),
/// since NTFS applies neither the guest's spelling nor `rename(2)`'s type
/// rules: an entry under another spelling is `EEXIST`, a directory onto a
/// file `ENOTDIR`, a file onto a directory `EISDIR`, the source's own name
/// nothing at all, and a directory onto an empty directory removes that one
/// first, with the source's delete semantics, and then moves: two steps, so
/// not atomic, and a non-empty one is `ENOTEMPTY`. A host change between the
/// judgement and the move is not seen.
///
/// On a volume with POSIX semantics
/// (see [`volume_has_posix_semantics`]) it is moved with
/// `FileRenameInformationEx`, whose flags [`rules::rename_flags`] chose:
/// replace, POSIX semantics and the read-only override for a plain rename, no
/// replace for `RENAME_NOREPLACE`, and `EINVAL` for an exchange or a whiteout.
/// The new name is a component below the new parent's handle, in
/// `RootDirectory`. The call is `NtSetInformationFile`, as for a hard link and
/// as lxutil renames: `SetFileInformationByHandle` refused this form with
/// `ERROR_INVALID_PARAMETER` on the first run on Windows. Any other volume gets
/// `FileRenameInformation` with `ReplaceIfExists`, which lacks POSIX semantics,
/// so a target another handle holds open fails with `EBUSY` there. The class is
/// chosen up front; no error retries the other one.
pub(crate) fn host_rename(
    old_dir: HostDirRef<'_>,
    old: &Name,
    new_dir: HostDirRef<'_>,
    new: &Name,
    flags: u32,
) -> Result<(), i32> {
    let rename = rules::rename_flags(flags)?;
    let (handle, stat) = open_raw(old_dir, old, DELETE | ATTRIBUTES_ACCESS)?;
    if stat.kind == EntryKind::Refused {
        return Err(ENOENT);
    }
    let posix = volume_has_posix_semantics(handle.as_raw_handle(), stat.dev);
    let (target, held) = rename_target(handle.as_raw_handle(), &stat, new_dir, new)?;
    match rules::rename_plan(stat.kind, target, flags)? {
        rules::RenamePlan::Nothing => return Ok(()),
        rules::RenamePlan::Move => {}
        rules::RenamePlan::ReplaceDirectory => {
            let held = held.as_ref().ok_or(EACCES)?;
            mark_deleted(held.as_raw_handle(), posix)?;
        }
    }
    // Closed before the move: without POSIX semantics an open handle to the
    // replaced entry fails the rename, and a removed directory's name stays
    // until its last handle goes.
    drop(held);
    let (class, flags) = if posix {
        (FileRenameInformationEx, rename)
    } else {
        (
            FileRenameInformation,
            u32::from(rename & FILE_RENAME_REPLACE_IF_EXISTS != 0),
        )
    };
    set_name_info(
        handle.as_raw_handle(),
        class,
        flags,
        new_dir.as_raw_handle(),
        new,
    )
}
