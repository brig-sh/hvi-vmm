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

//! Opens: the one `NtCreateFile` of the arm ([`nt_open`]) with its spelling
//! check, the export root, and the opens of entries, directories and files
//! below a handle, a new directory among them.

use std::ffi::c_void;
use std::fs::File;
use std::io;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle, RawHandle};
use std::path::Path;
use std::ptr::{null, null_mut};

use windows_sys::Wdk::Storage::FileSystem::{
    FileNameInformation, FileNormalizedNameInformation, NtCreateFile, NtQueryInformationFile,
    FILE_CREATE, FILE_DIRECTORY_FILE, FILE_OPEN, FILE_OPEN_REPARSE_POINT,
    FILE_SYNCHRONOUS_IO_NONALERT,
};
use windows_sys::Win32::Foundation::{NTSTATUS, STATUS_BUFFER_OVERFLOW};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_ATTRIBUTE_NORMAL, FILE_READ_ATTRIBUTES, FILE_READ_EA, SYNCHRONIZE,
};
use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;

use crate::devices::virtio::fs::fuse::{
    EACCES, EINVAL, EISDIR, ELOOP, ENOENT, ENOTDIR, EOPNOTSUPP, LINUX_O_RDONLY, LINUX_O_TRUNC,
};

use super::super::note_host_op;
use super::attr::{set_end_of_file, Stat};
use super::rules::{self, EntryKind};
use super::{io_errno, with_object_attributes, HostDir, HostDirRef, Name, NtObjectName};

/// Opens one name for the whole crate, and checks that a component reached
/// the entry stored under exactly that name.
///
/// [`nt_create`] makes the call. When a `Component` open reached an entry
/// that was already there ([`rules::opened_existing`]), the name NTFS stores
/// for it is read back ([`stored_path`]) and must be the one asked for, unit
/// for unit ([`rules::spelled_as_requested`]); otherwise the handle is closed
/// and the answer is [`rules::spelling_mismatch_errno`]: `ENOENT` for an
/// open, `EEXIST` for an open that may create. That costs one query per open
/// of an existing entry, on top of the open; the request layer's lookups,
/// walks and opens all pay it.
///
/// # Errors
///
/// As [`nt_create`], the errno of a failed name query, and the spelling
/// errno above.
pub(super) fn nt_open(
    parent: Option<HostDirRef<'_>>,
    name: NtObjectName<'_>,
    open: rules::NtOpen,
) -> Result<OwnedHandle, i32> {
    let (handle, information) = nt_create(parent, name, open)?;
    if let NtObjectName::Component(requested) = name {
        if rules::opened_existing(open.disposition, information) {
            let stored = stored_path(handle.as_raw_handle())?;
            if !rules::spelled_as_requested(&requested.0, &stored) {
                return Err(rules::spelling_mismatch_errno(open.disposition));
            }
        }
    }
    Ok(handle)
}

/// Makes the one `NtCreateFile` call in the crate, and returns the handle
/// with the status block's `Information`, which says whether the entry was
/// created or opened.
///
/// `Component` is opened relative to `parent` and `RootPath` is the export
/// root's absolute path, so a component with no parent and a root path with a
/// parent are both `EINVAL`. The object name is matched without regard to
/// case ([`rules::object_attributes`]); [`nt_open`] makes a component exact.
/// `open` carries the access, sharing, disposition and options that
/// [`rules::open_options`] chose, `FILE_OPEN_REPARSE_POINT` among them.
///
/// A component open that carries `FILE_OPEN_REPARSE_POINT` also gets
/// `OBJ_DONT_REPARSE` (lxutil util.rs 108-111), so no reparse point is
/// resolved on the way. The follow reopen of an in-place tag and the
/// `RootPath` open never get it; the identity check after the follow guards
/// the first.
///
/// # Errors
///
/// The Linux errno of the NTSTATUS, through [`rules::ntstatus_errno`], and
/// `ENAMETOOLONG` for a name that does not fit a `UNICODE_STRING`.
pub(super) fn nt_create(
    parent: Option<HostDirRef<'_>>,
    name: NtObjectName<'_>,
    open: rules::NtOpen,
) -> Result<(OwnedHandle, usize), i32> {
    let relative = matches!(name, NtObjectName::Component(_) | NtObjectName::SameEntry);
    let (root, units): (RawHandle, &[u16]) = match (parent, name) {
        (Some(dir), NtObjectName::Component(name)) => (dir.as_raw_handle(), &name.0),
        (Some(handle), NtObjectName::SameEntry) => (handle.as_raw_handle(), &[]),
        (None, NtObjectName::RootPath(path)) => (null_mut(), path),
        _ => return Err(EINVAL),
    };
    let mut handle: RawHandle = null_mut();
    let mut status_block = IO_STATUS_BLOCK::default();
    let flags = rules::object_attributes(&open, relative);
    let status = with_object_attributes(root, units, flags, |attributes| {
        note_host_op();
        // SAFETY: `attributes` and the name it points at outlive the call,
        // and `root` is open for it or null; `handle` and `status_block` are
        // for the kernel to fill; no allocation size, extended attributes or
        // security descriptor are passed.
        unsafe {
            NtCreateFile(
                &mut handle,
                open.access,
                attributes,
                &mut status_block,
                null(),
                FILE_ATTRIBUTE_NORMAL,
                open.share,
                open.disposition,
                open.options,
                null(),
                0,
            )
        }
    })
    .ok_or(crate::devices::virtio::fs::fuse::ENAMETOOLONG)?;
    if status < 0 {
        return Err(rules::ntstatus_errno(status));
    }
    // SAFETY: a fresh handle this call owns and has not shared.
    let handle = unsafe { OwnedHandle::from_raw_handle(handle) };
    Ok((handle, status_block.Information))
}

/// The size the first name query tries; a longer path grows it.
const NAME_BUFFER_START: usize = 1024;
/// The largest name query: the length word and the longest NT path, 32,767
/// units.
const NAME_BUFFER_MAX: usize = 4 + 65_536;

/// Returns the path NTFS stores for the entry `handle` is, from the volume
/// root, with its last component as it is on disk.
///
/// `FileNormalizedNameInformation` is the stored form: every 8.3 short name
/// expanded to its long name, and the case on disk. Through a hard link NTFS
/// reports the link the handle was opened by, which no Windows host has
/// confirmed here. A volume that does not know the class is asked
/// `FileNameInformation`, the name as opened, which is weaker: on such a
/// volume a name in another case can pass. One host operation, two on that
/// fallback, plus one per retry for a path longer than the buffer.
///
/// # Errors
///
/// The errno of the query's NTSTATUS.
pub(super) fn stored_path(handle: RawHandle) -> Result<Vec<u16>, i32> {
    match query_name(handle, FileNormalizedNameInformation) {
        Err(status) if rules::stat_class_unsupported(status) => {
            query_name(handle, FileNameInformation)
        }
        other => other,
    }
    .map_err(rules::ntstatus_errno)
}

/// Reads one name class of `handle` into UTF-16, growing the buffer while
/// the kernel says the name is longer. Returns the NTSTATUS on failure.
fn query_name(handle: RawHandle, class: i32) -> Result<Vec<u16>, NTSTATUS> {
    let mut size = NAME_BUFFER_START;
    loop {
        // 8-aligned, as the structure is.
        let mut buffer = vec![0u64; size.div_ceil(8)];
        let mut status_block = IO_STATUS_BLOCK::default();
        note_host_op();
        // SAFETY: `handle` is open for the call, and the buffer is 8-aligned
        // and at least `size` bytes, the length passed with it.
        let status = unsafe {
            NtQueryInformationFile(
                handle,
                &mut status_block,
                buffer.as_mut_ptr().cast::<c_void>(),
                size as u32,
                class,
            )
        };
        // A buffer overflow is a warning: the length word is filled and says
        // how long the whole name is.
        if status < 0 && status != STATUS_BUFFER_OVERFLOW {
            return Err(status);
        }
        // SAFETY: the buffer is `size` initialized bytes, zeroed above and
        // partly written by the kernel.
        let bytes = unsafe { std::slice::from_raw_parts(buffer.as_ptr().cast::<u8>(), size) };
        match rules::parse_file_name_information(bytes) {
            Some(rules::NameInfo::Name(units)) => return Ok(units),
            Some(rules::NameInfo::Needs(needed)) if needed > size && needed <= NAME_BUFFER_MAX => {
                size = needed;
            }
            _ => return Err(STATUS_BUFFER_OVERFLOW),
        }
    }
}

/// The access an attribute query needs, and nothing more.
pub(super) const ATTRIBUTES_ACCESS: u32 = FILE_READ_ATTRIBUTES | SYNCHRONIZE;

/// The `NtOpen` of a no-follow open of an existing entry for `access`: the
/// entry itself, a reparse point not followed, with no directory option so it
/// opens whatever it is.
pub(super) fn entry_options(access: u32) -> rules::NtOpen {
    rules::NtOpen {
        access,
        share: rules::FILE_SHARE_ALL,
        disposition: FILE_OPEN,
        options: FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT,
    }
}

/// Opens an entry for `access` without following it and stats the handle,
/// whatever [`rules::classify`] makes of it. The caller decides what a
/// refused entry means.
pub(super) fn open_raw(
    dir: HostDirRef<'_>,
    name: &Name,
    access: u32,
) -> Result<(OwnedHandle, Stat), i32> {
    let handle = nt_open(
        Some(dir),
        NtObjectName::Component(name),
        entry_options(access),
    )?;
    let stat = Stat::of_handle(handle.as_raw_handle())?;
    Ok((handle, stat))
}

/// Opens an entry for `access` without following it, as a lookup sees it: an
/// entry [`rules::classify`] refuses is `ENOENT`.
pub(super) fn entry_open(
    dir: HostDirRef<'_>,
    name: &Name,
    access: u32,
) -> Result<(OwnedHandle, Stat), i32> {
    let (handle, stat) = open_raw(dir, name, access)?;
    if stat.kind == EntryKind::Refused {
        return Err(ENOENT);
    }
    Ok((handle, stat))
}

/// Opens an entry with `open`, which carries `FILE_OPEN_REPARSE_POINT`, and
/// decides what came back.
///
/// A refused entry is `ENOENT`. A symlink is returned as itself, and a caller
/// that cannot take a link answers `ELOOP`. A reparse point that keeps its
/// data in place ([`rules::needs_follow`]) is opened a second time with
/// `FILE_OPEN`, the same access and without `FILE_OPEN_REPARSE_POINT`, so the
/// filter or the cloud provider serves the data, and the second handle must
/// be the entry the first one found ([`rules::same_identity`]) or the answer
/// is `ELOOP`. The second open never truncates: `O_TRUNC` is the caller's,
/// applied to the handle this returns.
fn open_checked(
    dir: HostDirRef<'_>,
    name: &Name,
    open: rules::NtOpen,
) -> Result<(OwnedHandle, Stat), i32> {
    let handle = nt_open(Some(dir), NtObjectName::Component(name), open)?;
    let stat = Stat::of_handle(handle.as_raw_handle())?;
    match stat.kind {
        EntryKind::Refused => return Err(ENOENT),
        EntryKind::Symlink => return Ok((handle, stat)),
        EntryKind::Directory | EntryKind::File => {}
    }
    if !rules::needs_follow(stat.attributes, stat.reparse_tag) {
        return Ok((handle, stat));
    }
    let followed = rules::NtOpen {
        disposition: FILE_OPEN,
        options: open.options & !FILE_OPEN_REPARSE_POINT,
        ..open
    };
    let again = nt_open(Some(dir), NtObjectName::Component(name), followed)?;
    let after = Stat::of_handle(again.as_raw_handle())?;
    if !rules::same_identity((stat.dev, stat.id), (after.dev, after.id)) {
        return Err(ELOOP);
    }
    Ok((again, after))
}

/// Opens the export root, the one directory that is named by a path.
///
/// `root` is the canonical path the worker produced, so it is taken as it is
/// and never canonicalized here. It is opened once, by its NT object path,
/// with `FILE_OPEN_REPARSE_POINT`; everything below it is opened relative to
/// the handle this returns.
///
/// # Errors
///
/// An error that names what is wrong: a path that is not absolute, a root
/// that is a reparse point, and a root whose file id is the invalid id. A
/// volume that is not NTFS, ReFS among them, has its 128-bit ids numbered
/// through a table ([`inode_of_id`](super::inode_of_id)).
pub(crate) fn open_root(root: &Path) -> io::Result<HostDir> {
    let text = root
        .to_str()
        .ok_or_else(|| io::Error::other("the share path is not valid Unicode"))?;
    let path = rules::nt_path_of(text).map_err(|_| {
        io::Error::other(format!(
            "the share path {text} is not an absolute path with a drive or a UNC name"
        ))
    })?;
    let open = rules::open_options(LINUX_O_RDONLY, false, true)
        .map_err(|errno| io::Error::other(format!("no directory open (errno {errno})")))?;
    let handle = nt_open(None, NtObjectName::RootPath(&path), open).map_err(|errno| {
        io::Error::other(format!("cannot open the share root {text} (errno {errno})"))
    })?;
    let stat = Stat::of_handle(handle.as_raw_handle()).map_err(|errno| {
        if errno == EOPNOTSUPP {
            io::Error::other(rules::invalid_root_id_error(text))
        } else {
            io::Error::other(format!(
                "cannot identify the share root {text} (errno {errno})"
            ))
        }
    })?;
    // The same rule an entry below the root gets: a reparse point that leads
    // elsewhere is refused, one that keeps its data in place (a cloud-files
    // placeholder, say) is served.
    match stat.kind {
        EntryKind::Directory => {}
        EntryKind::File => {
            return Err(io::Error::other(format!(
                "the share root {text} is not a directory"
            )));
        }
        EntryKind::Symlink | EntryKind::Refused => {
            return Err(io::Error::other(format!(
                "the share root {text} is a reparse point that leads elsewhere (a \
                 junction, a symlink or a mount point); share the directory it leads to"
            )));
        }
    }
    if !rules::needs_follow(stat.attributes, stat.reparse_tag) {
        return Ok(handle);
    }
    // An in-place reparse point is opened again without
    // `FILE_OPEN_REPARSE_POINT`, so its filter or provider serves the
    // listing, and must be the directory the first open found.
    let followed = rules::NtOpen {
        options: open.options & !FILE_OPEN_REPARSE_POINT,
        ..open
    };
    let again = nt_open(None, NtObjectName::RootPath(&path), followed).map_err(|errno| {
        io::Error::other(format!("cannot open the share root {text} (errno {errno})"))
    })?;
    let after = Stat::of_handle(again.as_raw_handle()).map_err(|errno| {
        io::Error::other(format!(
            "cannot identify the share root {text} (errno {errno})"
        ))
    })?;
    if !rules::same_identity((stat.dev, stat.id), (after.dev, after.id)) {
        return Err(io::Error::other(format!(
            "the share root {text} changed while it was being opened"
        )));
    }
    Ok(again)
}

/// Opens a directory below `parent` without following a reparse point.
///
/// A symlink in the final component is `ELOOP` and an entry that is not a
/// directory `ENOTDIR`, as `O_NOFOLLOW | O_DIRECTORY` answers. The export
/// root is opened by [`open_root`], so there is no `None` form: it is
/// `EINVAL`.
pub(crate) fn open_dir_nofollow_at(
    parent: Option<HostDirRef<'_>>,
    name: &Name,
) -> Result<HostDir, i32> {
    let parent = parent.ok_or(EINVAL)?;
    let open = rules::open_options(LINUX_O_RDONLY, false, true)?;
    let (handle, stat) = open_checked(parent, name, open)?;
    match stat.kind {
        EntryKind::Directory => Ok(handle),
        EntryKind::Symlink => Err(ELOOP),
        EntryKind::File | EntryKind::Refused => Err(ENOTDIR),
    }
}

/// Opens an entry for attribute work, following nothing: the entry itself,
/// whatever it is, with `FILE_READ_ATTRIBUTES` and `FILE_READ_EA` and no
/// directory option.
///
/// `FILE_READ_EA` lets [`stored_guest_attr`](super::stored_guest_attr) read the
/// WSL EAs on this handle without a second open. An entry whose ACL refuses
/// that access is opened again with `FILE_READ_ATTRIBUTES` only, and its EAs
/// are read through a reopen, as before.
pub(crate) fn open_entry_nofollow(dir: HostDirRef<'_>, name: &Name) -> Result<HostDir, i32> {
    match entry_open(dir, name, ATTRIBUTES_ACCESS | FILE_READ_EA) {
        Err(EACCES) => entry_open(dir, name, ATTRIBUTES_ACCESS),
        opened => opened,
    }
    .map(|(handle, _)| handle)
}

/// Opens a directory below `dir` to list it, following nothing.
///
/// The handle [`open_entry_nofollow`] returns has `FILE_READ_ATTRIBUTES`
/// only, which a listing refuses, so the readahead worker opens through this:
/// a directory open with `FILE_LIST_DIRECTORY`.
pub(crate) fn open_listing_nofollow(dir: HostDirRef<'_>, name: &Name) -> Result<HostDir, i32> {
    open_dir_nofollow_at(Some(dir), name)
}

/// Duplicates a handle this device owns, not inheritable.
///
/// The duplicate shares the original's directory position, so
/// [`read_dir_at`](super::read_dir_at) always starts its listing with a
/// restart.
pub(crate) fn dup_cloexec(handle: HostDirRef<'_>) -> Result<HostDir, i32> {
    handle.try_clone_to_owned().map_err(io_errno)
}

/// Creates a directory below a directory handle. The mode is not stored:
/// NTFS keeps none, and the guest sees the synthesized one.
pub(crate) fn mkdir_at(dir: HostDirRef<'_>, name: &Name, _mode: u32) -> Result<(), i32> {
    let open = rules::NtOpen {
        access: ATTRIBUTES_ACCESS,
        share: rules::FILE_SHARE_ALL,
        disposition: FILE_CREATE,
        options: FILE_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT | FILE_OPEN_REPARSE_POINT,
    };
    nt_open(Some(dir), NtObjectName::Component(name), open).map(|_| ())
}

/// Opens a host file with the flags the guest asked for.
///
/// [`rules::open_options`] chooses the access, the disposition and
/// `FILE_OPEN_REPARSE_POINT`, and `open_checked` decides what was opened: a
/// symlink is `ELOOP` and a directory `EISDIR`. `O_TRUNC` is applied last,
/// through the end of file of the handle that came back, so no disposition
/// can overwrite a reparse point and the follow reopen never truncates. It
/// needs `FILE_WRITE_DATA`, which `O_APPEND` leaves out, so `O_TRUNC` with
/// `O_APPEND` answers `EACCES`. The creation mode is not stored.
pub(crate) fn open_host_file_at(
    dir: HostDirRef<'_>,
    name: &Name,
    flags: u32,
    create: bool,
    _mode: u32,
) -> Result<File, i32> {
    let open = rules::open_options(flags, create, false)?;
    let (handle, stat) = open_checked(dir, name, open)?;
    match stat.kind {
        EntryKind::Symlink => return Err(ELOOP),
        EntryKind::Directory => return Err(EISDIR),
        EntryKind::File | EntryKind::Refused => {}
    }
    if flags & LINUX_O_TRUNC != 0 {
        set_end_of_file(handle.as_raw_handle(), 0)?;
    }
    Ok(File::from(handle))
}

/// Returns the errno for a failed open of an entry that is not a file: a
/// directory is `EISDIR` and anything else that is not a regular file
/// `EPERM`. A failed open is the only caller that pays for the stat.
pub(crate) fn open_failure_errno_at(dir: HostDirRef<'_>, name: &Name, err: i32) -> i32 {
    Stat::at(dir, name)
        .ok()
        .and_then(|meta| meta.check_regular_file().err())
        .unwrap_or(err)
}

/// Returns the mode a created entry has on the host, which is the guest's:
/// NTFS has none to differ from it.
pub(crate) fn host_creation_mode(mode: u32, _directory: bool) -> u32 {
    mode & 0o7777
}
