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

//! What an entry is and what the guest sees of it: [`Stat`] and the inode
//! rule, the times and attributes it sets, the volume queries, and the
//! guest's mode and owner kept in WSL's extended attributes.

use std::ffi::c_void;
use std::fs::File;
use std::io;
use std::os::windows::io::{AsRawHandle, BorrowedHandle, OwnedHandle, RawHandle};
use std::path::Path;
use std::ptr::null;
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use windows_sys::Wdk::Storage::FileSystem::{
    FileFsAttributeInformation, FileStatInformation, NtQueryEaFile, NtQueryInformationByName,
    NtQueryInformationFile, NtQueryVolumeInformationFile, NtSetEaFile,
    FILE_FS_ATTRIBUTE_INFORMATION, FILE_OPEN, FILE_OPEN_REPARSE_POINT, FILE_STAT_INFORMATION,
    FILE_SYNCHRONOUS_IO_NONALERT,
};
use windows_sys::Win32::Foundation::{
    NTSTATUS, STATUS_ACCESS_DENIED, STATUS_BUFFER_OVERFLOW, STATUS_BUFFER_TOO_SMALL,
    STATUS_NAME_TOO_LONG,
};
use windows_sys::Win32::Storage::FileSystem::{
    FileAttributeTagInfo, FileBasicInfo, FileEndOfFileInfo, FileIdInfo, FileStandardInfo,
    FILE_ATTRIBUTE_ARCHIVE, FILE_ATTRIBUTE_HIDDEN, FILE_ATTRIBUTE_NORMAL,
    FILE_ATTRIBUTE_NOT_CONTENT_INDEXED, FILE_ATTRIBUTE_OFFLINE, FILE_ATTRIBUTE_READONLY,
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_ATTRIBUTE_SYSTEM, FILE_ATTRIBUTE_TAG_INFO,
    FILE_ATTRIBUTE_TEMPORARY, FILE_BASIC_INFO, FILE_END_OF_FILE_INFO, FILE_ID_INFO,
    FILE_READ_ATTRIBUTES, FILE_STANDARD_INFO, FILE_WRITE_ATTRIBUTES,
};
use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;

use crate::devices::virtio::fs::fuse::{EACCES, EFBIG, EISDIR, ENOENT, EOPNOTSUPP, EPERM, S_IFMT};

use super::super::{note_host_op, GuestAttr, GuestIds, ModeTarget, RequestContext, TimeUpdate};
use super::open::{entry_open, entry_options, nt_open, open_root, ATTRIBUTES_ACCESS};
use super::rules::{self, EntryKind};
use super::{
    cached, query, set_info, with_object_attributes, HostDirRef, Name, NtName, NtObjectName,
};

/// What a handle is, as the request layer asks about it.
///
/// The attributes, the reparse tag, the times as FILETIMEs, the sizes and the
/// link count come from one `FileStatInformation` query, and the device and
/// inode from the volume serial and the 128-bit file id: see
/// [`rules::inode_of`]. An entry below a directory on NTFS is stat'd by name
/// instead, without an open: see [`Stat::at`].
#[derive(Clone, Copy)]
pub(crate) struct Stat {
    pub(super) attributes: u32,
    pub(super) reparse_tag: u32,
    pub(super) kind: EntryKind,
    pub(super) dev: u64,
    pub(super) ino: u64,
    pub(super) id: [u8; 16],
    pub(super) nlink: u32,
    pub(super) end_of_file: u64,
    pub(super) allocation: u64,
    pub(super) creation: i64,
    pub(super) access: i64,
    pub(super) write: i64,
    pub(super) change: i64,
}

impl Stat {
    /// Stats an entry relative to a directory handle, following nothing.
    ///
    /// An entry [`rules::classify`] refuses is not there: `ENOENT`, and so is
    /// an entry NTFS stores under another spelling of `name` ([`nt_open`]).
    ///
    /// The name comes from the guest, so the entry is opened, which is what
    /// the spelling check needs a handle for: an open, the name query, the
    /// two stat queries and a close, where the by-name stat was one call. A
    /// name that is not there is still one call, the failed open, and those
    /// are most of a build's lookups.
    pub(crate) fn at(dir: HostDirRef<'_>, name: &Name) -> Result<Self, i32> {
        let (_, stat) = entry_open(dir, name, ATTRIBUTES_ACCESS)?;
        Ok(stat)
    }

    /// Stats an entry of the directory `dir`, whose stat is `dir_meta`, for a
    /// name a listing of `dir` reported, as [`Stat::listed`] does. The
    /// directory's volume serial comes from `dir_meta`, so an entry on NTFS is
    /// one call.
    pub(crate) fn at_below(dir: HostDirRef<'_>, dir_meta: &Stat, name: &Name) -> Result<Self, i32> {
        Self::listed(dir, Some(dir_meta.dev), name)
    }

    /// Stats an entry of `dir` that a listing of `dir` reported, which is on
    /// the volume with `serial` when that is known.
    ///
    /// The listing gave the name as NTFS stores it. In a directory that is
    /// not case-sensitive no other entry answers to any spelling of a stored
    /// name, a short name included, and in a case-sensitive one NTFS matches
    /// the name exactly, so the by-name stat needs no spelling check: on NTFS
    /// it is one call and no open. An entry that is a
    /// reparse point, and every answer [`rules::by_name_outcome`] does not
    /// take, is opened and classified, with the check. A host rename between
    /// the listing and this stat is the race any listing has.
    ///
    /// The entry is on the directory's volume whenever the by-name answer is
    /// used: the query resolves one component and no reparse point, and a
    /// mount point is a reparse point.
    pub(super) fn listed(
        dir: HostDirRef<'_>,
        serial: Option<u64>,
        name: &Name,
    ) -> Result<Self, i32> {
        if let Some(serial) = serial.filter(|&serial| by_name_on(dir.as_raw_handle(), serial)) {
            note_host_op();
            let (status, info) = stat_by_name(dir, name);
            match rules::by_name_outcome(status, info.FileAttributes, info.FileId as u64) {
                rules::ByName::Use => {
                    let id = rules::file_id_128(info.FileId as u64);
                    let (dev, ino) = rules::inode_of(serial, id).ok_or(EOPNOTSUPP)?;
                    return Ok(Self::from_file_stat(dev, ino, id, &info));
                }
                rules::ByName::Absent => return Err(ENOENT),
                rules::ByName::Unsupported => stop_by_name(serial),
                rules::ByName::Slow => {}
            }
        }
        let (_, stat) = entry_open(dir, name, ATTRIBUTES_ACCESS)?;
        Ok(stat)
    }

    /// Builds the stat of an entry from its device, inode and 128-bit id and
    /// the fields of its `FILE_STAT_INFORMATION`.
    fn from_file_stat(dev: u64, ino: u64, id: [u8; 16], info: &FILE_STAT_INFORMATION) -> Self {
        Self {
            attributes: info.FileAttributes,
            reparse_tag: info.ReparseTag,
            kind: rules::classify(info.FileAttributes, info.ReparseTag),
            dev,
            ino,
            id,
            nlink: info.NumberOfLinks,
            end_of_file: u64::try_from(info.EndOfFile).unwrap_or(0),
            allocation: u64::try_from(info.AllocationSize).unwrap_or(0),
            creation: info.CreationTime,
            access: info.LastAccessTime,
            write: info.LastWriteTime,
            change: info.ChangeTime,
        }
    }

    /// Stats an already-open file.
    pub(crate) fn of_file(file: &File) -> Result<Self, i32> {
        Self::of_handle(file.as_raw_handle())
    }

    /// Stats whatever a handle refers to, which for the export root is the
    /// only form available: it has no parent to be asked through.
    pub(crate) fn of_fd(handle: HostDirRef<'_>) -> Result<Self, i32> {
        Self::of_handle(handle.as_raw_handle())
    }

    /// Reads `handle`'s file id and volume serial (`FileIdInfo`) and its
    /// `FileStatInformation`: two queries, one count in the tests' budgets.
    /// A volume that does not know `FileStatInformation` is asked the basic
    /// information, the standard information and the attribute tag instead
    /// ([`legacy_stat`]), and is remembered so it is not asked again.
    ///
    /// The inode is [`inode_on`]'s. `EOPNOTSUPP` when the file system reports
    /// its invalid id for the entry ([`rules::inode_of`]).
    pub(super) fn of_handle(handle: RawHandle) -> Result<Self, i32> {
        note_host_op();
        let id: FILE_ID_INFO = query(handle, FileIdInfo)?;
        let info = match stat_of_handle(handle, id.VolumeSerialNumber) {
            Some(info) => info,
            None => legacy_stat(handle)?,
        };
        let serial = id.VolumeSerialNumber;
        let ino = inode_on(handle, serial, id.FileId.Identifier).ok_or(EOPNOTSUPP)?;
        Ok(Self::from_file_stat(
            serial,
            ino,
            id.FileId.Identifier,
            &info,
        ))
    }

    /// The volume serial, which stands for the device.
    pub(crate) fn dev(&self) -> u64 {
        self.dev
    }
    /// The inode [`inode_on`] gives the file id: the file reference on NTFS.
    pub(crate) fn ino(&self) -> u64 {
        self.ino
    }
    /// The mode [`rules::synthesize_mode`] gives the entry.
    pub(crate) fn mode(&self) -> u32 {
        rules::synthesize_mode(self.kind, self.attributes)
    }
    /// The number of hard links.
    pub(crate) fn nlink(&self) -> u64 {
        u64::from(self.nlink)
    }
    /// The owner, always 0: `guest_attr` substitutes the share's.
    pub(crate) fn uid(&self) -> u32 {
        0
    }
    /// The group, always 0: `guest_attr` substitutes the share's.
    pub(crate) fn gid(&self) -> u32 {
        0
    }
    /// The end of file.
    pub(crate) fn size(&self) -> u64 {
        self.end_of_file
    }
    /// The allocation, in 512-byte blocks.
    pub(crate) fn blocks(&self) -> u64 {
        self.allocation / 512
    }
    /// The preferred I/O size: one page.
    pub(crate) fn blksize(&self) -> u64 {
        4096
    }
    /// The access time, whole seconds.
    pub(crate) fn atime(&self) -> i64 {
        rules::filetime_to_unix(self.access).0
    }
    /// The access time, nanoseconds.
    pub(crate) fn atime_nsec(&self) -> i64 {
        i64::from(rules::filetime_to_unix(self.access).1)
    }
    /// The write time, whole seconds.
    pub(crate) fn mtime(&self) -> i64 {
        rules::filetime_to_unix(self.write).0
    }
    /// The write time, nanoseconds.
    pub(crate) fn mtime_nsec(&self) -> i64 {
        i64::from(rules::filetime_to_unix(self.write).1)
    }
    /// The change time, whole seconds.
    pub(crate) fn ctime(&self) -> i64 {
        rules::filetime_to_unix(self.change).0
    }
    /// The change time, nanoseconds.
    pub(crate) fn ctime_nsec(&self) -> i64 {
        i64::from(rules::filetime_to_unix(self.change).1)
    }
    /// The kind of the entry, in `S_IFMT` form.
    pub(crate) fn file_kind(&self) -> u32 {
        self.mode() & S_IFMT
    }
    /// Whether the entry is a directory.
    pub(crate) fn is_dir(&self) -> bool {
        self.kind == EntryKind::Directory
    }
    /// Whether the entry is a regular file.
    pub(crate) fn is_file(&self) -> bool {
        self.kind == EntryKind::File
    }
    /// Whether the entry is a symlink.
    pub(crate) fn is_symlink(&self) -> bool {
        self.kind == EntryKind::Symlink
    }

    /// Checks that this describes a regular file.
    ///
    /// # Errors
    ///
    /// Returns EISDIR for a directory and EPERM for any other kind.
    pub(crate) fn check_regular_file(&self) -> Result<(), i32> {
        if self.is_dir() {
            Err(EISDIR)
        } else if self.is_file() {
            Ok(())
        } else {
            Err(EPERM)
        }
    }
}

/// The serials of the volumes whose handles do not answer
/// `FileStatInformation`.
static NO_STAT_CLASS: Mutex<Vec<u64>> = Mutex::new(Vec::new());

/// Reads the `FileStatInformation` of `handle`, on the volume with `serial`,
/// or `None` when the caller must ask the older classes.
///
/// A status that says the volume does not know the class records the volume
/// in [`NO_STAT_CLASS`]. Any other failure is left to the older classes too,
/// so the errno a stat reports is theirs, as before.
fn stat_of_handle(handle: RawHandle, serial: u64) -> Option<FILE_STAT_INFORMATION> {
    if NO_STAT_CLASS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .contains(&serial)
    {
        return None;
    }
    let mut info = FILE_STAT_INFORMATION::default();
    let mut status_block = IO_STATUS_BLOCK::default();
    // SAFETY: `handle` is open for the call, and `info` is the structure the
    // class fills, passed with its own size.
    let status = unsafe {
        NtQueryInformationFile(
            handle,
            &mut status_block,
            (&mut info as *mut FILE_STAT_INFORMATION).cast::<c_void>(),
            std::mem::size_of::<FILE_STAT_INFORMATION>() as u32,
            FileStatInformation,
        )
    };
    if status < 0 {
        if rules::stat_class_unsupported(status) {
            let mut volumes = NO_STAT_CLASS.lock().unwrap_or_else(|e| e.into_inner());
            if !volumes.contains(&serial) {
                volumes.push(serial);
            }
        }
        return None;
    }
    Some(info)
}

/// Reads the stat fields of `handle` from the basic information, the
/// standard information and the attribute tag, for a volume that does not
/// know `FileStatInformation`. The file id is left 0; the caller has it from
/// `FileIdInfo`.
fn legacy_stat(handle: RawHandle) -> Result<FILE_STAT_INFORMATION, i32> {
    let basic: FILE_BASIC_INFO = query(handle, FileBasicInfo)?;
    let standard: FILE_STANDARD_INFO = query(handle, FileStandardInfo)?;
    // The tag is only meaningful on a reparse point, and the query is not
    // supported by every file system for an entry that is not one.
    let reparse_tag = match query::<FILE_ATTRIBUTE_TAG_INFO>(handle, FileAttributeTagInfo) {
        Ok(tag) => tag.ReparseTag,
        Err(_) if basic.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT == 0 => 0,
        Err(errno) => return Err(errno),
    };
    Ok(FILE_STAT_INFORMATION {
        FileId: 0,
        CreationTime: basic.CreationTime,
        LastAccessTime: basic.LastAccessTime,
        LastWriteTime: basic.LastWriteTime,
        ChangeTime: basic.ChangeTime,
        AllocationSize: standard.AllocationSize,
        EndOfFile: standard.EndOfFile,
        FileAttributes: basic.FileAttributes,
        ReparseTag: reparse_tag,
        NumberOfLinks: standard.NumberOfLinks,
        EffectiveAccess: 0,
    })
}

/// The volumes already asked whether their entries are stat'd by name, by
/// serial, with the answer.
static BY_NAME_VOLUMES: Mutex<Vec<(u64, bool)>> = Mutex::new(Vec::new());

/// Returns whether entries on the volume with `serial`, which `handle` is on,
/// are stat'd by name: the volume is NTFS ([`rules::stats_by_name`]) and has
/// not refused the query. Asked once per volume and cached under the serial.
fn by_name_on(handle: RawHandle, serial: u64) -> bool {
    cached(&BY_NAME_VOLUMES, serial, || {
        volume_info(handle).is_some_and(|(_, name)| rules::stats_by_name(&name))
    })
}

/// Stops stat'ing by name on the volume with `serial`, which refused the
/// query.
fn stop_by_name(serial: u64) {
    let mut volumes = BY_NAME_VOLUMES.lock().unwrap_or_else(|e| e.into_inner());
    match volumes.iter_mut().find(|(s, _)| *s == serial) {
        Some(entry) => entry.1 = false,
        None => volumes.push((serial, false)),
    }
}

/// The volumes already asked whether their file ids are NTFS file
/// references, by serial, with the answer.
static REFERENCE_ID_VOLUMES: Mutex<Vec<(u64, bool)>> = Mutex::new(Vec::new());

/// The [`rules::IdTable`] of each volume whose file ids are not file
/// references, by serial.
static ID_TABLES: Mutex<Vec<(u64, rules::IdTable)>> = Mutex::new(Vec::new());

/// Returns whether the file ids on the volume with `serial`, which `handle`
/// is on, are NTFS file references ([`rules::ids_are_file_references`]).
/// Asked once per volume and cached under the serial. A failed query answers
/// `false`, so the volume's ids go through a table, which is safe for any
/// file system.
pub(super) fn ids_are_references(handle: RawHandle, serial: u64) -> bool {
    cached(&REFERENCE_ID_VOLUMES, serial, || {
        volume_info(handle).is_some_and(|(_, name)| rules::ids_are_file_references(&name))
    })
}

/// Returns the inode of the 128-bit `file_id` on the volume with `serial`,
/// which `handle` is on, or `None` for the invalid id. See [`inode_of_id`].
fn inode_on(handle: RawHandle, serial: u64, file_id: [u8; 16]) -> Option<u64> {
    inode_of_id(serial, ids_are_references(handle, serial), file_id)
}

/// Returns the inode of the 128-bit `file_id` on the volume with `serial`,
/// whose ids are NTFS file references when `references` is set.
///
/// An NTFS id is its low 64 bits ([`rules::inode_of`]), unique because the
/// high half is zero. Any other id, ReFS's among them, goes through the
/// volume's [`rules::IdTable`], which gives each 128-bit id a number no other
/// id holds: the low 64 bits of a ReFS id are not unique, and the request
/// layer keys a node by device and inode.
pub(super) fn inode_of_id(serial: u64, references: bool, file_id: [u8; 16]) -> Option<u64> {
    if references {
        return rules::inode_of(serial, file_id).map(|(_, ino)| ino);
    }
    let mut tables = ID_TABLES.lock().unwrap_or_else(|e| e.into_inner());
    let at = match tables.iter().position(|(s, _)| *s == serial) {
        Some(at) => at,
        None => {
            tables.push((serial, rules::IdTable::new()));
            tables.len() - 1
        }
    };
    tables[at].1.inode(file_id)
}

/// Stats one entry below `dir` by name, without opening it:
/// `NtQueryInformationByName` with `FileStatInformation`.
///
/// The name is one [`NtName`] relative to `dir`, as [`nt_open`] takes it, with
/// `OBJ_CASE_INSENSITIVE` and `OBJ_DONT_REPARSE`, so the query reaches the
/// entry itself or fails and never resolves a reparse point. Without a
/// handle there is no spelling check, so only [`Stat::listed`] asks, for a
/// name NTFS reported in a listing. Returns the
/// NTSTATUS, as an unsigned word, and the fields, which hold only on success;
/// [`rules::by_name_outcome`] decides what they allow. A name too long for a
/// `UNICODE_STRING` is `STATUS_NAME_TOO_LONG`.
pub(super) fn stat_by_name(
    dir: HostDirRef<'_>,
    name: &NtName,
) -> (NTSTATUS, FILE_STAT_INFORMATION) {
    let mut info = FILE_STAT_INFORMATION::default();
    let mut status_block = IO_STATUS_BLOCK::default();
    let flags = rules::object_attributes(&entry_options(ATTRIBUTES_ACCESS), true);
    let status = with_object_attributes(dir.as_raw_handle(), &name.0, flags, |attributes| {
        // SAFETY: `attributes` and the name it points at outlive the call,
        // and `dir` is open for it; `info` is the structure the class fills,
        // passed with its own size.
        unsafe {
            NtQueryInformationByName(
                attributes,
                &mut status_block,
                (&mut info as *mut FILE_STAT_INFORMATION).cast::<c_void>(),
                std::mem::size_of::<FILE_STAT_INFORMATION>() as u32,
                FileStatInformation,
            )
        }
    });
    let Some(status) = status else {
        return (STATUS_NAME_TOO_LONG, FILE_STAT_INFORMATION::default());
    };
    if status < 0 {
        return (status, FILE_STAT_INFORMATION::default());
    }
    (status, info)
}

/// Returns the creation time of an entry, the birth time Linux calls `btime`.
pub(crate) fn metadata_btime(meta: &Stat) -> Option<(i64, u32)> {
    Some(rules::filetime_to_unix(meta.creation))
}

/// Returns the volume serial and the inode of the file open as `file`, as a
/// stat of it reports them: the one rule this arm turns a 128-bit file id
/// into 64 bits by ([`inode_on`]). The block device names an image by it too.
///
/// # Errors
///
/// As [`Stat::of_file`].
pub(crate) fn file_identity(file: &File) -> Result<(u64, u64), i32> {
    Stat::of_file(file).map(|meta| (meta.dev, meta.ino))
}

/// Sets the access time, the write time and the attributes of a handle
/// opened with `FILE_WRITE_ATTRIBUTES`. A zero time or zero attributes
/// leaves that field as it is.
fn set_basic(handle: RawHandle, access: i64, write: i64, attributes: u32) -> Result<(), i32> {
    let info = FILE_BASIC_INFO {
        CreationTime: 0,
        LastAccessTime: access,
        LastWriteTime: write,
        ChangeTime: 0,
        FileAttributes: attributes,
    };
    set_info(handle, FileBasicInfo, &info).map_err(rules::win32_errno)
}

/// Sets the end of file of a handle opened with `FILE_WRITE_DATA`.
pub(super) fn set_end_of_file(handle: RawHandle, length: u64) -> Result<(), i32> {
    let end = i64::try_from(length).map_err(|_| EFBIG)?;
    set_info(
        handle,
        FileEndOfFileInfo,
        &FILE_END_OF_FILE_INFO { EndOfFile: end },
    )
    .map_err(rules::win32_errno)
}

/// The attribute bits `SetFileInformationByHandle` accepts.
const SETTABLE_ATTRIBUTES: u32 = FILE_ATTRIBUTE_READONLY
    | FILE_ATTRIBUTE_HIDDEN
    | FILE_ATTRIBUTE_SYSTEM
    | FILE_ATTRIBUTE_ARCHIVE
    | FILE_ATTRIBUTE_NORMAL
    | FILE_ATTRIBUTE_TEMPORARY
    | FILE_ATTRIBUTE_OFFLINE
    | FILE_ATTRIBUTE_NOT_CONTENT_INDEXED;

/// Returns the attribute word to set for `attributes`, which came from an
/// entry: only the bits `SetFileInformationByHandle` accepts, and
/// `FILE_ATTRIBUTE_NORMAL` when none is left, since zero means unchanged.
fn settable(attributes: u32) -> u32 {
    let mut masked = attributes & SETTABLE_ATTRIBUTES;
    if masked & !FILE_ATTRIBUTE_NORMAL != 0 {
        masked &= !FILE_ATTRIBUTE_NORMAL;
    }
    if masked == 0 {
        FILE_ATTRIBUTE_NORMAL
    } else {
        masked
    }
}

/// Reads `FileSystemAttributes` of the volume `handle` is on, or `None` when
/// the query fails.
pub(super) fn volume_attributes(handle: RawHandle) -> Option<u32> {
    volume_info(handle).map(|(attributes, _)| attributes)
}

/// Reads `FileSystemAttributes` and `FileSystemName` of the volume `handle`
/// is on, or `None` when the query fails.
fn volume_info(handle: RawHandle) -> Option<(u32, Vec<u16>)> {
    // The attribute information ends in the file system name, so the buffer
    // takes the longest name (255 units) after the fixed part, 8-aligned.
    let length = std::mem::size_of::<FILE_FS_ATTRIBUTE_INFORMATION>() + 255 * 2;
    let mut buffer = vec![0u64; length.div_ceil(8)];
    let mut status_block = IO_STATUS_BLOCK::default();
    // SAFETY: the handle is open for the call, and the buffer is at least
    // `length` bytes and 8-aligned.
    let status = unsafe {
        NtQueryVolumeInformationFile(
            handle,
            &mut status_block,
            buffer.as_mut_ptr().cast::<c_void>(),
            length as u32,
            FileFsAttributeInformation,
        )
    };
    if status < 0 {
        return None;
    }
    // SAFETY: the query succeeded and filled the fixed part, which starts the
    // buffer, and the buffer is `length` initialized bytes.
    let (fixed, bytes) = unsafe {
        (
            std::ptr::read_unaligned(buffer.as_ptr().cast::<FILE_FS_ATTRIBUTE_INFORMATION>()),
            std::slice::from_raw_parts(buffer.as_ptr().cast::<u8>(), length),
        )
    };
    const NAME_OFFSET: usize = std::mem::offset_of!(FILE_FS_ATTRIBUTE_INFORMATION, FileSystemName);
    let name_end = NAME_OFFSET
        .saturating_add(fixed.FileSystemNameLength as usize)
        .min(length);
    let name = rules::utf16_units(&bytes[NAME_OFFSET..name_end]);
    Some((fixed.FileSystemAttributes, name))
}

/// Refuses a share with `metadata=on` whose volume keeps no extended
/// attributes, which the mode and owner are stored in.
///
/// # Errors
///
/// An error naming the volume of `root` and the `metadata=on` key.
pub(crate) fn require_ea_volume(root: &Path, tag: &str) -> io::Result<()> {
    let text = root.to_string_lossy();
    let handle = open_root(root)?;
    match volume_attributes(handle.as_raw_handle()) {
        Some(attributes) if rules::volume_stores_lx_attr(attributes) => Ok(()),
        _ => Err(io::Error::other(rules::metadata_volume_error(&text, tag))),
    }
}

/// The size the first EA query tries; a longer list grows it.
const EA_BUFFER_START: usize = 1024;
/// The size past which an EA list is refused: an entry's EAs fit 64 KiB.
const EA_BUFFER_MAX: usize = 1 << 20;

/// Returns what kind of entry `handle` is, from its attribute tag.
fn kind_of(handle: RawHandle) -> Option<EntryKind> {
    let tag: FILE_ATTRIBUTE_TAG_INFO = query(handle, FileAttributeTagInfo).ok()?;
    Some(rules::classify(tag.FileAttributes, tag.ReparseTag))
}

/// Reads the WSL EAs of an entry through `handle`, which must have
/// `FILE_READ_EA`, into the guest's mode and owner. `None` when the entry
/// stores none, stores a partial or invalid set, or the volume keeps no EAs,
/// and when the handle lacks the access.
fn read_lx_attr_on(handle: RawHandle, kind: EntryKind) -> Option<GuestAttr> {
    query_lx_attr(handle, kind).ok().flatten()
}

/// Reads the WSL EAs of an entry through `handle`, as [`read_lx_attr_on`]
/// does, and tells a handle without `FILE_READ_EA` apart: `Err(EACCES)`.
fn query_lx_attr(handle: RawHandle, kind: EntryKind) -> Result<Option<GuestAttr>, i32> {
    let mut size = EA_BUFFER_START;
    loop {
        let mut buffer = vec![0u32; size.div_ceil(4)];
        let mut status_block = IO_STATUS_BLOCK::default();
        // SAFETY: `handle` is open for the call; the buffer is 4-aligned and
        // at least `size` bytes; no EA list or index is passed, so the whole
        // list is read from the start.
        let status = unsafe {
            NtQueryEaFile(
                handle,
                &mut status_block,
                buffer.as_mut_ptr().cast::<c_void>(),
                size as u32,
                false,
                null(),
                0,
                null(),
                true,
            )
        };
        match status {
            STATUS_BUFFER_OVERFLOW | STATUS_BUFFER_TOO_SMALL => {
                match size.checked_mul(2).filter(|&n| n <= EA_BUFFER_MAX) {
                    Some(next) => size = next,
                    None => return Ok(None),
                }
            }
            STATUS_ACCESS_DENIED => return Err(EACCES),
            _ if status < 0 => return Ok(None),
            _ => {
                let length = status_block.Information.min(size);
                // SAFETY: the kernel filled `length` bytes of the buffer,
                // which is at least that long.
                let bytes =
                    unsafe { std::slice::from_raw_parts(buffer.as_ptr().cast::<u8>(), length) };
                return Ok(rules::decode_lx_attr(bytes, kind));
            }
        }
    }
}

/// Stores the guest's mode and owner in the WSL EAs of an entry through
/// `handle`, which must have `FILE_WRITE_EA`.
///
/// Every write of a mode passes here, so [`rules::encode_lx_attr`] keeping
/// set-user-id and set-group-id out of `$LXMOD` holds for a create, a
/// `chmod`, a `chown` and the clearing after a write alike.
fn write_lx_attr_on(handle: RawHandle, attr: GuestAttr) -> Result<(), i32> {
    let eas = rules::encode_lx_attr(attr.uid, attr.gid, attr.mode);
    let mut buffer = vec![0u32; eas.len().div_ceil(4)];
    // SAFETY: the buffer holds at least `eas.len()` bytes and the two do not
    // overlap.
    unsafe {
        std::ptr::copy_nonoverlapping(eas.as_ptr(), buffer.as_mut_ptr().cast::<u8>(), eas.len());
    }
    let mut status_block = IO_STATUS_BLOCK::default();
    // SAFETY: `handle` is open for the call and the buffer is a
    // `FILE_FULL_EA_INFORMATION` list of `eas.len()` bytes, 4-aligned.
    let status = unsafe {
        NtSetEaFile(
            handle,
            &mut status_block,
            buffer.as_ptr().cast::<c_void>(),
            eas.len() as u32,
        )
    };
    if status < 0 {
        return Err(rules::ea_errno(status));
    }
    Ok(())
}

/// Reopens the entry `handle` is, with `access`, as lxutil's `reopen_file`
/// does: a handle the server holds may have no EA access, and none has
/// `FILE_WRITE_EA`.
fn reopen_for_eas(handle: RawHandle, write: bool) -> Result<OwnedHandle, i32> {
    // SAFETY: `handle` is open for the call, and the borrow ends with it.
    let parent = unsafe { BorrowedHandle::borrow_raw(handle) };
    nt_open(
        Some(parent),
        NtObjectName::SameEntry,
        rules::NtOpen {
            access: rules::lx_attr_access(write),
            share: rules::FILE_SHARE_ALL,
            disposition: FILE_OPEN,
            options: FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT,
        },
    )
}

/// Reads the guest's mode and owner of the entry `handle` is, through a
/// reopen with `FILE_READ_EA`. One host operation.
pub(super) fn read_lx_attr(handle: RawHandle, kind: EntryKind) -> Option<GuestAttr> {
    let eas = reopen_for_eas(handle, false).ok()?;
    read_lx_attr_on(eas.as_raw_handle(), kind)
}

/// Reads the guest's mode and owner of the entry `handle` is, on `handle`
/// itself when it has `FILE_READ_EA`
/// ([`open_entry_nofollow`](super::open_entry_nofollow) asks for it),
/// and through a reopen when the read is refused for want of the access.
fn read_lx_attr_held(handle: RawHandle, kind: EntryKind) -> Option<GuestAttr> {
    match query_lx_attr(handle, kind) {
        Err(EACCES) => read_lx_attr(handle, kind),
        read => read.ok().flatten(),
    }
}

/// Stores the guest's mode and owner of the entry `handle` is, through a
/// reopen with `FILE_READ_EA | FILE_WRITE_EA`. One host operation.
///
/// # Errors
///
/// `EOPNOTSUPP` on a volume without EAs, the errno of the status otherwise.
pub(super) fn write_lx_attr(handle: RawHandle, attr: GuestAttr) -> Result<(), i32> {
    let eas = reopen_for_eas(handle, true)?;
    write_lx_attr_on(eas.as_raw_handle(), attr)
}

/// Records the guest's mode and owner for a new entry: the requester's owner
/// and the mode in its WSL EAs. The server calls this only when the export
/// stores them.
pub(crate) fn initialize_guest_metadata(
    dir: HostDirRef<'_>,
    name: &Name,
    mode: u32,
    context: RequestContext,
) -> Result<(), i32> {
    let (handle, stat) = entry_open(
        dir,
        name,
        rules::lx_attr_access(true) | FILE_READ_ATTRIBUTES,
    )?;
    let attr = GuestAttr {
        mode: (stat.mode() & S_IFMT) | (mode & 0o7777),
        uid: context.uid,
        gid: context.gid,
    };
    write_lx_attr_on(handle.as_raw_handle(), attr)
}

/// Clears the setuid and setgid bits after a write, in the stored mode. The
/// server calls this only when the export stores the mode.
pub(crate) fn clear_suid_sgid(_path: &Path, file: &File, ids: GuestIds) -> Result<(), i32> {
    if !ids.store_attr {
        return Ok(());
    }
    let handle = file.as_raw_handle();
    let Some(kind) = kind_of(handle) else {
        return Ok(());
    };
    let Some(mut attr) = read_lx_attr(handle, kind) else {
        return Ok(());
    };
    if attr.mode & 0o6000 == 0 {
        return Ok(());
    }
    attr.mode &= !0o6000;
    write_lx_attr(handle, attr)
}

/// Reads a stored guest mode and owner: the entry's WSL EAs, when it has a
/// valid set. A handle from [`open_entry_nofollow`](super::open_entry_nofollow)
/// is read as it is, with no second open.
pub(crate) fn stored_guest_attr(handle: HostDirRef<'_>) -> Option<GuestAttr> {
    let handle = handle.as_raw_handle();
    read_lx_attr_held(handle, kind_of(handle)?)
}

/// Returns the mode, owner and group the guest sees for an entry: the stored
/// ones when the export keeps them and the entry has them, else the
/// synthesized mode and the share's owner and group.
pub(crate) fn guest_attr(handle: Option<HostDirRef<'_>>, meta: &Stat, ids: GuestIds) -> GuestAttr {
    if ids.store_attr {
        if let Some(attr) = handle.and_then(|h| read_lx_attr_held(h.as_raw_handle(), meta.kind)) {
            return attr;
        }
    }
    GuestAttr {
        mode: meta.mode(),
        uid: ids.uid,
        gid: ids.gid,
    }
}

/// Returns the stored guest attribute of an entry listed in `dir`: there is
/// none, since a listing carries no EAs.
pub(crate) fn listed_guest_attr(_dir: HostDirRef<'_>, _name: &Name) -> Option<GuestAttr> {
    None
}

/// The attribute `current` has now: the stored one, else the synthesized mode
/// and the share's owner.
fn current_attr(meta: HostDirRef<'_>, current: &Stat, ids: GuestIds) -> GuestAttr {
    guest_attr(Some(meta), current, ids)
}

/// Applies the owner a SETATTR asks for. With `metadata=on` the ids are
/// stored in the entry's EAs. Without it every id the guest names must be the
/// share's own, since NTFS has no other owner to give; anything else is
/// `EPERM`.
pub(crate) fn apply_owner(
    meta: HostDirRef<'_>,
    current: &Stat,
    ids: GuestIds,
    uid: Option<u32>,
    gid: Option<u32>,
) -> Result<(), i32> {
    if ids.store_attr {
        let mut attr = current_attr(meta, current, ids);
        attr.uid = uid.unwrap_or(attr.uid);
        attr.gid = gid.unwrap_or(attr.gid);
        return write_lx_attr(meta.as_raw_handle(), attr);
    }
    if uid.is_some_and(|uid| uid != ids.uid) || gid.is_some_and(|gid| gid != ids.gid) {
        return Err(EPERM);
    }
    Ok(())
}

/// Applies the mode a SETATTR asks for: the read-only attribute follows the
/// owner write bit of a file ([`rules::readonly_change`]), and with
/// `metadata=on` the whole mode is stored in the entry's EAs as well. Nothing
/// is called when the attribute already agrees and nothing is stored.
///
/// A target that is a handle takes the change on that handle, which needs
/// `FILE_WRITE_ATTRIBUTES`; a handle the guest opened read-only does not
/// have it and answers `EACCES`.
pub(crate) fn apply_mode(
    target: ModeTarget<'_>,
    meta: HostDirRef<'_>,
    current: &Stat,
    ids: GuestIds,
    new_mode: u32,
) -> Result<(), i32> {
    if ids.store_attr {
        let mut attr = current_attr(meta, current, ids);
        attr.mode = (current.mode() & S_IFMT) | (new_mode & 0o7777);
        write_lx_attr(meta.as_raw_handle(), attr)?;
    }
    let Some(attributes) = rules::readonly_change(current.attributes, new_mode) else {
        return Ok(());
    };
    match target {
        ModeTarget::Handle(file) => set_basic(file.as_raw_handle(), 0, 0, settable(attributes)),
        ModeTarget::Entry(dir, name) => {
            let (handle, _) = entry_open(dir, name, FILE_WRITE_ATTRIBUTES | ATTRIBUTES_ACCESS)?;
            set_basic(handle.as_raw_handle(), 0, 0, settable(attributes))
        }
    }
}

/// Returns the guest uid of a host owner: the share's.
pub(crate) fn host_uid_to_guest(_uid: u32, ids: GuestIds) -> u32 {
    ids.uid
}

/// Returns the guest gid of a host group: the share's.
pub(crate) fn host_gid_to_guest(_gid: u32, ids: GuestIds) -> u32 {
    ids.gid
}

/// Returns the FILETIME a [`TimeUpdate`] sets: 0 for an omitted time, which
/// the call reads as unchanged.
fn filetime_of(update: TimeUpdate) -> i64 {
    match update {
        TimeUpdate::Omit => 0,
        TimeUpdate::Now => {
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or(Duration::ZERO);
            rules::unix_to_filetime(now.as_secs() as i64, now.subsec_nanos())
        }
        TimeUpdate::At { secs, nsec } => rules::unix_to_filetime(secs, nsec),
    }
}

/// Sets the access and write times of an open file, `Omit` leaving one as it
/// is. The handle needs `FILE_WRITE_ATTRIBUTES`, which a write open has.
pub(crate) fn host_futimens(file: &File, times: [TimeUpdate; 2]) -> Result<(), i32> {
    set_basic(
        file.as_raw_handle(),
        filetime_of(times[0]),
        filetime_of(times[1]),
        0,
    )
}

/// Sets the access and write times of an entry below a directory handle, the
/// entry itself when it is a symlink.
pub(crate) fn host_lutimens_at(
    dir: HostDirRef<'_>,
    name: &Name,
    times: [TimeUpdate; 2],
) -> Result<(), i32> {
    let (handle, _) = entry_open(dir, name, FILE_WRITE_ATTRIBUTES | ATTRIBUTES_ACCESS)?;
    set_basic(
        handle.as_raw_handle(),
        filetime_of(times[0]),
        filetime_of(times[1]),
        0,
    )
}
