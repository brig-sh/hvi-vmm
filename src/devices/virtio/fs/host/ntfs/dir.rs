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

//! Directory listings, and the stat of an entry a listing reported.

use std::ffi::c_void;
use std::os::windows::io::AsRawHandle;

use windows_sys::Win32::Foundation::ERROR_NO_MORE_FILES;
use windows_sys::Win32::Storage::FileSystem::{
    FileIdExtdDirectoryInfo, FileIdExtdDirectoryRestartInfo, FileIdInfo,
    GetFileInformationByHandleEx, FILE_ID_EXTD_DIR_INFO, FILE_ID_INFO,
};

use crate::devices::virtio::fs::fuse::{DT_DIR, DT_LNK, DT_REG, EINVAL, EIO};

use super::super::{note_host_op, AsHostDir, DirEntryInfo};
use super::attr::{ids_are_references, inode_of_id, Stat};
use super::rules::{self, EntryKind};
use super::{name_from_bytes, query, HostDir, HostDirRef, Name};

/// Returns the metadata of one entry in a directory listing.
///
/// `.` is the directory the handle lists, `..` the parent it was opened
/// through, and everything else a name inside it.
pub(crate) fn stat_listed(
    listing: Option<&HostDir>,
    idx: usize,
    name: &[u8],
    parent: Option<&Stat>,
) -> Result<Stat, i32> {
    match idx {
        0 => Stat::of_fd(listing.ok_or(EINVAL)?.as_host_dir()),
        1 => parent.copied().ok_or(EINVAL),
        _ => {
            // The name is one the listing reported, so the by-name stat
            // serves it without a spelling check.
            let name = name_from_bytes(name)?;
            let dir = listing.ok_or(EINVAL)?.as_host_dir();
            let serial = query::<FILE_ID_INFO>(dir.as_raw_handle(), FileIdInfo)
                .ok()
                .map(|id| id.VolumeSerialNumber);
            Stat::listed(dir, serial, &name)
        }
    }
}

/// Reports whether an entry exists below a directory handle, without
/// following it. A refused entry does not, nor one stored under another
/// spelling. It is [`Stat::at`].
pub(crate) fn exists_at(dir: HostDirRef<'_>, name: &Name) -> Result<(), i32> {
    Stat::at(dir, name).map(|_| ())
}

/// The size of the buffer one directory query fills.
const LISTING_BUFFER_BYTES: usize = 64 * 1024;

/// Lists a directory through a handle, without naming it again.
///
/// The handle is taken over and closed here; a caller that still needs its
/// own passes a duplicate, which shares the position, so the first query
/// restarts the scan. `.` and `..` are left out, the caller has its own
/// records for them. So are an entry that [`rules::classify`] refuses, which
/// the guest must not see, a name that is not valid UTF-16, and an entry
/// whose file id is the invalid id ([`rules::inode_of`]), the last counted
/// once on stderr. The type byte comes from the attributes, so a listing
/// never needs a stat for it. The inode is [`inode_of_id`]'s, so it agrees
/// with a stat of the same entry; the directory's `FileIdInfo` supplies the
/// volume, one query per listing.
pub(crate) fn read_dir_at(dir: HostDir) -> Result<Vec<DirEntryInfo>, i32> {
    note_host_op();
    let serial = query::<FILE_ID_INFO>(dir.as_raw_handle(), FileIdInfo)?.VolumeSerialNumber;
    let references = ids_are_references(dir.as_raw_handle(), serial);
    let mut inode = |file_id| inode_of_id(serial, references, file_id);
    // 8-aligned, as the records are.
    let mut buffer = vec![0u64; LISTING_BUFFER_BYTES / 8];
    let mut class = FileIdExtdDirectoryRestartInfo;
    let mut entries = Vec::new();
    let mut skipped = 0usize;
    loop {
        // SAFETY: `dir` is open for the call and the buffer is the length
        // passed with it.
        let ok = unsafe {
            GetFileInformationByHandleEx(
                dir.as_raw_handle(),
                class,
                buffer.as_mut_ptr().cast::<c_void>(),
                LISTING_BUFFER_BYTES as u32,
            )
        };
        if ok == 0 {
            let code = crate::win32::last_code();
            if code == ERROR_NO_MORE_FILES {
                break;
            }
            return Err(rules::win32_errno(code));
        }
        class = FileIdExtdDirectoryInfo;
        // SAFETY: the buffer is `LISTING_BUFFER_BYTES` initialized bytes,
        // which the kernel has just written into.
        let bytes = unsafe {
            std::slice::from_raw_parts(buffer.as_ptr().cast::<u8>(), LISTING_BUFFER_BYTES)
        };
        skipped += parse_listing(bytes, &mut entries, &mut inode)?;
    }
    if skipped > 0 {
        eprintln!(
            "hvi: virtio-fs: {skipped} entries left out of a listing: the file system reports \
             the invalid file id for them"
        );
    }
    Ok(entries)
}

/// Appends the entries of one `FileIdExtdDirectoryInfo` buffer to `entries`,
/// numbered by `inode`, and returns how many it left out for their file ids.
fn parse_listing(
    bytes: &[u8],
    entries: &mut Vec<DirEntryInfo>,
    inode: &mut dyn FnMut([u8; 16]) -> Option<u64>,
) -> Result<usize, i32> {
    const NAME_OFFSET: usize = std::mem::offset_of!(FILE_ID_EXTD_DIR_INFO, FileName);
    let mut skipped = 0usize;
    let mut offset = 0usize;
    loop {
        if offset + std::mem::size_of::<FILE_ID_EXTD_DIR_INFO>() > bytes.len() {
            return Err(EIO);
        }
        // SAFETY: the record starts inside `bytes` and a whole structure fits
        // from there, as checked above; it is read unaligned and by value.
        let record: FILE_ID_EXTD_DIR_INFO =
            unsafe { std::ptr::read_unaligned(bytes.as_ptr().add(offset).cast()) };
        let name_start = offset + NAME_OFFSET;
        let name_end = name_start
            .checked_add(record.FileNameLength as usize)
            .filter(|end| *end <= bytes.len())
            .ok_or(EIO)?;
        let units = rules::utf16_units(&bytes[name_start..name_end]);
        let kind = rules::classify(record.FileAttributes, record.ReparsePointTag);
        // A name the guest could not open again is not listed either: the
        // reply loop turns each name back into a host name, and one that
        // does not round-trip or that `check_guest_name` refuses (`aux.c`,
        // `foo.`) would fail the page.
        if let (Some(name), false) = (
            rules::nt_name_to_guest(&units).filter(|n| rules::check_guest_name(n).is_ok()),
            kind == EntryKind::Refused,
        ) {
            match inode(record.FileId.Identifier) {
                Some(ino) => entries.push(DirEntryInfo {
                    name,
                    ino,
                    dtype: match kind {
                        EntryKind::Directory => DT_DIR,
                        EntryKind::Symlink => DT_LNK,
                        EntryKind::File | EntryKind::Refused => DT_REG,
                    },
                }),
                None => skipped += 1,
            }
        }
        if record.NextEntryOffset == 0 {
            return Ok(skipped);
        }
        offset += record.NextEntryOffset as usize;
    }
}
