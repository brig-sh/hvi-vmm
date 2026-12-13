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
//
// Portions derived from OpenVMM, Copyright (c) Microsoft Corporation,
// MIT License.

//! The rules the NTFS arm of the host layer applies to what the guest sends
//! and what NTFS reports.
//!
//! These decisions are the security boundary of a share on Windows. A Linux
//! guest may name an entry anything but `/` and NUL, and Windows gives meaning
//! to much more: `\` separates components, `C:` names a drive, `f:s` an
//! alternate data stream, `\\server\share` another host, `CON` a device, and
//! a trailing space or period is dropped. A junction or a mount point leads
//! out of the share without being a symlink. The boundary is this: every
//! guest name is escaped into one NTFS component ([`guest_name_to_nt`]), so
//! a separator, a stream or a drive cannot be expressed, and a device name,
//! which has no escape Win32 tools would open, is refused by
//! [`check_guest_name`]. The escape is WSL's: an NTFS-illegal ASCII character
//! is stored as U+F000 plus its byte, and hvi adds the trailing run of `.`
//! and ` `. Every name NTFS reports passes [`nt_name_to_guest`], which lists
//! only components that escape back to themselves, so two guest names never
//! share one host name. NTFS matches a name without regard to case and also
//! by its 8.3 short name, so the converse needs a check of its own: an open
//! of a guest name must reach the entry stored under exactly that name, or
//! `xt_connmark.h` and `xt_CONNMARK.h` would be one file to the guest
//! ([`spelled_as_requested`]). Every open carries `FILE_OPEN_REPARSE_POINT`
//! ([`open_options`]), and every entry NTFS reports is sorted by
//! [`classify`]. A reparse point whose tag has the name-surrogate bit set
//! redirects to another name, and `classify` refuses it unless it is a
//! symlink. A tag without the bit, such as a cloud placeholder or a
//! compressed file, keeps the data in place: `classify` lets it in as a file
//! or a directory, and the open follows it only after an identity check.
//!
//! The escape table follows lxutil in OpenVMM (MIT).
//!
//! The Win32 and NT numbers come from windows-sys and the Linux ones from the
//! FUSE wire layer, the numbers the guest receives. The module calls nothing
//! in the host, so its tests need no NTFS volume.

use windows_sys::Wdk::Storage::FileSystem::{
    FILE_CREATE, FILE_DIRECTORY_FILE, FILE_DISPOSITION_DELETE,
    FILE_DISPOSITION_IGNORE_READONLY_ATTRIBUTE, FILE_DISPOSITION_POSIX_SEMANTICS,
    FILE_FULL_EA_INFORMATION, FILE_NAME_INFORMATION, FILE_NON_DIRECTORY_FILE, FILE_OPEN,
    FILE_OPEN_IF, FILE_OPEN_REPARSE_POINT, FILE_RENAME_IGNORE_READONLY_ATTRIBUTE,
    FILE_RENAME_POSIX_SEMANTICS, FILE_RENAME_REPLACE_IF_EXISTS, FILE_SYNCHRONOUS_IO_NONALERT,
    SYMLINK_FLAG_RELATIVE,
};
use windows_sys::Wdk::System::SystemServices::FILE_REMOTE_DEVICE;
use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS, ERROR_CANT_RESOLVE_FILENAME, ERROR_DELETE_PENDING,
    ERROR_DIRECTORY, ERROR_DIR_NOT_EMPTY, ERROR_DISK_FULL, ERROR_FILENAME_EXCED_RANGE,
    ERROR_FILE_EXISTS, ERROR_FILE_NOT_FOUND, ERROR_FILE_TOO_LARGE, ERROR_INVALID_NAME,
    ERROR_INVALID_PARAMETER, ERROR_LOCK_VIOLATION, ERROR_NOT_SAME_DEVICE, ERROR_NOT_SUPPORTED,
    ERROR_PATH_NOT_FOUND, ERROR_PRIVILEGE_NOT_HELD, ERROR_SHARING_VIOLATION,
    ERROR_TOO_MANY_OPEN_FILES, ERROR_WRITE_PROTECT, NTSTATUS, OBJ_CASE_INSENSITIVE,
    OBJ_DONT_REPARSE, STATUS_ACCESS_DENIED, STATUS_CANNOT_DELETE, STATUS_DELETE_PENDING,
    STATUS_DIRECTORY_NOT_EMPTY, STATUS_DISK_FULL, STATUS_EAS_NOT_SUPPORTED,
    STATUS_FILE_IS_A_DIRECTORY, STATUS_INVALID_INFO_CLASS, STATUS_INVALID_PARAMETER,
    STATUS_IO_REPARSE_TAG_NOT_HANDLED, STATUS_MEDIA_WRITE_PROTECTED, STATUS_NAME_TOO_LONG,
    STATUS_NOT_A_DIRECTORY, STATUS_NOT_IMPLEMENTED, STATUS_NOT_SAME_DEVICE, STATUS_NOT_SUPPORTED,
    STATUS_OBJECT_NAME_COLLISION, STATUS_OBJECT_NAME_INVALID, STATUS_OBJECT_NAME_NOT_FOUND,
    STATUS_OBJECT_PATH_NOT_FOUND, STATUS_REPARSE_POINT_ENCOUNTERED, STATUS_SHARING_VIOLATION,
    STATUS_TOO_MANY_OPENED_FILES, WIN32_ERROR,
};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_APPEND_DATA, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_READONLY,
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_LIST_DIRECTORY, FILE_READ_ATTRIBUTES, FILE_READ_DATA,
    FILE_READ_EA, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_TRAVERSE,
    FILE_WRITE_ATTRIBUTES, FILE_WRITE_DATA, FILE_WRITE_EA, SYNCHRONIZE,
};
use windows_sys::Win32::System::SystemServices::{
    FILE_SUPPORTS_EXTENDED_ATTRIBUTES, FILE_SUPPORTS_POSIX_UNLINK_RENAME, IO_REPARSE_TAG_SYMLINK,
};
use windows_sys::Win32::System::WindowsProgramming::FILE_CREATED;

use crate::devices::virtio::fs::fuse::{
    EACCES, EAGAIN, EBUSY, EEXIST, EFBIG, EINVAL, EIO, EISDIR, ELOOP, EMFILE, ENAMETOOLONG, ENOENT,
    ENOSPC, ENOTDIR, ENOTEMPTY, EOPNOTSUPP, EPERM, EROFS, EXDEV, LINUX_O_ACCMODE, LINUX_O_APPEND,
    LINUX_O_EXCL, LINUX_O_RDONLY, LINUX_O_WRONLY, RENAME_NOREPLACE, S_IFDIR, S_IFLNK, S_IFMT,
    S_IFREG,
};
use crate::devices::virtio::fs::host::GuestAttr;

/// The reparse tag of a WSL symlink, whose buffer holds the Linux target as
/// UTF-8. windows-sys types it `i32`; a tag is read as a `u32`.
pub(crate) const IO_REPARSE_TAG_LX_SYMLINK: u32 =
    windows_sys::Wdk::Storage::FileSystem::IO_REPARSE_TAG_LX_SYMLINK as u32;
/// The bit of a reparse tag that says the entry redirects to another name, as
/// a symlink, a junction or a mount point does. A tag with it clear leaves the
/// data in place. winnt.h tests it in `IsReparseTagNameSurrogate`, and
/// windows-sys has no constant for it.
pub(crate) const IO_REPARSE_TAG_NAME_SURROGATE: u32 = 0x2000_0000;
/// The version of the WSL symlink buffer that carries the target in the
/// reparse data. Version 1 kept it in the file's data stream.
pub(crate) const LX_SYMLINK_VERSION: u32 = 2;

/// The sharing an [`NtOpen`] grants other opens: read, write and delete, so
/// the guest's opens do not lock each other out, as on Linux.
pub(crate) const FILE_SHARE_ALL: u32 = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;

/// The difference between the FILETIME epoch (1601-01-01) and the Unix one
/// (1970-01-01), in the 100 ns units of a FILETIME.
pub(crate) const FILETIME_UNIX_EPOCH: i64 = 116_444_736_000_000_000;

/// The device names Win32 reserves, in any case and with any extension.
const RESERVED_STEMS: [&str; 30] = [
    "CON",
    "PRN",
    "AUX",
    "NUL",
    "COM0",
    "COM1",
    "COM2",
    "COM3",
    "COM4",
    "COM5",
    "COM6",
    "COM7",
    "COM8",
    "COM9",
    "LPT0",
    "LPT1",
    "LPT2",
    "LPT3",
    "LPT4",
    "LPT5",
    "LPT6",
    "LPT7",
    "LPT8",
    "LPT9",
    "COM\u{b9}",
    "COM\u{b2}",
    "COM\u{b3}",
    "LPT\u{b9}",
    "LPT\u{b2}",
    "LPT\u{b3}",
];

/// The first code point of the range an NTFS-illegal character is escaped
/// into: the byte `c` is stored as U+F000 + `c`, in the Private Use Area,
/// which WSL uses for the same purpose.
pub(crate) const ESCAPE_BASE: u16 = 0xF000;

/// The escaped form of a trailing `.`, and of a trailing space.
const ESCAPED_DOT: u16 = ESCAPE_BASE + b'.' as u16;
const ESCAPED_SPACE: u16 = ESCAPE_BASE + b' ' as u16;

/// Returns whether the ASCII `byte` cannot stand in an NTFS component as
/// itself: a control character, or one of `"`, `*`, `:`, `<`, `>`, `?`, `\`
/// and `|`.
///
/// This is WSL's table (lxutil's `NTFS_LEGAL_ANSI_CHARACTERS`), with `/`
/// left out because [`check_guest_name`] refuses it before any escaping.
pub(crate) fn needs_escape(byte: u8) -> bool {
    byte < 0x20 || matches!(byte, b'"' | b'*' | b':' | b'<' | b'>' | b'?' | b'\\' | b'|')
}

/// Returns the guest component `text` as the one NTFS component that stores
/// it.
///
/// An ASCII character [`needs_escape`] refuses becomes U+F000 plus its byte,
/// so `:` is U+F03A and `\` U+F05C: neither a stream nor a separator can be
/// expressed. The trailing run of `.` and ` ` becomes U+F02E and U+F020,
/// which goes beyond WSL: Win32 drops a trailing dot or space, so an `a.`
/// stored as itself could not be opened from Explorer on the host. Every
/// other character is stored as itself.
pub(crate) fn escape_component(text: &str) -> Vec<u16> {
    let kept = text.trim_end_matches(['.', ' ']).len();
    let (head, tail) = text.split_at(kept);
    let mut units = Vec::with_capacity(text.len());
    for c in head.chars() {
        if c.is_ascii() && needs_escape(c as u8) {
            units.push(ESCAPE_BASE + c as u16);
        } else {
            let mut buf = [0u16; 2];
            units.extend_from_slice(c.encode_utf16(&mut buf));
        }
    }
    units.extend(tail.bytes().map(|b| {
        if b == b'.' {
            ESCAPED_DOT
        } else {
            ESCAPED_SPACE
        }
    }));
    units
}

/// Returns the guest text an NTFS component stores, the inverse of
/// [`escape_component`], or `None` for UTF-16 that is not valid.
///
/// A unit in U+F000 to U+F0FF whose low byte [`needs_escape`] refuses is that
/// byte wherever it stands. U+F02E and U+F020 are `.` and ` ` only inside the
/// trailing run of such units, mirroring the escape; elsewhere they stay
/// themselves. Every other unit is kept.
pub(crate) fn unescape_component(units: &[u16]) -> Option<String> {
    let run = units
        .iter()
        .rev()
        .take_while(|&&u| u == ESCAPED_DOT || u == ESCAPED_SPACE)
        .count();
    let tail_from = units.len() - run;
    let plain: Vec<u16> = units
        .iter()
        .enumerate()
        .map(|(at, &u)| match u {
            ESCAPED_DOT | ESCAPED_SPACE if at >= tail_from => u - ESCAPE_BASE,
            0xF000..=0xF0FF if needs_escape((u - ESCAPE_BASE) as u8) => u - ESCAPE_BASE,
            _ => u,
        })
        .collect();
    String::from_utf16(&plain).ok()
}

/// Returns whether the NTFS component `units` is exactly what
/// [`escape_component`] makes of its own unescaped text.
///
/// A component that does not round-trip, such as a `foo.` WSL created or a
/// name with a raw control character, has no guest name that maps to it, so
/// the guest is not shown it: two guest names never share one host name.
pub(crate) fn component_round_trips(units: &[u16]) -> bool {
    unescape_component(units).map(|s| escape_component(&s) == units) == Some(true)
}

/// Returns `name` as the text of one guest component, or `EINVAL`.
///
/// The structural rules that hold after escaping: refused are the empty
/// name, `.` and `..`, `/` or NUL anywhere, bytes that are not UTF-8, a name
/// whose stem (the text before the first `.`, trailing spaces trimmed) is a
/// device name in any case, and a name whose escaped form is over 255
/// UTF-16 units. Nothing else is refused: every other character has an
/// escaped form.
///
/// The device names stay refused although lxutil admits them and an
/// NT-relative open does not parse them as devices: a `CON` or `aux.c` the
/// guest creates cannot be opened from Win32 tools on the host, and the
/// share exists to be used from there. The choice is reversible here, in
/// this one function.
///
/// # Errors
///
/// Errors with `EINVAL` for every name the list refuses.
pub(crate) fn check_guest_name(name: &[u8]) -> Result<&str, i32> {
    if name.is_empty() || name == b"." || name == b".." {
        return Err(EINVAL);
    }
    if name.iter().any(|&b| b == b'/' || b == 0) {
        return Err(EINVAL);
    }
    let text = std::str::from_utf8(name).map_err(|_| EINVAL)?;
    let stem = text.split('.').next().unwrap_or("").trim_end_matches(' ');
    if RESERVED_STEMS.contains(&stem.to_ascii_uppercase().as_str()) {
        return Err(EINVAL);
    }
    if escape_component(text).len() > 255 {
        return Err(EINVAL);
    }
    Ok(text)
}

/// Returns the guest component `name` as the escaped NTFS component that
/// stores it, or `EINVAL`.
///
/// The name passes [`check_guest_name`], then [`escape_component`]. A guest
/// name that already holds an escape character, such as U+F03A, or that ends
/// in a raw U+F02E or U+F020, would read back as another name, so it is
/// refused: the mapping is one to one.
///
/// # Errors
///
/// Errors with `EINVAL` for a name [`check_guest_name`] refuses or one that
/// does not survive the round trip.
pub(crate) fn guest_name_to_nt(name: &[u8]) -> Result<Vec<u16>, i32> {
    let text = check_guest_name(name)?;
    let units = escape_component(text);
    if unescape_component(&units).as_deref() == Some(text) {
        Ok(units)
    } else {
        Err(EINVAL)
    }
}

/// Returns whether `text`, the unescaped form of a host component, can stand
/// as one guest component: it is not `.` or `..` and holds no `/` and no NUL.
///
/// The escape maps U+F02E to `.` in a trailing run and U+F000 to NUL, so a
/// host entry named U+F02E, U+F02E U+F02E or `a` U+F000 unescapes to a name
/// that would walk up a directory, or cut a FUSE name short, in the guest.
/// Such a component round-trips, so this check is what keeps it out. The
/// empty text passes here: a caller that cannot take one refuses it itself.
pub(crate) fn unescaped_is_one_component(text: &str) -> bool {
    text != "." && text != ".." && !text.contains(['/', '\0'])
}

/// Returns the guest name of the NTFS component `units`, or `None`.
///
/// `None` for `.` and `..`, which the request layer synthesizes itself, for
/// UTF-16 that is not valid, for a component that does not round-trip
/// ([`component_round_trips`]), which no guest name reaches, and for one that
/// unescapes to `.`, `..` or a name with a NUL
/// ([`unescaped_is_one_component`]).
pub(crate) fn nt_name_to_guest(units: &[u16]) -> Option<Vec<u8>> {
    const DOT: u16 = b'.' as u16;
    if units == [DOT] || units == [DOT, DOT] || !component_round_trips(units) {
        return None;
    }
    unescape_component(units)
        .filter(|text| !text.is_empty() && unescaped_is_one_component(text))
        .map(String::into_bytes)
}

/// Returns the reparse buffer of a WSL symlink to `target`, the Linux target
/// as the guest wrote it.
///
/// The layout is lxutil's: the tag, the data length, 2 reserved bytes, the
/// version ([`LX_SYMLINK_VERSION`]) and the target bytes with no terminator.
///
/// # Errors
///
/// Errors with `ENAMETOOLONG` when the data does not fit the 16-bit length.
pub(crate) fn lx_symlink_reparse(target: &[u8]) -> Result<Vec<u8>, i32> {
    let data_len = u16::try_from(4 + target.len()).map_err(|_| ENAMETOOLONG)?;
    let mut buf = Vec::with_capacity(8 + usize::from(data_len));
    buf.extend_from_slice(&IO_REPARSE_TAG_LX_SYMLINK.to_le_bytes());
    buf.extend_from_slice(&data_len.to_le_bytes());
    buf.extend_from_slice(&0u16.to_le_bytes());
    buf.extend_from_slice(&LX_SYMLINK_VERSION.to_le_bytes());
    buf.extend_from_slice(target);
    Ok(buf)
}

/// Returns the reparse buffer of a relative NT symlink to `target_units`,
/// escaped components joined by `\`.
///
/// The layout is lxutil's: the print name first in the path buffer and the
/// substitute name after it, both the target, and
/// [`SYMLINK_FLAG_RELATIVE`] in the flags.
///
/// # Errors
///
/// Errors with `ENAMETOOLONG` when the data does not fit the 16-bit length.
pub(crate) fn nt_symlink_reparse(target_units: &[u16]) -> Result<Vec<u8>, i32> {
    let name_len = target_units.len() * 2;
    let data_len = u16::try_from(12 + 2 * name_len).map_err(|_| ENAMETOOLONG)?;
    let name_len = name_len as u16;
    let mut buf = Vec::with_capacity(8 + usize::from(data_len));
    buf.extend_from_slice(&IO_REPARSE_TAG_SYMLINK.to_le_bytes());
    buf.extend_from_slice(&data_len.to_le_bytes());
    buf.extend_from_slice(&0u16.to_le_bytes());
    // The substitute name follows the print name.
    buf.extend_from_slice(&name_len.to_le_bytes());
    buf.extend_from_slice(&name_len.to_le_bytes());
    buf.extend_from_slice(&0u16.to_le_bytes());
    buf.extend_from_slice(&name_len.to_le_bytes());
    buf.extend_from_slice(&SYMLINK_FLAG_RELATIVE.to_le_bytes());
    for _ in 0..2 {
        buf.extend(target_units.iter().flat_map(|u| u.to_le_bytes()));
    }
    Ok(buf)
}

/// What an entry NTFS reports is to the guest.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum EntryKind {
    /// A directory that is not a reparse point.
    Directory,
    /// A file that is not a reparse point.
    File,
    /// A symlink, file or directory: the guest sees a symlink and reads its
    /// target, and no open follows it.
    Symlink,
    /// A reparse point that redirects to another name without being a
    /// symlink, such as a junction or a volume mount point: its tag has the
    /// name-surrogate bit set. A WSL symlink is not one of these: it is a
    /// [`Symlink`](Self::Symlink). It leads out of the share, so the
    /// guest does not see it: a lookup finds nothing and a listing leaves it
    /// out.
    Refused,
}

/// Sorts an entry by its attributes and, for a reparse point, its tag.
///
/// The tag is read only when `FILE_ATTRIBUTE_REPARSE_POINT` is set. Then
/// `IO_REPARSE_TAG_SYMLINK` and the WSL `IO_REPARSE_TAG_LX_SYMLINK` are a
/// [`EntryKind::Symlink`]; any other tag with `IO_REPARSE_TAG_NAME_SURROGATE`
/// set, a junction among them, is [`EntryKind::Refused`], because it leads to
/// another name; a tag with the bit clear keeps the data in place, so the entry
/// is a directory or a file by `FILE_ATTRIBUTE_DIRECTORY`. An unknown tag with
/// the bit clear is let in too: the open that follows it checks the identity,
/// so a tag that turns out to lead elsewhere fails there.
pub(crate) fn classify(attributes: u32, reparse_tag: u32) -> EntryKind {
    if attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
        && matches!(
            reparse_tag,
            IO_REPARSE_TAG_SYMLINK | IO_REPARSE_TAG_LX_SYMLINK
        )
    {
        EntryKind::Symlink
    } else if attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
        && reparse_tag & IO_REPARSE_TAG_NAME_SURROGATE != 0
    {
        EntryKind::Refused
    } else if attributes & FILE_ATTRIBUTE_DIRECTORY != 0 {
        EntryKind::Directory
    } else {
        EntryKind::File
    }
}

/// Returns whether an open of the entry must be repeated without
/// `FILE_OPEN_REPARSE_POINT`: exactly when the entry is a reparse point that
/// [`classify`] lets in as a directory or a file. Its data is behind a
/// filter, a cloud provider or the compression driver, and only a follow
/// reads it.
pub(crate) fn needs_follow(attributes: u32, reparse_tag: u32) -> bool {
    attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
        && matches!(
            classify(attributes, reparse_tag),
            EntryKind::Directory | EntryKind::File
        )
}

/// Returns whether `a` and `b`, each a volume serial and a 128-bit file id,
/// name the same entry. The open that follows a reparse point compares the
/// entry before and after, so an entry swapped for another between the two
/// opens fails instead of leaking its data.
pub(crate) fn same_identity(a: (u64, [u8; 16]), b: (u64, [u8; 16])) -> bool {
    a == b
}

/// The `FileDispositionInfoEx` flags of an unlink or an rmdir: delete, with
/// POSIX semantics so the name goes at once and an open handle does not keep
/// it, and past the read-only attribute, which Linux does not consult.
pub(crate) fn delete_disposition() -> u32 {
    FILE_DISPOSITION_DELETE
        | FILE_DISPOSITION_POSIX_SEMANTICS
        | FILE_DISPOSITION_IGNORE_READONLY_ATTRIBUTE
}

/// Returns whether a volume takes `FileDispositionInfoEx` and
/// `FileRenameInfoEx` with POSIX semantics, from its
/// `FILE_FS_ATTRIBUTE_INFORMATION.FileSystemAttributes` and its
/// `FILE_FS_DEVICE_INFORMATION.Characteristics`.
///
/// The volume must report [`FILE_SUPPORTS_POSIX_UNLINK_RENAME`] and not be a
/// remote device: over SMB the attribute word is the server's, and the
/// redirector may not pass the POSIX classes on (lxutil `fs.rs`).
pub(crate) fn posix_unlink_rename_supported(
    fs_attributes: u32,
    device_characteristics: u32,
) -> bool {
    fs_attributes & FILE_SUPPORTS_POSIX_UNLINK_RENAME != 0
        && device_characteristics & FILE_REMOTE_DEVICE == 0
}

/// Returns the `FILE_RENAME_INFO` flags of a FUSE rename with `fuse_flags`.
///
/// A plain rename replaces an existing target, with POSIX semantics so an open
/// handle to the replaced entry does not fail it. `RENAME_NOREPLACE` keeps the
/// POSIX semantics and leaves out the replace bit, so an existing target fails
/// the rename instead of being replaced. Both carry
/// `FILE_RENAME_IGNORE_READONLY_ATTRIBUTE`,
/// which lxutil ties to the POSIX semantics. NTFS has no atomic exchange and no
/// whiteout, so `RENAME_EXCHANGE`, `RENAME_WHITEOUT` and any bit not known
/// here are refused rather than approximated by a rename that is not atomic.
///
/// # Errors
///
/// Errors with `EINVAL` for an exchange, a whiteout or an unknown bit.
pub(crate) fn rename_flags(fuse_flags: u32) -> Result<u32, i32> {
    match fuse_flags {
        0 => Ok(FILE_RENAME_REPLACE_IF_EXISTS
            | FILE_RENAME_POSIX_SEMANTICS
            | FILE_RENAME_IGNORE_READONLY_ATTRIBUTE),
        RENAME_NOREPLACE => Ok(FILE_RENAME_POSIX_SEMANTICS | FILE_RENAME_IGNORE_READONLY_ATTRIBUTE),
        _ => Err(EINVAL),
    }
}

/// What the new name of a rename reaches on the host, found before the move.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RenameTarget {
    /// Nothing: the name is free.
    Absent,
    /// The name the source is reached by, spelled otherwise: `mv foo Foo`.
    /// NTFS changes the case of that one name in place.
    SourceRespelled,
    /// An entry the guest is not shown under this name: one stored under
    /// another spelling (or reached by its 8.3 short name), or one
    /// [`classify`] refuses. To the guest the name is free, but NTFS would
    /// replace that entry.
    Hidden,
    /// The source itself under exactly this name: the same name, or another
    /// hard link of the source.
    Source,
    /// Another entry, of this kind, under exactly this name.
    Entry(EntryKind),
}

/// Sorts what a rename's new name reached: whether its stored spelling is
/// exactly the name asked for (`exact`), whether it is the very name the
/// source was opened by (`same_link`, the two full paths equal), whether it
/// is the source's file (`same_entry`), and its kind.
pub(crate) fn rename_target_of(
    exact: bool,
    same_link: bool,
    same_entry: bool,
    kind: EntryKind,
) -> RenameTarget {
    match (exact, same_link, same_entry, kind) {
        (false, true, _, _) => RenameTarget::SourceRespelled,
        (false, false, _, _) | (true, _, false, EntryKind::Refused) => RenameTarget::Hidden,
        (true, _, true, _) => RenameTarget::Source,
        (true, _, false, kind) => RenameTarget::Entry(kind),
    }
}

/// What a rename does once [`rename_plan`] has judged it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RenamePlan {
    /// Move the source to the new name, replacing a file or symlink there.
    Move,
    /// Nothing: the new name already is the source, as POSIX answers.
    Nothing,
    /// Remove the empty directory at the new name, then move the source
    /// there. NTFS does not replace a directory by a rename, so the two steps
    /// are not atomic as `rename(2)` is: a move that fails after the removal
    /// leaves the name free.
    ReplaceDirectory,
}

/// Applies the rules `rename(2)` has for the new name to a rename of an
/// entry of `source` kind onto `target`, with the FUSE `fuse_flags`.
///
/// NTFS does not apply them: it replaces a file by a directory, refuses to
/// replace a directory outright, and replaces an entry stored under another
/// spelling. A free name, or the source's own name spelled otherwise, is a
/// move. An entry the guest is not shown is `EEXIST`, since NTFS cannot hold
/// both. With `RENAME_NOREPLACE` any entry the guest sees is `EEXIST`. The
/// source itself is nothing to do. A directory onto a file or symlink is
/// `ENOTDIR`, anything else onto a directory `EISDIR`, and a directory onto
/// a directory replaces it when it is empty: the removal answers
/// `ENOTEMPTY` otherwise.
///
/// # Errors
///
/// `EEXIST`, `ENOTDIR` or `EISDIR` as above.
pub(crate) fn rename_plan(
    source: EntryKind,
    target: RenameTarget,
    fuse_flags: u32,
) -> Result<RenamePlan, i32> {
    let noreplace = fuse_flags & RENAME_NOREPLACE != 0;
    match target {
        RenameTarget::Absent | RenameTarget::SourceRespelled => Ok(RenamePlan::Move),
        RenameTarget::Hidden | RenameTarget::Entry(EntryKind::Refused) => Err(EEXIST),
        RenameTarget::Source | RenameTarget::Entry(_) if noreplace => Err(EEXIST),
        RenameTarget::Source => Ok(RenamePlan::Nothing),
        RenameTarget::Entry(kind) => match (source == EntryKind::Directory, kind) {
            (true, EntryKind::Directory) => Ok(RenamePlan::ReplaceDirectory),
            (true, _) => Err(ENOTDIR),
            (false, EntryKind::Directory) => Err(EISDIR),
            (false, _) => Ok(RenamePlan::Move),
        },
    }
}

/// Returns the last component of the path a name query reports: the units
/// after the last `\`, or the whole path when it has none.
pub(crate) fn last_component(path: &[u16]) -> &[u16] {
    match path.iter().rposition(|&unit| unit == u16::from(b'\\')) {
        Some(at) => &path[at + 1..],
        None => path,
    }
}

/// Returns whether an open of the escaped component `requested` reached the
/// entry stored under exactly that name, given the path `reported` that the
/// handle's `FileNormalizedNameInformation` holds.
///
/// NTFS resolves a name without regard to case and also by the 8.3 short
/// name, while the request layer's path table, like Linux, tells `Makefile`
/// from `makefile`. Without this check a guest that unpacks a tree holding
/// `xt_CONNMARK.h` and `xt_connmark.h` writes both into one file, an
/// `O_TRUNC` open of one empties the other, and `FOO~1.C` reaches a file the
/// listing shows under its long name. The normalized name is the stored one:
/// long names, the case on disk. The comparison is unit for unit on the
/// escaped form, so it is exact for every name the guest can send.
pub(crate) fn spelled_as_requested(requested: &[u16], reported: &[u16]) -> bool {
    last_component(reported) == requested
}

/// Returns whether an `NtCreateFile` with `disposition` that left
/// `information` in its status block opened an entry that was already there,
/// whose spelling must then be checked. An entry the call created is stored
/// under the name it was given.
pub(crate) fn opened_existing(disposition: u32, information: usize) -> bool {
    disposition != FILE_CREATE && information != FILE_CREATED as usize
}

/// The errno of an open with `disposition` that reached an entry stored
/// under another spelling: `ENOENT` for an open of an existing entry, since
/// the guest's name names nothing, and `EEXIST` for one that may create,
/// since NTFS cannot hold the guest's name beside the other.
pub(crate) fn spelling_mismatch_errno(disposition: u32) -> i32 {
    if disposition == FILE_OPEN {
        ENOENT
    } else {
        EEXIST
    }
}

/// Returns the UTF-16 units of `bytes`, two little-endian bytes each. A
/// trailing odd byte is dropped.
pub(crate) fn utf16_units(bytes: &[u8]) -> Vec<u16> {
    bytes
        .chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .collect()
}

/// What a `FILE_NAME_INFORMATION` buffer holds.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum NameInfo {
    /// The whole name, as UTF-16 units.
    Name(Vec<u16>),
    /// Only part of it: a buffer of this many bytes holds the whole.
    Needs(usize),
}

/// Reads a `FILE_NAME_INFORMATION`: `FileNameLength` in bytes, a
/// native-endian `u32`, then the name at `FileName`. `None` for a buffer
/// shorter than the length word or an odd length.
pub(crate) fn parse_file_name_information(bytes: &[u8]) -> Option<NameInfo> {
    const NAME_AT: usize = std::mem::offset_of!(FILE_NAME_INFORMATION, FileName);
    let length = usize::try_from(u32::from_ne_bytes(bytes.get(..4)?.try_into().ok()?)).ok()?;
    if length % 2 != 0 {
        return None;
    }
    let Some(name) = bytes.get(NAME_AT..NAME_AT + length) else {
        return Some(NameInfo::Needs(NAME_AT + length));
    };
    Some(NameInfo::Name(utf16_units(name)))
}

/// Decides whether an unlink (`directory` false) or an rmdir (`directory`
/// true) may remove an entry of `kind`.
///
/// Decided before the delete, because NTFS deletes a directory through the
/// same call as a file: without the check `unlink` would remove a directory
/// and `rmdir` a file. A refused entry is `ENOENT`, as a lookup answers, so a
/// name the guest cannot see cannot be removed either. A symlink goes with
/// `unlink` and never with `rmdir`, as on Linux.
///
/// # Errors
///
/// Errors with `ENOENT` for a refused entry, `EISDIR` for `unlink` on a
/// directory, and `ENOTDIR` for `rmdir` on a file or a symlink.
pub(crate) fn unlink_check(kind: EntryKind, directory: bool) -> Result<(), i32> {
    match (kind, directory) {
        (EntryKind::Refused, _) => Err(ENOENT),
        (EntryKind::Directory, false) => Err(EISDIR),
        (EntryKind::File | EntryKind::Symlink, true) => Err(ENOTDIR),
        (EntryKind::Directory, true) | (EntryKind::File | EntryKind::Symlink, false) => Ok(()),
    }
}

/// What the guest's symlink target allows before any host lookup.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum LinkPlan {
    /// The target must be stored as an LX symlink, byte for byte: it is
    /// absolute, or has an empty, `.` or `..` piece, or a piece the host
    /// cannot hold.
    Lx,
    /// The target may become an NT symlink; these are its escaped pieces,
    /// which an NT link joins with backslashes.
    Pieces(Vec<Vec<u16>>),
}

/// Applies the host-neutral rules for typing a new symlink, before the
/// confined walk that types its last piece.
///
/// A leading `/`, an empty, `.` or `..` piece (an NT link would read back
/// changed), a piece [`guest_name_to_nt`] refuses and an empty target all
/// give [`LinkPlan::Lx`].
pub(crate) fn plan_link_target(target: &[u8]) -> LinkPlan {
    if target.first() == Some(&b'/') {
        return LinkPlan::Lx;
    }
    let mut pieces = Vec::new();
    for piece in target.split(|byte| *byte == b'/') {
        match piece {
            b"" | b"." | b".." => return LinkPlan::Lx,
            piece => match guest_name_to_nt(piece) {
                Ok(units) => pieces.push(units),
                Err(_) => return LinkPlan::Lx,
            },
        }
    }
    LinkPlan::Pieces(pieces)
}

/// Decides whether an entry may be hard linked.
///
/// # Errors
///
/// Errors with `ENOENT` for a refused entry and `EPERM` for anything that
/// carries the directory attribute, which includes an NT directory symlink.
pub(crate) fn link_check(kind: EntryKind, attributes: u32) -> Result<(), i32> {
    if kind == EntryKind::Refused {
        return Err(ENOENT);
    }
    if attributes & FILE_ATTRIBUTE_DIRECTORY != 0 {
        return Err(EPERM);
    }
    Ok(())
}

/// Returns the attribute word that carries a new mode, or `None` when the
/// attributes already do.
///
/// NTFS keeps no mode, so `chmod` has one effect: the owner write bit
/// (`0o200`) of a file maps to the absence of `FILE_ATTRIBUTE_READONLY`, and
/// every other bit is dropped. A directory is left alone, since Windows reads
/// the attribute of a directory for other purposes and a read-only one would
/// stop the share's own writes into it.
pub(crate) fn readonly_change(attributes: u32, new_mode: u32) -> Option<u32> {
    if attributes & FILE_ATTRIBUTE_DIRECTORY != 0 {
        return None;
    }
    let changed = if new_mode & 0o200 == 0 {
        attributes | FILE_ATTRIBUTE_READONLY
    } else {
        attributes & !FILE_ATTRIBUTE_READONLY
    };
    (changed != attributes).then_some(changed)
}

/// Returns the `statfs` numbers of a volume, as
/// `(blocks, bfree, bavail, bsize, frsize)`.
///
/// Counted in allocation units, so `bsize` and `frsize` are the unit size,
/// sectors per unit times bytes per sector, saturated to `u32` and never 0
/// because a guest divides by it. The free count is clamped to the total and
/// the caller's free count to the free count, so a quota never reports more
/// space than the volume has. `files` and `ffree` are 0 and `namelen` 255,
/// which the arm supplies.
pub(crate) fn statfs_of(
    total_units: u64,
    available_units: u64,
    caller_available_units: u64,
    sectors_per_unit: u32,
    bytes_per_sector: u32,
) -> (u64, u64, u64, u32, u32) {
    let unit = u64::from(sectors_per_unit).saturating_mul(u64::from(bytes_per_sector));
    let unit = u32::try_from(unit).unwrap_or(u32::MAX).max(1);
    let bfree = available_units.min(total_units);
    let bavail = caller_available_units.min(bfree);
    (total_units, bfree, bavail, unit, unit)
}

/// Returns the NT object path of a canonical Win32 path, as UTF-16 without a
/// terminator.
///
/// `\\?\C:\x` and `C:\x` become `\??\C:\x`, and `\\?\UNC\s\p` and `\\s\p`
/// become `\??\UNC\s\p`. `\\?\GLOBALROOT\Device\d\x`, the form
/// `config::resolve_export` gives when an AppContainer is refused the drive
/// letter, becomes `\Device\d\x`. The root of a share is opened by this path
/// once; everything below it is opened relative to a handle. A relative path,
/// a drive-relative one (`C:x` names the current directory of a drive, which
/// depends on the process), the device namespace (`\\.\`), an NT path, any
/// other form below `\\?\GLOBALROOT` and an embedded NUL are refused.
///
/// # Errors
///
/// Errors with `EINVAL` for every path the list refuses.
pub(crate) fn nt_path_of(canonical: &str) -> Result<Vec<u16>, i32> {
    if canonical.is_empty() || canonical.contains('\0') {
        return Err(EINVAL);
    }
    // `X:\...`: a drive letter, a colon and a separator.
    let rooted_drive = |p: &str| {
        let b = p.as_bytes();
        b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'\\'
    };
    let path = if let Some(rest) = canonical.strip_prefix(r"\\?\UNC\") {
        unc_path(rest)?
    } else if let Some(rest) = canonical.strip_prefix(r"\\?\GLOBALROOT") {
        device_path(rest)?
    } else if let Some(rest) = canonical.strip_prefix(r"\\?\") {
        if !rooted_drive(rest) {
            return Err(EINVAL);
        }
        format!(r"\??\{rest}")
    } else if canonical.starts_with(r"\\.\") || canonical.starts_with(r"\??\") {
        return Err(EINVAL);
    } else if let Some(rest) = canonical.strip_prefix(r"\\") {
        unc_path(rest)?
    } else if rooted_drive(canonical) {
        format!(r"\??\{canonical}")
    } else {
        return Err(EINVAL);
    };
    Ok(path.encode_utf16().collect())
}

/// The NT path `\Device\name\...` that follows `\\?\GLOBALROOT`. Only a
/// device with a name and a path below it is taken.
fn device_path(rest: &str) -> Result<String, i32> {
    let below = rest.strip_prefix(r"\Device\").ok_or(EINVAL)?;
    match below.split_once('\\') {
        Some((device, _)) if !device.is_empty() => Ok(rest.to_string()),
        _ => Err(EINVAL),
    }
}

/// The NT path of the UNC path `server\share\...` that follows the `\\`.
fn unc_path(rest: &str) -> Result<String, i32> {
    if rest.is_empty() || rest.starts_with('\\') {
        return Err(EINVAL);
    }
    Ok(format!(r"\??\UNC\{rest}"))
}

/// Returns the target of the symlink reparse buffer `buf`, as the
/// `/`-separated bytes the guest reads.
///
/// Two tags are read. `IO_REPARSE_TAG_LX_SYMLINK`, a WSL symlink, holds the
/// Linux target verbatim after a version word: version
/// [`LX_SYMLINK_VERSION`] is returned as it is, and version 1, which kept the
/// target in the file's data, is `EIO`.
///
/// `IO_REPARSE_TAG_SYMLINK` is a `REPARSE_DATA_BUFFER`: the tag, the data
/// length, 2 reserved bytes, the offset and length of the substitute name and
/// of the print name, 4 bytes of flags and the path buffer. The substitute
/// name is the target as the kernel resolves it, so it is the one read, never
/// the print name, which is a label and can say anything. A relative target
/// ([`SYMLINK_FLAG_RELATIVE`]) is split on `\`, each component unescaped
/// ([`unescape_component`]), refused when the escape alone makes it `.`,
/// `..` or a name with a NUL or a `/`, and joined with `/`; the walk then
/// judges it again with `split_link_target`. An absolute target is `EPERM`, as
/// lxutil answers under its sandbox: the share has no namespace for a drive or
/// a UNC path, and mapping one into the share would name the wrong entry. A
/// rooted (`\tools`) or drive-relative (`C:tools`) target carries the
/// relative flag and is `EPERM` for the same reason; here hvi leaves lxutil,
/// which reads such a target as a path from the guest's root.
///
/// # Errors
///
/// Errors with `EPERM` for an absolute, a rooted or a drive-relative NT
/// target, `EIO` for a version 1 WSL
/// symlink, and `EINVAL` for another tag (a mount point among them), offsets
/// or lengths outside the data, odd lengths, invalid UTF-16, or a component
/// the escape turns into `.`, `..`, a NUL or a `/`.
pub(crate) fn parse_symlink_reparse(buf: &[u8]) -> Result<Vec<u8>, i32> {
    // The tag, the data length and 2 reserved bytes.
    const HEADER: usize = 8;
    // The header, the four name fields and the flags: the path buffer follows.
    const FIXED: usize = 20;
    if buf.len() < HEADER {
        return Err(EINVAL);
    }
    let u16_at = |at: usize| usize::from(u16::from_le_bytes([buf[at], buf[at + 1]]));
    let u32_at = |at: usize| u32::from_le_bytes([buf[at], buf[at + 1], buf[at + 2], buf[at + 3]]);
    let tag = u32_at(0);
    let end = HEADER + u16_at(4);
    if end > buf.len() {
        return Err(EINVAL);
    }
    match tag {
        IO_REPARSE_TAG_LX_SYMLINK => {
            if end < HEADER + 4 {
                return Err(EINVAL);
            }
            match u32_at(HEADER) {
                LX_SYMLINK_VERSION if end > HEADER + 4 => Ok(buf[HEADER + 4..end].to_vec()),
                1 => Err(EIO),
                _ => Err(EINVAL),
            }
        }
        IO_REPARSE_TAG_SYMLINK => {
            if end < FIXED {
                return Err(EINVAL);
            }
            let offset = u16_at(8);
            let length = u16_at(10);
            let path = &buf[FIXED..end];
            if offset % 2 != 0 || length % 2 != 0 || length == 0 || offset + length > path.len() {
                return Err(EINVAL);
            }
            if u32_at(16) & SYMLINK_FLAG_RELATIVE == 0 {
                return Err(EPERM);
            }
            let units = utf16_units(&path[offset..offset + length]);
            // The relative flag does not prove the target is relative to the
            // link's directory: a rooted target (`\tools`) and a
            // drive-relative one (`C:tools`) carry it too. Neither names
            // anything in the share, so both are refused as an absolute one
            // is. A colon a guest wrote is stored escaped, so a raw one here
            // is a drive or a stream.
            if units.first() == Some(&u16::from(b'\\')) || units.contains(&u16::from(b':')) {
                return Err(EPERM);
            }
            let components = units
                .split(|&u| u == u16::from(b'\\'))
                .map(unescape_link_component)
                .collect::<Result<Vec<String>, i32>>()?;
            Ok(components.join("/").into_bytes())
        }
        _ => Err(EINVAL),
    }
}

/// Returns the guest text of one component of a relative NT symlink target,
/// or `EINVAL`.
///
/// A raw `.` or `..` is the link's own (`..\lib`, as `mklink` writes it) and
/// stays: the walk clamps `..` at the export root. A component that only
/// unescapes to `.` or `..` (U+F02E, U+F02E U+F02E), or that holds a NUL or a
/// `/` once unescaped, is refused: the first two would climb where the link
/// does not, and the last two would cut or split the target the guest reads
/// back. See [`unescaped_is_one_component`].
fn unescape_link_component(units: &[u16]) -> Result<String, i32> {
    let text = unescape_component(units).ok_or(EINVAL)?;
    let raw_dots = (text == "." || text == "..") && text.encode_utf16().eq(units.iter().copied());
    if raw_dots || unescaped_is_one_component(&text) {
        Ok(text)
    } else {
        Err(EINVAL)
    }
}

/// The arguments of one `NtCreateFile`, apart from the name and the parent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct NtOpen {
    /// `DesiredAccess`.
    pub(crate) access: u32,
    /// `ShareAccess`.
    pub(crate) share: u32,
    /// `CreateDisposition`.
    pub(crate) disposition: u32,
    /// `CreateOptions`.
    pub(crate) options: u32,
}

/// Returns the `NtCreateFile` arguments of an open with the Linux `flags`.
///
/// The options always carry `FILE_OPEN_REPARSE_POINT`, so the open never
/// follows a reparse point, and `FILE_SYNCHRONOUS_IO_NONALERT`, so the handle
/// reads and writes like a file descriptor. `directory` adds
/// `FILE_DIRECTORY_FILE`, and otherwise `FILE_NON_DIRECTORY_FILE`.
///
/// The disposition is `FILE_OPEN` unless `create`: then `O_EXCL` asks for
/// `FILE_CREATE` and its absence for `FILE_OPEN_IF`. `O_TRUNC` is not a
/// disposition: the caller truncates after the open and the check of what it
/// opened, so no disposition overwrites a reparse point.
///
/// The access is `FILE_READ_DATA`, `FILE_READ_ATTRIBUTES`, `FILE_READ_EA` and
/// `SYNCHRONIZE` for a read, plus `FILE_WRITE_DATA`, `FILE_APPEND_DATA` and
/// `FILE_WRITE_ATTRIBUTES` for a write; `O_APPEND` drops `FILE_WRITE_DATA`,
/// so every write lands at the end. A directory asks for
/// `FILE_LIST_DIRECTORY`, `FILE_TRAVERSE`, `FILE_READ_ATTRIBUTES` and
/// `SYNCHRONIZE`. The sharing is read, write and delete.
///
/// # Errors
///
/// Errors with `EISDIR` for a directory opened for writing, and with `EINVAL`
/// for the access mode 3, which Linux does not define.
pub(crate) fn open_options(flags: u32, create: bool, directory: bool) -> Result<NtOpen, i32> {
    let mode = flags & LINUX_O_ACCMODE;
    if mode == LINUX_O_ACCMODE {
        return Err(EINVAL);
    }
    let write = mode != LINUX_O_RDONLY;
    if directory && write {
        return Err(EISDIR);
    }
    let mut options = FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT;
    options |= if directory {
        FILE_DIRECTORY_FILE
    } else {
        FILE_NON_DIRECTORY_FILE
    };
    let disposition = match (create, flags & LINUX_O_EXCL != 0) {
        (false, _) => FILE_OPEN,
        (true, true) => FILE_CREATE,
        (true, false) => FILE_OPEN_IF,
    };
    let access = if directory {
        FILE_LIST_DIRECTORY | FILE_TRAVERSE | FILE_READ_ATTRIBUTES | SYNCHRONIZE
    } else {
        let mut access = FILE_READ_ATTRIBUTES | SYNCHRONIZE;
        if mode != LINUX_O_WRONLY {
            access |= FILE_READ_DATA | FILE_READ_EA;
        }
        if write {
            access |= FILE_APPEND_DATA | FILE_WRITE_ATTRIBUTES;
            if flags & LINUX_O_APPEND == 0 {
                access |= FILE_WRITE_DATA;
            }
        }
        access
    };
    Ok(NtOpen {
        access,
        share: FILE_SHARE_ALL,
        disposition,
        options,
    })
}

/// Returns the `OBJECT_ATTRIBUTES.Attributes` of an `NtCreateFile` with
/// `open`, where `relative` says the name is one component below a handle.
///
/// Always [`OBJ_CASE_INSENSITIVE`], which a default Windows forces in any
/// case; the spelling check after the open ([`spelled_as_requested`]) is what
/// makes a guest name exact. A relative open that asks not to follow
/// (`FILE_OPEN_REPARSE_POINT`) also carries [`OBJ_DONT_REPARSE`], as every
/// relative open in lxutil does: the option protects the last component only,
/// and the attribute makes any reparse on the way fail. The follow reopen of
/// an entry whose data is behind a filter (its options lack
/// `FILE_OPEN_REPARSE_POINT`) and the open of the export root by its path
/// must let the `STATUS_REPARSE` of a cloud, WOF, dedup or app-exec tag
/// through, so they never get it.
pub(crate) fn object_attributes(open: &NtOpen, relative: bool) -> u32 {
    let dont_reparse = relative && open.options & FILE_OPEN_REPARSE_POINT != 0;
    OBJ_CASE_INSENSITIVE | if dont_reparse { OBJ_DONT_REPARSE } else { 0 }
}

/// Returns the Linux mode the guest sees for an entry of `kind`.
///
/// NTFS keeps no mode, so it is synthesized: `0o755` for a directory and for a
/// file, so the scripts and binaries of a workspace run in the guest, and
/// `0o777` for a symlink, as Linux reports one. `FILE_ATTRIBUTE_READONLY`
/// clears the write bits of a file; on a directory Windows uses it for other
/// things, so there it is ignored. A [`EntryKind::Refused`] entry has mode 0.
pub(crate) fn synthesize_mode(kind: EntryKind, attributes: u32) -> u32 {
    match kind {
        EntryKind::Directory => S_IFDIR | 0o755,
        EntryKind::File if attributes & FILE_ATTRIBUTE_READONLY != 0 => S_IFREG | 0o555,
        EntryKind::File => S_IFREG | 0o755,
        EntryKind::Symlink => S_IFLNK | 0o777,
        EntryKind::Refused => 0,
    }
}

/// Returns the device and inode numbers of the entry with the 128-bit
/// `file_id` on the NTFS volume with `volume_serial`, or `None` when the file
/// system reports its invalid id.
///
/// The device is the volume serial. The inode is the low 64 bits of the file
/// id, little-endian: on NTFS the high 64 bits are zero and the low half is
/// the file reference, unique on the volume. This is lxutil's rule
/// (`readdir.rs` 126-129 takes the first 8 bytes of the id). Refusing the
/// invalid id is hvi's own rule: lxutil's `fs.rs` 749 and 771 only copy the id.
/// A file system that reports an id of all ones in the low half for an entry
/// that has none gives `None`, and the caller answers `EOPNOTSUPP` for that
/// entry alone.
///
/// Only an NTFS id may take this rule. On ReFS the 128-bit id is the unique
/// one and its low half is not, and the server keys its nodes by device and
/// inode, so two files would be one node: an id on any other file system goes
/// through an [`IdTable`] instead.
pub(crate) fn inode_of(volume_serial: u64, file_id: [u8; 16]) -> Option<(u64, u64)> {
    let inode = low_half(&file_id);
    if inode == u64::MAX {
        return None;
    }
    Some((volume_serial, inode))
}

/// The low 64 bits of a 128-bit file id, little-endian.
fn low_half(file_id: &[u8; 16]) -> u64 {
    let mut low = [0u8; 8];
    low.copy_from_slice(&file_id[..8]);
    u64::from_le_bytes(low)
}

/// Unique inode numbers for the 128-bit file ids of one volume whose ids do
/// not fit 64 bits, such as ReFS (a Dev Drive among them).
///
/// An id keeps the number it was first given for as long as the device runs,
/// so a node stays one file. A new id is given its low 64 bits when no other
/// id holds that number, which is every id on a volume whose low halves
/// happen to be unique, and otherwise the next free number counting down
/// from `u64::MAX - 1`. Both directions are kept, so no two ids ever share a
/// number. The table only grows: about 48 bytes per entry the device has
/// seen on such a volume, since forgetting an id while the guest may still
/// hold its node would renumber the file.
#[derive(Debug)]
pub(crate) struct IdTable {
    by_id: std::collections::HashMap<[u8; 16], u64>,
    by_inode: std::collections::HashMap<u64, [u8; 16]>,
    next_free: u64,
}

impl IdTable {
    /// An empty table.
    pub(crate) fn new() -> Self {
        Self {
            by_id: std::collections::HashMap::new(),
            by_inode: std::collections::HashMap::new(),
            next_free: u64::MAX - 1,
        }
    }

    /// Returns the inode of `file_id`, or `None` for the invalid id (all ones
    /// in the low half, as [`inode_of`] refuses) and in the unreachable case
    /// where every number is taken.
    pub(crate) fn inode(&mut self, file_id: [u8; 16]) -> Option<u64> {
        if let Some(&inode) = self.by_id.get(&file_id) {
            return Some(inode);
        }
        let low = low_half(&file_id);
        if low == u64::MAX {
            return None;
        }
        let inode = if self.by_inode.contains_key(&low) {
            self.free_number()?
        } else {
            low
        };
        self.by_id.insert(file_id, inode);
        self.by_inode.insert(inode, file_id);
        Some(inode)
    }

    /// The next number no id holds, counting down.
    fn free_number(&mut self) -> Option<u64> {
        while self.next_free > 0 {
            let candidate = self.next_free;
            self.next_free -= 1;
            if !self.by_inode.contains_key(&candidate) {
                return Some(candidate);
            }
        }
        None
    }
}

/// Returns the 128-bit file id an NTFS volume reports in `FileIdInfo` for the
/// 64-bit `file_id` of a `FILE_STAT_INFORMATION`: the file reference in the
/// low 8 bytes, little-endian, and zeros above. [`inode_of`] gives both forms
/// the same inode.
pub(crate) fn file_id_128(file_id: u64) -> [u8; 16] {
    let mut id = [0u8; 16];
    id[..8].copy_from_slice(&file_id.to_le_bytes());
    id
}

/// What a by-name stat of one entry, `NtQueryInformationByName` with
/// `FileStatInformation`, lets a lookup do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ByName {
    /// The answer is the entry's stat: a plain file or directory, which the
    /// query reached without resolving a reparse point.
    Use,
    /// The entry does not exist.
    Absent,
    /// The volume does not answer the query; stop asking it.
    Unsupported,
    /// The open-and-classify path answers: a reparse point, an id the volume
    /// marks invalid, or any other failure, whose errno that path reports.
    Slow,
}

/// Decides what a by-name stat that returned `status`, with `attributes` and
/// `file_id` when it succeeded, lets a lookup do.
///
/// The query carries `OBJ_DONT_REPARSE`, so it never follows a reparse point:
/// it either reports the point itself or fails. Only an answer without
/// `FILE_ATTRIBUTE_REPARSE_POINT` is used, so every reparse point still goes
/// through [`classify`] and, for a tag that keeps its data in place, the
/// identity check of the follow open. A missing name is the one failure taken
/// as it is.
pub(crate) fn by_name_outcome(status: NTSTATUS, attributes: u32, file_id: u64) -> ByName {
    match status {
        s if s >= 0 => {
            if attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 || file_id == u64::MAX {
                ByName::Slow
            } else {
                ByName::Use
            }
        }
        STATUS_OBJECT_NAME_NOT_FOUND => ByName::Absent,
        STATUS_INVALID_INFO_CLASS
        | STATUS_NOT_IMPLEMENTED
        | STATUS_NOT_SUPPORTED
        | STATUS_INVALID_PARAMETER => ByName::Unsupported,
        _ => ByName::Slow,
    }
}

/// Returns whether a handle's stat query that failed with `status` says the
/// volume does not know `FileStatInformation`, so its handles are asked the
/// older classes instead.
pub(crate) fn stat_class_unsupported(status: NTSTATUS) -> bool {
    matches!(
        status,
        STATUS_INVALID_INFO_CLASS
            | STATUS_NOT_IMPLEMENTED
            | STATUS_NOT_SUPPORTED
            | STATUS_INVALID_PARAMETER
    )
}

/// Returns whether entries on a volume whose file system is `name` (the
/// `FileSystemName` of `FileFsAttributeInformation`) are stat'd by name.
///
/// Only NTFS: its 128-bit file id is the 64-bit file reference with zeros
/// above ([`file_id_128`]), so the 64-bit id the by-name query reports names
/// the same inode as a handle's `FileIdInfo`. On ReFS the two ids are not
/// known to agree, and a disagreement would make one file two nodes.
pub(crate) fn stats_by_name(name: &[u16]) -> bool {
    ids_are_file_references(name)
}

/// Returns whether the file ids of a volume whose file system is `name` are
/// NTFS file references, so [`inode_of`] may take their low 64 bits. Any
/// other file system's ids go through an [`IdTable`].
pub(crate) fn ids_are_file_references(name: &[u16]) -> bool {
    String::from_utf16(name).is_ok_and(|name| name == "NTFS")
}

/// The EA name of the guest uid in WSL's metadata, a native-endian `u32`.
pub(crate) const LX_EA_UID: &[u8; 6] = b"$LXUID";
/// The EA name of the guest gid in WSL's metadata, a native-endian `u32`.
pub(crate) const LX_EA_GID: &[u8; 6] = b"$LXGID";
/// The EA name of the guest mode in WSL's metadata, a native-endian `u32`
/// with the file-type bits.
pub(crate) const LX_EA_MODE: &[u8; 6] = b"$LXMOD";

/// The EA name of the guest's whole mode in hvi's own metadata, a
/// native-endian `u32`: what carries the set-user-id and set-group-id bits
/// that `$LXMOD` is not given. NTFS keeps EA names in upper case.
pub(crate) const HVI_EA_MODE: &[u8; 8] = b"HVI.MODE";
/// The set-user-id and set-group-id bits of a mode.
const S_ISUID_ISGID: u32 = 0o6000;

/// The bits a mode WSL stores may carry: the type and the permissions with
/// set-user-id, set-group-id and sticky.
const LX_MODE_VALID_BITS: u32 = S_IFMT | 0o7777;
/// The uid and gid WSL reads as "not set".
const LX_ID_INVALID: u32 = u32::MAX;
/// The offset of `EaName` in `FILE_FULL_EA_INFORMATION`: `NextEntryOffset`
/// (`u32`), `Flags` (`u8`), `EaNameLength` (`u8`), `EaValueLength` (`u16`).
const EA_NAME_OFFSET: usize = std::mem::offset_of!(FILE_FULL_EA_INFORMATION, EaName);

/// Returns the `FILE_FULL_EA_INFORMATION` list that stores `uid`, `gid` and
/// `mode` as WSL's `$LXUID`, `$LXGID` and `$LXMOD`, and `mode` whole as
/// [`HVI_EA_MODE`], for `NtSetEaFile`.
///
/// `$LXMOD` never carries set-user-id or set-group-id. WSL reads these EAs
/// on its DrvFs mounts of the same volume (`/mnt/c` with `metadata`), so a
/// guest that could set `04755` and owner 0 there could hand a setuid-root
/// binary to a WSL distribution of the host that honours the bit. The owner
/// alone grants nothing without the bit, so `$LXUID` and `$LXGID` keep the
/// guest's. The guest still reads back the mode it set: [`decode_lx_attr`]
/// takes the two bits from hvi's own EA, which WSL does not read.
///
/// Each record has `Flags` 0, the name with its NUL, and a 4-byte
/// native-endian value. Each is padded to 4 bytes, and its `NextEntryOffset`
/// covers the padding. The last record's `NextEntryOffset` is 0. The layout is
/// lxutil's `create_metadata_ea_buffer` in OpenVMM.
pub(crate) fn encode_lx_attr(uid: u32, gid: u32, mode: u32) -> Vec<u8> {
    let records: [(&[u8], u32); 4] = [
        (LX_EA_UID, uid),
        (LX_EA_GID, gid),
        (LX_EA_MODE, mode & !S_ISUID_ISGID),
        (HVI_EA_MODE, mode),
    ];
    let mut eas = Vec::new();
    for (index, (name, value)) in records.iter().enumerate() {
        let start = eas.len();
        let length = (EA_NAME_OFFSET + name.len() + 1 + 4).next_multiple_of(4);
        let next = if index + 1 == records.len() {
            0
        } else {
            length as u32
        };
        eas.extend_from_slice(&next.to_ne_bytes());
        eas.push(0);
        eas.push(name.len() as u8);
        eas.extend_from_slice(&4u16.to_ne_bytes());
        eas.extend_from_slice(name);
        eas.push(0);
        eas.extend_from_slice(&value.to_ne_bytes());
        eas.resize(start + length, 0);
    }
    eas
}

/// Returns the mode and owner the `FILE_FULL_EA_INFORMATION` list `eas`
/// stores for an entry of `kind`, or `None` when it does not store all three.
///
/// EAs other than `$LXUID`, `$LXGID`, `$LXMOD` and [`HVI_EA_MODE`] are
/// ignored. As lxutil's
/// `validate_lx_attributes` does, a mode with bits outside the type and
/// `0o7777` is dropped, and so is a mode whose type is not the entry's:
/// `S_IFDIR` for a directory, `S_IFLNK` for a symlink and `S_IFREG` for a
/// file. A uid or gid of `u32::MAX` is dropped too. A list that runs past its
/// end stores nothing.
///
/// [`HVI_EA_MODE`] adds back the set-user-id and set-group-id bits that
/// [`encode_lx_attr`] kept out of `$LXMOD`, and only when every other bit of
/// it equals `$LXMOD`: a mode changed since by WSL, or by anything else that
/// writes `$LXMOD` alone, leaves a stale hvi EA, and its two bits must not
/// come back on a file they were never set on.
pub(crate) fn decode_lx_attr(eas: &[u8], kind: EntryKind) -> Option<GuestAttr> {
    let expected_type = match kind {
        EntryKind::Directory => S_IFDIR,
        EntryKind::File => S_IFREG,
        EntryKind::Symlink => S_IFLNK,
        EntryKind::Refused => return None,
    };
    let (mut uid, mut gid, mut mode, mut hvi_mode) = (None, None, None, None);
    let mut offset = 0usize;
    loop {
        let record = eas.get(offset..)?;
        let header = record.get(..EA_NAME_OFFSET)?;
        let next = u32::from_ne_bytes(header[0..4].try_into().ok()?) as usize;
        let name_len = usize::from(header[5]);
        let value_len = usize::from(u16::from_ne_bytes(header[6..8].try_into().ok()?));
        let name = record.get(EA_NAME_OFFSET..EA_NAME_OFFSET + name_len)?;
        let value_start = EA_NAME_OFFSET + name_len + 1;
        let value = record.get(value_start..value_start + value_len)?;
        let word = <[u8; 4]>::try_from(value).ok().map(u32::from_ne_bytes);
        if name == LX_EA_UID {
            uid = word.filter(|&id| id != LX_ID_INVALID);
        } else if name == LX_EA_GID {
            gid = word.filter(|&id| id != LX_ID_INVALID);
        } else if name == LX_EA_MODE {
            mode = word.filter(|&m| m & !LX_MODE_VALID_BITS == 0 && m & S_IFMT == expected_type);
        } else if name == HVI_EA_MODE {
            hvi_mode = word;
        }
        if next == 0 {
            break;
        }
        offset = offset.checked_add(next)?;
    }
    let mut mode = mode?;
    if let Some(whole) = hvi_mode.filter(|whole| whole & !S_ISUID_ISGID == mode & !S_ISUID_ISGID) {
        mode |= whole & S_ISUID_ISGID;
    }
    Some(GuestAttr {
        mode,
        uid: uid?,
        gid: gid?,
    })
}

/// Returns the access mask that reopens an entry to read its EAs, or to read
/// and write them when `write` is set.
///
/// No handle the server holds has EA access: an entry opened for its
/// attributes has `FILE_READ_ATTRIBUTES` only, and a guest open never asks for
/// `FILE_WRITE_EA`. Metadata mode therefore reopens the entry with this mask.
pub(crate) fn lx_attr_access(write: bool) -> u32 {
    let read = FILE_READ_EA | SYNCHRONIZE;
    if write {
        read | FILE_WRITE_EA
    } else {
        read
    }
}

/// Returns whether a volume with the file-system attributes `fs_attributes`
/// can keep the EAs metadata mode stores the guest's mode and owner in.
pub(crate) fn volume_stores_lx_attr(fs_attributes: u32) -> bool {
    fs_attributes & FILE_SUPPORTS_EXTENDED_ATTRIBUTES != 0
}

/// Returns the Unix seconds and nanoseconds of the FILETIME `ft`.
///
/// A FILETIME at or before the Unix epoch, including 0 for a time NTFS did not
/// record, is `(0, 0)`.
pub(crate) fn filetime_to_unix(ft: i64) -> (i64, u32) {
    if ft <= FILETIME_UNIX_EPOCH {
        return (0, 0);
    }
    let units = ft - FILETIME_UNIX_EPOCH;
    (units / 10_000_000, (units % 10_000_000) as u32 * 100)
}

/// Returns the FILETIME of the Unix time `secs` and `nsec`, to 100 ns.
///
/// A time before the Unix epoch is the epoch.
pub(crate) fn unix_to_filetime(secs: i64, nsec: u32) -> i64 {
    if secs < 0 {
        return FILETIME_UNIX_EPOCH;
    }
    let units = secs
        .saturating_mul(10_000_000)
        .saturating_add(i64::from(nsec.min(999_999_999) / 100));
    FILETIME_UNIX_EPOCH.saturating_add(units)
}

/// Returns the Linux errno for the Win32 error `code`.
///
/// Not found (2, 3) is `ENOENT`; denied (5) `EACCES`; exists (80, 183)
/// `EEXIST`; not empty (145) `ENOTEMPTY`; not a directory (267) `ENOTDIR`;
/// sharing violation (32) `EBUSY`; disk full (112) `ENOSPC`; invalid name
/// (123) and invalid parameter (87) `EINVAL`; name too long (206)
/// `ENAMETOOLONG`; too many open files (4) `EMFILE`; another device (17)
/// `EXDEV`; write-protected (19) `EROFS`; not supported (50) `EOPNOTSUPP`;
/// lock violation (33) `EAGAIN`; unresolvable name (1921) `ELOOP`; too large
/// (223) `EFBIG`; a privilege not held (1314), the answer to an NT symlink
/// without `SeCreateSymbolicLinkPrivilege`, `EPERM`; delete pending (303), an
/// entry already unlinked that waits for its last handle, `ENOENT`, as Linux
/// answers for a name that is gone. Every other code is `EIO`.
pub(crate) fn win32_errno(code: WIN32_ERROR) -> i32 {
    match code {
        ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND | ERROR_DELETE_PENDING => ENOENT,
        ERROR_ACCESS_DENIED => EACCES,
        ERROR_FILE_EXISTS | ERROR_ALREADY_EXISTS => EEXIST,
        ERROR_DIR_NOT_EMPTY => ENOTEMPTY,
        ERROR_DIRECTORY => ENOTDIR,
        ERROR_SHARING_VIOLATION => EBUSY,
        ERROR_DISK_FULL => ENOSPC,
        ERROR_INVALID_NAME | ERROR_INVALID_PARAMETER => EINVAL,
        ERROR_FILENAME_EXCED_RANGE => ENAMETOOLONG,
        ERROR_TOO_MANY_OPEN_FILES => EMFILE,
        ERROR_NOT_SAME_DEVICE => EXDEV,
        ERROR_WRITE_PROTECT => EROFS,
        ERROR_NOT_SUPPORTED => EOPNOTSUPP,
        ERROR_LOCK_VIOLATION => EAGAIN,
        ERROR_CANT_RESOLVE_FILENAME => ELOOP,
        ERROR_FILE_TOO_LARGE => EFBIG,
        ERROR_PRIVILEGE_NOT_HELD => EPERM,
        _ => EIO,
    }
}

/// Returns the Linux errno for the NTSTATUS `status`, by the same table as
/// [`win32_errno`]: `0xC0000034` and `0xC000003A` are `ENOENT`, `0xC0000022`
/// `EACCES`, `0xC0000035` `EEXIST`, `0xC0000101` `ENOTEMPTY`, `0xC0000103`
/// `ENOTDIR`, `0xC00000BA` `EISDIR`, `0xC0000043` `EBUSY`, `0xC000007F`
/// `ENOSPC`, `0xC0000033` and `0xC000000D` `EINVAL`, `0xC0000106`
/// `ENAMETOOLONG`, `0xC000011F` `EMFILE`, `0xC00000D4` `EXDEV`, `0xC00000A2`
/// `EROFS`, `0xC00000BB` `EOPNOTSUPP`, and `0xC000050B` and `0xC0000279`, a
/// reparse point the open did not expect, `ELOOP`. A pending delete
/// (`0xC0000056`) is `ENOENT`, since the name is already gone to a POSIX
/// caller, and an entry that cannot be deleted (`0xC0000121`) `EACCES`, as
/// Win32 maps it. Every other status is `EIO`.
pub(crate) fn ntstatus_errno(status: NTSTATUS) -> i32 {
    match status {
        STATUS_OBJECT_NAME_NOT_FOUND | STATUS_OBJECT_PATH_NOT_FOUND | STATUS_DELETE_PENDING => {
            ENOENT
        }
        STATUS_ACCESS_DENIED | STATUS_CANNOT_DELETE => EACCES,
        STATUS_OBJECT_NAME_COLLISION => EEXIST,
        STATUS_DIRECTORY_NOT_EMPTY => ENOTEMPTY,
        STATUS_NOT_A_DIRECTORY => ENOTDIR,
        STATUS_FILE_IS_A_DIRECTORY => EISDIR,
        STATUS_SHARING_VIOLATION => EBUSY,
        STATUS_DISK_FULL => ENOSPC,
        STATUS_OBJECT_NAME_INVALID | STATUS_INVALID_PARAMETER => EINVAL,
        STATUS_NAME_TOO_LONG => ENAMETOOLONG,
        STATUS_TOO_MANY_OPENED_FILES => EMFILE,
        STATUS_NOT_SAME_DEVICE => EXDEV,
        STATUS_MEDIA_WRITE_PROTECTED => EROFS,
        STATUS_NOT_SUPPORTED => EOPNOTSUPP,
        STATUS_REPARSE_POINT_ENCOUNTERED | STATUS_IO_REPARSE_TAG_NOT_HANDLED => ELOOP,
        _ => EIO,
    }
}

/// Returns the Linux errno for the NTSTATUS of an extended-attribute call:
/// `EOPNOTSUPP` for a volume that keeps none, [`ntstatus_errno`] otherwise.
pub(crate) fn ea_errno(status: NTSTATUS) -> i32 {
    if status == STATUS_EAS_NOT_SUPPORTED {
        EOPNOTSUPP
    } else {
        ntstatus_errno(status)
    }
}

/// The message that refuses `metadata=on` on the volume of the share `tag`
/// rooted at `root`, which keeps no extended attributes.
pub(crate) fn metadata_volume_error(root: &str, tag: &str) -> String {
    format!(
        "virtio-fs {tag:?}: the volume of {root} keeps no extended attributes, which \
         metadata=on stores the guest's mode and owner in; share a directory on an NTFS \
         volume or drop metadata=on"
    )
}

/// The message that refuses a share root whose file id is the invalid id.
pub(crate) fn invalid_root_id_error(root: &str) -> String {
    format!(
        "the share root {root} has the invalid file id (all ones in the low 64 bits), so it \
         cannot be told apart from other entries"
    )
}

#[cfg(test)]
mod tests {
    use windows_sys::Win32::Foundation::{STATUS_BUFFER_OVERFLOW, STATUS_UNSUCCESSFUL};
    use windows_sys::Win32::Storage::FileSystem::{FILE_ATTRIBUTE_ARCHIVE, FILE_ATTRIBUTE_NORMAL};
    use windows_sys::Win32::System::SystemServices::{
        IO_REPARSE_TAG_APPEXECLINK, IO_REPARSE_TAG_CLOUD, IO_REPARSE_TAG_CLOUD_6,
        IO_REPARSE_TAG_DEDUP, IO_REPARSE_TAG_MOUNT_POINT, IO_REPARSE_TAG_WOF,
    };

    use super::*;
    use crate::devices::virtio::fs::fuse::{LINUX_O_RDWR, LINUX_O_TRUNC};

    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().collect()
    }

    /// What [`guest_name_to_nt`] makes of a guest name.
    enum Becomes {
        /// `EINVAL`: the name cannot be one NTFS component.
        Refused,
        /// An escaped component: no raw `:`, `\`, control character or
        /// wildcard, no raw trailing `.` or space, and it reads back as the
        /// name.
        Escaped,
        /// Exactly these units, which read back as the name.
        Units(&'static [u16]),
    }

    #[test]
    fn a_guest_name_is_escaped_into_one_component_or_refused() {
        use Becomes::{Escaped, Refused, Units};
        let table: &[(&[u8], Becomes)] = &[
            // The structural refusals.
            (b"", Refused),
            (b".", Refused),
            (b"..", Refused),
            (b"a/b", Refused),
            (b"/etc", Refused),
            (b"a/", Refused),
            (b"/", Refused),
            // The device names, in any case, with any extension.
            (b"CON", Refused),
            (b"con", Refused),
            (b"Con.txt", Refused),
            (b"CON .txt", Refused),
            (b"PRN", Refused),
            (b"AUX", Refused),
            (b"aux.c", Refused),
            (b"NUL", Refused),
            (b"nul.txt", Refused),
            (b"nul.tar.gz", Refused),
            (b"COM0", Refused),
            (b"COM1", Refused),
            (b"COM1.log", Refused),
            (b"LPT9", Refused),
            ("COM\u{b9}".as_bytes(), Refused),
            ("lpt\u{b3}.log".as_bytes(), Refused),
            // Bytes that are not UTF-8, and a NUL.
            (b"\xff", Refused),
            (b"a\xc3", Refused),
            (b"\xc3\x28", Refused),
            (b"\xff\0", Refused),
            (b"a\0b", Refused),
            // A name in the escape range would read back as another name:
            // `a:`, `a.` and `a `.
            ("a\u{F03A}".as_bytes(), Refused),
            ("a\u{F02E}".as_bytes(), Refused),
            ("a\u{F020}".as_bytes(), Refused),
            // A separator, a drive, a stream or a UNC prefix is escaped into
            // the one component, never refused.
            (b"a\\b", Units(&[0x61, 0xF05C, 0x62])),
            (b"a:b", Units(&[0x61, 0xF03A, 0x62])),
            (b"a:s", Units(&[0x61, 0xF03A, 0x73])),
            (b"a\x01", Units(&[0x61, 0xF001])),
            (b"a\\", Escaped),
            (b"\\", Escaped),
            (b"C:", Escaped),
            (b"C:x", Escaped),
            (b"C:\\x", Escaped),
            (b"\\x", Escaped),
            (b"\\\\server\\share", Escaped),
            (b"\\\\?\\C:\\x", Escaped),
            (b"\\??\\C:\\x", Escaped),
            (b"..\\x", Escaped),
            (b"x\\..", Escaped),
            (b"..\\..\\Windows", Escaped),
            (b"file.txt:stream", Escaped),
            (b"a:stream:$DATA", Escaped),
            (b"a::$DATA", Escaped),
            (b"f.txt::$DATA", Escaped),
            // Control characters and wildcards.
            (b"a\tb", Escaped),
            (b"a\nb", Escaped),
            (b"\x1f", Escaped),
            (b"\x01\x1f", Escaped),
            (b"a*", Escaped),
            (b"a?", Escaped),
            (b"a<b", Escaped),
            (b"a>b", Escaped),
            (b"a\"b", Escaped),
            (b"a|b", Escaped),
            (b"a*?<>\"|", Escaped),
            // The trailing run of `.` and ` `, which Win32 would drop.
            (b"a.", Units(&[0x61, 0xF02E])),
            (b"a ", Units(&[0x61, 0xF020])),
            (b" ", Units(&[0xF020])),
            (b"name. ", Escaped),
            (b"x...", Escaped),
            (b"...", Escaped),
            // An interior escape-range unit is itself, and so is a private-use
            // character outside the table.
            ("a\u{F02E}b".as_bytes(), Units(&[0x61, 0xF02E, 0x62])),
            ("a\u{F041}".as_bytes(), Units(&[0x61, 0xF041])),
            // Ordinary names are themselves, an 8.3-shaped one included: the
            // spelling check after an open is what refuses an alias.
            (
                b"README.md",
                Units(&[0x52, 0x45, 0x41, 0x44, 0x4D, 0x45, 0x2E, 0x6D, 0x64]),
            ),
            (b"a.b c", Units(&[0x61, 0x2E, 0x62, 0x20, 0x63])),
            (b"...x", Units(&[0x2E, 0x2E, 0x2E, 0x78])),
            (b"node_modules", Escaped),
            (b".gitignore", Escaped),
            (b"a b", Escaped),
            ("\u{fc}n\u{ef}code".as_bytes(), Escaped),
            ("\u{1F600}".as_bytes(), Escaped),
            (b"con1", Escaped),
            (b"COMMIT_EDITMSG", Escaped),
            (b"nul-terminated", Escaped),
            (b"FILENA~1", Escaped),
        ];
        // The limit is 255 escaped units: an escape is one unit, and a
        // character outside the BMP two.
        let long: Vec<(Vec<u8>, bool)> = vec![
            ("a".repeat(255).into_bytes(), true),
            ("a".repeat(256).into_bytes(), false),
            (":".repeat(255).into_bytes(), true),
            (":".repeat(256).into_bytes(), false),
            ("\u{1F600}".repeat(127).into_bytes(), true),
            ("\u{1F600}".repeat(128).into_bytes(), false),
        ];
        let rows = table
            .iter()
            .map(|(name, becomes)| (name.to_vec(), becomes))
            .chain(
                long.into_iter()
                    .map(|(name, fits)| (name, if fits { &Escaped } else { &Refused })),
            );
        for (name, becomes) in rows {
            let shown = String::from_utf8_lossy(&name).into_owned();
            let result = guest_name_to_nt(&name);
            let units = match becomes {
                Refused => {
                    assert_eq!(result, Err(EINVAL), "{shown:?} is refused");
                    continue;
                }
                Units(expected) => {
                    assert_eq!(result.as_deref(), Ok(*expected), "{shown:?}");
                    result.unwrap()
                }
                Escaped => result.unwrap_or_else(|e| panic!("{shown:?} refused: {e}")),
            };
            assert!(
                units.iter().all(|&u| u >= 0x20
                    && !matches!(u, 0x22 | 0x2A | 0x3A | 0x3C | 0x3E | 0x3F | 0x5C | 0x7C)),
                "{shown:?} -> {units:x?}"
            );
            assert!(!matches!(units.last(), Some(0x2E | 0x20)), "{shown:?}");
            assert!(component_round_trips(&units), "{shown:?}");
            assert_eq!(nt_name_to_guest(&units), Some(name.clone()), "{shown:?}");
            assert_eq!(
                check_guest_name(&name).map(str::as_bytes),
                Ok(&name[..]),
                "{shown:?}"
            );
        }
        // The escape-range names pass the structural check; only the round
        // trip refuses them.
        assert!(check_guest_name("a\u{F03A}".as_bytes()).is_ok());
    }

    #[test]
    fn a_host_name_is_listed_only_when_a_guest_name_escapes_to_it() {
        // The units, whether they round-trip, and the guest name they list as.
        type Row = (Vec<u16>, bool, Option<&'static [u8]>);
        let table: &[Row] = &[
            (wide("ordinary.txt"), true, Some(b"ordinary.txt")),
            (wide("a\u{fc}"), true, Some("a\u{fc}".as_bytes())),
            (wide("...x"), true, Some(b"...x")),
            (vec![0x66, 0xF02E], true, Some(b"f.")),
            (vec![0xF02E, 0xF02E, 0xF02E], true, Some(b"...")),
            // The dot entries, which the request layer makes itself.
            (wide("."), false, None),
            (wide(".."), false, None),
            // Escaped forms that round-trip but unescape to a dot entry or
            // a name with a NUL: only the structural check keeps them out.
            (vec![0xF02E], true, None),
            (vec![0xF02E, 0xF02E], true, None),
            (vec![0x61, 0xF000], true, None),
            (vec![0xF000], true, None),
            (vec![], true, None),
            // What no guest name escapes to: a raw trailing `.` or space as
            // WSL or an NT call stores it, a raw control character, and
            // UTF-16 that is not valid.
            (wide("foo."), false, None),
            (wide("foo "), false, None),
            (wide("..."), false, None),
            (vec![0x61, 0x01], false, None),
            (vec![0x61, 0xD800], false, None),
            (vec![0xDC00], false, None),
        ];
        for (units, round_trips, guest) in table {
            assert_eq!(component_round_trips(units), *round_trips, "{units:x?}");
            assert_eq!(
                nt_name_to_guest(units).as_deref(),
                *guest,
                "{units:x?} lists as"
            );
        }
        assert!(unescaped_is_one_component("a.b"));
        assert!(!unescaped_is_one_component("a/b"));
    }

    #[test]
    fn escape_component_escapes_the_illegal_and_the_trailing_run_only() {
        let table: &[(&str, Vec<u16>)] = &[
            (":", vec![0xF03A]),
            ("\\", vec![0xF05C]),
            ("\u{0}", vec![0xF000]),
            ("a/b", wide("a/b")),
            ("a.", vec![0x61, 0xF02E]),
            ("a ", vec![0x61, 0xF020]),
            ("x. .", vec![0x78, 0xF02E, 0xF020, 0xF02E]),
            ("a.b c", wide("a.b c")),
            ("...x", wide("...x")),
        ];
        for (text, units) in table {
            assert_eq!(&escape_component(text), units, "{text:?}");
        }
        assert_eq!(unescape_component(&[0x61, 0xF02E]).as_deref(), Some("a."));
    }

    #[test]
    fn invalid_root_id_error_names_the_root_and_the_id() {
        let msg = invalid_root_id_error("D:\\share");
        assert!(
            msg.contains("D:\\share") && msg.contains("invalid file id"),
            "{msg}"
        );
    }

    #[test]
    fn ea_status_maps_to_errno() {
        assert_eq!(ea_errno(STATUS_EAS_NOT_SUPPORTED), EOPNOTSUPP);
        assert_eq!(ea_errno(STATUS_ACCESS_DENIED), EACCES);
    }

    #[test]
    fn metadata_volume_error_names_the_volume_and_the_key() {
        let msg = metadata_volume_error("D:\\share", "t");
        assert!(
            msg.contains("D:\\share") && msg.contains("metadata=on"),
            "{msg}"
        );
    }

    #[test]
    fn classify_sorts_an_entry_and_needs_follow_only_an_in_place_tag() {
        let rp = FILE_ATTRIBUTE_REPARSE_POINT;
        let dir = FILE_ATTRIBUTE_DIRECTORY;
        // (attributes, tag, what the guest sees, whether an open follows it)
        let table = [
            (dir, 0, EntryKind::Directory, false),
            (FILE_ATTRIBUTE_ARCHIVE, 0, EntryKind::File, false),
            (FILE_ATTRIBUTE_NORMAL, 0, EntryKind::File, false),
            (FILE_ATTRIBUTE_READONLY, 0, EntryKind::File, false),
            // The tag means nothing without the reparse attribute.
            (dir, IO_REPARSE_TAG_MOUNT_POINT, EntryKind::Directory, false),
            (
                FILE_ATTRIBUTE_ARCHIVE,
                IO_REPARSE_TAG_CLOUD,
                EntryKind::File,
                false,
            ),
            // Both symlink tags are the guest's symlink, a directory one too.
            (rp, IO_REPARSE_TAG_SYMLINK, EntryKind::Symlink, false),
            (dir | rp, IO_REPARSE_TAG_SYMLINK, EntryKind::Symlink, false),
            (rp, IO_REPARSE_TAG_LX_SYMLINK, EntryKind::Symlink, false),
            // A junction, a mount point and any unknown surrogate tag lead
            // elsewhere.
            (
                dir | rp,
                IO_REPARSE_TAG_MOUNT_POINT,
                EntryKind::Refused,
                false,
            ),
            (rp, 0xA000_1234, EntryKind::Refused, false),
            (rp, IO_REPARSE_TAG_NAME_SURROGATE, EntryKind::Refused, false),
            // A tag with the surrogate bit clear keeps the data in place.
            (rp, IO_REPARSE_TAG_CLOUD, EntryKind::File, true),
            (rp, IO_REPARSE_TAG_CLOUD_6, EntryKind::File, true),
            (rp, 0x8000_1234, EntryKind::File, true),
            (rp, IO_REPARSE_TAG_APPEXECLINK, EntryKind::File, true),
            (rp, IO_REPARSE_TAG_WOF, EntryKind::File, true),
            (dir | rp, IO_REPARSE_TAG_DEDUP, EntryKind::Directory, true),
        ];
        for (attributes, tag, kind, follow) in table {
            assert_eq!(classify(attributes, tag), kind, "{attributes:#x} {tag:#x}");
            assert_eq!(
                needs_follow(attributes, tag),
                follow,
                "{attributes:#x} {tag:#x}"
            );
        }
    }

    #[test]
    fn lx_attr_encodes_four_records_padded_to_four() {
        let eas = encode_lx_attr(1000, 100, S_IFREG | 0o644);
        // 8 header bytes, a 6-byte name, its NUL and a 4-byte value are 19
        // bytes, padded to 20; hvi's 8-byte name makes 21, padded to 24.
        assert_eq!(eas.len(), 84);
        let mut start = 0;
        for (index, (name, value)) in [
            (&LX_EA_UID[..], 1000u32),
            (&LX_EA_GID[..], 100),
            (&LX_EA_MODE[..], S_IFREG | 0o644),
            (&HVI_EA_MODE[..], S_IFREG | 0o644),
        ]
        .into_iter()
        .enumerate()
        {
            let length = (8 + name.len() + 1 + 4).next_multiple_of(4);
            let record = &eas[start..start + length];
            let next = u32::from_ne_bytes(record[0..4].try_into().unwrap());
            let expected_next = if index == 3 { 0 } else { length as u32 };
            assert_eq!(next, expected_next, "record {index}");
            assert_eq!(record[4], 0, "Flags");
            assert_eq!(usize::from(record[5]), name.len(), "EaNameLength");
            assert_eq!(
                u16::from_ne_bytes([record[6], record[7]]),
                4,
                "EaValueLength"
            );
            let name_end = 8 + name.len();
            assert_eq!(&record[8..name_end], name);
            assert_eq!(record[name_end], 0, "the name's NUL");
            assert_eq!(
                record[name_end + 1..name_end + 5],
                value.to_ne_bytes(),
                "native-endian"
            );
            assert!(record[name_end + 5..].iter().all(|&b| b == 0), "padding");
            start += length;
        }
    }

    fn ea_word(eas: &[u8], wanted: &[u8]) -> Option<u32> {
        let mut offset = 0;
        loop {
            let record = &eas[offset..];
            let name_len = usize::from(record[5]);
            if &record[8..8 + name_len] == wanted {
                let at = 8 + name_len + 1;
                return Some(u32::from_ne_bytes(record[at..at + 4].try_into().unwrap()));
            }
            let next = u32::from_ne_bytes(record[0..4].try_into().unwrap()) as usize;
            if next == 0 {
                return None;
            }
            offset += next;
        }
    }

    #[test]
    fn lx_mode_never_carries_setuid_or_setgid_and_the_guest_reads_them_back() {
        let mode = S_IFREG | 0o6755;
        let eas = encode_lx_attr(0, 0, mode);
        assert_eq!(
            ea_word(&eas, LX_EA_MODE),
            Some(S_IFREG | 0o755),
            "what WSL reads has no setuid or setgid"
        );
        assert_eq!(ea_word(&eas, HVI_EA_MODE), Some(mode));
        let attr = decode_lx_attr(&eas, EntryKind::File).unwrap();
        assert_eq!(attr.mode, mode, "the guest reads back the mode it set");
        // The sticky bit is WSL's to read, and it is harmless.
        let sticky = encode_lx_attr(0, 0, S_IFDIR | 0o1777);
        assert_eq!(ea_word(&sticky, LX_EA_MODE), Some(S_IFDIR | 0o1777));
    }

    #[test]
    fn a_stale_hvi_mode_adds_nothing_once_lx_mode_changed() {
        // hvi stored 04755, then WSL chmod'd the file to 0644: $LXMOD alone
        // changed, and the setuid bit must not come back.
        let mut eas = encode_lx_attr(0, 0, S_IFREG | 0o4755);
        let lx_at = 20 + 20 + 8 + LX_EA_MODE.len() + 1;
        eas[lx_at..lx_at + 4].copy_from_slice(&(S_IFREG | 0o644).to_ne_bytes());
        let attr = decode_lx_attr(&eas, EntryKind::File).unwrap();
        assert_eq!(attr.mode, S_IFREG | 0o644);
        // Without hvi's EA the WSL mode stands as it is, its own setuid bit
        // included.
        let wsl_only = &encode_lx_attr(0, 0, S_IFREG | 0o755)[..60];
        let mut wsl_only = wsl_only.to_vec();
        wsl_only[40..44].copy_from_slice(&0u32.to_ne_bytes());
        wsl_only[55..59].copy_from_slice(&(S_IFREG | 0o4755).to_ne_bytes());
        let attr = decode_lx_attr(&wsl_only, EntryKind::File).unwrap();
        assert_eq!(attr.mode, S_IFREG | 0o4755);
    }

    #[test]
    fn lx_attr_decodes_what_it_encoded() {
        for (kind, mode) in [
            (EntryKind::File, S_IFREG | 0o4755),
            (EntryKind::Directory, S_IFDIR | 0o1777),
            (EntryKind::Symlink, S_IFLNK | 0o777),
        ] {
            let attr = decode_lx_attr(&encode_lx_attr(1000, 100, mode), kind)
                .expect("all three are stored");
            assert_eq!((attr.mode, attr.uid, attr.gid), (mode, 1000, 100));
        }
        assert!(
            decode_lx_attr(&encode_lx_attr(0, 0, S_IFREG | 0o644), EntryKind::Refused).is_none(),
            "a refused entry has no mode"
        );
    }

    #[test]
    fn lx_attr_drops_a_mode_of_the_wrong_type() {
        let directory_mode = encode_lx_attr(0, 0, S_IFDIR | 0o755);
        assert!(decode_lx_attr(&directory_mode, EntryKind::File).is_none());
        assert!(decode_lx_attr(&directory_mode, EntryKind::Symlink).is_none());
        let fifo = encode_lx_attr(0, 0, 0o010000 | 0o644);
        assert!(decode_lx_attr(&fifo, EntryKind::File).is_none(), "a FIFO");
        let stray_bit = encode_lx_attr(0, 0, S_IFREG | 0o644 | 0x8000_0000);
        assert!(
            decode_lx_attr(&stray_bit, EntryKind::File).is_none(),
            "a bit outside the type and 0o7777"
        );
        let unset_uid = encode_lx_attr(u32::MAX, 0, S_IFREG | 0o644);
        assert!(decode_lx_attr(&unset_uid, EntryKind::File).is_none());
        let eas = encode_lx_attr(0, 0, S_IFREG | 0o644);
        assert!(
            decode_lx_attr(&eas[..50], EntryKind::File).is_none(),
            "a list cut short"
        );
    }

    #[test]
    fn lx_attr_ignores_unknown_eas() {
        // A user EA first, then the three WSL ones.
        let mut eas = Vec::new();
        eas.extend_from_slice(&16u32.to_ne_bytes());
        eas.extend_from_slice(&[0, 3]);
        eas.extend_from_slice(&3u16.to_ne_bytes());
        eas.extend_from_slice(b"FOO\0abc");
        eas.push(0);
        assert_eq!(eas.len(), 16);
        eas.extend_from_slice(&encode_lx_attr(7, 8, S_IFREG | 0o600));
        let attr = decode_lx_attr(&eas, EntryKind::File).expect("the WSL EAs are found");
        assert_eq!((attr.mode, attr.uid, attr.gid), (S_IFREG | 0o600, 7, 8));
        assert!(
            decode_lx_attr(&eas[..16], EntryKind::File).is_none(),
            "a list with no WSL EA stores nothing"
        );
    }

    #[test]
    fn lx_attr_access_adds_write_ea_only_for_a_write() {
        assert_eq!(lx_attr_access(false), FILE_READ_EA | SYNCHRONIZE);
        assert_eq!(lx_attr_access(false), 0x10_0008);
        assert_eq!(
            lx_attr_access(true),
            FILE_READ_EA | FILE_WRITE_EA | SYNCHRONIZE
        );
        assert_eq!(lx_attr_access(true), 0x10_0018);
    }

    #[test]
    fn volume_stores_lx_attr_needs_the_ea_bit() {
        assert!(volume_stores_lx_attr(0x0080_0000));
        // NTFS's usual attribute word has the bit among others.
        assert!(volume_stores_lx_attr(0x03e7_00ff));
        assert!(!volume_stores_lx_attr(0));
        assert!(!volume_stores_lx_attr(0x03e7_00ff & !0x0080_0000));
    }

    #[test]
    fn same_identity_detects_a_swapped_entry() {
        let mut id = [0u8; 16];
        id[0] = 7;
        let mut other = id;
        other[0] = 8;
        assert!(same_identity((1, id), (1, id)));
        assert!(!same_identity((1, id), (1, other)), "another file");
        assert!(!same_identity((1, id), (2, id)), "another volume");
    }

    #[test]
    fn a_short_name_shaped_component_is_accepted() {
        // A file may be named `FILENA~1` in its own right. When the name is
        // only the 8.3 alias of a long one, the spelling check after the open
        // refuses it: the normalized name is the long one.
        assert_eq!(check_guest_name(b"FILENA~1"), Ok("FILENA~1"));
        let requested = guest_name_to_nt(b"FILENA~1").unwrap();
        assert!(!spelled_as_requested(
            &requested,
            &wide(r"\share\filename-long.txt")
        ));
        assert!(spelled_as_requested(&requested, &wide(r"\share\FILENA~1")));
    }

    #[test]
    fn a_name_reaches_only_the_entry_spelled_exactly_so() {
        let requested = guest_name_to_nt(b"xt_connmark.h").unwrap();
        assert!(spelled_as_requested(
            &requested,
            &wide(r"\src\include\xt_connmark.h")
        ));
        assert!(
            !spelled_as_requested(&requested, &wide(r"\src\include\xt_CONNMARK.h")),
            "another case is another name"
        );
        assert!(
            !spelled_as_requested(&requested, &wide(r"\src\include\xt_connmark.h2")),
            "a longer name"
        );
        // The comparison is on the escaped form, so an escaped name matches
        // what NTFS stored for it.
        let escaped = guest_name_to_nt(b"a:b.").unwrap();
        let mut stored = wide(r"\d\");
        stored.extend_from_slice(&escaped);
        assert!(spelled_as_requested(&escaped, &stored));
        assert!(!spelled_as_requested(&escaped, &wide(r"\d\a:b.")));
        // A path with no separator is its own last component.
        assert_eq!(last_component(&wide("x")), wide("x"));
        assert_eq!(last_component(&wide(r"\")), wide(""));
    }

    #[test]
    fn a_respelled_open_is_enoent_and_a_respelled_create_eexist() {
        assert_eq!(spelling_mismatch_errno(FILE_OPEN), ENOENT);
        assert_eq!(spelling_mismatch_errno(FILE_OPEN_IF), EEXIST);
        assert_eq!(spelling_mismatch_errno(FILE_CREATE), EEXIST);
        // FILE_OPENED (1) after FILE_OPEN_IF: an existing entry, checked.
        assert!(opened_existing(FILE_OPEN_IF, 1));
        assert!(opened_existing(FILE_OPEN, 1));
        assert!(
            !opened_existing(FILE_OPEN_IF, FILE_CREATED as usize),
            "a created entry has the name it was given"
        );
        assert!(
            !opened_existing(FILE_CREATE, 1),
            "FILE_CREATE never opens what was there"
        );
    }

    #[test]
    fn a_file_name_information_is_read_or_sized() {
        let mut bytes = 6u32.to_ne_bytes().to_vec();
        for unit in wide(r"\ab") {
            bytes.extend_from_slice(&unit.to_ne_bytes());
        }
        assert_eq!(
            parse_file_name_information(&bytes),
            Some(NameInfo::Name(wide(r"\ab")))
        );
        assert_eq!(
            parse_file_name_information(&bytes[..8]),
            Some(NameInfo::Needs(10)),
            "a buffer that holds part of the name"
        );
        assert_eq!(parse_file_name_information(&bytes[..3]), None);
        let mut odd = bytes.clone();
        odd[..4].copy_from_slice(&5u32.to_ne_bytes());
        assert_eq!(parse_file_name_information(&odd), None);
    }

    #[test]
    fn rename_target_of_sorts_what_the_new_name_reached() {
        use EntryKind::{Directory, File, Refused};
        assert_eq!(
            rename_target_of(false, true, true, File),
            RenameTarget::SourceRespelled
        );
        assert_eq!(
            rename_target_of(false, false, false, File),
            RenameTarget::Hidden,
            "another file under another spelling"
        );
        assert_eq!(
            rename_target_of(false, false, true, File),
            RenameTarget::Hidden,
            "another hard link of the source under another spelling"
        );
        assert_eq!(
            rename_target_of(true, true, true, File),
            RenameTarget::Source
        );
        assert_eq!(
            rename_target_of(true, false, true, File),
            RenameTarget::Source,
            "a hard link of the source"
        );
        assert_eq!(
            rename_target_of(true, false, false, Directory),
            RenameTarget::Entry(Directory)
        );
        assert_eq!(
            rename_target_of(true, false, false, Refused),
            RenameTarget::Hidden
        );
    }

    #[test]
    fn rename_plan_applies_the_linux_type_rules() {
        use EntryKind::{Directory, File, Symlink};
        let entry = RenameTarget::Entry;
        assert_eq!(
            rename_plan(File, RenameTarget::Absent, 0),
            Ok(RenamePlan::Move)
        );
        assert_eq!(
            rename_plan(Directory, RenameTarget::SourceRespelled, 0),
            Ok(RenamePlan::Move),
            "mv foo Foo"
        );
        assert_eq!(rename_plan(File, entry(File), 0), Ok(RenamePlan::Move));
        assert_eq!(rename_plan(Symlink, entry(File), 0), Ok(RenamePlan::Move));
        assert_eq!(rename_plan(File, entry(Symlink), 0), Ok(RenamePlan::Move));
        assert_eq!(rename_plan(File, entry(Directory), 0), Err(EISDIR));
        assert_eq!(rename_plan(Symlink, entry(Directory), 0), Err(EISDIR));
        assert_eq!(rename_plan(Directory, entry(File), 0), Err(ENOTDIR));
        assert_eq!(rename_plan(Directory, entry(Symlink), 0), Err(ENOTDIR));
        assert_eq!(
            rename_plan(Directory, entry(Directory), 0),
            Ok(RenamePlan::ReplaceDirectory)
        );
        assert_eq!(
            rename_plan(File, RenameTarget::Source, 0),
            Ok(RenamePlan::Nothing)
        );
        assert_eq!(rename_plan(File, RenameTarget::Hidden, 0), Err(EEXIST));
    }

    #[test]
    fn rename_plan_with_noreplace_refuses_any_entry_the_guest_sees() {
        let noreplace = RENAME_NOREPLACE;
        assert_eq!(
            rename_plan(EntryKind::File, RenameTarget::Absent, noreplace),
            Ok(RenamePlan::Move)
        );
        assert_eq!(
            rename_plan(EntryKind::File, RenameTarget::SourceRespelled, noreplace),
            Ok(RenamePlan::Move)
        );
        for target in [
            RenameTarget::Source,
            RenameTarget::Hidden,
            RenameTarget::Entry(EntryKind::File),
            RenameTarget::Entry(EntryKind::Directory),
        ] {
            assert_eq!(
                rename_plan(EntryKind::Directory, target, noreplace),
                Err(EEXIST),
                "{target:?}"
            );
        }
    }

    #[test]
    fn id_table_keeps_128_bit_ids_apart() {
        let id = |low: u64, high: u64| {
            let mut id = [0u8; 16];
            id[..8].copy_from_slice(&low.to_le_bytes());
            id[8..].copy_from_slice(&high.to_le_bytes());
            id
        };
        let mut table = IdTable::new();
        // Two ReFS ids with one low half: the first keeps it, the second is
        // given a number of its own.
        assert_eq!(table.inode(id(5, 1)), Some(5));
        let second = table.inode(id(5, 2)).unwrap();
        assert_ne!(second, 5);
        assert_eq!(second, u64::MAX - 1);
        // Asked again, each id has the number it was given.
        assert_eq!(table.inode(id(5, 1)), Some(5));
        assert_eq!(table.inode(id(5, 2)), Some(second));
        // An id whose low half is a number already handed out is not given it.
        let third = table.inode(id(u64::MAX - 1, 3)).unwrap();
        assert!(third != second && third != 5, "{third:#x}");
        assert_eq!(third, u64::MAX - 2);
        // The invalid id stays refused.
        assert_eq!(table.inode(id(u64::MAX, 0)), None);
        assert_eq!(table.inode(id(u64::MAX, u64::MAX)), None);
    }

    #[test]
    fn only_ntfs_ids_are_file_references() {
        let units = |s: &str| s.encode_utf16().collect::<Vec<u16>>();
        assert!(ids_are_file_references(&units("NTFS")));
        for name in ["ReFS", "FAT32", "exFAT", ""] {
            assert!(!ids_are_file_references(&units(name)), "{name}");
        }
    }

    fn utf16_bytes(text: &str) -> Vec<u8> {
        text.encode_utf16().flat_map(u16::to_le_bytes).collect()
    }

    /// A `REPARSE_DATA_BUFFER` with `flags`, the substitute name first in the
    /// path buffer and the print name after it.
    fn symlink_buffer(tag: u32, flags: u32, substitute: &str, print: &str) -> Vec<u8> {
        let sub = utf16_bytes(substitute);
        let prn = utf16_bytes(print);
        let mut data = Vec::new();
        data.extend_from_slice(&0u16.to_le_bytes());
        data.extend_from_slice(&(sub.len() as u16).to_le_bytes());
        data.extend_from_slice(&(sub.len() as u16).to_le_bytes());
        data.extend_from_slice(&(prn.len() as u16).to_le_bytes());
        data.extend_from_slice(&flags.to_le_bytes());
        data.extend_from_slice(&sub);
        data.extend_from_slice(&prn);
        let mut buf = Vec::new();
        buf.extend_from_slice(&tag.to_le_bytes());
        buf.extend_from_slice(&(data.len() as u16).to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf.extend_from_slice(&data);
        buf
    }

    #[test]
    fn nt_path_of_rewrites_a_verbatim_path() {
        assert_eq!(nt_path_of(r"\\?\C:\x"), Ok(wide(r"\??\C:\x")));
        assert_eq!(nt_path_of(r"C:\x"), Ok(wide(r"\??\C:\x")));
        assert_eq!(nt_path_of(r"c:\"), Ok(wide(r"\??\c:\")));
    }

    #[test]
    fn nt_path_of_refuses_a_relative_or_drive_relative_path() {
        for path in [
            "",
            "x",
            r"x\y",
            "C:",
            "C:x",
            r"C:x\y",
            r"\x",
            r"\\?\C:x",
            r"\\?\x",
            r"\\.\C:\x",
            r"\??\C:\x",
            "C:\\x\0",
            r"\\",
            r"\\\p",
        ] {
            assert_eq!(nt_path_of(path), Err(EINVAL), "{path:?}");
        }
    }

    #[test]
    fn nt_path_of_takes_a_device_path_below_globalroot() {
        assert_eq!(
            nt_path_of(r"\\?\GLOBALROOT\Device\HarddiskVolume6\gaps\share"),
            Ok(wide(r"\Device\HarddiskVolume6\gaps\share"))
        );
        for path in [
            r"\\?\GLOBALROOT",
            r"\\?\GLOBALROOT\",
            r"\\?\GLOBALROOT\Device",
            r"\\?\GLOBALROOT\Device\",
            r"\\?\GLOBALROOT\Device\HarddiskVolume6",
            r"\\?\GLOBALROOT\Device\\x",
            r"\\?\GLOBALROOT\??\C:\x",
            r"\\?\GLOBALROOTx\Device\d\x",
        ] {
            assert_eq!(nt_path_of(path), Err(EINVAL), "{path:?}");
        }
    }

    #[test]
    fn nt_path_of_keeps_a_unc_path() {
        assert_eq!(nt_path_of(r"\\?\UNC\s\p"), Ok(wide(r"\??\UNC\s\p")));
        assert_eq!(nt_path_of(r"\\s\p"), Ok(wide(r"\??\UNC\s\p")));
    }

    #[test]
    fn parse_symlink_reparse_reads_a_relative_target() {
        let buf = symlink_buffer(
            IO_REPARSE_TAG_SYMLINK,
            SYMLINK_FLAG_RELATIVE,
            r"..\dir\file",
            "label",
        );
        assert_eq!(parse_symlink_reparse(&buf), Ok(b"../dir/file".to_vec()));
    }

    #[test]
    fn parse_symlink_reparse_refuses_an_absolute_nt_target_with_eperm() {
        for target in [r"\??\C:\Users\x", r"\??\UNC\srv\share\p", r"C:\x"] {
            let buf = symlink_buffer(IO_REPARSE_TAG_SYMLINK, 0, target, target);
            assert_eq!(parse_symlink_reparse(&buf), Err(EPERM), "{target:?}");
        }
    }

    #[test]
    fn parse_symlink_reparse_refuses_a_rooted_or_drive_relative_target() {
        for target in [r"\tools\bin", r"C:tools", r"dir\f:stream"] {
            let buf = symlink_buffer(
                IO_REPARSE_TAG_SYMLINK,
                SYMLINK_FLAG_RELATIVE,
                target,
                target,
            );
            assert_eq!(parse_symlink_reparse(&buf), Err(EPERM), "{target:?}");
        }
    }

    #[test]
    fn parse_symlink_reparse_refuses_a_mount_point_buffer() {
        let buf = symlink_buffer(IO_REPARSE_TAG_MOUNT_POINT, 0, r"\??\C:\x", r"C:\x");
        assert_eq!(parse_symlink_reparse(&buf), Err(EINVAL));
    }

    #[test]
    fn parse_symlink_reparse_refuses_a_truncated_buffer() {
        let buf = symlink_buffer(IO_REPARSE_TAG_SYMLINK, SYMLINK_FLAG_RELATIVE, "target", "x");
        assert_eq!(parse_symlink_reparse(&[]), Err(EINVAL));
        assert_eq!(
            parse_symlink_reparse(&buf[..19]),
            Err(EINVAL),
            "no path buffer"
        );
        assert_eq!(
            parse_symlink_reparse(&buf[..buf.len() - 1]),
            Err(EINVAL),
            "data length past the buffer"
        );
        // A substitute name that runs past the path buffer.
        let mut long = buf.clone();
        long[10] = 0xF0;
        assert_eq!(parse_symlink_reparse(&long), Err(EINVAL));
        // An odd length.
        let mut odd = buf.clone();
        odd[10] = 5;
        assert_eq!(parse_symlink_reparse(&odd), Err(EINVAL));
        // An unpaired surrogate.
        let mut bad = symlink_buffer(IO_REPARSE_TAG_SYMLINK, SYMLINK_FLAG_RELATIVE, "ab", "");
        bad[20] = 0x00;
        bad[21] = 0xD8;
        assert_eq!(parse_symlink_reparse(&bad), Err(EINVAL));
    }

    #[test]
    fn rename_flags_refuses_exchange_and_whiteout() {
        assert_eq!(
            rename_flags(0),
            Ok(FILE_RENAME_REPLACE_IF_EXISTS
                | FILE_RENAME_POSIX_SEMANTICS
                | FILE_RENAME_IGNORE_READONLY_ATTRIBUTE)
        );
        for flags in [2, 4, 3, 5, 8, 0x8000_0000] {
            assert_eq!(rename_flags(flags), Err(EINVAL), "{flags:#x}");
        }
    }

    #[test]
    fn rename_onto_a_readonly_target_is_allowed() {
        // `chmod 444 f; mv t f` succeeds on Linux, so the replace must carry
        // the override, as `delete_disposition` does for unlink.
        assert_eq!(
            rename_flags(0).unwrap() & FILE_RENAME_IGNORE_READONLY_ATTRIBUTE,
            0x40
        );
    }

    #[test]
    fn rename_flags_honours_noreplace() {
        let flags = rename_flags(1).unwrap();
        assert_eq!(
            flags,
            FILE_RENAME_POSIX_SEMANTICS | FILE_RENAME_IGNORE_READONLY_ATTRIBUTE
        );
        assert_eq!(
            flags & FILE_RENAME_REPLACE_IF_EXISTS,
            0,
            "an existing target fails"
        );
        assert_ne!(flags & FILE_RENAME_POSIX_SEMANTICS, 0);
        assert_ne!(flags & FILE_RENAME_IGNORE_READONLY_ATTRIBUTE, 0);
    }

    #[test]
    fn delete_disposition_ignores_the_readonly_attribute() {
        assert_eq!(delete_disposition(), 0x13);
    }

    #[test]
    fn link_check_refuses_a_refused_entry_and_any_directory_attribute() {
        let dir = FILE_ATTRIBUTE_DIRECTORY;
        assert_eq!(link_check(EntryKind::Refused, 0), Err(ENOENT));
        assert_eq!(link_check(EntryKind::Refused, dir), Err(ENOENT));
        assert_eq!(link_check(EntryKind::Directory, dir), Err(EPERM));
        // An NT directory symlink has kind Symlink and the attribute.
        assert_eq!(link_check(EntryKind::Symlink, dir), Err(EPERM));
        assert_eq!(link_check(EntryKind::File, 0x20), Ok(()));
        assert_eq!(link_check(EntryKind::Symlink, 0x400), Ok(()));
    }

    #[test]
    fn plan_link_target_keeps_targets_that_would_read_back_changed_as_lx() {
        let lx = [
            &b"/abs"[..],
            b"",
            b".",
            b"..",
            b"./a",
            b"a/./b",
            b"a//b",
            b"a/",
            b"../a",
            b"a/..",
            b"a/CON",
        ];
        for target in lx {
            assert_eq!(plan_link_target(target), LinkPlan::Lx, "{target:?}");
        }
    }

    #[test]
    fn plan_link_target_escapes_the_pieces_of_an_nt_link() {
        let a = guest_name_to_nt(b"a").unwrap();
        let b = guest_name_to_nt(b"b:c").unwrap();
        assert_eq!(plan_link_target(b"a"), LinkPlan::Pieces(vec![a.clone()]));
        assert_eq!(
            plan_link_target(b"a/b:c"),
            LinkPlan::Pieces(vec![a, b.clone()])
        );
        assert!(!b.contains(&0x3A) && !b.contains(&0x5C));
    }

    #[test]
    fn unlink_check_refuses_a_directory_for_unlink_and_a_file_or_symlink_for_rmdir() {
        assert_eq!(unlink_check(EntryKind::Directory, false), Err(EISDIR));
        assert_eq!(unlink_check(EntryKind::File, true), Err(ENOTDIR));
        assert_eq!(unlink_check(EntryKind::Symlink, true), Err(ENOTDIR));
        assert_eq!(unlink_check(EntryKind::Refused, false), Err(ENOENT));
        assert_eq!(unlink_check(EntryKind::Refused, true), Err(ENOENT));
        assert_eq!(unlink_check(EntryKind::File, false), Ok(()));
        assert_eq!(unlink_check(EntryKind::Symlink, false), Ok(()));
        assert_eq!(unlink_check(EntryKind::Directory, true), Ok(()));
    }

    #[test]
    fn readonly_change_follows_the_owner_write_bit_on_files_only() {
        let ro = FILE_ATTRIBUTE_READONLY;
        assert_eq!(readonly_change(0x20, 0o444), Some(0x20 | ro));
        assert_eq!(readonly_change(0x20, 0o644), None, "already writable");
        assert_eq!(readonly_change(0x20 | ro, 0o755), Some(0x20));
        assert_eq!(readonly_change(0x20 | ro, 0o400), None, "already read-only");
        assert_eq!(readonly_change(0x20, 0o077), Some(0x20 | ro));
        assert_eq!(readonly_change(FILE_ATTRIBUTE_DIRECTORY, 0o500), None);
        assert_eq!(
            readonly_change(FILE_ATTRIBUTE_DIRECTORY | ro, 0o700),
            None,
            "a directory keeps its attributes"
        );
    }

    #[test]
    fn statfs_of_saturates() {
        assert_eq!(statfs_of(100, 40, 30, 8, 512), (100, 40, 30, 4096, 4096));
        assert_eq!(
            statfs_of(u64::MAX, u64::MAX, u64::MAX, u32::MAX, u32::MAX),
            (u64::MAX, u64::MAX, u64::MAX, u32::MAX, u32::MAX)
        );
        assert_eq!(
            statfs_of(10, 20, 30, 0, 0),
            (10, 10, 10, 1, 1),
            "never a zero unit, never more free than total"
        );
    }

    #[test]
    fn parse_symlink_reparse_refuses_an_escaped_dot_entry_or_nul_component() {
        for target in [
            "a\\\u{F02E}\\b",
            "\u{F02E}\u{F02E}\\etc",
            "x\\\u{F02E}\u{F02E}",
            "a\u{F000}b",
            "a/b",
        ] {
            let buf = symlink_buffer(
                IO_REPARSE_TAG_SYMLINK,
                SYMLINK_FLAG_RELATIVE,
                target,
                "label",
            );
            assert_eq!(parse_symlink_reparse(&buf), Err(EINVAL), "{target:?}");
        }
        // A raw `.` and `..` are the link's own, as `mklink` writes them.
        let buf = symlink_buffer(
            IO_REPARSE_TAG_SYMLINK,
            SYMLINK_FLAG_RELATIVE,
            r".\..\lib",
            "label",
        );
        assert_eq!(parse_symlink_reparse(&buf), Ok(b"./../lib".to_vec()));
        // An escaped trailing dot inside a longer name is that name's own.
        let buf = symlink_buffer(
            IO_REPARSE_TAG_SYMLINK,
            SYMLINK_FLAG_RELATIVE,
            "a\u{F02E}\\b",
            "label",
        );
        assert_eq!(parse_symlink_reparse(&buf), Ok(b"a./b".to_vec()));
    }

    #[test]
    fn open_options_always_carry_open_reparse_point() {
        let mut checked = 0;
        for access in [LINUX_O_RDONLY, LINUX_O_WRONLY, LINUX_O_RDWR] {
            for create in [false, true] {
                for excl in [0, LINUX_O_EXCL] {
                    for trunc in [0, LINUX_O_TRUNC] {
                        for directory in [false, true] {
                            let flags = access | excl | trunc;
                            let result = open_options(flags, create, directory);
                            if directory && access != LINUX_O_RDONLY {
                                assert_eq!(result, Err(EISDIR), "{flags:#x} {create}");
                                continue;
                            }
                            let open = result.unwrap_or_else(|e| {
                                panic!("{flags:#x} create {create} dir {directory}: {e}")
                            });
                            assert_ne!(open.options & FILE_OPEN_REPARSE_POINT, 0);
                            assert_ne!(open.options & FILE_SYNCHRONOUS_IO_NONALERT, 0);
                            assert_eq!(open.options & FILE_DIRECTORY_FILE != 0, directory);
                            assert_eq!(open.options & FILE_NON_DIRECTORY_FILE != 0, !directory);
                            assert!(
                                [FILE_OPEN, FILE_CREATE, FILE_OPEN_IF].contains(&open.disposition),
                                "no disposition overwrites or supersedes: {open:?}"
                            );
                            assert_eq!(open.share, FILE_SHARE_ALL);
                            checked += 1;
                        }
                    }
                }
            }
        }
        assert_eq!(checked, 32, "24 file opens and 8 read-only directory opens");
        assert_eq!(open_options(LINUX_O_ACCMODE, false, false), Err(EINVAL));
    }

    #[test]
    fn exclusive_create_uses_file_create() {
        let disposition = |flags, create| open_options(flags, create, false).unwrap().disposition;
        assert_eq!(
            disposition(LINUX_O_WRONLY | LINUX_O_EXCL, true),
            FILE_CREATE
        );
        assert_eq!(disposition(LINUX_O_WRONLY, true), FILE_OPEN_IF);
        assert_eq!(
            disposition(LINUX_O_WRONLY | LINUX_O_TRUNC, true),
            FILE_OPEN_IF,
            "the caller truncates after the open"
        );
        assert_eq!(
            disposition(LINUX_O_WRONLY | LINUX_O_EXCL, false),
            FILE_OPEN,
            "O_EXCL means nothing without a create"
        );
        assert_eq!(disposition(LINUX_O_RDONLY, false), FILE_OPEN);
        assert_eq!(
            open_options(LINUX_O_RDONLY | LINUX_O_EXCL, true, true)
                .unwrap()
                .disposition,
            FILE_CREATE,
            "mkdir creates exclusively"
        );
    }

    #[test]
    fn append_drops_write_data() {
        let access = |flags| open_options(flags, false, false).unwrap().access;
        let append = access(LINUX_O_WRONLY | LINUX_O_APPEND);
        assert_ne!(append & FILE_APPEND_DATA, 0);
        assert_eq!(append & FILE_WRITE_DATA, 0, "every write lands at the end");

        let write = access(LINUX_O_RDWR);
        assert_ne!(write & FILE_WRITE_DATA, 0);
        assert_ne!(write & FILE_APPEND_DATA, 0);
        assert_ne!(write & FILE_WRITE_ATTRIBUTES, 0);
        assert_ne!(write & FILE_READ_DATA, 0);

        let read = access(LINUX_O_RDONLY);
        assert_eq!(
            read,
            FILE_READ_DATA | FILE_READ_ATTRIBUTES | FILE_READ_EA | SYNCHRONIZE
        );

        let dir = open_options(LINUX_O_RDONLY, false, true).unwrap().access;
        assert_eq!(
            dir,
            FILE_LIST_DIRECTORY | FILE_TRAVERSE | FILE_READ_ATTRIBUTES | SYNCHRONIZE
        );
    }

    #[test]
    fn readonly_attribute_clears_write_bits() {
        assert_eq!(
            synthesize_mode(EntryKind::File, FILE_ATTRIBUTE_READONLY),
            S_IFREG | 0o555
        );
        assert_eq!(
            synthesize_mode(
                EntryKind::Directory,
                FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_READONLY
            ),
            S_IFDIR | 0o755,
            "a read-only directory is writable on Windows"
        );
    }

    #[test]
    fn files_and_dirs_are_0755() {
        assert_eq!(synthesize_mode(EntryKind::File, 0x20), 0o100755);
        assert_eq!(
            synthesize_mode(EntryKind::Directory, FILE_ATTRIBUTE_DIRECTORY),
            0o40755
        );
        assert_eq!(
            synthesize_mode(EntryKind::Symlink, FILE_ATTRIBUTE_REPARSE_POINT),
            S_IFLNK | 0o777
        );
        assert_eq!(
            synthesize_mode(EntryKind::Refused, FILE_ATTRIBUTE_REPARSE_POINT),
            0
        );
    }

    #[test]
    fn inode_is_the_low_half_and_only_the_invalid_id_is_refused() {
        let mut id = [0u8; 16];
        id[..8].copy_from_slice(&42u64.to_le_bytes());
        assert_eq!(inode_of(0xABCD, id), Some((0xABCD, 42)));
        // A high half is not refused: the inode is the low half, as lxutil's.
        // Only an NTFS id, whose high half is zero, is given this rule; any
        // other goes through `IdTable`.
        let mut a = [0u8; 16];
        a[..8].copy_from_slice(&2u64.to_le_bytes());
        a[8..].copy_from_slice(&1u64.to_le_bytes());
        let mut b = [0u8; 16];
        b[..8].copy_from_slice(&1u64.to_le_bytes());
        b[8..].copy_from_slice(&2u64.to_le_bytes());
        assert_eq!(inode_of(0xABCD, a), Some((0xABCD, 2)));
        assert_eq!(inode_of(0xABCD, b), Some((0xABCD, 1)));
        // The invalid id is all ones in the low half, on any high half.
        let mut invalid = [0u8; 16];
        invalid[..8].copy_from_slice(&u64::MAX.to_le_bytes());
        assert_eq!(inode_of(0xABCD, invalid), None);
        invalid[8..].copy_from_slice(&7u64.to_le_bytes());
        assert_eq!(inode_of(0xABCD, invalid), None);
    }

    #[test]
    fn filetime_round_trips_and_clamps_before_1970() {
        assert_eq!(filetime_to_unix(FILETIME_UNIX_EPOCH), (0, 0));
        assert_eq!(filetime_to_unix(FILETIME_UNIX_EPOCH + 1), (0, 100));
        assert_eq!(
            filetime_to_unix(FILETIME_UNIX_EPOCH + 10_000_000 * 1_700_000_000 + 1_234_567),
            (1_700_000_000, 123_456_700)
        );
        assert_eq!(unix_to_filetime(0, 0), FILETIME_UNIX_EPOCH);
        let ft = unix_to_filetime(1_700_000_000, 123_456_789);
        assert_eq!(
            filetime_to_unix(ft),
            (1_700_000_000, 123_456_700),
            "to 100 ns"
        );

        assert_eq!(filetime_to_unix(0), (0, 0), "a time NTFS did not record");
        assert_eq!(filetime_to_unix(-5), (0, 0));
        assert_eq!(filetime_to_unix(FILETIME_UNIX_EPOCH - 10_000_000), (0, 0));
        assert_eq!(unix_to_filetime(-1, 0), FILETIME_UNIX_EPOCH);
        assert_eq!(unix_to_filetime(i64::MIN, 999_999_999), FILETIME_UNIX_EPOCH);
    }

    #[test]
    fn win32_and_ntstatus_tables_map_and_default_to_eio() {
        let win32 = [
            (ERROR_FILE_NOT_FOUND, ENOENT),
            (ERROR_PATH_NOT_FOUND, ENOENT),
            (ERROR_ACCESS_DENIED, EACCES),
            (ERROR_FILE_EXISTS, EEXIST),
            (ERROR_ALREADY_EXISTS, EEXIST),
            (ERROR_DIR_NOT_EMPTY, ENOTEMPTY),
            (ERROR_DIRECTORY, ENOTDIR),
            (ERROR_SHARING_VIOLATION, EBUSY),
            (ERROR_DISK_FULL, ENOSPC),
            (ERROR_INVALID_NAME, EINVAL),
            (ERROR_FILENAME_EXCED_RANGE, ENAMETOOLONG),
            (ERROR_TOO_MANY_OPEN_FILES, EMFILE),
            (ERROR_NOT_SAME_DEVICE, EXDEV),
            (ERROR_WRITE_PROTECT, EROFS),
            (ERROR_INVALID_PARAMETER, EINVAL),
            (ERROR_NOT_SUPPORTED, EOPNOTSUPP),
            (ERROR_LOCK_VIOLATION, EAGAIN),
            (ERROR_CANT_RESOLVE_FILENAME, ELOOP),
            (ERROR_FILE_TOO_LARGE, EFBIG),
            (ERROR_PRIVILEGE_NOT_HELD, EPERM),
            (ERROR_DELETE_PENDING, ENOENT),
        ];
        for (code, errno) in win32 {
            assert_eq!(win32_errno(code), errno, "Win32 {code}");
        }
        assert_eq!(win32_errno(0), EIO);
        assert_eq!(win32_errno(9999), EIO);

        let nt = [
            (STATUS_OBJECT_NAME_NOT_FOUND, ENOENT),
            (STATUS_OBJECT_PATH_NOT_FOUND, ENOENT),
            (STATUS_ACCESS_DENIED, EACCES),
            (STATUS_OBJECT_NAME_COLLISION, EEXIST),
            (STATUS_DIRECTORY_NOT_EMPTY, ENOTEMPTY),
            (STATUS_NOT_A_DIRECTORY, ENOTDIR),
            (STATUS_FILE_IS_A_DIRECTORY, EISDIR),
            (STATUS_SHARING_VIOLATION, EBUSY),
            (STATUS_DISK_FULL, ENOSPC),
            (STATUS_OBJECT_NAME_INVALID, EINVAL),
            (STATUS_NAME_TOO_LONG, ENAMETOOLONG),
            (STATUS_TOO_MANY_OPENED_FILES, EMFILE),
            (STATUS_NOT_SAME_DEVICE, EXDEV),
            (STATUS_MEDIA_WRITE_PROTECTED, EROFS),
            (STATUS_INVALID_PARAMETER, EINVAL),
            (STATUS_NOT_SUPPORTED, EOPNOTSUPP),
            (STATUS_REPARSE_POINT_ENCOUNTERED, ELOOP),
            (STATUS_IO_REPARSE_TAG_NOT_HANDLED, ELOOP),
            (STATUS_DELETE_PENDING, ENOENT),
            (STATUS_CANNOT_DELETE, EACCES),
        ];
        for (status, errno) in nt {
            assert_eq!(ntstatus_errno(status), errno, "NTSTATUS {status:#x}");
        }
        assert_eq!(
            ntstatus_errno(STATUS_UNSUCCESSFUL),
            EIO,
            "STATUS_UNSUCCESSFUL"
        );
        assert_eq!(ntstatus_errno(0), EIO);
    }

    #[test]
    fn lx_symlink_reparse_round_trips() {
        for target in [&b"../lib/x"[..], b"/etc/passwd", b"C:/x", b"a:b\\c"] {
            let buf = lx_symlink_reparse(target).unwrap();
            assert_eq!(&buf[..4], &IO_REPARSE_TAG_LX_SYMLINK.to_le_bytes());
            assert_eq!(
                usize::from(u16::from_le_bytes([buf[4], buf[5]])),
                4 + target.len()
            );
            assert_eq!(parse_symlink_reparse(&buf), Ok(target.to_vec()));
        }
        assert_eq!(
            lx_symlink_reparse(&[b'a'; 65_531]).map(|b| b.len()),
            Ok(65_543)
        );
        assert_eq!(lx_symlink_reparse(&[b'a'; 65_532]), Err(ENAMETOOLONG));
        let mut empty = lx_symlink_reparse(b"x").unwrap();
        empty.truncate(12);
        empty[4] = 4;
        assert_eq!(
            parse_symlink_reparse(&empty),
            Err(EINVAL),
            "an empty target"
        );
    }

    #[test]
    fn lx_symlink_reparse_refuses_version_1_with_eio() {
        let mut buf = lx_symlink_reparse(b"target").unwrap();
        buf[8] = 1;
        assert_eq!(parse_symlink_reparse(&buf), Err(EIO));
        buf[8] = 3;
        assert_eq!(
            parse_symlink_reparse(&buf),
            Err(EINVAL),
            "an unknown version"
        );
    }

    #[test]
    fn nt_symlink_reparse_round_trips_with_an_escaped_unit() {
        let mut target = wide(r"..\dir\f");
        target.extend([0xF03A, u16::from(b'x')]);
        let buf = nt_symlink_reparse(&target).unwrap();
        assert_eq!(&buf[..4], &IO_REPARSE_TAG_SYMLINK.to_le_bytes());
        let flags = u32::from_le_bytes([buf[16], buf[17], buf[18], buf[19]]);
        assert_eq!(flags, SYMLINK_FLAG_RELATIVE);
        assert_eq!(parse_symlink_reparse(&buf), Ok(b"../dir/f:x".to_vec()));
        // The print name comes first, at offset 0, and is the same target.
        let len = target.len() * 2;
        assert_eq!(&buf[20..20 + len], &buf[20 + len..20 + 2 * len]);
        // 12 + 4 * 16_380 is the largest data length under 65_536.
        assert!(nt_symlink_reparse(&[0x61; 16_380]).is_ok());
        assert_eq!(nt_symlink_reparse(&[0x61; 16_381]), Err(ENAMETOOLONG));
    }

    #[test]
    fn object_attributes_add_dont_reparse_only_to_no_follow_component_opens() {
        let no_follow = open_options(LINUX_O_RDONLY, false, false).unwrap();
        let follow = NtOpen {
            options: no_follow.options & !FILE_OPEN_REPARSE_POINT,
            ..no_follow
        };
        assert_eq!(
            object_attributes(&no_follow, true),
            OBJ_CASE_INSENSITIVE | OBJ_DONT_REPARSE
        );
        assert_eq!(
            object_attributes(&follow, true),
            OBJ_CASE_INSENSITIVE,
            "the follow reopen of an in-place tag"
        );
        assert_eq!(
            object_attributes(&no_follow, false),
            OBJ_CASE_INSENSITIVE,
            "the export root by its path"
        );
        assert_eq!(object_attributes(&follow, false), OBJ_CASE_INSENSITIVE);
    }

    #[test]
    fn posix_unlink_rename_needs_the_attribute_and_a_local_device() {
        assert!(posix_unlink_rename_supported(0x400, 0));
        assert!(posix_unlink_rename_supported(0x400 | 0x2_0000, 0x20));
        assert!(!posix_unlink_rename_supported(0, 0));
        assert!(
            !posix_unlink_rename_supported(0x2_0000, 0),
            "FILE_SUPPORTS_ENCRYPTION is not the POSIX bit"
        );
        assert!(!posix_unlink_rename_supported(0x400, 0x10), "over SMB");
    }

    #[test]
    fn the_128_bit_id_of_an_ntfs_reference_names_the_same_inode() {
        let reference = 0x0005_0000_0000_1234u64;
        let id = file_id_128(reference);
        assert_eq!(id[8..], [0u8; 8]);
        assert_eq!(inode_of(7, id), Some((7, reference)));
        assert_eq!(inode_of(7, file_id_128(u64::MAX)), None);
    }

    #[test]
    fn a_by_name_stat_is_used_only_for_a_plain_entry() {
        assert_eq!(by_name_outcome(0, 0x20, 42), ByName::Use);
        assert_eq!(
            by_name_outcome(0, FILE_ATTRIBUTE_DIRECTORY, 42),
            ByName::Use
        );
        // A reparse point of any kind takes the path that classifies it.
        assert_eq!(
            by_name_outcome(0, FILE_ATTRIBUTE_REPARSE_POINT, 42),
            ByName::Slow
        );
        assert_eq!(
            by_name_outcome(
                0,
                FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY,
                42
            ),
            ByName::Slow
        );
        assert_eq!(by_name_outcome(0, 0x20, u64::MAX), ByName::Slow);
    }

    #[test]
    fn a_failed_by_name_stat_says_what_comes_next() {
        assert_eq!(
            by_name_outcome(STATUS_OBJECT_NAME_NOT_FOUND, 0, 0),
            ByName::Absent
        );
        for status in [
            STATUS_INVALID_INFO_CLASS,
            STATUS_NOT_IMPLEMENTED,
            STATUS_NOT_SUPPORTED,
            STATUS_INVALID_PARAMETER,
        ] {
            assert_eq!(by_name_outcome(status, 0, 0), ByName::Unsupported);
            assert!(stat_class_unsupported(status));
        }
        // A reparse point the query refused to cross, a denied access and a
        // warning all go to the open, which reports its own errno.
        for status in [
            STATUS_REPARSE_POINT_ENCOUNTERED,
            STATUS_ACCESS_DENIED,
            STATUS_SHARING_VIOLATION,
            STATUS_BUFFER_OVERFLOW,
        ] {
            assert_eq!(by_name_outcome(status, 0, 0), ByName::Slow);
            assert!(!stat_class_unsupported(status));
        }
    }

    #[test]
    fn only_ntfs_is_stat_by_name() {
        let units = |s: &str| s.encode_utf16().collect::<Vec<u16>>();
        assert!(stats_by_name(&units("NTFS")));
        for name in ["ReFS", "FAT32", "exFAT", "ntfs", ""] {
            assert!(!stats_by_name(&units(name)), "{name}");
        }
    }
}
