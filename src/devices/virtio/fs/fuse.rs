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

//! FUSE wire helpers shared by the host layers: opcodes, flags, Linux errno
//! values and the little-endian request and reply codecs.

pub(crate) const FUSE_ROOT_ID: u64 = 1;
pub(crate) const IN_HEADER_LEN: usize = 40;
pub(crate) const OUT_HEADER_LEN: usize = 16;

// FUSE opcodes used by the filesystem.
pub(crate) const LOOKUP: u32 = 1;
pub(crate) const FORGET: u32 = 2;
pub(crate) const GETATTR: u32 = 3;
pub(crate) const SETATTR: u32 = 4;
pub(crate) const READLINK: u32 = 5;
pub(crate) const SYMLINK: u32 = 6;
pub(crate) const MKNOD: u32 = 8;
pub(crate) const MKDIR: u32 = 9;
pub(crate) const UNLINK: u32 = 10;
pub(crate) const RMDIR: u32 = 11;
pub(crate) const RENAME: u32 = 12;
pub(crate) const LINK: u32 = 13;
pub(crate) const OPEN: u32 = 14;
pub(crate) const READ: u32 = 15;
pub(crate) const WRITE: u32 = 16;
pub(crate) const STATFS: u32 = 17;
pub(crate) const RELEASE: u32 = 18;
pub(crate) const FSYNC: u32 = 20;
pub(crate) const SETXATTR: u32 = 21;
pub(crate) const GETXATTR: u32 = 22;
pub(crate) const LISTXATTR: u32 = 23;
pub(crate) const REMOVEXATTR: u32 = 24;
pub(crate) const FLUSH: u32 = 25;
pub(crate) const INIT: u32 = 26;
pub(crate) const OPENDIR: u32 = 27;
pub(crate) const READDIR: u32 = 28;
pub(crate) const RELEASEDIR: u32 = 29;
pub(crate) const FSYNCDIR: u32 = 30;
pub(crate) const GETLK: u32 = 31;
pub(crate) const SETLK: u32 = 32;
pub(crate) const SETLKW: u32 = 33;
pub(crate) const ACCESS: u32 = 34;
pub(crate) const CREATE: u32 = 35;
pub(crate) const INTERRUPT: u32 = 36;
pub(crate) const DESTROY: u32 = 38;
pub(crate) const POLL: u32 = 40;
pub(crate) const BATCH_FORGET: u32 = 42;
pub(crate) const FALLOCATE: u32 = 43;
pub(crate) const READDIRPLUS: u32 = 44;
pub(crate) const RENAME2: u32 = 45;
pub(crate) const LSEEK: u32 = 46;
pub(crate) const COPY_FILE_RANGE: u32 = 47;
pub(crate) const SYNCFS: u32 = 50;
pub(crate) const TMPFILE: u32 = 51;
pub(crate) const STATX: u32 = 52;
/// Refused rather than served: a regular file can use the libc fallbacks.
pub(crate) const IOCTL: u32 = 39;
/// The DAX mapping window, which this device does not offer.
pub(crate) const SETUPMAPPING: u32 = 48;
pub(crate) const REMOVEMAPPING: u32 = 49;

/// Returns the name of a FUSE opcode, or `"?"` for one this device never
/// dispatches.
///
/// Beside the constants so that a new opcode is named where it is defined,
/// rather than in whichever caller happens to print a report.
pub fn opcode_name(opcode: u32) -> &'static str {
    match opcode {
        LOOKUP => "LOOKUP",
        FORGET => "FORGET",
        GETATTR => "GETATTR",
        SETATTR => "SETATTR",
        READLINK => "READLINK",
        SYMLINK => "SYMLINK",
        MKNOD => "MKNOD",
        MKDIR => "MKDIR",
        UNLINK => "UNLINK",
        RMDIR => "RMDIR",
        RENAME => "RENAME",
        LINK => "LINK",
        OPEN => "OPEN",
        READ => "READ",
        WRITE => "WRITE",
        STATFS => "STATFS",
        RELEASE => "RELEASE",
        FSYNC => "FSYNC",
        SETXATTR => "SETXATTR",
        GETXATTR => "GETXATTR",
        LISTXATTR => "LISTXATTR",
        REMOVEXATTR => "REMOVEXATTR",
        FLUSH => "FLUSH",
        INIT => "INIT",
        OPENDIR => "OPENDIR",
        READDIR => "READDIR",
        RELEASEDIR => "RELEASEDIR",
        FSYNCDIR => "FSYNCDIR",
        GETLK => "GETLK",
        SETLK => "SETLK",
        SETLKW => "SETLKW",
        ACCESS => "ACCESS",
        CREATE => "CREATE",
        INTERRUPT => "INTERRUPT",
        DESTROY => "DESTROY",
        POLL => "POLL",
        BATCH_FORGET => "BATCH_FORGET",
        FALLOCATE => "FALLOCATE",
        READDIRPLUS => "READDIRPLUS",
        RENAME2 => "RENAME2",
        LSEEK => "LSEEK",
        COPY_FILE_RANGE => "COPY_FILE_RANGE",
        SYNCFS => "SYNCFS",
        TMPFILE => "TMPFILE",
        STATX => "STATX",
        IOCTL => "IOCTL",
        SETUPMAPPING => "SETUPMAPPING",
        REMOVEMAPPING => "REMOVEMAPPING",
        _ => "?",
    }
}

// Linux open flags carried on the wire. They must never be passed directly to
// macOS, whose constants differ.
pub(crate) const LINUX_O_ACCMODE: u32 = 0x3;
// The NTFS arm's open rules read it; macOS compares the access mode with the
// other two.
#[cfg_attr(target_os = "macos", allow(dead_code))]
pub(crate) const LINUX_O_RDONLY: u32 = 0x0;
pub(crate) const LINUX_O_WRONLY: u32 = 0x1;
#[allow(dead_code)]
pub(crate) const LINUX_O_RDWR: u32 = 0x2;
pub(crate) const LINUX_O_EXCL: u32 = 0x80;
pub(crate) const LINUX_O_TRUNC: u32 = 0x200;
pub(crate) const LINUX_O_APPEND: u32 = 0x400;

pub(crate) const FATTR_MODE: u32 = 1 << 0;
pub(crate) const FATTR_UID: u32 = 1 << 1;
pub(crate) const FATTR_GID: u32 = 1 << 2;
pub(crate) const FATTR_SIZE: u32 = 1 << 3;
pub(crate) const FATTR_ATIME: u32 = 1 << 4;
pub(crate) const FATTR_MTIME: u32 = 1 << 5;
pub(crate) const FATTR_FH: u32 = 1 << 6;
pub(crate) const FATTR_ATIME_NOW: u32 = 1 << 7;
pub(crate) const FATTR_MTIME_NOW: u32 = 1 << 8;
pub(crate) const FATTR_LOCKOWNER: u32 = 1 << 9;
pub(crate) const FATTR_CTIME: u32 = 1 << 10;
pub(crate) const FATTR_KILL_SUIDGID: u32 = 1 << 11;

pub(crate) const FUSE_GETATTR_FH: u32 = 1;
#[allow(dead_code)]
pub(crate) const FUSE_FSYNC_FDATASYNC: u32 = 1;
pub(crate) const FUSE_OPEN_KILL_SUIDGID: u32 = 1;
pub(crate) const FUSE_WRITE_KILL_SUIDGID: u32 = 1 << 2;
pub(crate) const FUSE_LK_FLOCK: u32 = 1;
pub(crate) const FUSE_RELEASE_FLOCK_UNLOCK: u32 = 1 << 1;
pub(crate) const RENAME_NOREPLACE: u32 = 1;
pub(crate) const RENAME_EXCHANGE: u32 = 2;
pub(crate) const RENAME_WHITEOUT: u32 = 4;

#[allow(dead_code)]
pub(crate) const FALLOC_FL_KEEP_SIZE: u32 = 0x01;
#[allow(dead_code)]
pub(crate) const FALLOC_FL_PUNCH_HOLE: u32 = 0x02;
#[allow(dead_code)]
pub(crate) const FALLOC_FL_COLLAPSE_RANGE: u32 = 0x08;
#[allow(dead_code)]
pub(crate) const FALLOC_FL_ZERO_RANGE: u32 = 0x10;
#[allow(dead_code)]
pub(crate) const FALLOC_FL_INSERT_RANGE: u32 = 0x20;
#[allow(dead_code)]
pub(crate) const FALLOC_FL_UNSHARE_RANGE: u32 = 0x40;

pub(crate) const LINUX_XATTR_CREATE: u32 = 1;
pub(crate) const LINUX_XATTR_REPLACE: u32 = 2;

pub(crate) const LINUX_F_RDLCK: u32 = 0;
pub(crate) const LINUX_F_WRLCK: u32 = 1;
pub(crate) const LINUX_F_UNLCK: u32 = 2;

pub(crate) const S_IFMT: u32 = 0o170000;
pub(crate) const S_IFIFO: u32 = 0o010000;
pub(crate) const S_IFCHR: u32 = 0o020000;
pub(crate) const S_IFBLK: u32 = 0o060000;
pub(crate) const S_IFDIR: u32 = 0o040000;
pub(crate) const S_IFREG: u32 = 0o100000;
pub(crate) const S_IFLNK: u32 = 0o120000;
pub(crate) const S_IFSOCK: u32 = 0o140000;
/// `DT_SOCK`, the readdir type byte for a socket.
pub(crate) const DT_UNKNOWN: u32 = 0;
pub(crate) const DT_FIFO: u32 = 1;
pub(crate) const DT_CHR: u32 = 2;
pub(crate) const DT_DIR: u32 = 4;
pub(crate) const DT_BLK: u32 = 6;
pub(crate) const DT_REG: u32 = 8;
pub(crate) const DT_LNK: u32 = 10;
pub(crate) const DT_SOCK: u32 = 12;

// Linux errno values. Host errno numbers are not portable from macOS to the
// Linux guest, so errors are translated explicitly.
pub(crate) const ENOENT: i32 = 2;
pub(crate) const EPERM: i32 = 1;
pub(crate) const EIO: i32 = 5;
#[allow(dead_code)]
pub(crate) const ENXIO: i32 = 6;
pub(crate) const EBADF: i32 = 9;
pub(crate) const EAGAIN: i32 = 11;
pub(crate) const EACCES: i32 = 13;
pub(crate) const EEXIST: i32 = 17;
#[allow(dead_code)]
pub(crate) const EXDEV: i32 = 18;
pub(crate) const ENOTDIR: i32 = 20;
pub(crate) const EISDIR: i32 = 21;
pub(crate) const EINVAL: i32 = 22;
pub(crate) const ENOTTY: i32 = 25;
pub(crate) const EFBIG: i32 = 27;
#[allow(dead_code)]
pub(crate) const ENOSPC: i32 = 28;
pub(crate) const EROFS: i32 = 30;
pub(crate) const ENOSYS: i32 = 38;
#[allow(dead_code)]
pub(crate) const ENOTEMPTY: i32 = 39;
pub(crate) const ELOOP: i32 = 40;
pub(crate) const ERANGE: i32 = 34;
#[allow(dead_code)]
pub(crate) const EDEADLK: i32 = 35;
pub(crate) const ENODATA: i32 = 61;
pub(crate) const EOPNOTSUPP: i32 = 95;
// Linux generic errno values, like the rest of this block. These were missing,
// and io_errno's catch-all reported every one of them to the guest as EIO.
//
// EMFILE is the one that mattered: hvi pins a host file descriptor for every
// open guest handle, and with the macOS default soft limit of 256 a build
// inside the guest exhausts them. The guest then sees "Input/output error" on
// random unrelated files -- a Go build failing to open package archives, gcc
// unable to execute its own cc1 -- with nothing to suggest the real cause.
// Reproduced by booting the same image twice: at `ulimit -n 256` the guest
// fails all over, at 8192 the identical workload is clean.
#[allow(dead_code)]
pub(crate) const ENOMEM: i32 = 12;
#[allow(dead_code)]
pub(crate) const EBUSY: i32 = 16;
pub(crate) const ENFILE: i32 = 23;
#[allow(dead_code)]
pub(crate) const EMFILE: i32 = 24;
#[allow(dead_code)]
pub(crate) const ETXTBSY: i32 = 26;
#[allow(dead_code)]
pub(crate) const EMLINK: i32 = 31;
#[allow(dead_code)]
pub(crate) const ENAMETOOLONG: i32 = 36;
pub(crate) const ENOLCK: i32 = 37;
#[allow(dead_code)]
pub(crate) const EOVERFLOW: i32 = 75;
#[allow(dead_code)]
pub(crate) const ESTALE: i32 = 116;
#[allow(dead_code)]
pub(crate) const EDQUOT: i32 = 122;

/// Returns whether an OPEN with these `fuse_open_in` flags may change the
/// file, by writing to it, truncating it or clearing its set-id bits.
pub(crate) fn open_wants_write(flags: u32, open_flags: u32) -> bool {
    flags & LINUX_O_ACCMODE != 0
        || flags & LINUX_O_TRUNC != 0
        || open_flags & FUSE_OPEN_KILL_SUIDGID != 0
}

/// Returns whether a request of `opcode` with `payload` leaves the share
/// unchanged, so a prepared listing stays valid across it.
///
/// An OPEN is read-only when it asks for no write. A payload too short to
/// say is taken as a write.
pub(crate) fn request_is_read_only(opcode: u32, payload: &[u8]) -> bool {
    if opcode == OPEN {
        return match (get_u32(payload, 0), get_u32(payload, 4)) {
            (Some(flags), Some(open_flags)) => !open_wants_write(flags, open_flags),
            _ => false,
        };
    }
    matches!(
        opcode,
        LOOKUP
            | FORGET
            | GETATTR
            | READLINK
            | READ
            | STATFS
            | RELEASE
            | FSYNC
            | GETXATTR
            | LISTXATTR
            | FLUSH
            | INIT
            | OPENDIR
            | READDIR
            | RELEASEDIR
            | FSYNCDIR
            | GETLK
            | SETLK
            | SETLKW
            | IOCTL
            | INTERRUPT
            | ACCESS
            | DESTROY
            | POLL
            | BATCH_FORGET
            | READDIRPLUS
            | LSEEK
            | SYNCFS
            | STATX
    )
}

pub(crate) fn nul_name(input: &[u8], offset: usize) -> Result<&[u8], i32> {
    nul_name_with_end(input, offset).map(|(name, _)| name)
}

pub(crate) fn nul_name_with_end(input: &[u8], offset: usize) -> Result<(&[u8], usize), i32> {
    let rest = input.get(offset..).ok_or(EINVAL)?;
    let len = rest.iter().position(|byte| *byte == 0).ok_or(EINVAL)?;
    let name = &rest[..len];
    if name.is_empty() {
        return Err(EINVAL);
    }
    Ok((name, offset + len + 1))
}

pub(crate) fn validate_mutation_name(name: &[u8]) -> Result<(), i32> {
    if name.is_empty() || name == b"." || name == b".." || name.contains(&b'/') {
        Err(EINVAL)
    } else {
        Ok(())
    }
}

/// Wire size of `struct fuse_attr`: six 64-bit fields and ten 32-bit ones.
///
/// Only a reply with no inode to describe needs this, to pad out a block it
/// has nothing to fill. `fuse_attr_len_matches_put_attr` holds it to what
/// `put_attr` writes.
pub(crate) const FUSE_ATTR_LEN: usize = 6 * 8 + 10 * 4;

/// Returns the readdir type byte for a mode's file-kind bits.
///
/// A `Stat` carries the mode rather than a type byte, and a listing has to
/// report the same answer whichever of the two it has.
pub(crate) fn dirent_type_ft_from_mode(kind: u32) -> u32 {
    match kind {
        S_IFIFO => DT_FIFO,
        S_IFCHR => DT_CHR,
        S_IFDIR => DT_DIR,
        S_IFBLK => DT_BLK,
        S_IFREG => DT_REG,
        S_IFLNK => DT_LNK,
        S_IFSOCK => DT_SOCK,
        _ => DT_UNKNOWN,
    }
}

pub(crate) fn success_response(unique: u64, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(OUT_HEADER_LEN + payload.len());
    put_u32(&mut out, (OUT_HEADER_LEN + payload.len()) as u32);
    put_i32(&mut out, 0);
    put_u64(&mut out, unique);
    out.extend_from_slice(payload);
    out
}

pub(crate) fn error_response(unique: u64, errno: i32) -> Vec<u8> {
    let mut out = Vec::with_capacity(OUT_HEADER_LEN);
    put_u32(&mut out, OUT_HEADER_LEN as u32);
    put_i32(&mut out, -errno.abs());
    put_u64(&mut out, unique);
    out
}

pub(crate) fn align8(value: usize) -> usize {
    (value + 7) & !7
}

pub(crate) fn get_u32(input: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        input.get(offset..offset + 4)?.try_into().ok()?,
    ))
}

pub(crate) fn get_u64(input: &[u8], offset: usize) -> Option<u64> {
    Some(u64::from_le_bytes(
        input.get(offset..offset + 8)?.try_into().ok()?,
    ))
}

pub(crate) fn put_u16(out: &mut Vec<u8>, value: u16) {
    out.extend_from_slice(&value.to_le_bytes());
}

pub(crate) fn put_u32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_le_bytes());
}

pub(crate) fn put_i32(out: &mut Vec<u8>, value: i32) {
    out.extend_from_slice(&value.to_le_bytes());
}

pub(crate) fn put_i64(out: &mut Vec<u8>, value: i64) {
    out.extend_from_slice(&value.to_le_bytes());
}

pub(crate) fn put_u64(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&value.to_le_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;

    fn open_payload(flags: u32, open_flags: u32) -> Vec<u8> {
        let mut payload = Vec::new();
        put_u32(&mut payload, flags);
        put_u32(&mut payload, open_flags);
        payload
    }

    #[test]
    fn request_is_read_only_accepts_the_listed_opcodes_and_a_read_only_open() {
        for opcode in [LOOKUP, GETATTR, READ, READDIR, STATFS, GETLK, FLUSH] {
            assert!(request_is_read_only(opcode, &[]), "opcode {opcode}");
        }
        assert!(request_is_read_only(OPEN, &open_payload(0, 0)));
        assert!(!request_is_read_only(WRITE, &[]));
    }

    #[test]
    fn request_is_read_only_treats_a_write_open_or_a_short_payload_as_a_write() {
        assert!(!request_is_read_only(
            OPEN,
            &open_payload(LINUX_O_WRONLY, 0)
        ));
        assert!(!request_is_read_only(OPEN, &open_payload(LINUX_O_TRUNC, 0)));
        assert!(!request_is_read_only(
            OPEN,
            &open_payload(0, FUSE_OPEN_KILL_SUIDGID)
        ));
        assert!(!request_is_read_only(OPEN, &[0; 7]));
    }

    #[test]
    fn nul_name_with_end_refuses_missing_nul_empty_name_and_bad_offset() {
        assert_eq!(nul_name_with_end(b"ab\0cd\0", 0), Ok((&b"ab"[..], 3)));
        assert_eq!(nul_name_with_end(b"ab\0cd\0", 3), Ok((&b"cd"[..], 6)));
        assert_eq!(nul_name(b"ab\0", 0), Ok(&b"ab"[..]));
        assert_eq!(nul_name_with_end(b"ab", 0), Err(EINVAL));
        assert_eq!(nul_name_with_end(b"\0ab\0", 0), Err(EINVAL));
        assert_eq!(nul_name_with_end(b"ab\0", 9), Err(EINVAL));
    }

    #[test]
    fn validate_mutation_name_refuses_dot_dotdot_slash_and_empty() {
        for bad in [&b""[..], b".", b"..", b"a/b", b"/"] {
            assert_eq!(validate_mutation_name(bad), Err(EINVAL), "{bad:?}");
        }
        assert_eq!(validate_mutation_name(b"file"), Ok(()));
        assert_eq!(validate_mutation_name(b"..a"), Ok(()));
    }

    #[test]
    fn responses_carry_the_header_length_error_and_unique() {
        let ok = success_response(7, b"abc");
        assert_eq!(get_u32(&ok, 0), Some((OUT_HEADER_LEN + 3) as u32));
        assert_eq!(get_u32(&ok, 4), Some(0));
        assert_eq!(get_u64(&ok, 8), Some(7));
        assert_eq!(&ok[OUT_HEADER_LEN..], b"abc");

        let err = error_response(9, EACCES);
        assert_eq!(err.len(), OUT_HEADER_LEN);
        assert_eq!(get_u32(&err, 0), Some(OUT_HEADER_LEN as u32));
        assert_eq!(get_u32(&err, 4), Some((-EACCES) as u32));
        assert_eq!(get_u64(&err, 8), Some(9));
        assert_eq!(error_response(9, -EACCES), err);
    }

    #[test]
    fn align8_rounds_up() {
        assert_eq!(align8(0), 0);
        assert_eq!(align8(1), 8);
        assert_eq!(align8(8), 8);
        assert_eq!(align8(9), 16);
    }
}
