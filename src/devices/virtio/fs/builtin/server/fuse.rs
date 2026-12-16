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

//! The numbers of the FUSE protocol that the server uses, as Linux defines
//! them.

pub(super) const FUSE_ROOT_ID: u64 = 1;
pub(super) const IN_HEADER_LEN: usize = 40;
pub(super) const OUT_HEADER_LEN: usize = 16;

// FUSE opcodes used by the filesystem.
pub(super) const LOOKUP: u32 = 1;
pub(super) const FORGET: u32 = 2;
pub(super) const GETATTR: u32 = 3;
pub(super) const SETATTR: u32 = 4;
pub(super) const READLINK: u32 = 5;
pub(super) const SYMLINK: u32 = 6;
pub(super) const MKNOD: u32 = 8;
pub(super) const MKDIR: u32 = 9;
pub(super) const UNLINK: u32 = 10;
pub(super) const RMDIR: u32 = 11;
pub(super) const RENAME: u32 = 12;
pub(super) const LINK: u32 = 13;
pub(super) const OPEN: u32 = 14;
pub(super) const READ: u32 = 15;
pub(super) const WRITE: u32 = 16;
pub(super) const STATFS: u32 = 17;
pub(super) const RELEASE: u32 = 18;
pub(super) const FSYNC: u32 = 20;
pub(super) const SETXATTR: u32 = 21;
pub(super) const GETXATTR: u32 = 22;
pub(super) const LISTXATTR: u32 = 23;
pub(super) const REMOVEXATTR: u32 = 24;
pub(super) const FLUSH: u32 = 25;
pub(super) const INIT: u32 = 26;
pub(super) const OPENDIR: u32 = 27;
pub(super) const READDIR: u32 = 28;
pub(super) const RELEASEDIR: u32 = 29;
pub(super) const FSYNCDIR: u32 = 30;
pub(super) const GETLK: u32 = 31;
pub(super) const SETLK: u32 = 32;
pub(super) const SETLKW: u32 = 33;
pub(super) const ACCESS: u32 = 34;
pub(super) const CREATE: u32 = 35;
pub(super) const INTERRUPT: u32 = 36;
pub(super) const DESTROY: u32 = 38;
pub(super) const POLL: u32 = 40;
pub(super) const BATCH_FORGET: u32 = 42;
pub(super) const FALLOCATE: u32 = 43;
pub(super) const READDIRPLUS: u32 = 44;
pub(super) const RENAME2: u32 = 45;
pub(super) const LSEEK: u32 = 46;
pub(super) const COPY_FILE_RANGE: u32 = 47;
pub(super) const SYNCFS: u32 = 50;
pub(super) const TMPFILE: u32 = 51;
pub(super) const STATX: u32 = 52;
/// Refused rather than served: a regular file can use the libc fallbacks.
pub(super) const IOCTL: u32 = 39;
/// The DAX mapping window, which this device does not offer.
pub(super) const SETUPMAPPING: u32 = 48;
pub(super) const REMOVEMAPPING: u32 = 49;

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
pub(super) const LINUX_O_ACCMODE: u32 = 0x3;
pub(super) const LINUX_O_WRONLY: u32 = 0x1;
pub(super) const LINUX_O_RDWR: u32 = 0x2;
pub(super) const LINUX_O_EXCL: u32 = 0x80;
pub(super) const LINUX_O_TRUNC: u32 = 0x200;
pub(super) const LINUX_O_APPEND: u32 = 0x400;

pub(super) const FATTR_MODE: u32 = 1 << 0;
pub(super) const FATTR_UID: u32 = 1 << 1;
pub(super) const FATTR_GID: u32 = 1 << 2;
pub(super) const FATTR_SIZE: u32 = 1 << 3;
pub(super) const FATTR_ATIME: u32 = 1 << 4;
pub(super) const FATTR_MTIME: u32 = 1 << 5;
pub(super) const FATTR_FH: u32 = 1 << 6;
pub(super) const FATTR_ATIME_NOW: u32 = 1 << 7;
pub(super) const FATTR_MTIME_NOW: u32 = 1 << 8;
pub(super) const FATTR_LOCKOWNER: u32 = 1 << 9;
pub(super) const FATTR_CTIME: u32 = 1 << 10;
pub(super) const FATTR_KILL_SUIDGID: u32 = 1 << 11;

pub(super) const FUSE_GETATTR_FH: u32 = 1;
pub(super) const FUSE_FSYNC_FDATASYNC: u32 = 1;
pub(super) const FUSE_OPEN_KILL_SUIDGID: u32 = 1;
pub(super) const FUSE_WRITE_KILL_SUIDGID: u32 = 1 << 2;
pub(super) const FUSE_LK_FLOCK: u32 = 1;
pub(super) const FUSE_RELEASE_FLOCK_UNLOCK: u32 = 1 << 1;
pub(super) const RENAME_NOREPLACE: u32 = 1;
pub(super) const RENAME_EXCHANGE: u32 = 2;
pub(super) const RENAME_WHITEOUT: u32 = 4;

pub(super) const FALLOC_FL_KEEP_SIZE: u32 = 0x01;
pub(super) const FALLOC_FL_PUNCH_HOLE: u32 = 0x02;
pub(super) const FALLOC_FL_COLLAPSE_RANGE: u32 = 0x08;
pub(super) const FALLOC_FL_ZERO_RANGE: u32 = 0x10;
pub(super) const FALLOC_FL_INSERT_RANGE: u32 = 0x20;
pub(super) const FALLOC_FL_UNSHARE_RANGE: u32 = 0x40;

pub(super) const LINUX_XATTR_CREATE: u32 = 1;
pub(super) const LINUX_XATTR_REPLACE: u32 = 2;

pub(super) const LINUX_F_RDLCK: u32 = 0;
pub(super) const LINUX_F_WRLCK: u32 = 1;
pub(super) const LINUX_F_UNLCK: u32 = 2;

pub(super) const S_IFMT: u32 = 0o170000;
pub(super) const S_IFIFO: u32 = 0o010000;
pub(super) const S_IFCHR: u32 = 0o020000;
pub(super) const S_IFBLK: u32 = 0o060000;
pub(super) const S_IFDIR: u32 = 0o040000;
pub(super) const S_IFREG: u32 = 0o100000;
pub(super) const S_IFLNK: u32 = 0o120000;
pub(super) const S_IFSOCK: u32 = 0o140000;
/// `DT_SOCK`, the readdir type byte for a socket.
pub(super) const DT_UNKNOWN: u32 = 0;
pub(super) const DT_FIFO: u32 = 1;
pub(super) const DT_CHR: u32 = 2;
pub(super) const DT_DIR: u32 = 4;
pub(super) const DT_BLK: u32 = 6;
pub(super) const DT_REG: u32 = 8;
pub(super) const DT_LNK: u32 = 10;
pub(super) const DT_SOCK: u32 = 12;

// Linux errno values. Host errno numbers are not portable from macOS to the
// Linux guest, so errors are translated explicitly.
pub(super) const ENOENT: i32 = 2;
pub(super) const EPERM: i32 = 1;
pub(super) const EIO: i32 = 5;
pub(super) const ENXIO: i32 = 6;
pub(super) const EBADF: i32 = 9;
pub(super) const EAGAIN: i32 = 11;
pub(super) const EACCES: i32 = 13;
pub(super) const EEXIST: i32 = 17;
pub(super) const EXDEV: i32 = 18;
pub(super) const ENOTDIR: i32 = 20;
pub(super) const EISDIR: i32 = 21;
pub(super) const EINVAL: i32 = 22;
pub(super) const ENOTTY: i32 = 25;
pub(super) const EFBIG: i32 = 27;
pub(super) const ENOSPC: i32 = 28;
pub(super) const EROFS: i32 = 30;
pub(super) const ENOSYS: i32 = 38;
pub(super) const ENOTEMPTY: i32 = 39;
pub(super) const ELOOP: i32 = 40;
pub(super) const ERANGE: i32 = 34;
pub(super) const EDEADLK: i32 = 35;
pub(super) const ENODATA: i32 = 61;
pub(super) const EOPNOTSUPP: i32 = 95;
// The errno values of a host that is out of a resource or refuses a name.
// EMFILE is the one a busy guest meets, since the server holds a host
// descriptor for every handle the guest has open.
pub(super) const ENOMEM: i32 = 12;
pub(super) const EBUSY: i32 = 16;
pub(super) const ENFILE: i32 = 23;
pub(super) const EMFILE: i32 = 24;
pub(super) const ETXTBSY: i32 = 26;
pub(super) const EMLINK: i32 = 31;
pub(super) const ENAMETOOLONG: i32 = 36;
pub(super) const ENOLCK: i32 = 37;
pub(super) const EOVERFLOW: i32 = 75;
pub(super) const ESTALE: i32 = 116;
pub(super) const EDQUOT: i32 = 122;
