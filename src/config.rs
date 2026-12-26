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

//! Backend-independent boot configuration and result types, shared by every
//! hypervisor backend.

use std::fmt;
use std::fs::File;
use std::io::{self, Cursor, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::time::Duration;

use vm_memory::bitmap::BitmapSlice;
use vm_memory::{ReadVolatile, VolatileMemoryError, VolatileSlice};

/// Access granted to a host directory exported through virtio-fs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShareMode {
    ReadOnly,
    ReadWrite,
}

impl ShareMode {
    #[must_use]
    pub fn writable(self) -> bool {
        self == Self::ReadWrite
    }
}

/// How long the guest may keep metadata and page-cache contents without
/// re-checking the host.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum CachePolicy {
    /// Metadata cached for five seconds on a writable share, and for a minute
    /// on a read-only one, which cannot go stale from the guest's own writes.
    /// The page cache is retained across opens either way, with the guest
    /// revalidating on a size or mtime change. See `WRITABLE_CACHE_SECS` in
    /// `devices::virtio::fs::builtin::server::attr` for where the five comes
    /// from.
    #[default]
    Auto,
    /// On a writable share, additionally lets the guest own the page cache for
    /// writes, batching them into large aligned WRITEs. Only correct when the
    /// guest is the sole writer. On a read-only share it negotiates no
    /// writeback cache and behaves as [`CachePolicy::Auto`].
    ///
    /// It helps many small writes to one file. Bulk sequential writes get
    /// slower, since the guest's writeback path then costs more than the
    /// requests it saves.
    Always,
    /// Every lookup and read goes to the host. Correct under concurrent host
    /// mutation, and slow.
    None,
}

/// Where an x86-64 guest's IOAPIC runs, and with it whether the guest has a PIC
/// and a PIT.
///
/// KVM runs the local APICs in either mode. The guest's firmware tables
/// describe the same IOAPIC in both. They declare a virtio device's interrupt
/// edge-triggered with `Split` and level-triggered with `Kernel`.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
#[non_exhaustive]
pub enum IrqChip {
    /// hvi serves the IOAPIC over KVM's split irqchip.
    ///
    /// The guest has no PIC and no PIT. KVM delivers each device's interrupt in
    /// the thread that raises it, including a vhost-user daemon's.
    ///
    /// The guest needs a timer that is not the PIT. A Linux guest uses the
    /// local APIC timer in TSC-deadline mode, which hvi offers.
    #[default]
    Split,
    /// KVM runs the IOAPIC, a PIC and a PIT in the kernel.
    Kernel,
}

impl std::str::FromStr for IrqChip {
    type Err = String;

    fn from_str(name: &str) -> Result<Self, String> {
        match name {
            "split" => Ok(Self::Split),
            "kernel" => Ok(Self::Kernel),
            other => Err(format!(
                "unknown irqchip {other:?}; expected split or kernel"
            )),
        }
    }
}

impl fmt::Display for IrqChip {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Split => "split",
            Self::Kernel => "kernel",
        })
    }
}

/// One host directory exported to the guest through virtio-fs, which hvi serves
/// itself.
///
/// Only the macOS backend serves these.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FsShare {
    /// The host directory the export serves.
    pub path: PathBuf,
    /// The tag the guest mounts the export by, 1 to 36 bytes.
    pub tag: String,
    /// Whether the guest may write the export.
    pub mode: ShareMode,
    /// How long the guest may cache what the export answers.
    pub cache: CachePolicy,
    /// The guest uid the host user's files carry in this export.
    pub uid: u32,
    /// The guest gid the host user's files carry in this export.
    pub gid: u32,
}

/// A virtio-fs export served by a vhost-user daemon the caller runs.
///
/// The daemon serves the directory it was started with, and it decides whether
/// the guest may write it. The VMM sees only the socket. Only the Linux
/// backends serve these.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FsConfig {
    /// The tag the guest mounts the export by, 1 to 36 bytes.
    pub tag: String,
    /// The socket the daemon listens on.
    pub socket: PathBuf,
    /// The number of request queues, beside the hiprio queue. At most one per
    /// vCPU.
    pub num_queues: usize,
    /// The size of each queue, a power of two up to 32768.
    pub queue_size: u16,
}

impl FsConfig {
    /// The request queues an export gets when `num_queues` is not given.
    pub const DEFAULT_NUM_QUEUES: usize = 1;
    /// The queue size an export gets when `queue_size` is not given.
    pub const DEFAULT_QUEUE_SIZE: u16 = 1024;
    /// The largest queue size, which is the largest split virtqueue.
    pub const MAX_QUEUE_SIZE: u16 = 32768;

    /// Refuses an export no guest could use.
    ///
    /// [`FsSpec::parse`] runs it on what it reads, and [`check_fs`] on every
    /// export a backend is given, so a library caller that builds an
    /// `FsConfig` itself gets the same checks as the command line.
    ///
    /// # Errors
    ///
    /// Returns why on a tag that is empty, longer than 36 bytes or holds a
    /// NUL, on no request queue, and on a queue size that is not a power of
    /// two up to [`Self::MAX_QUEUE_SIZE`].
    pub fn validate(&self) -> Result<(), String> {
        if self.tag.is_empty() || self.tag.len() > FsSpec::MAX_TAG_LEN || self.tag.contains('\0') {
            return Err(format!(
                "the tag must be 1 to {} bytes with no NUL",
                FsSpec::MAX_TAG_LEN
            ));
        }
        if self.num_queues == 0 {
            return Err("num_queues=0 is not a count of 1 or more".into());
        }
        if !self.queue_size.is_power_of_two() || self.queue_size > Self::MAX_QUEUE_SIZE {
            return Err(format!(
                "queue_size={} is not a power of two up to {}",
                self.queue_size,
                Self::MAX_QUEUE_SIZE
            ));
        }
        Ok(())
    }
}

/// One `--fs` export: a directory hvi serves, or a vhost-user daemon's socket.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FsSpec {
    /// `path=`: hvi serves the directory itself, on macOS.
    Share(FsShare),
    /// `socket=`: the caller's daemon serves it, on Linux.
    Socket(FsConfig),
}

/// Returns the `key=value` fields of `spec`, in order, when every key is one of
/// `allowed` and none repeats.
///
/// `bad` wraps the reason into the caller's error, so the two `--fs` and
/// `--disk` parsers report the same shapes the same way.
fn key_values<'a>(
    spec: &'a str,
    allowed: &[&str],
    bad: impl Fn(String) -> String,
) -> Result<Vec<(&'a str, &'a str)>, String> {
    let mut fields: Vec<(&str, &str)> = Vec::new();
    for field in spec.split(',') {
        let (key, value) = field
            .split_once('=')
            .ok_or_else(|| bad(format!("{field:?} is not key=value")))?;
        if !allowed.contains(&key) {
            return Err(bad(format!("unknown key {key:?}")));
        }
        if fields.iter().any(|(seen, _)| *seen == key) {
            return Err(bad(format!("{key} given twice")));
        }
        fields.push((key, value));
    }
    Ok(fields)
}

impl FsSpec {
    /// The syntax [`parse`](Self::parse) takes, for an error to quote.
    pub const SYNTAX: &'static str =
        "tag=<tag>,socket=<socket>[,num_queues=<n>][,queue_size=<size>] \
         or tag=<tag>,path=<dir>[,readonly=on|off][,cache=auto|always|none][,uid=<n>][,gid=<n>]";
    /// The longest tag, which is the length of the config-space field.
    pub const MAX_TAG_LEN: usize = crate::devices::virtio::fs::TAG_LEN;

    /// Returns the export `spec` describes, in the syntax of
    /// [`SYNTAX`](Self::SYNTAX).
    ///
    /// The `socket=` form takes a daemon's socket and its queues. The `path=`
    /// form takes what only hvi's own server can honor. A `path=` is returned
    /// as given; resolving it is the caller's.
    ///
    /// # Errors
    ///
    /// Errors on a missing tag, on neither or both of `path` and `socket`, on
    /// a key that is unknown, repeated or belongs to the other form, on a tag
    /// that is empty, longer than 36 bytes or holds a NUL, and on a value a
    /// key cannot take.
    pub fn parse(spec: &str) -> Result<Self, String> {
        let bad = |why: String| format!("--fs {spec:?}: {why}; expected {}", Self::SYNTAX);
        let fields = key_values(
            spec,
            &[
                "tag",
                "socket",
                "num_queues",
                "queue_size",
                "path",
                "readonly",
                "cache",
                "uid",
                "gid",
            ],
            bad,
        )?;
        let get = |key: &str| fields.iter().find(|(k, _)| *k == key).map(|(_, v)| *v);

        let tag = get("tag").ok_or_else(|| bad("no tag".into()))?;
        if tag.is_empty() || tag.len() > Self::MAX_TAG_LEN || tag.contains('\0') {
            return Err(bad(format!(
                "the tag must be 1 to {} bytes with no NUL",
                Self::MAX_TAG_LEN
            )));
        }
        let (path, socket) = (
            get("path").filter(|v| !v.is_empty()),
            get("socket").filter(|v| !v.is_empty()),
        );
        // A key of the other form says the caller expects hvi to do something
        // the form cannot do, so it is refused rather than ignored.
        let other = |keys: &[&str], form: &str, why: &str| -> Result<(), String> {
            match keys.iter().find(|key| get(key).is_some()) {
                Some(key) => Err(bad(format!(
                    "{key} does not apply to a {form} export: {why}"
                ))),
                None => Ok(()),
            }
        };
        match (path, socket) {
            (Some(_), Some(_)) => Err(bad("path and socket are two kinds of export".into())),
            (None, None) => Err(bad("no path or socket".into())),
            (None, Some(socket)) => {
                other(
                    &["readonly", "cache", "uid", "gid"],
                    "socket",
                    "the daemon decides the mode, the cache and the ownership \
                     (for virtiofsd: --readonly, --cache, --translate-uid, --translate-gid)",
                )?;
                let num_queues = match get("num_queues") {
                    None => FsConfig::DEFAULT_NUM_QUEUES,
                    Some(n) => n
                        .parse()
                        .map_err(|_| bad(format!("num_queues {n:?} is not a count")))?,
                };
                let queue_size = match get("queue_size") {
                    None => FsConfig::DEFAULT_QUEUE_SIZE,
                    Some(n) => n.parse().map_err(|_| {
                        bad(format!(
                            "queue_size {n:?} is not a power of two up to {}",
                            FsConfig::MAX_QUEUE_SIZE
                        ))
                    })?,
                };
                let fs = FsConfig {
                    tag: tag.to_string(),
                    socket: PathBuf::from(socket),
                    num_queues,
                    queue_size,
                };
                fs.validate().map_err(bad)?;
                Ok(Self::Socket(fs))
            }
            (Some(path), None) => {
                other(
                    &["num_queues", "queue_size"],
                    "path",
                    "hvi serves it on one request queue of its own size",
                )?;
                let mode = match get("readonly") {
                    None | Some("off") => ShareMode::ReadWrite,
                    Some("on") => ShareMode::ReadOnly,
                    Some(v) => return Err(bad(format!("readonly {v:?} is not on or off"))),
                };
                let cache = match get("cache") {
                    None | Some("auto") => CachePolicy::Auto,
                    Some("always") => CachePolicy::Always,
                    Some("none") => CachePolicy::None,
                    Some(v) => return Err(bad(format!("cache {v:?} is not auto, always or none"))),
                };
                let id = |key: &str| -> Result<u32, String> {
                    get(key).map_or(Ok(0), |v| {
                        v.parse()
                            .map_err(|_| bad(format!("{key} {v:?} is not a numeric id")))
                    })
                };
                Ok(Self::Share(FsShare {
                    path: PathBuf::from(path),
                    tag: tag.to_string(),
                    mode,
                    cache,
                    uid: id("uid")?,
                    gid: id("gid")?,
                }))
            }
        }
    }
}

/// Refuses exports the guest could not tell apart or use.
///
/// The tag is the whole of what a guest has to name an export by, so a
/// duplicate makes one of the two unreachable, and which one depends on the
/// order the guest probes its devices in. A request queue beyond the guest's
/// `vcpus` has no vCPU to submit on it.
///
/// # Errors
///
/// Returns the tag when an export fails [`FsConfig::validate`], when two
/// exports carry it, or when an export asks for more request queues than the
/// guest has vCPUs.
pub fn check_fs(exports: &[FsConfig], vcpus: u32) -> Result<(), String> {
    let mut seen = std::collections::HashSet::with_capacity(exports.len());
    for export in exports {
        export
            .validate()
            .map_err(|e| format!("virtio-fs {:?}: {e}", export.tag))?;
        if !seen.insert(export.tag.as_str()) {
            return Err(format!("duplicate virtio-fs tag {:?}", export.tag));
        }
        if export.num_queues > vcpus as usize {
            return Err(format!(
                "virtio-fs {:?}: num_queues={} is more than the guest's {vcpus} vCPU(s)",
                export.tag, export.num_queues
            ));
        }
    }
    Ok(())
}

/// Refuses two exports of the same host subtree that disagree on whether the
/// guest may write it.
///
/// A read-only export is a statement about the host directory, not about the
/// tag: a guest that mounts both tags reaches the same inodes either way, and
/// through the writable one it writes them. Read-only then means nothing, which
/// is worse than not offering it, so a boot that asks for both does not start.
/// On macOS the Seatbelt profile agrees: a writable grant on a parent includes
/// the read-only grant on its child.
///
/// Nesting with the same mode is allowed, since each export then gives the
/// guest the access it names.
///
/// Paths are canonicalized first, so two spellings of one directory compare
/// equal, and then compared component-wise, so `/srv/ab` is not inside
/// `/srv/a`.
///
/// # Errors
///
/// Returns the pair and their modes when one export is the same directory as
/// another, or sits underneath it, and the two disagree on write permission.
pub fn check_export_overlap(shares: &[FsShare]) -> Result<(), String> {
    // A path that does not resolve is not this check's to report: the backend
    // opens it a moment later and fails with the real reason. Compare what was
    // asked for instead.
    // Export roots, resolved once before any guest runs; see clippy.toml.
    #[allow(clippy::disallowed_methods)]
    let roots: Vec<PathBuf> = shares
        .iter()
        .map(|share| std::fs::canonicalize(&share.path).unwrap_or_else(|_| share.path.clone()))
        .collect();
    let name = |m: ShareMode| if m.writable() { "rw" } else { "ro" };
    for (i, a) in shares.iter().enumerate() {
        for (j, b) in shares.iter().enumerate().skip(i + 1) {
            if a.mode == b.mode {
                continue;
            }
            // `starts_with` is true for equal paths, which would otherwise
            // read as a directory nested inside itself.
            if roots[i] == roots[j] {
                return Err(format!(
                    "exports {} (tag {:?}, {}) and {} (tag {:?}, {}) are the \
                     same host directory and disagree on write permission",
                    a.path.display(),
                    a.tag,
                    name(a.mode),
                    b.path.display(),
                    b.tag,
                    name(b.mode),
                ));
            }
            let nested = if roots[i].starts_with(&roots[j]) {
                Some((a, b))
            } else if roots[j].starts_with(&roots[i]) {
                Some((b, a))
            } else {
                None
            };
            if let Some((inner, outer)) = nested {
                return Err(format!(
                    "export {} (tag {:?}, {}) is nested inside export {} (tag \
                     {:?}, {}): overlapping exports with conflicting write \
                     permission are refused",
                    inner.path.display(),
                    inner.tag,
                    name(inner.mode),
                    outer.path.display(),
                    outer.tag,
                    name(outer.mode),
                ));
            }
        }
    }
    Ok(())
}

/// One host file or block device backing a virtio-blk disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiskConfig {
    /// Host path of the image file or block device.
    pub path: String,
    /// Whether the disk is read-only.
    ///
    /// A read-only disk is opened `O_RDONLY` and advertised to the guest with
    /// `VIRTIO_BLK_F_RO`. A write the guest sends anyway fails with an I/O
    /// error.
    pub read_only: bool,
    /// The serial the disk answers `GET_ID` with, or `None` for [`disk_serial`]
    /// of its position.
    ///
    /// The guest reads it from `/sys/block/vdX/serial`, so an initrd finds a
    /// disk by a name the caller chose.
    pub serial: Option<String>,
    /// The longest the disk's worker polls an empty queue before it sleeps, or
    /// `None` for [`DEFAULT_POLL_MAX`](Self::DEFAULT_POLL_MAX).
    ///
    /// Zero turns the poll off. The worker then sleeps as soon as the queue is
    /// empty, so a request that closely follows another costs a notification
    /// and a wake.
    pub poll_max: Option<Duration>,
}

impl DiskConfig {
    /// The syntax [`parse`](Self::parse) takes, for an error to quote.
    pub const SYNTAX: &'static str =
        "<path> or path=<path>[,readonly=on|off][,serial=<id>][,poll-max-us=<n>]";
    /// The longest serial, which is the length of the `GET_ID` field.
    pub const MAX_SERIAL_LEN: usize = crate::devices::virtio::block::SERIAL_LEN;
    /// The longest a worker polls when [`poll_max`](Self::poll_max) is `None`.
    pub const DEFAULT_POLL_MAX: Duration = crate::devices::virtio::block::DEFAULT_POLL_MAX;
    /// The longest [`poll_max`](Self::poll_max) a disk can set.
    pub const POLL_MAX_LIMIT: Duration = crate::devices::virtio::block::POLL_MAX_LIMIT;

    /// Returns a writable disk backed by `path`, with the default serial.
    #[must_use]
    pub fn rw(path: impl Into<String>) -> Self {
        DiskConfig {
            path: path.into(),
            read_only: false,
            serial: None,
            poll_max: None,
        }
    }

    /// Returns a read-only disk backed by `path`, with the default serial.
    #[must_use]
    pub fn ro(path: impl Into<String>) -> Self {
        DiskConfig {
            path: path.into(),
            read_only: true,
            serial: None,
            poll_max: None,
        }
    }

    /// Returns the disk `spec` describes, in the syntax of
    /// [`SYNTAX`](Self::SYNTAX).
    ///
    /// A spec that does not start with `path=` is a bare path, so a file whose
    /// name holds `=` or `,` still attaches. The `path=` form is Cloud
    /// Hypervisor's `--disk`.
    ///
    /// # Errors
    ///
    /// Errors on an empty path, on a key that is unknown or repeated, and on a
    /// `readonly` that is not `on` or `off`. Errors on a serial that is empty,
    /// longer than 20 bytes, or holds a byte outside printable ASCII. Errors on
    /// a `poll-max-us` that is not a number of microseconds up to
    /// [`POLL_MAX_LIMIT`](Self::POLL_MAX_LIMIT).
    pub fn parse(spec: &str) -> Result<Self, String> {
        let bad = |why: String| format!("--disk {spec:?}: {why}; expected {}", Self::SYNTAX);
        if !spec.starts_with("path=") {
            if spec.is_empty() {
                return Err(bad("no path".into()));
            }
            return Ok(Self::rw(spec));
        }
        let fields = key_values(spec, &["path", "readonly", "serial", "poll-max-us"], bad)?;
        let get = |key: &str| fields.iter().find(|(k, _)| *k == key).map(|(_, v)| *v);
        let path = get("path").filter(|v| !v.is_empty());
        let path = path.ok_or_else(|| bad("no path".into()))?;
        let read_only = match get("readonly") {
            None | Some("off") => false,
            Some("on") => true,
            Some(other) => return Err(bad(format!("readonly {other:?} is not on or off"))),
        };
        let serial = match get("serial") {
            None => None,
            Some(serial) => {
                check_serial(serial).map_err(bad)?;
                Some(serial.to_string())
            }
        };
        let poll_max = match get("poll-max-us") {
            None => None,
            Some(micros) => {
                let poll_max = micros.parse().ok().map(Duration::from_micros);
                let poll_max = poll_max
                    .ok_or_else(|| bad(format!("poll-max-us {micros:?} is not a number")))?;
                check_poll_max(poll_max).map_err(bad)?;
                Some(poll_max)
            }
        };
        Ok(DiskConfig {
            path: path.to_string(),
            read_only,
            serial,
            poll_max,
        })
    }

    /// Returns the serial of this disk at position `index` in
    /// [`BootConfig::disks`]: the one the caller set, or [`disk_serial`].
    #[must_use]
    pub fn serial_at(&self, index: usize) -> String {
        self.serial.clone().unwrap_or_else(|| disk_serial(index))
    }
}

/// Returns the virtio-blk serial of the disk at `index` in
/// [`BootConfig::disks`] when the caller set none.
///
/// The guest reads it from `/sys/block/vdX/serial`. The `vdX` letter follows
/// probe order, so the serial is the stable way to find a disk in the guest.
#[must_use]
pub fn disk_serial(index: usize) -> String {
    format!("disk{index}")
}

/// Refuses a serial the `GET_ID` field cannot carry or a guest cannot read back
/// as given.
fn check_serial(serial: &str) -> Result<(), String> {
    if serial.is_empty() || serial.len() > DiskConfig::MAX_SERIAL_LEN {
        return Err(format!(
            "the serial must be 1 to {} bytes",
            DiskConfig::MAX_SERIAL_LEN
        ));
    }
    if !serial.bytes().all(|b| (b' '..=b'~').contains(&b)) {
        return Err("the serial must be printable ASCII".into());
    }
    Ok(())
}

/// Refuses a poll longer than a disk can set.
fn check_poll_max(poll_max: Duration) -> Result<(), String> {
    if poll_max > DiskConfig::POLL_MAX_LIMIT {
        return Err(format!(
            "the poll must be at most {} microseconds",
            DiskConfig::POLL_MAX_LIMIT.as_micros()
        ));
    }
    Ok(())
}

/// Refuses a disk list whose serials the guest could not read or tell apart, or
/// that sets a poll longer than a disk can set.
///
/// Every caller's list passes here, the CLI's after it parsed the arguments and
/// a library caller's in `open_disks`, so a serial or poll set without
/// [`DiskConfig::parse`] is checked too.
///
/// # Errors
///
/// Returns the disk whose serial the `GET_ID` field cannot carry or whose poll
/// is longer than [`DiskConfig::POLL_MAX_LIMIT`], and the serial when two disks
/// would answer `GET_ID` the same way, which is what the serial is for.
pub fn check_disks(disks: &[DiskConfig]) -> Result<(), String> {
    for (index, disk) in disks.iter().enumerate() {
        let named = |why| format!("disk {index} ({}): {why}", disk.path);
        if let Some(serial) = &disk.serial {
            check_serial(serial).map_err(named)?;
        }
        if let Some(poll_max) = disk.poll_max {
            check_poll_max(poll_max).map_err(named)?;
        }
    }
    let serials: Vec<String> = disks
        .iter()
        .enumerate()
        .map(|(index, disk)| disk.serial_at(index))
        .collect();
    for (index, serial) in serials.iter().enumerate() {
        if serials[..index].contains(serial) {
            return Err(format!(
                "two disks carry the serial {serial:?}; give one a serial= of its own"
            ));
        }
    }
    Ok(())
}

/// A kernel image for [`BootConfig::kernel`], an open file or bytes in memory.
///
/// The loader reads the parts of a file it places straight into guest RAM. A
/// `vmlinux` carries sections it does not load, and those are never read.
pub enum KernelImage {
    /// An open image file, read from its start. The loader seeks in it, so
    /// it must be a regular file.
    File(File),
    /// The image bytes.
    Bytes(Vec<u8>),
}

impl KernelImage {
    /// Opens the image at `path`.
    ///
    /// A regular file stays open, and the loader reads from it. The loader
    /// seeks in the image, so a pipe, a FIFO or a device is read into memory
    /// here.
    ///
    /// # Errors
    ///
    /// Errors when `path` cannot be opened or read. A directory fails here
    /// with `EISDIR`.
    // The path is the operator's and no part of it comes from a guest; see
    // clippy.toml.
    #[allow(clippy::disallowed_methods)]
    pub fn open(path: impl AsRef<Path>) -> io::Result<Self> {
        Self::try_from(File::open(path)?)
    }

    /// Returns the size of the image in bytes.
    ///
    /// A file's size is the offset of its end, which is what `linux-loader`
    /// copies up to.
    ///
    /// # Errors
    ///
    /// Errors when the file cannot seek.
    pub fn size(&self) -> io::Result<u64> {
        match self {
            Self::File(file) => {
                let mut file: &File = file;
                file.seek(SeekFrom::End(0))
            }
            Self::Bytes(bytes) => Ok(bytes.len() as u64),
        }
    }

    /// Returns the first `len` bytes of the image, or the whole image when it
    /// is shorter.
    ///
    /// # Errors
    ///
    /// Errors when the file cannot be read.
    pub(crate) fn head(&self, len: usize) -> io::Result<Vec<u8>> {
        let mut reader = self.reader();
        reader.rewind()?;
        let mut head = Vec::with_capacity(len);
        reader.take(len as u64).read_to_end(&mut head)?;
        Ok(head)
    }

    /// Returns a reader over the image for `linux-loader`.
    ///
    /// A file's readers share its offset, and `linux-loader` seeks before it
    /// reads.
    pub(crate) fn reader(&self) -> KernelReader<'_> {
        match self {
            Self::File(file) => KernelReader::File(file),
            Self::Bytes(bytes) => KernelReader::Bytes(Cursor::new(bytes)),
        }
    }
}

impl From<Vec<u8>> for KernelImage {
    fn from(bytes: Vec<u8>) -> Self {
        Self::Bytes(bytes)
    }
}

/// Keeps a regular file open, and reads anything else into memory, as
/// [`KernelImage::open`] does.
///
/// # Errors
///
/// Errors when the file's metadata or contents cannot be read. A directory
/// fails with `EISDIR`.
impl TryFrom<File> for KernelImage {
    type Error = io::Error;

    fn try_from(mut file: File) -> io::Result<Self> {
        if file.metadata()?.is_file() {
            return Ok(Self::File(file));
        }
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)?;
        Ok(Self::Bytes(bytes))
    }
}

impl fmt::Debug for KernelImage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::File(file) => f.debug_tuple("File").field(file).finish(),
            Self::Bytes(bytes) => write!(f, "Bytes({} bytes)", bytes.len()),
        }
    }
}

/// A reader over a [`KernelImage`], with the volatile reads `linux-loader`
/// uses to fill guest RAM.
pub(crate) enum KernelReader<'a> {
    /// Reads the file with `read(2)`, so the bytes land in guest RAM directly.
    File(&'a File),
    /// Copies from the bytes.
    Bytes(Cursor<&'a [u8]>),
}

#[cfg(test)]
thread_local! {
    /// The bytes this thread's kernel readers returned, for the tests that
    /// check what a load reads.
    static KERNEL_BYTES_READ: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// Adds `n` to this thread's count of kernel bytes read.
#[cfg(test)]
fn count_read(n: usize) {
    KERNEL_BYTES_READ.with(|c| c.set(c.get() + n as u64));
}

/// Does nothing outside the tests.
#[cfg(not(test))]
fn count_read(_: usize) {}

/// Returns this thread's count of kernel bytes read and resets it.
#[cfg(test)]
pub(crate) fn take_kernel_bytes_read() -> u64 {
    KERNEL_BYTES_READ.with(|c| c.replace(0))
}

impl Read for KernelReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = match self {
            Self::File(file) => file.read(buf),
            Self::Bytes(bytes) => bytes.read(buf),
        }?;
        count_read(n);
        Ok(n)
    }
}

impl Seek for KernelReader<'_> {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        match self {
            Self::File(file) => file.seek(pos),
            Self::Bytes(bytes) => bytes.seek(pos),
        }
    }
}

impl ReadVolatile for KernelReader<'_> {
    fn read_volatile<B: BitmapSlice>(
        &mut self,
        buf: &mut VolatileSlice<B>,
    ) -> Result<usize, VolatileMemoryError> {
        let file = match self {
            Self::File(file) => file,
            Self::Bytes(bytes) => {
                let n = bytes.read_volatile(buf)?;
                count_read(n);
                return Ok(n);
            }
        };
        // `linux-loader` takes a short count as the end of the image, and a
        // file on FUSE or NFS can return one before its end.
        let mut filled = 0;
        while filled < buf.len() {
            match file.read_volatile(&mut buf.offset(filled)?) {
                Ok(0) => break,
                Ok(n) => {
                    count_read(n);
                    filled += n;
                }
                Err(VolatileMemoryError::IOError(e)) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        Ok(filled)
    }
}

/// Inputs for a boot, which [`boot`](crate::boot) takes.
pub struct BootConfig {
    /// The arm64 `Image`, or the x86-64 `bzImage` or `vmlinux`, that matches
    /// the target.
    pub kernel: KernelImage,
    pub initramfs: Option<Vec<u8>>,
    pub mem_bytes: u64,
    pub cmdline: String,
    /// virtio-blk disks, in the order the guest sees them. Each takes one of
    /// the slots every virtio device shares. The disk at index `N` answers
    /// `GET_ID` with its serial, or [`disk_serial`]`(N)` when it has none.
    pub disks: Vec<DiskConfig>,
    /// Host directories hvi serves to the guest, one virtio-fs device each,
    /// which the guest mounts by `tag`. Only the macOS backend serves these.
    pub fs_shares: Vec<FsShare>,
    /// virtio-fs exports served by vhost-user daemons the caller runs, one
    /// device each. Only the Linux backends serve these, and only these.
    pub fs: Vec<FsConfig>,
    /// The most host descriptors hvi holds for the VM, or `None` for
    /// [`DEFAULT_MAX_OPEN_FILES`].
    ///
    /// The `fs_shares` exports share what is left of it after hvi's own
    /// descriptors; see `docs/embedding.md`. Only the macOS backend uses it: on
    /// Linux the daemons hold the exports' descriptors, and `boot` still
    /// refuses a value below 64.
    pub max_open_files: Option<usize>,
    pub net: bool,
    /// When set, virtio-net relays frames to this gvisor-tap-vsock gateway QEMU
    /// stream socket (real egress) instead of the built-in user-space stack.
    pub net_gateway: Option<String>,
    /// Existing tap device to attach to (Linux). urunc creates it in the
    /// container netns and redirects the veth to it, so the guest gets the
    /// container's own network identity rather than a private stack.
    pub net_tap: Option<String>,
    /// MAC the guest NIC presents, on whichever backend the run selects.
    ///
    /// A tap needs it because a tc mirred redirect carries the veth's
    /// destination MAC, so the guest must answer to that address. A gateway
    /// needs it to tell two guests apart, since it keys DHCP leases by MAC.
    /// The built-in stub frames its synthesized replies to it.
    pub net_mac: Option<[u8; 6]>,
    /// The path of the `RawEvent` ledger, or `None` for no ledger.
    ///
    /// A file already at the path must be a regular file that no other ledger
    /// is writing. The last component of the path cannot be a symbolic link.
    pub events: Option<String>,
    pub sandbox_id: String,
    /// Number of vCPUs (>= 1).
    pub vcpus: u32,
    /// Where an x86-64 guest's IOAPIC runs, or `None` for [`IrqChip::Split`].
    ///
    /// Only the x86-64 backend takes a choice. [`boot`](crate::boot) refuses
    /// `Some` on the arm64 backends.
    pub irqchip: Option<IrqChip>,
    /// Host Unix-socket path bridged to the guest agent's vsock port (exec).
    pub agent_sock: Option<String>,
    /// A plugin attached to this guest, or `None` to run it with none.
    ///
    /// This is the whole of the VMM's observation surface: see
    /// [`crate::plugin`]. The `hvi` binary sets it only for `--dump-memory`
    /// and `--trace-io`, which it chains into a single plugin; with neither
    /// flag it stays `None`. Any other plugin comes from a caller that links
    /// this crate as a library.
    pub plugin: Option<std::sync::Arc<dyn crate::plugin::Plugin>>,
    /// Whether the VMM process is confined before it services any guest I/O, by
    /// a Seatbelt profile on macOS (`sandbox::seatbelt`) or seccomp-bpf
    /// allowlists on Linux (`sandbox::seccomp`).
    ///
    /// Neither module is an intra-doc link, because each is compiled only on
    /// its own OS and the link would dangle on every other target. It is on by
    /// default, and `--no-sandbox` clears it, for debugging a run the
    /// confinement breaks. Once the sandbox is on in the process, it stays on,
    /// and [`boot`](crate::boot) refuses a run with it off and, on macOS, any
    /// later run. The backend logs which one it installed, so this is never a
    /// silent "sandboxed" claim on a host that is not.
    pub sandbox: bool,
    /// The registration of the [`StopHandle`](crate::run::StopHandle) that asks
    /// this run to stop from outside the guest, or `None` when the caller keeps
    /// no handle.
    ///
    /// See [`crate::run`].
    pub stop: Option<crate::run::StopRegistration>,
}

/// The fewest open files a VM's exports are given, since a guest cannot run a
/// shell on fewer.
pub(crate) const MIN_EXPORT_OPEN_FILES: usize = 64;

/// The open-file limit of a VM whose caller sets none.
///
/// A host runs several VMs, and the descriptor table that matters to it is the
/// system-wide one, `kern.maxfiles`. A VM that may take everything its process
/// can hold takes a large part of that table, and a few such VMs can exhaust
/// it. Only the host can keep the sum of its VMs' limits under the table,
/// because one hvi process does not know how many others run. So the limit is
/// the caller's to set. The default is modest: several times the working set of
/// a compiler build.
pub const DEFAULT_MAX_OPEN_FILES: usize = 16_384;

impl BootConfig {
    /// Returns [`max_open_files`](Self::max_open_files), or
    /// [`DEFAULT_MAX_OPEN_FILES`] when it is `None`.
    #[must_use]
    pub fn open_file_limit(&self) -> usize {
        self.max_open_files.unwrap_or(DEFAULT_MAX_OPEN_FILES)
    }

    /// Drops the kernel and the initramfs once a backend has placed them in
    /// guest RAM.
    ///
    /// A kernel file closes here, so its descriptor is not open inside the
    /// sandbox for the run.
    pub(crate) fn release_images(&mut self) {
        self.kernel = KernelImage::Bytes(Vec::new());
        self.initramfs = None;
    }

    /// Refuses an open-file limit that cannot hold what hvi reserves for
    /// itself, and [`MIN_EXPORT_OPEN_FILES`] for the exports when the VM has
    /// any.
    ///
    /// The reserve grows with the VM's disks, exports and agent bridge; see
    /// `budget::vmm_reserve`.
    ///
    /// # Errors
    ///
    /// Errors with the least limit the VM can run with.
    #[cfg(target_os = "macos")]
    pub(crate) fn check_open_file_limit(&self) -> Result<(), String> {
        // The check is on the limit asked for, whatever the process can hold.
        let open_files =
            crate::devices::virtio::fs::builtin::budget::VmOpenFiles::new(self, usize::MAX);
        let (limit, reserve) = (open_files.limit, open_files.reserve);
        if self.fs_shares.is_empty() {
            if limit < reserve {
                return Err(format!(
                    "--max-open-files {limit}: this VM needs at least {reserve}, which hvi \
                     reserves for itself"
                ));
            }
        } else if open_files.is_floored() {
            return Err(format!(
                "--max-open-files {limit}: this VM needs at least {}, {reserve} that hvi \
                 reserves for itself and {MIN_EXPORT_OPEN_FILES} for the exports",
                open_files.least_limit()
            ));
        }
        Ok(())
    }

    /// Refuses an open-file limit below [`MIN_EXPORT_OPEN_FILES`].
    ///
    /// The limit has no effect on Linux, where the vhost-user daemons hold the
    /// exports' descriptors. A value below the exports' floor is refused here
    /// too, since no VM with an export could run with it on macOS.
    ///
    /// # Errors
    ///
    /// Errors for a limit below the floor.
    #[cfg(target_os = "linux")]
    pub(crate) fn check_open_file_limit(&self) -> Result<(), String> {
        match self.max_open_files {
            Some(limit) if limit < MIN_EXPORT_OPEN_FILES => Err(format!(
                "--max-open-files {limit}: at least {MIN_EXPORT_OPEN_FILES}"
            )),
            _ => Ok(()),
        }
    }

    /// Refuses a configuration the host's backend cannot boot.
    ///
    /// # Errors
    ///
    /// Errors for an open-file limit
    /// [`check_open_file_limit`](Self::check_open_file_limit) refuses, for an
    /// option the host has no device for, for two exports with one tag, for
    /// exports [`check_fs`] or [`check_export_overlap`] refuses, on arm64 for
    /// an irqchip choice, and on x86-64 for more vCPUs than
    /// `arch::x86_64::MAX_VCPUS`.
    pub(crate) fn check(&self) -> Result<(), String> {
        self.check_open_file_limit()?;
        // The arm64 backends have a GIC, whose kind follows the host.
        #[cfg(not(target_arch = "x86_64"))]
        if let Some(irqchip) = self.irqchip {
            return Err(format!("--irqchip {irqchip}: x86-64 only"));
        }
        #[cfg(target_os = "linux")]
        {
            // The Linux backends serve only exports a caller's vhost-user
            // daemon serves, and the caller starts the daemon.
            if let Some(share) = self.fs_shares.first() {
                return Err(format!(
                    "virtio-fs {:?}: hvi serves a directory on macOS only; on Linux, run \
                     virtiofsd for it and pass --fs tag=<tag>,socket=<socket>",
                    share.tag
                ));
            }
            check_fs(&self.fs, self.vcpus.max(1))?;
        }
        #[cfg(target_os = "macos")]
        {
            let mut tags = std::collections::HashSet::with_capacity(self.fs_shares.len());
            if let Some(share) = self.fs_shares.iter().find(|share| !tags.insert(&share.tag)) {
                return Err(format!("duplicate virtio-fs tag {:?}", share.tag));
            }
            check_export_overlap(&self.fs_shares)?;
            // The macOS backend serves every export itself, so it refuses a
            // daemon's socket.
            if let Some(export) = self.fs.first() {
                return Err(format!(
                    "--fs tag={},socket=: vhost-user exports are served on Linux only; \
                     use --fs tag=<tag>,path=<dir>",
                    export.tag
                ));
            }
            // A tap needs /dev/net/tun, which macOS does not have. The flag is
            // refused, because a guest on the wrong network looks like success
            // from the outside.
            if let Some(ifname) = &self.net_tap {
                return Err(format!(
                    "--net-tap {ifname}: no /dev/net/tun on macOS; use --net-gateway"
                ));
            }
        }
        #[cfg(target_arch = "x86_64")]
        {
            use crate::arch::x86_64::MAX_VCPUS;
            let vcpus = self.vcpus.max(1);
            if vcpus > MAX_VCPUS {
                return Err(format!(
                    "x86-64 supports at most {MAX_VCPUS} vCPUs (asked for {vcpus})"
                ));
            }
        }
        Ok(())
    }

    /// Returns how many virtio devices the configuration asks for.
    pub(crate) fn virtio_device_count(&self) -> usize {
        let net = self.net || self.net_gateway.is_some() || self.net_tap.is_some();
        self.disks.len()
            + usize::from(net)
            + usize::from(self.agent_sock.is_some())
            + self.fs.len()
            + self.fs_shares.len()
    }

    /// Returns whether guest RAM must be an object that another process can
    /// map.
    ///
    /// A plugin can hand the object's descriptor to a process of its own, and
    /// the daemon of each vhost-user export in [`fs`](Self::fs) maps all of
    /// guest RAM. A guest with neither has no other process that maps its RAM,
    /// and is backed by private anonymous memory.
    #[cfg(target_os = "linux")]
    pub(crate) fn shares_guest_ram(&self) -> bool {
        self.plugin.is_some() || !self.fs.is_empty()
    }

    /// Takes the run's stop out of [`stop`](Self::stop) as a handle, or returns
    /// a new handle when it is `None`.
    ///
    /// # Errors
    ///
    /// Errors if a new handle cannot be created.
    pub(crate) fn take_stop_handle(&mut self) -> std::io::Result<crate::run::StopHandle> {
        match self.stop.take() {
            Some(registration) => Ok(registration.into_handle()),
            None => Ok(crate::run::StopHandle::new_pair()?.0),
        }
    }
}

#[cfg(test)]
impl BootConfig {
    /// Returns a configuration with no kernel, no devices and `vcpus` vCPUs,
    /// for a test to fill in.
    pub(crate) fn with_no_devices(vcpus: u32) -> Self {
        Self {
            kernel: Vec::new().into(),
            initramfs: None,
            mem_bytes: 128 << 20,
            cmdline: String::new(),
            disks: Vec::new(),
            fs_shares: Vec::new(),
            fs: Vec::new(),
            max_open_files: None,
            net: false,
            net_gateway: None,
            net_tap: None,
            net_mac: None,
            events: None,
            sandbox_id: "test".to_string(),
            vcpus,
            irqchip: None,
            agent_sock: None,
            plugin: None,
            sandbox: false,
            stop: None,
        }
    }
}

#[cfg(test)]
impl KernelImage {
    /// Returns `bytes` as an open file whose path is already removed.
    pub(crate) fn temp_file(bytes: &[u8]) -> Self {
        Self::File(crate::memory::file_with(bytes))
    }
}

/// Why the run stopped.
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub enum Stop {
    /// A power-off by the guest.
    SystemOff,
    /// A reset by the guest, which is not restarted.
    SystemReset,
    /// The host asked the run to stop, through a
    /// [`StopHandle`](crate::run::StopHandle).
    Requested,
}

/// The error [`boot`](crate::boot) returns.
///
/// It carries the error that failed the run, which says what failed, such as a
/// vCPU or a thread and how it failed. Its message is that error's, and it
/// names any thread the run left running. [`get_ref`](Self::get_ref) returns
/// the carried error, which a caller can downcast to the type it expects, and
/// [`source`](std::error::Error::source) returns what caused it, when anything
/// did.
#[derive(Debug)]
pub struct BootError {
    /// The error that failed the run.
    error: Box<dyn std::error::Error + Send + Sync>,
    /// The thread the run left running, when the error does not name it.
    left_running: Option<String>,
}

impl BootError {
    /// Returns a `BootError` that carries `error`.
    ///
    /// The error of a run that left a thread running is taken apart, so the
    /// error that failed the run is the one carried.
    pub(crate) fn new(error: Box<dyn std::error::Error + Send + Sync>) -> Self {
        match error.downcast::<crate::run::LeftRunning>() {
            Ok(left) => BootError {
                error: left.error,
                left_running: left.left.map(|left| left.to_string()),
            },
            Err(error) => BootError {
                error,
                left_running: None,
            },
        }
    }

    /// Returns the error this one carries.
    #[must_use]
    pub fn get_ref(&self) -> &(dyn std::error::Error + Send + Sync + 'static) {
        &*self.error
    }

    /// Returns the error this one carries, consuming it.
    #[must_use]
    pub fn into_inner(self) -> Box<dyn std::error::Error + Send + Sync> {
        self.error
    }
}

impl fmt::Display for BootError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.left_running {
            Some(left) => write!(f, "{}, and {left}", self.error),
            None => fmt::Display::fmt(&self.error, f),
        }
    }
}

impl std::error::Error for BootError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.error.source()
    }
}

#[cfg(test)]
#[allow(clippy::disallowed_methods)]
mod tests {
    use super::{
        check_disks, check_export_overlap, check_fs, disk_serial, BootConfig, BootError,
        CachePolicy, DiskConfig, FsConfig, FsShare, FsSpec, IrqChip, KernelImage, ShareMode,
    };
    use crate::hypervisor::vcpus::Outcome;
    use std::path::{Path, PathBuf};
    use std::time::Duration;

    fn shares(pairs: &[(&str, ShareMode)]) -> Vec<FsShare> {
        pairs
            .iter()
            .enumerate()
            .map(|(i, (path, mode))| FsShare {
                path: PathBuf::from(path),
                tag: format!("tag{i}"),
                mode: *mode,
                cache: CachePolicy::Auto,
                uid: 0,
                gid: 0,
            })
            .collect()
    }

    #[test]
    fn read_only_export_inside_a_writable_one_is_refused() {
        let err = check_export_overlap(&shares(&[
            ("/srv/root", ShareMode::ReadWrite),
            ("/srv/root/etc", ShareMode::ReadOnly),
        ]))
        .unwrap_err();
        assert!(
            err.contains("/srv/root/etc (tag \"tag1\", ro) is nested inside"),
            "{err}"
        );
        assert!(err.contains("/srv/root (tag \"tag0\", rw)"), "{err}");
    }

    #[test]
    fn writable_export_inside_a_read_only_one_is_refused() {
        let err = check_export_overlap(&shares(&[
            ("/srv/root", ShareMode::ReadOnly),
            ("/srv/root/var", ShareMode::ReadWrite),
        ]))
        .unwrap_err();
        assert!(
            err.contains("/srv/root/var (tag \"tag1\", rw) is nested inside"),
            "{err}"
        );
        assert!(err.contains("/srv/root (tag \"tag0\", ro)"), "{err}");
    }

    /// `Path::starts_with` is true of a path and itself, so the nesting arm
    /// would describe a directory as sitting inside itself. Equal paths get
    /// their own sentence.
    #[test]
    fn one_directory_exported_twice_with_different_modes_is_refused() {
        let err = check_export_overlap(&shares(&[
            ("/srv/root", ShareMode::ReadWrite),
            ("/srv/root", ShareMode::ReadOnly),
        ]))
        .unwrap_err();
        assert!(err.contains("are the same host directory"), "{err}");
        assert!(!err.contains("nested inside"), "{err}");
    }

    // An embedder reaches `boot` without going through the argument parser, so
    // the two exports need not be spelled the same way. Canonicalizing first is
    // what makes a symlink and its target one directory here.
    #[test]
    fn two_spellings_of_one_directory_are_refused() {
        let dir = std::env::temp_dir().join(format!("hvi-overlap-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("real")).unwrap();
        std::os::unix::fs::symlink(dir.join("real"), dir.join("link")).unwrap();

        let err = check_export_overlap(&[
            FsShare {
                path: dir.join("real"),
                tag: "real".into(),
                mode: ShareMode::ReadWrite,
                cache: CachePolicy::Auto,
                uid: 0,
                gid: 0,
            },
            FsShare {
                path: dir.join("link"),
                tag: "link".into(),
                mode: ShareMode::ReadOnly,
                cache: CachePolicy::Auto,
                uid: 0,
                gid: 0,
            },
        ])
        .unwrap_err();
        assert!(err.contains("are the same host directory"), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn nesting_with_the_same_mode_is_allowed() {
        check_export_overlap(&shares(&[
            ("/srv/root", ShareMode::ReadWrite),
            ("/srv/root/var", ShareMode::ReadWrite),
        ]))
        .expect("two writable views of one tree stay allowed");
        check_export_overlap(&shares(&[
            ("/srv/root", ShareMode::ReadOnly),
            ("/srv/root/var", ShareMode::ReadOnly),
        ]))
        .expect("two read-only views of one tree stay allowed");
    }

    #[test]
    fn exports_that_share_no_subtree_are_allowed() {
        check_export_overlap(&shares(&[
            ("/srv/root", ShareMode::ReadWrite),
            ("/srv/other", ShareMode::ReadOnly),
            ("/tmp/payload", ShareMode::ReadWrite),
        ]))
        .expect("exports that share no subtree are unrelated");
    }

    /// Component-wise, not textually: `/srv/ab` is a sibling of `/srv/a`.
    #[test]
    fn shared_name_prefix_is_not_nesting() {
        check_export_overlap(&shares(&[
            ("/srv/ab", ShareMode::ReadWrite),
            ("/srv/a", ShareMode::ReadOnly),
        ]))
        .expect("/srv/ab is a sibling of /srv/a, not a child");
        assert!(!Path::new("/srv/ab").starts_with("/srv/a"));
    }

    #[test]
    fn default_serials_fit_the_virtio_blk_id_field() {
        assert_eq!(disk_serial(0), "disk0");
        assert_eq!(disk_serial(3), "disk3");
        // VIRTIO_BLK_ID_BYTES, for more disks than any machine has slots.
        assert!(disk_serial(9999).len() <= DiskConfig::MAX_SERIAL_LEN);
        assert_eq!(DiskConfig::rw("a.img").serial_at(2), "disk2");
        let named = DiskConfig::parse("path=a.img,serial=lower").unwrap();
        assert_eq!(named.serial_at(2), "lower");
    }

    #[test]
    fn disk_specs_take_a_bare_path_or_keys() {
        assert_eq!(
            DiskConfig::parse("up.img").unwrap(),
            DiskConfig::rw("up.img")
        );
        // A bare path keeps every byte, even ones the keyed form would split.
        assert_eq!(
            DiskConfig::parse("a=b,c.img").unwrap(),
            DiskConfig::rw("a=b,c.img")
        );
        assert_eq!(
            DiskConfig::parse("path=lo.img,readonly=on,serial=lower").unwrap(),
            DiskConfig {
                path: "lo.img".into(),
                read_only: true,
                serial: Some("lower".into()),
                poll_max: None,
            }
        );
        assert_eq!(
            DiskConfig::parse("path=up.img,readonly=off").unwrap(),
            DiskConfig::rw("up.img")
        );
        for (spec, why) in [
            ("", "no path"),
            ("path=", "no path"),
            ("path=a.img,ro=on", "unknown key"),
            ("path=a.img,path=b.img", "given twice"),
            ("path=a.img,readonly=yes", "not on or off"),
            ("path=a.img,serial=", "1 to 20 bytes"),
            ("path=a.img,serial=abcdefghijklmnopqrstu", "1 to 20 bytes"),
            ("path=a.img,serial=\u{2603}", "printable ASCII"),
            ("path=a.img,poll-max-us=soon", "not a number"),
            ("path=a.img,poll-max-us=-1", "not a number"),
            ("path=a.img,poll-max-us=1001", "at most 1000 microseconds"),
        ] {
            let err = DiskConfig::parse(spec).unwrap_err();
            assert!(err.contains(why), "{spec:?}: {err}");
            assert!(err.contains(DiskConfig::SYNTAX), "{spec:?}: {err}");
        }
    }

    #[test]
    fn disk_spec_sets_the_poll_or_turns_it_off() {
        let poll_max = |spec| DiskConfig::parse(spec).unwrap().poll_max;
        assert_eq!(poll_max("path=a.img"), None);
        assert_eq!(poll_max("path=a.img,poll-max-us=0"), Some(Duration::ZERO));
        assert_eq!(
            poll_max("path=a.img,poll-max-us=1000"),
            Some(DiskConfig::POLL_MAX_LIMIT)
        );
    }

    // A library caller builds the struct without `parse`, so the list check is
    // where a poll it set is checked.
    #[test]
    fn check_disks_checks_a_poll_set_without_parse() {
        let mut disk = DiskConfig::rw("a.img");
        disk.poll_max = Some(DiskConfig::POLL_MAX_LIMIT);
        check_disks(std::slice::from_ref(&disk)).unwrap();
        disk.poll_max = Some(DiskConfig::POLL_MAX_LIMIT + Duration::from_micros(1));
        let err = check_disks(&[disk]).unwrap_err();
        assert!(err.starts_with("disk 0 (a.img): the poll"), "{err}");
    }

    // The serial is how the guest tells the disks apart, so two alike are
    // refused whether the caller set them or a default collided with one.
    #[test]
    fn two_disks_may_not_share_a_serial() {
        let disks = [
            DiskConfig::parse("path=a.img,serial=lower").unwrap(),
            DiskConfig::parse("path=b.img,serial=lower").unwrap(),
        ];
        let err = check_disks(&disks).unwrap_err();
        assert!(err.contains("\"lower\""), "{err}");
        let disks = [
            DiskConfig::rw("a.img"),
            DiskConfig::parse("path=b.img,serial=disk0").unwrap(),
        ];
        let err = check_disks(&disks).unwrap_err();
        assert!(err.contains("\"disk0\""), "{err}");
        let disks = [
            DiskConfig::parse("path=a.img,serial=lower").unwrap(),
            DiskConfig::rw("b.img"),
        ];
        check_disks(&disks).expect("lower and disk1 differ");
    }

    // A library caller builds the struct without `parse`, so the list check is
    // where a serial it set is checked.
    #[test]
    fn check_disks_checks_a_serial_set_without_parse() {
        for serial in ["", "lower\0a", "abcdefghijklmnopqrstu"] {
            let disks = [DiskConfig {
                path: "a.img".into(),
                read_only: false,
                serial: Some(serial.into()),
                poll_max: None,
            }];
            let err = check_disks(&disks).unwrap_err();
            assert!(
                err.starts_with("disk 0 (a.img): the serial"),
                "{serial:?}: {err}"
            );
        }
    }

    #[test]
    fn single_export_never_conflicts_with_itself() {
        check_export_overlap(&shares(&[("/srv/root", ShareMode::ReadWrite)]))
            .expect("one export is fine");
        check_export_overlap(&[]).expect("no exports at all is fine");
    }

    #[test]
    fn boot_error_reads_as_the_failure_it_carries() {
        let failure = Outcome::Failed("vcpu1: KVM internal error".to_string())
            .into_result()
            .unwrap_err();
        let error = BootError::new(failure);
        assert_eq!(error.to_string(), "vcpu1: KVM internal error");
        assert!(std::error::Error::source(&error).is_none());
    }

    /// A failure with a cause, as an error from a step `boot` takes.
    #[derive(Debug)]
    struct Setup(std::io::Error);

    impl std::fmt::Display for Setup {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(f, "opening /dev/kvm: {}", self.0)
        }
    }

    impl std::error::Error for Setup {
        fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
            Some(&self.0)
        }
    }

    #[test]
    fn boot_error_hands_back_the_error_it_carries() {
        let cause = std::io::Error::from(std::io::ErrorKind::PermissionDenied);
        let error = BootError::new(Box::new(Setup(cause)));
        let source = std::error::Error::source(&error).expect("the carried error's cause");
        let cause = source
            .downcast_ref::<std::io::Error>()
            .expect("an io::Error");
        assert_eq!(cause.kind(), std::io::ErrorKind::PermissionDenied);
        assert!(error.get_ref().downcast_ref::<Setup>().is_some());
        assert!(error.into_inner().downcast::<Setup>().is_ok());
    }

    #[test]
    fn boot_error_keeps_the_failure_typed_beside_a_thread_left_running() {
        let failure = std::io::Error::from(std::io::ErrorKind::WouldBlock);
        let left = std::io::Error::other("vcpu1 did not stop within 1s");
        let error = BootError::new(Box::new(crate::run::LeftRunning {
            error: Box::new(failure),
            left: Some(left),
        }));
        assert!(error
            .to_string()
            .ends_with(", and vcpu1 did not stop within 1s"));
        let failure = error
            .get_ref()
            .downcast_ref::<std::io::Error>()
            .expect("an io::Error");
        assert_eq!(failure.kind(), std::io::ErrorKind::WouldBlock);
    }

    #[test]
    fn boot_error_converts_and_crosses_threads() {
        fn caller() -> Result<(), Box<dyn std::error::Error>> {
            let failed: Result<(), BootError> = Err(BootError::new("vcpu0: failed".into()));
            failed?;
            Ok(())
        }
        assert_eq!(caller().unwrap_err().to_string(), "vcpu0: failed");
        let error = std::thread::spawn(|| BootError::new("vcpu0: failed".into()))
            .join()
            .unwrap();
        assert_eq!(error.to_string(), "vcpu0: failed");
    }

    /// Returns the socket export `spec` parses to.
    fn socket(spec: &str) -> FsConfig {
        match FsSpec::parse(spec).unwrap() {
            FsSpec::Socket(fs) => fs,
            other => panic!("{spec}: {other:?}"),
        }
    }

    /// Returns the directory export `spec` parses to.
    fn share(spec: &str) -> FsShare {
        match FsSpec::parse(spec).unwrap() {
            FsSpec::Share(fs) => fs,
            other => panic!("{spec}: {other:?}"),
        }
    }

    #[test]
    fn fs_socket_spec_takes_its_keys_and_defaults() {
        assert_eq!(
            socket("tag=fs0,socket=/run/fs0.sock"),
            FsConfig {
                tag: "fs0".into(),
                socket: PathBuf::from("/run/fs0.sock"),
                num_queues: 1,
                queue_size: 1024,
            }
        );
        let fs = socket("socket=/s,queue_size=256,tag=t,num_queues=2");
        assert_eq!((fs.num_queues, fs.queue_size), (2, 256));
        assert_eq!(socket("tag=t,socket=/s,queue_size=32768").queue_size, 32768);
    }

    #[test]
    fn fs_path_takes_mode_cache_and_ids() {
        assert_eq!(
            share("tag=src,path=/srv/src"),
            FsShare {
                path: PathBuf::from("/srv/src"),
                tag: "src".into(),
                mode: ShareMode::ReadWrite,
                cache: CachePolicy::Auto,
                uid: 0,
                gid: 0,
            }
        );
        let fs = share("tag=t,path=/p,readonly=on,cache=none,uid=1000,gid=100");
        assert_eq!(fs.mode, ShareMode::ReadOnly);
        assert_eq!(fs.cache, CachePolicy::None);
        assert_eq!((fs.uid, fs.gid), (1000, 100));
        assert_eq!(
            share("tag=t,path=/p,readonly=off").mode,
            ShareMode::ReadWrite
        );
        assert_eq!(
            share("tag=t,path=/p,cache=always").cache,
            CachePolicy::Always
        );
    }

    #[test]
    fn fs_spec_refuses_what_it_cannot_serve() {
        let tag37 = format!("tag={},path=/p", "t".repeat(37));
        for (spec, why) in [
            ("path=/p", "no tag"),
            ("tag=t", "no path"),
            ("tag=t,path=", "no path"),
            ("tag=t,socket=", "no path or socket"),
            (
                "tag=t,path=/p,socket=/s",
                "path and socket are two kinds of export",
            ),
            ("tag=,path=/p", "the tag must be"),
            (tag37.as_str(), "the tag must be"),
            ("tag=t,path=/p,ro=on", "unknown key \"ro\""),
            ("tag=t,tag=u,path=/p", "tag given twice"),
            ("tag=t,socket=/s,num_queues=0", "num_queues=0"),
            ("tag=t,socket=/s,num_queues=x", "num_queues \"x\""),
            ("tag=t,socket=/s,queue_size=1000", "queue_size=1000"),
            ("tag=t,socket=/s,queue_size=65536", "queue_size \"65536\""),
            (
                "tag=t,socket=/s,uid=1000",
                "uid does not apply to a socket export",
            ),
            (
                "tag=t,socket=/s,readonly=on",
                "readonly does not apply to a socket export",
            ),
            (
                "tag=t,path=/p,num_queues=2",
                "num_queues does not apply to a path export",
            ),
            (
                "tag=t,path=/p,readonly=yes",
                "readonly \"yes\" is not on or off",
            ),
            ("tag=t,path=/p,cache=sometimes", "cache \"sometimes\""),
            ("tag=t,path=/p,uid=-1", "uid \"-1\" is not a numeric id"),
            ("tag=t,path=/p,ro", "\"ro\" is not key=value"),
        ] {
            let err = FsSpec::parse(spec).expect_err(spec);
            assert!(err.contains(why), "{spec}: {err}");
            assert!(err.contains(FsSpec::SYNTAX), "{spec}: {err}");
        }
    }

    #[test]
    fn two_exports_may_not_share_a_tag() {
        let export = |tag: &str| socket(&format!("tag={tag},socket=/s"));
        check_fs(&[export("a"), export("b")], 1).expect("distinct tags");
        let err = check_fs(&[export("a"), export("a")], 1).expect_err("a duplicate tag");
        assert!(err.contains("\"a\""), "{err}");
    }

    #[test]
    fn export_may_not_have_more_queues_than_vcpus() {
        let export = socket("tag=t,socket=/s,num_queues=4");
        check_fs(std::slice::from_ref(&export), 4).expect("one queue per vCPU");
        let err = check_fs(&[export], 2).expect_err("four queues on two vCPUs");
        assert!(err.contains("num_queues=4"), "{err}");
    }

    // A library caller builds FsConfig without the parser. Two 40-byte tags
    // that share their first 36 bytes would reach the guest as one tag twice.
    #[test]
    fn check_fs_refuses_what_the_parser_refuses() {
        let good = socket("tag=t,socket=/s");
        for (export, why) in [
            (
                FsConfig {
                    tag: "t".repeat(40),
                    ..good.clone()
                },
                "the tag must be",
            ),
            (
                FsConfig {
                    tag: "a\0b".into(),
                    ..good.clone()
                },
                "the tag must be",
            ),
            (
                FsConfig {
                    num_queues: 0,
                    ..good.clone()
                },
                "num_queues=0",
            ),
            (
                FsConfig {
                    queue_size: 1000,
                    ..good.clone()
                },
                "queue_size=1000",
            ),
        ] {
            let err = check_fs(&[export], 4).expect_err(why);
            assert!(err.contains(why), "{err}");
        }
    }

    #[test]
    fn configuration_with_no_devices_passes() {
        BootConfig::with_no_devices(1).check().unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn open_file_limit_below_the_exports_floor_is_refused() {
        let cfg = BootConfig {
            max_open_files: Some(63),
            ..BootConfig::with_no_devices(1)
        };
        assert_eq!(cfg.check().unwrap_err(), "--max-open-files 63: at least 64");
        let cfg = BootConfig {
            max_open_files: Some(64),
            ..BootConfig::with_no_devices(1)
        };
        assert!(cfg.check().is_ok());
    }

    /// Returns what hvi reserves for a VM with `disks` disks, `exports` exports
    /// and an agent bridge if `agent`.
    #[cfg(target_os = "macos")]
    fn reserve(disks: usize, exports: usize, agent: bool) -> usize {
        crate::devices::virtio::fs::builtin::budget::vmm_reserve(disks, exports, agent)
    }

    // The agent bridge reserves descriptors of its own, so a VM with one and no
    // export still needs a limit that holds them.
    #[cfg(target_os = "macos")]
    #[test]
    fn open_file_limit_below_the_reserve_is_refused_without_exports() {
        let least = reserve(0, 0, true);
        let cfg = BootConfig {
            agent_sock: Some("/agent.sock".into()),
            max_open_files: Some(least - 1),
            ..BootConfig::with_no_devices(1)
        };
        let err = cfg.check().unwrap_err();
        assert!(err.contains(&format!("at least {least}")), "{err}");
        let cfg = BootConfig {
            max_open_files: Some(least),
            ..cfg
        };
        cfg.check().unwrap();
    }

    // With an export, the limit holds the reserve and the exports' floor.
    #[cfg(target_os = "macos")]
    #[test]
    fn open_file_limit_below_the_reserve_and_floor_is_refused() {
        let least = reserve(1, 1, false) + super::MIN_EXPORT_OPEN_FILES;
        let cfg = BootConfig {
            disks: vec![DiskConfig::rw("/disk.img")],
            fs_shares: shares(&[("/a", ShareMode::ReadOnly)]),
            max_open_files: Some(least - 1),
            ..BootConfig::with_no_devices(1)
        };
        let err = cfg.check().unwrap_err();
        assert!(err.contains(&format!("at least {least}")), "{err}");
        let cfg = BootConfig {
            max_open_files: Some(least),
            ..cfg
        };
        cfg.check().unwrap();
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn default_open_file_limit_holds_a_vm_with_every_device() {
        let cfg = BootConfig {
            disks: vec![DiskConfig::rw("/disk.img")],
            fs_shares: shares(&[("/a", ShareMode::ReadOnly)]),
            agent_sock: Some("/agent.sock".into()),
            ..BootConfig::with_no_devices(1)
        };
        cfg.check().unwrap();
    }

    #[test]
    fn virtio_device_count_takes_one_per_disk_export_network_and_agent() {
        assert_eq!(BootConfig::with_no_devices(1).virtio_device_count(), 0);
        let cfg = BootConfig {
            disks: vec![DiskConfig::rw("a.img"), DiskConfig::rw("b.img")],
            net_gateway: Some("/gateway".to_string()),
            agent_sock: Some("/agent".to_string()),
            fs: vec![socket("tag=t,socket=/s")],
            ..BootConfig::with_no_devices(1)
        };
        assert_eq!(cfg.virtio_device_count(), 5);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn guest_ram_is_shared_only_with_a_plugin_or_a_daemon_export() {
        struct Nothing;
        impl crate::plugin::Plugin for Nothing {}

        assert!(!BootConfig::with_no_devices(1).shares_guest_ram());
        // The devices served in this process take guest RAM from its mapping.
        let devices = BootConfig {
            disks: vec![DiskConfig::rw("a.img")],
            net: true,
            agent_sock: Some("/agent".to_string()),
            ..BootConfig::with_no_devices(1)
        };
        assert!(!devices.shares_guest_ram());
        let export = BootConfig {
            fs: vec![socket("tag=t,socket=/s")],
            ..BootConfig::with_no_devices(1)
        };
        assert!(export.shares_guest_ram());
        let plugin = BootConfig {
            plugin: Some(std::sync::Arc::new(Nothing)),
            ..BootConfig::with_no_devices(1)
        };
        assert!(plugin.shares_guest_ram());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn directory_export_is_refused_on_linux() {
        let cfg = BootConfig {
            fs_shares: shares(&[("/srv", ShareMode::ReadOnly)]),
            ..BootConfig::with_no_devices(1)
        };
        let err = cfg.check().unwrap_err();
        assert!(
            err.contains("hvi serves a directory on macOS only"),
            "{err}"
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn daemon_export_is_refused_on_macos() {
        let cfg = BootConfig {
            fs: vec![socket("tag=t,socket=/s")],
            ..BootConfig::with_no_devices(1)
        };
        let err = cfg.check().unwrap_err();
        assert!(
            err.contains("vhost-user exports are served on Linux only"),
            "{err}"
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn duplicate_directory_tag_is_refused_on_macos() {
        let mut fs_shares = shares(&[("/a", ShareMode::ReadOnly), ("/b", ShareMode::ReadOnly)]);
        fs_shares[1].tag = fs_shares[0].tag.clone();
        let cfg = BootConfig {
            fs_shares,
            ..BootConfig::with_no_devices(1)
        };
        assert_eq!(cfg.check().unwrap_err(), "duplicate virtio-fs tag \"tag0\"");
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn tap_is_refused_on_macos() {
        let cfg = BootConfig {
            net_tap: Some("tap0".to_string()),
            ..BootConfig::with_no_devices(1)
        };
        assert_eq!(
            cfg.check().unwrap_err(),
            "--net-tap tap0: no /dev/net/tun on macOS; use --net-gateway"
        );
    }

    #[test]
    fn irqchip_names_parse_and_print_back() {
        for name in ["split", "kernel"] {
            assert_eq!(name.parse::<IrqChip>().unwrap().to_string(), name);
        }
        assert_eq!(
            "on".parse::<IrqChip>().unwrap_err(),
            "unknown irqchip \"on\"; expected split or kernel"
        );
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn irqchip_choice_is_taken_on_x86_64() {
        for irqchip in [IrqChip::Split, IrqChip::Kernel] {
            let cfg = BootConfig {
                irqchip: Some(irqchip),
                ..BootConfig::with_no_devices(1)
            };
            cfg.check().unwrap();
        }
    }

    #[cfg(not(target_arch = "x86_64"))]
    #[test]
    fn irqchip_choice_is_refused_off_x86_64() {
        let cfg = BootConfig {
            irqchip: Some(IrqChip::Kernel),
            ..BootConfig::with_no_devices(1)
        };
        assert_eq!(cfg.check().unwrap_err(), "--irqchip kernel: x86-64 only");
    }

    /// Returns a 1000-byte pattern for the image tests.
    fn image_bytes() -> Vec<u8> {
        (0..1000u32).map(|i| (i % 251) as u8).collect()
    }

    #[test]
    fn file_image_reads_as_its_bytes() {
        let bytes = image_bytes();
        for image in [
            KernelImage::temp_file(&bytes),
            KernelImage::from(bytes.clone()),
        ] {
            assert_eq!(image.size().unwrap(), 1000, "{image:?}");
            assert_eq!(image.head(16).unwrap(), bytes[..16], "{image:?}");
            assert_eq!(image.head(4096).unwrap(), bytes, "shorter than asked");
        }
    }

    // `linux-loader` seeks to each segment and reads it with `read_volatile`.
    #[test]
    fn file_reader_seeks_and_reads_into_volatile_memory() {
        use std::io::{Seek, SeekFrom};
        use vm_memory::{ReadVolatile, VolatileSlice};
        let bytes = image_bytes();
        for image in [
            KernelImage::temp_file(&bytes),
            KernelImage::from(bytes.clone()),
        ] {
            let mut reader = image.reader();
            reader.seek(SeekFrom::Start(100)).unwrap();
            let mut buf = vec![0u8; 300];
            reader
                .read_exact_volatile(&mut VolatileSlice::from(&mut buf[..]))
                .unwrap();
            assert_eq!(buf, bytes[100..400], "{image:?}");
            // `head` starts from the beginning wherever a reader left off.
            assert_eq!(image.head(4).unwrap(), bytes[..4], "{image:?}");
        }
    }

    // A short count from the file is not the end of the image. A socket
    // returns what has arrived, so the second half comes in a second read.
    #[test]
    fn file_reader_fills_the_slice_across_short_reads() {
        use std::io::Write;
        use std::os::fd::OwnedFd;
        use std::os::unix::net::UnixStream;
        use vm_memory::{ReadVolatile, VolatileSlice};
        let bytes = image_bytes();
        let (mut tx, rx) = UnixStream::pair().unwrap();
        let image = KernelImage::File(std::fs::File::from(OwnedFd::from(rx)));
        let (first, second) = bytes.split_at(400);
        tx.write_all(first).unwrap();
        let second = second.to_vec();
        let writer = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(50));
            tx.write_all(&second).unwrap();
        });
        let mut buf = vec![0u8; 2000];
        let n = image
            .reader()
            .read_volatile(&mut VolatileSlice::from(&mut buf[..]))
            .unwrap();
        writer.join().unwrap();
        assert_eq!(n, bytes.len(), "reads to the end of the stream");
        assert_eq!(buf[..n], bytes);
    }

    // An embedder can hand over a file `open` never saw, and the loader
    // cannot seek in a socket.
    #[test]
    fn try_from_reads_a_socket_into_memory() {
        use std::io::Write;
        use std::os::fd::OwnedFd;
        use std::os::unix::net::UnixStream;
        let bytes = image_bytes();
        let (mut tx, rx) = UnixStream::pair().unwrap();
        tx.write_all(&bytes).unwrap();
        drop(tx);
        let image = KernelImage::try_from(std::fs::File::from(OwnedFd::from(rx))).unwrap();
        assert!(matches!(image, KernelImage::Bytes(_)), "{image:?}");
        assert_eq!(image.head(4096).unwrap(), bytes);
    }

    // The loader seeks in the image, and a FIFO cannot seek.
    #[test]
    #[allow(clippy::disallowed_methods)]
    fn open_reads_a_fifo_into_memory() {
        let bytes = image_bytes();
        let path = std::env::temp_dir().join(format!("hvi-kernel-fifo-{}", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let c_path = std::ffi::CString::new(path.to_str().unwrap()).unwrap();
        // SAFETY: `c_path` is a NUL-terminated path.
        assert_eq!(unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) }, 0);
        let writer = std::thread::spawn({
            let (path, bytes) = (path.clone(), bytes.clone());
            move || std::fs::write(path, bytes).unwrap()
        });
        let image = KernelImage::open(&path).unwrap();
        writer.join().unwrap();
        std::fs::remove_file(&path).unwrap();
        assert!(matches!(image, KernelImage::Bytes(_)), "{image:?}");
        assert_eq!(image.size().unwrap(), 1000);
        assert_eq!(image.head(4096).unwrap(), bytes);
    }

    #[test]
    fn open_keeps_a_regular_file_open() {
        let bytes = image_bytes();
        let path = std::env::temp_dir().join(format!("hvi-kernel-reg-{}", std::process::id()));
        #[allow(clippy::disallowed_methods)]
        std::fs::write(&path, &bytes).unwrap();
        let image = KernelImage::open(&path).unwrap();
        #[allow(clippy::disallowed_methods)]
        std::fs::remove_file(&path).unwrap();
        assert!(matches!(image, KernelImage::File(_)), "{image:?}");
        assert_eq!(image.head(4096).unwrap(), bytes);
    }

    // A directory opens for reading, so `open` has to refuse it itself, before
    // a boot builds the VM.
    #[test]
    fn open_refuses_a_directory() {
        let err = KernelImage::open(std::env::temp_dir()).unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::EISDIR), "{err}");
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn more_vcpus_than_the_cap_are_refused() {
        BootConfig::with_no_devices(254).check().unwrap();
        assert_eq!(
            BootConfig::with_no_devices(255).check().unwrap_err(),
            "x86-64 supports at most 254 vCPUs (asked for 255)"
        );
    }
}
