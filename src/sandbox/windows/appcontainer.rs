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

//! The AppContainer a Windows run serves its guest from.
//!
//! The lockdown takes away what a VMM never needs, and leaves the files,
//! registry keys and processes the user's token reaches. An AppContainer
//! narrows those: a process in one passes an access check only where the
//! object's DACL also names its container, a capability it holds, or every
//! container. A process cannot put itself in one, so `hvi boot` starts itself
//! again in one, made for the run:
//!
//! - The outer hvi creates an AppContainer profile named after its process
//!   ([`profile_name`]), grants the container access to each path the command
//!   line names ([`grants`]), and starts the same command line in it. It holds
//!   the `hypervisorPlatform` capability, which the DACL of the hypervisor's
//!   device (`\Device\VidExo`) admits, and nothing else.
//! - The outer hvi serves no guest I/O. It binds the agent socket and hands the
//!   listening socket down, creates the ledger and trace files the copy writes,
//!   and passes its standard handles down when none of them is a console. The
//!   copy gets a console of its own, so it cannot read or write the user's: a
//!   process attached to a console can put keystrokes into its input buffer,
//!   which the user's shell would read once the run ends. A run whose standard
//!   handles include a console, one in a terminal, boots with the lockdown
//!   alone, and says so.
//! - The outer hvi turns a console control event into an event the copy waits
//!   on ([`STOP_EVENT_ENV`]), keeps the copy in a job that ends it when the
//!   outer hvi ends, and exits with the copy's exit code once it has revoked
//!   the grants and deleted the profile.
//! - The copy sees its token is in an AppContainer and boots as before,
//!   lockdown included.
//!
//! What a grant gives is in [`Access`]. A grant is an ACE for the container's
//! SID, so it lives in the object's DACL and survives the process. The record
//! of a run's grants is written before the first one goes on, and a run that
//! starts later revokes what a run that was killed left (`imp::sweep`).
//!
//! A run cannot open a file outside its grants, the user's other processes,
//! or the user's registry, since none of those name the container. It still
//! reaches what names every container (`ALL APPLICATION PACKAGES`), such as
//! most of `C:\Windows`, and the network is closed to it, since it holds no
//! network capability. The gateway it joins is an AF_UNIX socket file, which
//! is a file grant.
//!
//! `HVI_APPCONTAINER=0` boots without the AppContainer, with the lockdown
//! alone, for a host where a grant cannot be made. A Windows whose hypervisor
//! device admits no container is told apart before anything is granted, and
//! boots with the lockdown alone too, and says so.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use windows_sys::Win32::Security::{CONTAINER_INHERIT_ACE, OBJECT_INHERIT_ACE};
use windows_sys::Win32::Storage::FileSystem::{
    DELETE, FILE_GENERIC_EXECUTE, FILE_GENERIC_READ, FILE_GENERIC_WRITE,
};

use crate::config::{DiskConfig, FsShare};

pub use super::imp::{in_appcontainer, probe, run_contained, selftest};

/// The environment variable that hands the copy the event its outer hvi sets
/// to stop it: the handle's value, in decimal. The copy has a console of its
/// own, so the console control events the outer gets do not reach it.
pub const STOP_EVENT_ENV: &str = "HVI_STOP_EVENT";

/// The environment variable that hands the copy the agent socket the outer
/// hvi bound and listens on: the socket's value, in decimal. The copy accepts
/// on it; it creates no file in the socket's directory.
pub const AGENT_LISTENER_ENV: &str = "HVI_AGENT_LISTENER";

/// What a run's container is granted on one path.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Access {
    /// hvi's own image: read and execute, which starting the copy takes.
    Image,
    /// A file the run reads: the kernel, the initramfs, a read-only disk.
    Read,
    /// A file the run reads and writes: a writable disk, the ledger, the
    /// trace. The outer hvi creates the ledger and the trace before it grants
    /// them, so the run never needs to create a file.
    ReadWrite,
    /// A socket file the run connects to: the network gateway's. An AF_UNIX
    /// connect is checked against the socket file's DACL.
    Connect,
    /// A directory the guest reads through virtio-fs, and all below it.
    TreeRead,
    /// A directory the guest reads and writes through virtio-fs, and all
    /// below it.
    TreeWrite,
}

/// The ACEs each [`Access`] puts on its path: the access mask and the
/// inheritance flags.
const IMAGE: [(u32, u32); 1] = [(FILE_GENERIC_READ | FILE_GENERIC_EXECUTE, 0)];
const READ: [(u32, u32); 1] = [(FILE_GENERIC_READ, 0)];
const READ_WRITE: [(u32, u32); 1] = [(FILE_GENERIC_READ | FILE_GENERIC_WRITE, 0)];
const TREE_READ: [(u32, u32); 1] = [(
    FILE_GENERIC_READ | FILE_GENERIC_EXECUTE,
    OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE,
)];
const TREE_WRITE: [(u32, u32); 1] = [(
    FILE_GENERIC_READ | FILE_GENERIC_WRITE | FILE_GENERIC_EXECUTE | DELETE,
    OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE,
)];
impl Access {
    /// Returns the ACEs the grant puts on its path, as `(mask, inheritance
    /// flags)`.
    #[must_use]
    pub fn aces(self) -> &'static [(u32, u32)] {
        match self {
            Self::Image => &IMAGE,
            Self::Read => &READ,
            Self::ReadWrite | Self::Connect => &READ_WRITE,
            Self::TreeRead => &TREE_READ,
            Self::TreeWrite => &TREE_WRITE,
        }
    }

    /// Returns whether the grant reaches what is already below its path.
    ///
    /// Only an export does: its inheritable ACE is propagated to every entry
    /// of the tree, and so is its removal. Every other grant changes the DACL
    /// of its path alone.
    #[must_use]
    pub fn propagates(self) -> bool {
        matches!(self, Self::TreeRead | Self::TreeWrite)
    }
}

/// One path and what the container gets on it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Grant {
    /// An absolute path.
    pub path: PathBuf,
    /// What the container gets there.
    pub access: Access,
}

/// The paths a `boot` command line names, which its container is granted.
pub struct Inputs<'a> {
    /// `--kernel`.
    pub kernel: &'a str,
    /// `--initramfs`.
    pub initramfs: Option<&'a str>,
    /// `--disk`, in order.
    pub disks: &'a [DiskConfig],
    /// `--fs path=`, `--share-ro` and `--share-rw`.
    pub shares: &'a [FsShare],
    /// `--net-gateway`, the gateway's socket file.
    pub net_gateway: Option<&'a str>,
    /// `--agent-sock`, which the outer hvi binds and the copy inherits; it is
    /// granted nothing.
    pub agent_sock: Option<&'a str>,
    /// `--events`, the ledger file.
    pub events: Option<&'a str>,
    /// `--trace-io`, the trace file.
    pub trace_io: Option<&'a str>,
}

/// Returns `path` as an absolute path, against `cwd` when it is relative.
fn absolute(path: &Path, cwd: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        cwd.join(path)
    }
}

/// Returns the grants a run needs: [`Access::Image`] on `exe`, and one for
/// each path in `inputs`, relative ones taken against `cwd`. A path named
/// twice for the same access is granted once.
///
/// No grant is on a directory the run would create files in: the agent socket
/// is bound by the outer hvi, and the ledger and the trace are files the outer
/// hvi creates, granted [`Access::ReadWrite`] each. A grant to create files in
/// a directory would let the run put any file there, such as a program the
/// user's shell runs from its working directory.
#[must_use]
pub fn grants(inputs: &Inputs<'_>, exe: &Path, cwd: &Path) -> Vec<Grant> {
    let mut out: Vec<Grant> = Vec::new();
    let mut push = |path: PathBuf, access: Access| {
        if !out.iter().any(|g| g.path == path && g.access == access) {
            out.push(Grant { path, access });
        }
    };
    push(absolute(exe, cwd), Access::Image);
    push(absolute(Path::new(inputs.kernel), cwd), Access::Read);
    if let Some(initramfs) = inputs.initramfs {
        push(absolute(Path::new(initramfs), cwd), Access::Read);
    }
    for disk in inputs.disks {
        let access = if disk.read_only {
            Access::Read
        } else {
            Access::ReadWrite
        };
        push(absolute(Path::new(&disk.path), cwd), access);
    }
    for share in inputs.shares {
        let access = if share.mode.writable() {
            Access::TreeWrite
        } else {
            Access::TreeRead
        };
        push(absolute(&share.path, cwd), access);
    }
    if let Some(gateway) = inputs.net_gateway {
        push(absolute(Path::new(gateway), cwd), Access::Connect);
    }
    for created in [inputs.events, inputs.trace_io].into_iter().flatten() {
        push(absolute(Path::new(created), cwd), Access::ReadWrite);
    }
    out
}

/// The prefix of the name of a run's AppContainer profile.
const RUN_PREFIX: &str = "hvi.run.";

/// Returns the name of the AppContainer profile of the run whose outer
/// process is `pid`, created at `created` (a `FILETIME` as a `u64`).
///
/// The creation time tells a live run from a dead one whose id Windows has
/// given to another process since.
#[must_use]
pub fn profile_name(pid: u32, created: u64) -> String {
    format!("{RUN_PREFIX}{pid}.{created:x}")
}

/// Reads a name [`profile_name`] made back into the process id and creation
/// time, or returns `None` for any other name.
#[must_use]
pub fn parse_profile_name(name: &str) -> Option<(u32, u64)> {
    let (pid, created) = name.strip_prefix(RUN_PREFIX)?.split_once('.')?;
    if pid.is_empty() || created.is_empty() {
        return None;
    }
    let pid = pid.parse().ok()?;
    let created = u64::from_str_radix(created, 16).ok()?;
    (profile_name(pid, created) == name).then_some((pid, created))
}

/// Returns the profile names of the records among `files`, the names in the
/// records directory, whose run is over: a `<profile>.json` whose profile
/// name [`parse_profile_name`] reads, and whose process `running` says is
/// gone. A name that is not a run's record is left alone.
pub fn stale_records<'a>(
    files: impl IntoIterator<Item = &'a str>,
    running: impl Fn(u32, u64) -> bool,
) -> Vec<&'a str> {
    files
        .into_iter()
        .filter_map(|file| file.strip_suffix(".json"))
        .filter(|name| parse_profile_name(name).is_some_and(|(pid, when)| !running(pid, when)))
        .collect()
}

/// What a run writes down before it grants anything, so that a later run can
/// revoke the grants of one that was killed.
#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Record {
    /// The AppContainer profile's name.
    pub name: String,
    /// The grants, in the order they go on.
    pub grants: Vec<Grant>,
}

/// Returns `path` without the `\\?\` prefix of a verbatim path, which the
/// security functions that walk a tree do not all take.
pub(super) fn plain_path(path: &Path) -> PathBuf {
    let s = path.to_string_lossy();
    if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
        PathBuf::from(format!(r"\\{rest}"))
    } else if let Some(rest) = s.strip_prefix(r"\\?\") {
        PathBuf::from(rest)
    } else {
        path.to_path_buf()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{CachePolicy, ShareMode};
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_READ_ATTRIBUTES, READ_CONTROL, SYNCHRONIZE, WRITE_DAC,
    };

    fn disk(path: &str, read_only: bool) -> DiskConfig {
        DiskConfig {
            path: path.to_owned(),
            read_only,
            serial: None,
            poll_max: None,
        }
    }

    fn share(path: &Path, mode: ShareMode) -> FsShare {
        FsShare {
            path: path.to_path_buf(),
            tag: "work".to_owned(),
            mode,
            cache: CachePolicy::default(),
            uid: 0,
            gid: 0,
            metadata: false,
        }
    }

    fn inputs<'a>(disks: &'a [DiskConfig], shares: &'a [FsShare]) -> Inputs<'a> {
        Inputs {
            kernel: "kernel",
            initramfs: Some("initrd"),
            disks,
            shares,
            net_gateway: None,
            agent_sock: Some("inst/agent.sock"),
            events: None,
            trace_io: None,
        }
    }

    #[test]
    fn every_path_gets_the_access_its_option_needs() {
        let cwd = std::env::temp_dir().join("hvi-grants");
        let disks = [disk("root.img", true), disk("scratch.img", false)];
        let shares = [
            share(&cwd.join("project"), ShareMode::ReadWrite),
            share(&cwd.join("assets"), ShareMode::ReadOnly),
        ];
        let gateway = cwd.join("gw").join("qemu.sock");
        let gateway = gateway.to_str().unwrap();
        let mut i = inputs(&disks, &shares);
        i.net_gateway = Some(gateway);
        let got = grants(&i, Path::new("hvi"), &cwd);
        let want = [
            (cwd.join("hvi"), Access::Image),
            (cwd.join("kernel"), Access::Read),
            (cwd.join("initrd"), Access::Read),
            (cwd.join("root.img"), Access::Read),
            (cwd.join("scratch.img"), Access::ReadWrite),
            (cwd.join("project"), Access::TreeWrite),
            (cwd.join("assets"), Access::TreeRead),
            (cwd.join("gw").join("qemu.sock"), Access::Connect),
        ];
        let got: Vec<_> = got.into_iter().map(|g| (g.path, g.access)).collect();
        assert_eq!(got, want);
    }

    #[test]
    fn a_created_file_is_granted_alone_and_never_its_directory() {
        let cwd = std::env::temp_dir().join("hvi-grants");
        let ledger = cwd.join("logs").join("events.ndjson");
        let mut i = inputs(&[], &[]);
        i.events = Some(ledger.to_str().unwrap());
        i.trace_io = Some("trace.log");
        let got = grants(&i, Path::new("hvi"), &cwd);
        let tail: Vec<_> = got[3..]
            .iter()
            .map(|g| (g.path.clone(), g.access))
            .collect();
        assert_eq!(
            tail,
            [
                (ledger, Access::ReadWrite),
                (cwd.join("trace.log"), Access::ReadWrite),
            ]
        );
        assert!(
            got.iter()
                .all(|g| g.path != cwd && g.path != cwd.join("logs")),
            "no grant on a directory: {got:?}"
        );
    }

    #[test]
    fn a_path_named_twice_for_one_access_is_granted_once() {
        let cwd = std::env::temp_dir();
        let disks = [disk("same.img", true), disk("same.img", true)];
        let got = grants(&inputs(&disks, &[]), Path::new("kernel"), &cwd);
        // The image and the kernel are one path with two accesses, so both
        // stay; the disk named twice is one grant.
        let got: Vec<_> = got.into_iter().map(|g| (g.path, g.access)).collect();
        assert_eq!(
            got,
            [
                (cwd.join("kernel"), Access::Image),
                (cwd.join("kernel"), Access::Read),
                (cwd.join("initrd"), Access::Read),
                (cwd.join("same.img"), Access::Read),
            ]
        );
    }

    #[test]
    fn only_an_export_propagates_or_inherits() {
        for access in [
            Access::Image,
            Access::Read,
            Access::ReadWrite,
            Access::Connect,
        ] {
            assert!(!access.propagates(), "{access:?}");
            for &(_, flags) in access.aces() {
                assert_eq!(flags, 0, "{access:?} flags {flags:#x}");
            }
        }
        assert!(Access::TreeRead.propagates() && Access::TreeWrite.propagates());
    }

    #[test]
    fn no_grant_lets_the_run_change_a_dacl_or_add_to_a_directory_it_does_not_serve() {
        for access in [
            Access::Image,
            Access::Read,
            Access::ReadWrite,
            Access::Connect,
            Access::TreeRead,
            Access::TreeWrite,
        ] {
            for &(mask, _) in access.aces() {
                assert_eq!(mask & WRITE_DAC, 0, "{access:?}");
                assert_eq!(mask & READ_CONTROL & !FILE_GENERIC_READ, 0, "{access:?}");
            }
        }
        // Only a writable export adds files, and only below its own root.
        for access in [
            Access::Image,
            Access::Read,
            Access::ReadWrite,
            Access::Connect,
        ] {
            for &(mask, flags) in access.aces() {
                assert_eq!(
                    flags & (OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE),
                    0,
                    "{access:?}"
                );
                let _ = mask;
            }
        }
    }

    #[test]
    fn a_read_only_export_or_disk_cannot_be_written() {
        let write = FILE_GENERIC_WRITE & !SYNCHRONIZE & !READ_CONTROL & !FILE_READ_ATTRIBUTES;
        for access in [Access::Read, Access::TreeRead, Access::Image] {
            for &(mask, _) in access.aces() {
                assert_eq!(mask & write, 0, "{access:?}");
                assert_eq!(mask & DELETE, 0, "{access:?}");
            }
        }
    }

    #[test]
    fn a_profile_name_reads_back() {
        let name = profile_name(4242, 0x01db_5e3f_0a1b_2c3d);
        assert_eq!(name, "hvi.run.4242.1db5e3f0a1b2c3d");
        assert!(name.len() <= 64, "an AppContainer name holds 64 characters");
        assert_eq!(
            parse_profile_name(&name),
            Some((4242, 0x01db_5e3f_0a1b_2c3d))
        );
        let longest = profile_name(u32::MAX, u64::MAX);
        assert!(longest.len() <= 64);
        assert_eq!(parse_profile_name(&longest), Some((u32::MAX, u64::MAX)));
    }

    #[test]
    fn a_foreign_name_is_not_a_run() {
        for name in [
            "hvi.spike",
            "hvi.run.",
            "hvi.run.12",
            "hvi.run.12.",
            "hvi.run..1f",
            "hvi.run.x.1f",
            "hvi.run.12.xyz",
            "hvi.run.012.1f",
            "hvi.run.12.01f",
            "hvi.run.12.1F",
            "other.run.12.1f",
        ] {
            assert_eq!(parse_profile_name(name), None, "{name}");
        }
    }

    #[test]
    fn only_the_records_of_runs_that_are_over_are_swept() {
        let live = profile_name(10, 0xa);
        let dead = profile_name(11, 0xb);
        let reused = profile_name(12, 0xc);
        let files = [
            format!("{live}.json"),
            format!("{dead}.json"),
            format!("{reused}.json"),
            // Not records of a run: left alone whatever `running` says.
            format!("{dead}.txt"),
            "hvi.selftest.13.d.json".to_owned(),
            "notes.json".to_owned(),
            dead.clone(),
        ];
        // 10 runs with the start time on record; 11 is gone; 12 is a
        // process that took the id since, with another start time.
        let running = |pid, when| match pid {
            10 => when == 0xa,
            12 => when == 0xd,
            _ => false,
        };
        let got = stale_records(files.iter().map(String::as_str), running);
        assert_eq!(got, [dead.as_str(), reused.as_str()]);
    }

    #[test]
    fn a_record_reads_back() {
        let record = Record {
            name: profile_name(7, 9),
            grants: vec![Grant {
                path: PathBuf::from("dir").join("x"),
                access: Access::TreeWrite,
            }],
        };
        let text = serde_json::to_string(&record).unwrap();
        assert_eq!(serde_json::from_str::<Record>(&text).unwrap(), record);
    }

    #[test]
    fn a_verbatim_path_loses_its_prefix() {
        assert_eq!(
            plain_path(Path::new(r"\\?\C:\x\y")),
            PathBuf::from(r"C:\x\y")
        );
        assert_eq!(
            plain_path(Path::new(r"\\?\UNC\srv\share\x")),
            PathBuf::from(r"\\srv\share\x")
        );
        assert_eq!(plain_path(Path::new(r"C:\x")), PathBuf::from(r"C:\x"));
    }
}
