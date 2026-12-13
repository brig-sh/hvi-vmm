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

//! The process's open-file limit, `RLIMIT_NOFILE`.
//!
//! The limit belongs to the whole process. The virtio-fs exports and the agent
//! bridge raise it for the descriptors they hold, and `hvi boot` sets it to the
//! VM's open-file limit. Every change to the limit goes through this module.
//!
//! Windows has no such limit: a process's handles are bounded by its memory.
//! The VM's open-file limit still bounds what its exports hold there, as
//! `budget` derives it.

use std::io;
#[cfg(target_os = "macos")]
use std::sync::OnceLock;

use crate::config::BootConfig;
#[cfg(target_os = "linux")]
use crate::LOG_PREFIX;

/// The soft open-file limit macOS gives a process started outside a terminal,
/// and so the fewest descriptors the process can count on running with.
#[cfg(target_os = "macos")]
const MACOS_SOFT_LIMIT: u64 = 256;

/// The descriptors held back for the parts of the VMM that hold a fixed number
/// whatever devices the VM has.
///
/// They are the event ledger, the agent socket's listener, the network
/// connection and stdio.
///
/// A guest that took the process's last descriptor would break parts of the VMM
/// it never talks to. Only virtio-fs turns that failure into an errno the guest
/// understands, and every other part fails with no clear cause.
pub(crate) const BASE_RESERVE: usize = 128;

/// The most [`raise_open_files`] asks the kernel for.
#[cfg(target_os = "macos")]
const CEILING: u64 = 65_536;

/// The process's soft and hard open-file limits.
#[cfg(unix)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct OpenFileLimit {
    /// The limit the kernel holds the process to.
    pub(crate) soft: u64,
    /// The most the soft limit can be raised to.
    pub(crate) hard: u64,
}

#[cfg(unix)]
impl OpenFileLimit {
    /// Returns the limits in force.
    ///
    /// # Errors
    ///
    /// Errors if the kernel does not report them.
    pub(crate) fn current() -> io::Result<Self> {
        let mut limit = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: getrlimit writes into a struct this function owns.
        if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) } != 0 {
            let e = io::Error::last_os_error();
            return Err(io::Error::new(
                e.kind(),
                format!("reading the open-file limit: {e}"),
            ));
        }
        Ok(Self {
            soft: limit.rlim_cur,
            hard: limit.rlim_max,
        })
    }

    /// Makes these the process's limits.
    ///
    /// # Errors
    ///
    /// Errors if the kernel refuses them.
    pub(crate) fn set(self) -> io::Result<()> {
        let limit = libc::rlimit {
            rlim_cur: self.soft,
            rlim_max: self.hard,
        };
        // SAFETY: setrlimit reads a struct this function owns.
        if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &limit) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

/// Sets the soft and the hard open-file limit of the process to the VM's, or to
/// the hard limit in force when that is lower.
///
/// It is for a process that runs one VM and nothing else. The kernel then
/// refuses the process a descriptor past the VM's limit. A program that embeds
/// hvi holds descriptors of its own and does not call it.
///
/// The hard limit comes down with the soft one, because setting up the exports
/// and the agent bridge raises the soft limit toward the hard one.
///
/// A limit `BootConfig::check` refuses is left alone, for `boot` to report:
/// lowering the hard limit cannot be undone.
///
/// # Errors
///
/// Errors if the limit cannot be read or set.
#[cfg(target_os = "macos")]
pub fn apply_open_file_limit(cfg: &BootConfig) -> io::Result<()> {
    if cfg.check_open_file_limit().is_err() {
        return Ok(());
    }
    let limit = cfg.open_file_limit();
    let current = OpenFileLimit::current()?;
    let limit = u64::try_from(limit).unwrap_or(u64::MAX).min(current.hard);
    OpenFileLimit {
        soft: limit,
        hard: limit,
    }
    .set()
    .map_err(|e| {
        io::Error::new(
            e.kind(),
            format!("setting the open-file limit to {limit}: {e}"),
        )
    })
}

/// Tells the user that the VM's open-file limit has no effect on Linux, when
/// one was given.
///
/// The exports there are served by vhost-user daemons, which hold their own
/// descriptors.
///
/// A limit `BootConfig::check` refuses gets no note, for `boot` to report.
///
/// # Errors
///
/// Never errors; the signature matches the macOS one.
#[cfg(target_os = "linux")]
pub fn apply_open_file_limit(cfg: &BootConfig) -> io::Result<()> {
    if cfg.max_open_files.is_some() && cfg.check_open_file_limit().is_ok() {
        eprintln!(
            "{LOG_PREFIX} note: --max-open-files has no effect on Linux; the vhost-user \
             daemon holds the descriptors (virtiofsd: --rlimit-nofile)"
        );
    }
    Ok(())
}

/// Leaves the process as it is: Windows has no per-process open-file limit to
/// set.
///
/// The VM's limit bounds what its exports hold there all the same, as `budget`
/// derives it.
///
/// # Errors
///
/// Never errors; the signature matches the macOS one.
#[cfg(target_os = "windows")]
pub fn apply_open_file_limit(_cfg: &BootConfig) -> io::Result<()> {
    Ok(())
}

/// Returns how many handles the process can hold, which Windows bounds by
/// memory alone, so the VM's own open-file limit is the bound on its exports.
#[cfg(target_os = "windows")]
#[must_use]
pub(crate) fn usable_open_files() -> usize {
    usize::MAX
}

/// Leaves the limit as it is: Windows has none to raise.
///
/// # Errors
///
/// Never errors; the signature matches the macOS one.
#[cfg(target_os = "windows")]
#[allow(clippy::unnecessary_wraps)]
pub(crate) fn raise_open_files() -> io::Result<()> {
    Ok(())
}

/// Returns how many descriptors the process can hold now; see
/// [`clamp_soft_limit`].
#[cfg(target_os = "macos")]
#[must_use]
pub(crate) fn usable_open_files() -> usize {
    let soft = OpenFileLimit::current().map_or(MACOS_SOFT_LIMIT, |limit| limit.soft);
    clamp_soft_limit(soft, per_process_cap())
}

/// Raises the soft open-file limit toward the hard limit, up to [`CEILING`].
///
/// A soft limit already that high stays as it is. [`usable_open_files`] then
/// says how many descriptors the process can hold.
///
/// # Errors
///
/// Errors if the limit cannot be read, or cannot be raised at all.
#[cfg(target_os = "macos")]
pub(crate) fn raise_open_files() -> io::Result<()> {
    let limit = OpenFileLimit::current()?;
    let current = limit.soft;
    let wanted = desired_limit(limit.hard);
    if current >= wanted {
        return Ok(());
    }
    // The kernel can refuse `wanted` below the hard limit, since macOS enforces
    // kern.maxfilesperproc. Halving finds a value it accepts.
    let mut candidate = wanted;
    loop {
        let refusal = match (OpenFileLimit {
            soft: candidate,
            ..limit
        })
        .set()
        {
            Ok(()) => return Ok(()),
            Err(e) => e,
        };
        candidate /= 2;
        if candidate <= current {
            return Err(io::Error::new(
                refusal.kind(),
                format!("raising the open-file limit above {current}: {refusal}"),
            ));
        }
    }
}

/// The descriptors [`reserve_open_files`] leaves for the rest of the VMM.
///
/// On macOS `BootConfig::check` has already required the VM's whole reserve, so
/// [`BASE_RESERVE`] is enough.
#[cfg(target_os = "macos")]
const BRIDGE_MARGIN: usize = BASE_RESERVE;

/// The descriptors [`reserve_open_files`] leaves for the rest of the VMM.
///
/// On Linux nothing else counts the disks, the vCPUs or KVM's eventfds, so the
/// margin is twice [`BASE_RESERVE`].
#[cfg(target_os = "linux")]
const BRIDGE_MARGIN: usize = 2 * BASE_RESERVE;

/// Raises the soft open-file limit by `needed`, or as far as the hard limit
/// allows.
///
/// # Errors
///
/// Errors if the limit cannot be read, or if the limit that results is less
/// than `needed` and [`BRIDGE_MARGIN`] together. A limit that could not rise,
/// or not all the way, is enough while it holds both.
#[cfg(unix)]
pub(crate) fn reserve_open_files(needed: usize) -> io::Result<()> {
    let limit = OpenFileLimit::current()?;
    let least = u64::try_from(needed.saturating_add(BRIDGE_MARGIN)).unwrap_or(u64::MAX);
    let needed = u64::try_from(needed).unwrap_or(u64::MAX);
    let raised = OpenFileLimit {
        soft: limit.soft.saturating_add(needed).min(limit.hard),
        ..limit
    };
    if raised.soft > limit.soft {
        if let Err(e) = raised.set() {
            return if limit.soft >= least { Ok(()) } else { Err(e) };
        }
    }
    if raised.soft < least {
        return Err(io::Error::other(format!(
            "the hard limit is {}",
            limit.hard
        )));
    }
    Ok(())
}

/// Returns how many descriptors a process with the soft limit `soft` can hold
/// when the kernel's per-process cap is `cap`: the lower of the two.
///
/// A soft limit inherited from a shell can be far above the cap, and macOS
/// accepts it. The kernel then answers EMFILE at the cap.
///
/// When the cap cannot be read, the soft limit is trusted only up to
/// [`CEILING`].
#[cfg(target_os = "macos")]
fn clamp_soft_limit(soft: u64, cap: Option<u64>) -> usize {
    usize::try_from(soft.min(cap.unwrap_or(CEILING))).unwrap_or(usize::MAX)
}

/// Returns `kern.maxfilesperproc`, or `None` when it cannot be read.
///
/// The value is read on the first call and cached. The Seatbelt sandbox's
/// deny-default profile does not list `sysctl-read`, so a call made after the
/// sandbox is entered returns the cached value.
#[cfg(target_os = "macos")]
fn per_process_cap() -> Option<u64> {
    static CAP: OnceLock<Option<u64>> = OnceLock::new();
    *CAP.get_or_init(read_per_process_cap)
}

/// Returns `kern.maxfilesperproc` as the kernel reports it now, or `None` when
/// it cannot be read.
#[cfg(target_os = "macos")]
fn read_per_process_cap() -> Option<u64> {
    let mut value: libc::c_int = 0;
    let mut len = std::mem::size_of::<libc::c_int>();
    // SAFETY: the name is NUL-terminated and the output is a c_int this
    // function owns, with its size passed alongside.
    let rc = unsafe {
        libc::sysctlbyname(
            c"kern.maxfilesperproc".as_ptr(),
            (&raw mut value).cast(),
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc != 0 {
        return None;
    }
    u64::try_from(value).ok().filter(|&cap| cap > 0)
}

/// Returns the soft limit [`raise_open_files`] asks for under the hard limit
/// `hard`.
///
/// `RLIM_INFINITY` is not a number of descriptors, and macOS refuses it: the
/// kernel caps a process at `kern.maxfilesperproc` whatever the hard limit
/// says. The request is clamped to [`CEILING`].
#[cfg(target_os = "macos")]
fn desired_limit(hard: u64) -> u64 {
    if hard == u64::MAX || hard == libc::RLIM_INFINITY {
        return CEILING;
    }
    hard.min(CEILING)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[cfg(target_os = "macos")]
    #[test]
    fn unlimited_hard_limit_is_clamped_to_the_ceiling() {
        assert_eq!(desired_limit(u64::MAX), 65_536);
        assert_eq!(desired_limit(libc::RLIM_INFINITY), 65_536);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn finite_hard_limit_is_kept_up_to_the_ceiling() {
        assert_eq!(desired_limit(1024), 1024);
        assert_eq!(desired_limit(200_000), 65_536);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn clamp_soft_limit_takes_the_lower_of_soft_and_cap() {
        assert_eq!(clamp_soft_limit(1_048_576, Some(92_160)), 92_160);
        assert_eq!(clamp_soft_limit(256, Some(92_160)), 256);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn unreadable_cap_trusts_the_soft_limit_only_up_to_the_ceiling() {
        assert_eq!(clamp_soft_limit(1_048_576, None), 65_536);
        assert_eq!(clamp_soft_limit(1024, None), 1024);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn raising_gives_at_least_what_we_started_with() {
        let before = usable_open_files();
        if let Err(e) = raise_open_files() {
            panic!("could not raise the open-file limit: {e}");
        }
        let now = usable_open_files();
        assert!(now >= before, "the limit went down: {before} -> {now}");
    }

    #[test]
    fn open_file_limit_rises_by_what_is_added() {
        let before = OpenFileLimit::current().unwrap();
        let raised = reserve_open_files(8);
        let wanted = before.soft.saturating_add(8);
        // Another test may have raised the limit in between, so it is at least
        // what this raise asked for.
        let after = OpenFileLimit::current().unwrap().soft;
        assert!(after >= wanted.min(before.hard));
        // A limit the hard limit cut short is refused only when it cannot hold
        // the added descriptors beside the rest of the VMM's.
        assert_eq!(raised.is_ok(), after >= 8 + BRIDGE_MARGIN as u64);
    }
}
