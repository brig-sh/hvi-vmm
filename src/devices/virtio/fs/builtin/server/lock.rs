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

//! The lock requests of the FUSE server, and the SETLKW requests that wait for
//! a lock.

use super::*;

/// A SETLKW `lock` could not answer because another holder has the lock,
/// carried from `lock` to `serve_ready`, which parks it with its chain.
#[derive(Clone, Copy)]
pub(super) struct PendingLock {
    pub(super) unique: u64,
    pub(super) fh: u64,
    pub(super) call: LockCall,
}

/// A SETLKW parked on the server, still owning the chain it arrived in.
///
/// The server never blocks for a lock. Every lock request runs under the
/// server's lock, on a vCPU or on the worker, and a holder inside the guest
/// releases its lock through a request on this same device. A blocking lock
/// call would wait for an unlock that cannot get past the lock it holds. A
/// waiter keeps its chain instead, and `retry_lock_waiters` repeats the call
/// without blocking until it is answered.
///
/// Each one keeps its descriptor chain until it is answered, and a ring with no
/// room for the holder's own unlock stops the guest the same way. So waiters
/// hold at most [`LockWaiter::cap`] descriptors of a queue, and `serve_ready`
/// answers the next with `ENOLCK`, the error fcntl(2) gives for too many locks,
/// which a program can report where a hang cannot be. `init` sizes the largest
/// request to fit beside them.
pub(super) struct LockWaiter {
    pub(super) queue_idx: usize,
    pub(super) head: u16,
    /// The number of descriptors the chain has, which the cap counts. Linux
    /// sends a SETLKW as three: the header, its arguments and the reply.
    pub(super) descriptors: usize,
    /// The chain's device-writable descriptors, where the reply goes.
    pub(super) output: Vec<(u64, u32)>,
    pub(super) unique: u64,
    pub(super) fh: u64,
    pub(super) call: LockCall,
}

/// A parked SETLKW that [`Server::retry_lock_waiters`] answered.
pub(in super::super) struct LockAnswer {
    /// The index of the request's queue.
    pub(in super::super) queue_idx: usize,
    /// The head of its chain.
    pub(in super::super) head: u16,
    /// The length of the reply written to the chain.
    pub(in super::super) len: u32,
}

impl LockWaiter {
    /// How many entries of a queue of `size` the waiters may hold between them:
    /// a quarter of the ring. A chain counts as many entries as it has buffers,
    /// in an indirect table too, because the driver uses the descriptor table
    /// whenever it cannot allocate an indirect one. The three quarters left
    /// hold the largest request `init` offers with room to spare.
    pub(super) fn cap(size: u16) -> usize {
        usize::from(size / 4)
    }
}

impl Server {
    /// Whether a SETLKW is parked waiting for its lock.
    pub(crate) fn has_lock_waiters(&self) -> bool {
        !self.lock_waiters.is_empty()
    }

    /// Repeats every parked SETLKW once, without blocking.
    ///
    /// Returns the waiters it answered, with their replies written, and whether
    /// one is still waiting. A waiter whose handle is gone is answered EBADF. A
    /// waiter whose queue is not marked in `ready` is dropped, since its chain
    /// went with the queue.
    pub(in super::super) fn retry_lock_waiters(
        &mut self,
        mem: &GuestRam,
        ready: [bool; NUM_QUEUES],
    ) -> (Vec<LockAnswer>, bool) {
        let mut answers = Vec::new();
        let waiters = std::mem::take(&mut self.lock_waiters);
        for waiter in waiters {
            if !ready[waiter.queue_idx] {
                continue;
            }
            let answer = match self.handles.get(&waiter.fh) {
                None => Err(EBADF),
                Some(handle) => match host::try_lock(&handle.file, waiter.call) {
                    Ok(()) => Ok(()),
                    Err(Some(errno)) => Err(errno),
                    Err(None) => {
                        self.lock_waiters.push(waiter);
                        continue;
                    }
                },
            };
            if answer.is_ok() {
                self.note_posix_lock(waiter.fh, waiter.call);
            }
            let response = match answer {
                Ok(()) => success_response(waiter.unique, &[]),
                Err(errno) => error_response(waiter.unique, errno),
            };
            answers.push(LockAnswer {
                queue_idx: waiter.queue_idx,
                head: waiter.head,
                len: Self::write_reply(mem, &waiter.output, &response),
            });
        }
        (answers, !self.lock_waiters.is_empty())
    }

    /// Serves GETLK, SETLK and SETLKW, for POSIX locks and for flock.
    ///
    /// No host call blocks. A SETLKW on a held lock is parked; see
    /// [`LockWaiter`].
    pub(super) fn lock(&mut self, input: &[u8], opcode: u32, unique: u64) -> Result<Vec<u8>, i32> {
        let fh = get_u64(input, 0).ok_or(EINVAL)?;
        let start = get_u64(input, 16).ok_or(EINVAL)?;
        let end = get_u64(input, 24).ok_or(EINVAL)?;
        let lock_type = get_u32(input, 32).ok_or(EINVAL)?;
        let _pid = get_u32(input, 36).ok_or(EINVAL)?;
        let flags = get_u32(input, 40).ok_or(EINVAL)?;
        let handle = self.handles.get(&fh).ok_or(EBADF)?;

        if flags & FUSE_LK_FLOCK != 0 {
            if opcode == GETLK {
                let mut out = Vec::with_capacity(24);
                put_u64(&mut out, start);
                put_u64(&mut out, end);
                put_u32(&mut out, LINUX_F_UNLCK);
                put_u32(&mut out, 0);
                return Ok(out);
            }
            let operation = match lock_type {
                LINUX_F_RDLCK => libc::LOCK_SH,
                LINUX_F_WRLCK => libc::LOCK_EX,
                LINUX_F_UNLCK => libc::LOCK_UN,
                _ => return Err(EINVAL),
            };
            // Non-blocking for SETLKW too: a held lock parks the request
            // rather than the thread. See `LockWaiter`.
            let call = LockCall::Flock(operation | libc::LOCK_NB);
            return self.settle_lock(fh, unique, call, opcode == SETLKW);
        }

        let mut host_lock: libc::flock = unsafe { std::mem::zeroed() };
        host_lock.l_start = i64::try_from(start).map_err(|_| EFBIG)? as libc::off_t;
        // Linux FUSE encodes a lock through EOF with OFFSET_MAX (i64::MAX),
        // while host fcntl represents the same range with l_len=0. Adding one
        // to the inclusive Linux end would otherwise overflow and surface as
        // EFBIG to applications such as apt.
        host_lock.l_len = if end >= i64::MAX as u64 {
            0
        } else {
            i64::try_from(end.checked_sub(start).ok_or(EINVAL)?.saturating_add(1))
                .map_err(|_| EFBIG)? as libc::off_t
        };
        // OFD locking scopes the lock to this FUSE open handle. Both Linux and
        // macOS require l_pid=0 for F_OFD_* commands; the guest pid is not a
        // meaningful host pid and must not be forwarded.
        host_lock.l_pid = 0;
        host_lock.l_whence = libc::SEEK_SET as i16;
        host_lock.l_type = host::linux_lock_to_host(lock_type)?;
        match opcode {
            GETLK => {}
            // Both non-blocking, as the flock branch: SETLKW parks on a held
            // lock instead of waiting under the server's lock.
            SETLK | SETLKW => {
                let call = LockCall::Posix(host_lock);
                return self.settle_lock(fh, unique, call, opcode == SETLKW);
            }
            _ => return Err(EINVAL),
        }
        // SAFETY: fcntl on a file this handle owns, with a lock struct that
        // outlives the call.
        let result = host::retry_on_interrupt(|| unsafe {
            libc::fcntl(handle.file.as_raw_fd(), libc::F_OFD_GETLK, &mut host_lock)
        });
        if result != 0 {
            return Err(host::io_errno(io::Error::last_os_error()));
        }
        let returned_start = host_lock.l_start.max(0) as u64;
        let returned_end = if host_lock.l_len == 0 {
            u64::MAX
        } else {
            returned_start
                .saturating_add(host_lock.l_len as u64)
                .saturating_sub(1)
        };
        let mut out = Vec::with_capacity(24);
        put_u64(&mut out, returned_start);
        put_u64(&mut out, returned_end);
        put_u32(&mut out, host::host_lock_to_linux(host_lock.l_type)?);
        put_u32(&mut out, host_lock.l_pid.max(0) as u32);
        Ok(out)
    }

    /// Makes one non-blocking lock call for a SETLK or SETLKW. A lock another
    /// holder has fails a SETLK with EAGAIN and parks a SETLKW: the request is
    /// left in `lock_to_park` for `serve_ready`, and the empty reply here is
    /// not sent.
    fn settle_lock(
        &mut self,
        fh: u64,
        unique: u64,
        call: LockCall,
        wait: bool,
    ) -> Result<Vec<u8>, i32> {
        let handle = self.handles.get(&fh).ok_or(EBADF)?;
        match host::try_lock(&handle.file, call) {
            Ok(()) => {}
            Err(Some(errno)) => return Err(errno),
            Err(None) if wait => {
                if let LockCall::Flock(_) = call {
                    // flock(2) drops the lock a descriptor holds before a
                    // blocking conversion waits. macOS keeps it after a
                    // failed LOCK_NB, so two shared holders each asking for
                    // exclusive would park on each other for good. Give it
                    // up here, as the wait on Linux does.
                    // SAFETY: flock on a file the handle owns.
                    unsafe { libc::flock(handle.file.as_raw_fd(), libc::LOCK_UN) };
                }
                self.lock_to_park = Some(PendingLock { unique, fh, call });
                return Ok(Vec::new());
            }
            Err(None) => return Err(EAGAIN),
        }
        self.note_posix_lock(fh, call);
        Ok(Vec::new())
    }

    /// Records that a POSIX lock request went through `fh`.
    ///
    /// The lock lives on the host descriptor, so RELEASE gives the lock up and
    /// closes that descriptor rather than parking it for the next open. A flock
    /// is given up by an unlock of its own at RELEASE, so it leaves no mark.
    fn note_posix_lock(&mut self, fh: u64, call: LockCall) {
        if let LockCall::Posix(_) = call {
            if let Some(handle) = self.handles.get_mut(&fh) {
                handle.locked = true;
                if let Some(shared) = &handle.shared_description {
                    shared.record_lock();
                }
            }
        }
    }
}

pub(super) fn ranges_overlap(left: u64, right: u64, length: u64) -> bool {
    if length == 0 {
        return false;
    }
    left < right.saturating_add(length) && right < left.saturating_add(length)
}

#[cfg(test)]
#[allow(clippy::disallowed_methods)]
mod tests {
    use std::os::unix::fs::MetadataExt as _;
    use std::sync::Arc;

    use super::super::testing::*;
    use super::*;
    use crate::devices::virtio::fs::builtin::device::{
        run_slow_request, serve_next, Step, VirtioFs,
    };
    use crate::devices::virtio::Device as _;

    fn request_as(opcode: u32, node: u64, payload: &[u8], uid: u32, gid: u32) -> Vec<u8> {
        let mut out = request(opcode, node, payload);
        out[24..28].copy_from_slice(&uid.to_le_bytes());
        out[28..32].copy_from_slice(&gid.to_le_bytes());
        out
    }

    // Opening a FIFO blocks until the other end is opened. The attribute path
    // opens it with the share's server locked, often on a vCPU, so it passes
    // O_NONBLOCK, and a guest that asks about a pipe nobody opens cannot stall
    // its share and that vCPU.
    #[test]
    fn a_fifos_attributes_do_not_block_the_device() {
        let (dir, mut dev) = fixture_with_access(true);
        let mut mknod = vec![0u8; 16];
        mknod[0..4].copy_from_slice(&(S_IFIFO | 0o600).to_le_bytes());
        mknod.extend_from_slice(b"pipe\0");
        assert_eq!(
            get_u32(
                &dev.handle_fuse(&request(MKNOD, FUSE_ROOT_ID, &mknod), 4096),
                4
            ),
            Some(0)
        );
        let pipe = lookup_node(&mut dev, FUSE_ROOT_ID, b"pipe");

        // No reader and no writer exists for this FIFO. If the open blocked,
        // this test would never return.
        let mut list = vec![0u8; 8];
        list[0..4].copy_from_slice(&256u32.to_le_bytes());
        let out = dev.handle_fuse(&request(LISTXATTR, pipe, &list), 4096);
        assert_eq!(
            get_u32(&out, 4),
            Some(0),
            "listing a FIFO's attributes returned rather than blocking"
        );
        let _ = fs::remove_dir_all(dir);
    }

    /// Opening a FIFO blocks until the other end is opened, and the device
    /// serves a request holding its own mutex, on the vCPU thread for a
    /// shallow queue. A guest that made a FIFO and opened it therefore stopped
    /// the whole VM, not just its own request.
    #[test]
    fn opening_a_fifo_is_refused_rather_than_blocking() {
        let (dir, mut dev) = fixture_with_access(true);
        let mut mknod = vec![0u8; 16];
        mknod[0..4].copy_from_slice(&(S_IFIFO | 0o644).to_le_bytes());
        mknod.extend_from_slice(b"pipe\0");
        let out = dev.handle_fuse(&request(MKNOD, FUSE_ROOT_ID, &mknod), 4096);
        assert_eq!(get_u32(&out, 4), Some(0));
        let node = get_u64(&out, OUT_HEADER_LEN).unwrap();

        // Served on another thread so a regression fails this test instead of
        // hanging the suite the way it would hang a guest.
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let out = dev.handle_fuse(&request(OPEN, node, &[0u8; 8]), 4096);
            let _ = tx.send(i32::from_le_bytes(out[4..8].try_into().unwrap()));
        });
        let errno = rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("opening a FIFO blocked the device");
        assert_eq!(errno, -EPERM);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn restrictive_modes_and_linux_owners_persist_without_locking_out_host() {
        let (dir, mut dev) = fixture_with_access(true);
        let mut mkdir = vec![0u8; 8];
        mkdir[0..4].copy_from_slice(&0u32.to_le_bytes());
        mkdir.extend_from_slice(b"locked\0");
        let out = dev.handle_fuse(&request_as(MKDIR, FUSE_ROOT_ID, &mkdir, 42, 43), 4096);
        assert_eq!(get_u32(&out, 4), Some(0));
        assert_eq!(get_u32(&out, OUT_HEADER_LEN + 40 + 60).unwrap() & 0o7777, 0);
        assert_eq!(get_u32(&out, OUT_HEADER_LEN + 40 + 68), Some(42));
        assert_eq!(get_u32(&out, OUT_HEADER_LEN + 40 + 72), Some(43));

        let host_meta = fs::metadata(dir.join("locked")).unwrap();
        assert_eq!(host_meta.mode() & 0o700, 0o700);
        fs::write(dir.join("locked/host-still-has-access"), b"ok").unwrap();

        let mut reopened =
            Server::new(fs::canonicalize(&dir).unwrap(), true, CachePolicy::Auto).unwrap();
        let lookup = reopened.handle_fuse(&request(LOOKUP, FUSE_ROOT_ID, b"locked\0"), 4096);
        assert_eq!(
            get_u32(&lookup, OUT_HEADER_LEN + 40 + 60).unwrap() & 0o7777,
            0
        );
        assert_eq!(get_u32(&lookup, OUT_HEADER_LEN + 40 + 68), Some(42));
        assert_eq!(get_u32(&lookup, OUT_HEADER_LEN + 40 + 72), Some(43));

        let locked = get_u64(&lookup, OUT_HEADER_LEN).unwrap();
        let mut list = vec![0u8; 8];
        list[0..4].copy_from_slice(&4096u32.to_le_bytes());
        let listed = reopened.handle_fuse(&request(LISTXATTR, locked, &list), 8192);
        assert!(!listed[OUT_HEADER_LEN..]
            .windows(HVI_XATTR_PREFIX.len())
            .any(|window| window == HVI_XATTR_PREFIX));
        let private = reopened.handle_fuse(
            &request(GETXATTR, locked, b"\x04\0\0\0\0\0\0\0com.nofire.hvi.mode\0"),
            4096,
        );
        assert_eq!(
            i32::from_le_bytes(private[4..8].try_into().unwrap()),
            -ENODATA
        );
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn locks_conflict_between_open_file_descriptions() {
        let (dir, mut dev) = fixture_with_access(true);
        let etc = lookup_node(&mut dev, FUSE_ROOT_ID, b"etc");
        let issue = lookup_node(&mut dev, etc, b"issue");
        let first = open_rw(&mut dev, issue);
        let second = open_rw(&mut dev, issue);
        let mut lock = vec![0u8; 48];
        lock[0..8].copy_from_slice(&first.to_le_bytes());
        lock[24..32].copy_from_slice(&(i64::MAX as u64).to_le_bytes());
        lock[32..36].copy_from_slice(&LINUX_F_WRLCK.to_le_bytes());

        let mut probe = lock.clone();
        probe[0..8].copy_from_slice(&second.to_le_bytes());
        let out = dev.handle_fuse(&request(GETLK, issue, &probe), 4096);
        assert_eq!(get_u32(&out, 4), Some(0));
        assert_eq!(get_u32(&out, OUT_HEADER_LEN + 16), Some(LINUX_F_UNLCK));

        let out = dev.handle_fuse(&request(SETLK, issue, &lock), 4096);
        assert_eq!(get_u32(&out, 4), Some(0));

        let out = dev.handle_fuse(&request(GETLK, issue, &probe), 4096);
        assert_eq!(get_u32(&out, 4), Some(0));
        assert_eq!(get_u32(&out, OUT_HEADER_LEN + 16), Some(LINUX_F_WRLCK));

        lock[0..8].copy_from_slice(&second.to_le_bytes());
        let out = dev.handle_fuse(&request(SETLK, issue, &lock), 4096);
        let errno = i32::from_le_bytes(out[4..8].try_into().unwrap());
        assert_eq!(errno, -EAGAIN);

        lock[0..8].copy_from_slice(&first.to_le_bytes());
        lock[32..36].copy_from_slice(&LINUX_F_UNLCK.to_le_bytes());
        let out = dev.handle_fuse(&request(SETLK, issue, &lock), 4096);
        assert_eq!(get_u32(&out, 4), Some(0));
        let _ = fs::remove_dir_all(dir);
    }

    fn get_u16(input: &[u8], offset: usize) -> Option<u16> {
        let bytes = input.get(offset..offset + 2)?;
        Some(u16::from_le_bytes(bytes.try_into().unwrap()))
    }

    fn reply_at(mem: &GuestRam, out: u64) -> (i32, u64) {
        let mut header = [0u8; OUT_HEADER_LEN];
        mem.read(out, &mut header).unwrap();
        (
            i32::from_le_bytes(header[4..8].try_into().unwrap()),
            u64::from_le_bytes(header[8..16].try_into().unwrap()),
        )
    }

    /// Two guest processes contend a flock, as `go` does on its module cache.
    /// The waiter's SETLKW must not hold the device: the holder's RELEASE has
    /// to get through, and the waiter is then answered in that same drain.
    #[test]
    fn a_setlkw_on_a_lock_the_guest_holds_parks_and_is_answered_at_the_release() {
        let (dir, mut dev) = fixture_with_access(true);
        fs::write(dir.join("f"), b"").unwrap();
        let node = lookup_node(&mut dev, FUSE_ROOT_ID, b"f");
        let holder = open_rw(&mut dev, node);
        let waiter = open_rw(&mut dev, node);
        let out = dev.handle_fuse(
            &request(SETLK, node, &whole_file_write_lock(holder, true)),
            4096,
        );
        assert_eq!(get_u32(&out, 4), Some(0), "the holder takes the flock");

        let (dev, mem, (desc, avail, used), out) = park_a_setlkw(dev, waiter, node, true);

        // The holder closes the file, which is how a flock is given up.
        let mut release = vec![0u8; 24];
        release[0..8].copy_from_slice(&holder.to_le_bytes());
        release[12..16].copy_from_slice(&FUSE_RELEASE_FLOCK_UNLOCK.to_le_bytes());
        let mut req = fuse_in_header(64, RELEASE, 0x78, node);
        req.extend_from_slice(&release);
        let base = 0x4000_0000u64;
        queue_chain(&mem, desc, avail, 1, base + 0x1400, base + 0x8400, &req);

        let remaining = dev.drain_notified(&mem);
        assert!(!remaining, "no waiter is left once the lock is taken");
        assert_eq!(
            mem.read_u16(used + 2).unwrap(),
            2,
            "the RELEASE and the waiter both completed"
        );
        assert_eq!(
            reply_at(&mem, out),
            (0, 0x77),
            "the waiter got its lock, under its own unique"
        );
        assert!(!dev.lock().has_lock_waiters());
        assert!(dev.is_raised());
        let _ = fs::remove_dir_all(dir);
    }

    /// The OFD path parks the same way. The holder's unlock here comes
    /// through `handle_fuse` directly, so the drain that answers the waiter
    /// has no new chain: it is the retry on its own, which is what the
    /// worker's timed park runs.
    #[test]
    fn a_setlkw_on_a_posix_lock_parks_and_a_bare_drain_answers_it() {
        let (dir, mut dev) = fixture_with_access(true);
        fs::write(dir.join("f"), b"").unwrap();
        let node = lookup_node(&mut dev, FUSE_ROOT_ID, b"f");
        let holder = open_rw(&mut dev, node);
        let waiter = open_rw(&mut dev, node);
        let out = dev.handle_fuse(
            &request(SETLK, node, &whole_file_write_lock(holder, false)),
            4096,
        );
        assert_eq!(get_u32(&out, 4), Some(0));

        let (dev, mem, (_, _, used), out) = park_a_setlkw(dev, waiter, node, false);

        // Still held: a tick changes nothing.
        dev.drain_notified(&mem);
        assert_eq!(mem.read_u16(used + 2).unwrap(), 0);
        assert!(dev.lock().has_lock_waiters());

        let mut unlock = whole_file_write_lock(holder, false);
        unlock[32..36].copy_from_slice(&LINUX_F_UNLCK.to_le_bytes());
        let out_unlock = dev.lock().handle_fuse(&request(SETLK, node, &unlock), 4096);
        assert_eq!(get_u32(&out_unlock, 4), Some(0));

        dev.drain_notified(&mem);
        assert_eq!(mem.read_u16(used + 2).unwrap(), 1);
        assert_eq!(reply_at(&mem, out), (0, 0x77));
        assert!(!dev.lock().has_lock_waiters());
        assert!(
            dev.lock().handles[&waiter].locked,
            "a lock taken on retry marks the handle like one taken at once"
        );
        let _ = fs::remove_dir_all(dir);
    }

    /// A host process holds the lock. Nothing on the device moves when it
    /// lets go, so the waiter is answered by whichever drain comes next.
    #[test]
    fn a_setlkw_on_a_lock_a_host_process_holds_parks_until_it_is_given_up() {
        let (dir, mut dev) = fixture_with_access(true);
        fs::write(dir.join("f"), b"").unwrap();
        let node = lookup_node(&mut dev, FUSE_ROOT_ID, b"f");
        let waiter = open_rw(&mut dev, node);
        let host = File::open(dir.join("f")).unwrap();
        // SAFETY: flock on a file this test owns.
        assert_eq!(
            unsafe { libc::flock(host.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
            0
        );

        let (dev, mem, (_, _, used), out) = park_a_setlkw(dev, waiter, node, true);

        dev.drain_notified(&mem);
        assert!(dev.lock().has_lock_waiters(), "still held on the host");
        drop(host);
        dev.drain_notified(&mem);
        assert_eq!(mem.read_u16(used + 2).unwrap(), 1);
        assert_eq!(reply_at(&mem, out), (0, 0x77));
        assert!(!dev.lock().has_lock_waiters());
        let _ = fs::remove_dir_all(dir);
    }

    /// Waiters keep their chains, so a ring could fill with them and have no
    /// room for the holder's unlock: the freeze this change removes, with
    /// more waiters. Waiters may hold a quarter of the ring's entries; the
    /// SETLKW that would take more is answered ENOLCK, and the ones already
    /// parked still get their lock.
    #[test]
    fn a_ring_a_quarter_full_of_waiters_refuses_the_next_with_enolck() {
        let (dir, mut dev) = fixture_with_access(true);
        fs::write(dir.join("f"), b"").unwrap();
        let node = lookup_node(&mut dev, FUSE_ROOT_ID, b"f");
        let holder = open_rw(&mut dev, node);
        let waiters: Vec<u64> = (0..3).map(|_| open_rw(&mut dev, node)).collect();
        let out = dev.handle_fuse(
            &request(SETLK, node, &whole_file_write_lock(holder, true)),
            4096,
        );
        assert_eq!(get_u32(&out, 4), Some(0));

        // A ring of 32 entries: waiters may hold eight, which is two chains
        // of three, as Linux lays a SETLKW out. The third would make nine.
        let base = 0x4000_0000u64;
        let mem = Arc::new(GuestRam::from_ranges(&[(base, 0x20000)]));
        let (desc, avail, used) = (base, base + 0x400, base + 0x800);
        let mut dev = VirtioFs::new(dev, "rootfs").unwrap();
        set_ready_queue(&mut dev, &mem, 32, desc, avail, used);
        assert_eq!(LockWaiter::cap(32), 8);
        let outs: Vec<u64> = (0..3).map(|i| base + 0x8000 + i * 0x200).collect();
        for (i, (waiter, out)) in waiters.iter().zip(&outs).enumerate() {
            let mut req = fuse_in_header(88, SETLKW, 0x70 + i as u64, node);
            req.extend_from_slice(&whole_file_write_lock(*waiter, true));
            queue_chain(
                &mem,
                desc,
                avail,
                i as u16,
                base + 0x1000 + i as u64 * 0x200,
                *out,
                &req,
            );
        }

        let (dev, _) = drain_or_hang(dev, &mem);
        assert_eq!(
            mem.read_u16(used + 2).unwrap(),
            1,
            "only the refused one completed"
        );
        assert_eq!(
            reply_at(&mem, outs[2]),
            (-ENOLCK, 0x72),
            "the third is refused, not parked"
        );
        assert!(dev.lock().has_lock_waiters());

        let mut release = vec![0u8; 24];
        release[0..8].copy_from_slice(&holder.to_le_bytes());
        release[12..16].copy_from_slice(&FUSE_RELEASE_FLOCK_UNLOCK.to_le_bytes());
        let out = dev
            .lock()
            .handle_fuse(&request(RELEASE, node, &release), 4096);
        assert_eq!(get_u32(&out, 4), Some(0));
        dev.drain_notified(&mem);
        assert_eq!(
            mem.read_u16(used + 2).unwrap(),
            2,
            "the first waiter has the lock"
        );
        assert_eq!(reply_at(&mem, outs[0]), (0, 0x70));
        assert!(
            dev.lock().has_lock_waiters(),
            "the second still waits on the first"
        );
        let _ = fs::remove_dir_all(dir);
    }

    /// Two guest processes hold a shared flock and both ask for exclusive,
    /// blocking. flock(2) drops the shared lock before such a wait, so one of
    /// them gets exclusive at once. macOS keeps it after a failed `LOCK_NB`,
    /// so without the unlock before parking they would wait on each other
    /// for good.
    #[test]
    fn two_shared_holders_asking_for_exclusive_do_not_park_each_other() {
        let (dir, mut dev) = fixture_with_access(true);
        fs::write(dir.join("f"), b"").unwrap();
        let node = lookup_node(&mut dev, FUSE_ROOT_ID, b"f");
        let a = open_rw(&mut dev, node);
        let b = open_rw(&mut dev, node);
        for fh in [a, b] {
            let out = dev.handle_fuse(
                &request(SETLK, node, &whole_file_lock(fh, LINUX_F_RDLCK, true)),
                4096,
            );
            assert_eq!(get_u32(&out, 4), Some(0), "both take the shared lock");
        }

        let base = 0x4000_0000u64;
        let mem = Arc::new(GuestRam::from_ranges(&[(base, 0x20000)]));
        let (desc, avail, used) = (base, base + 0x400, base + 0x800);
        let mut dev = VirtioFs::new(dev, "rootfs").unwrap();
        set_ready_queue(&mut dev, &mem, 32, desc, avail, used);
        let outs = [base + 0x8000, base + 0x8200];
        for (i, fh) in [a, b].into_iter().enumerate() {
            let mut req = fuse_in_header(88, SETLKW, 0x80 + i as u64, node);
            req.extend_from_slice(&whole_file_write_lock(fh, true));
            queue_chain(
                &mem,
                desc,
                avail,
                i as u16,
                base + 0x1000 + i as u64 * 0x200,
                outs[i],
                &req,
            );
        }

        let (dev, _) = drain_or_hang(dev, &mem);
        assert_eq!(
            mem.read_u16(used + 2).unwrap(),
            1,
            "one of the two has exclusive now"
        );
        assert_eq!(
            reply_at(&mem, outs[1]),
            (0, 0x81),
            "the second asked once the first let go"
        );
        assert!(
            dev.lock().has_lock_waiters(),
            "the first waits for the second"
        );

        let mut release = vec![0u8; 24];
        release[0..8].copy_from_slice(&b.to_le_bytes());
        release[12..16].copy_from_slice(&FUSE_RELEASE_FLOCK_UNLOCK.to_le_bytes());
        let out = dev
            .lock()
            .handle_fuse(&request(RELEASE, node, &release), 4096);
        assert_eq!(get_u32(&out, 4), Some(0));
        dev.drain_notified(&mem);
        assert_eq!(mem.read_u16(used + 2).unwrap(), 2);
        assert_eq!(reply_at(&mem, outs[0]), (0, 0x80));
        assert!(!dev.lock().has_lock_waiters());
        let _ = fs::remove_dir_all(dir);
    }

    /// Linux sizes its largest request to the ring less four header entries,
    /// which is the whole ring. One parked waiter then leaves a holder's
    /// megabyte write nowhere to go, and the holder waits for the waiter
    /// that waits for it. INIT offers what fits beside the waiters' quarter.
    #[test]
    fn init_offers_a_largest_request_that_fits_beside_the_lock_waiters() {
        let (dir, dev) = fixture();
        let base = 0x4000_0000u64;
        let mem = GuestRam::from_ranges(&[(base, 0x20000)]);
        let mut dev = VirtioFs::new(dev, "rootfs").unwrap();
        set_ready_queue(&mut dev, &mem, 256, base, base + 0x1000, base + 0x2000);
        let out = dev
            .lock()
            .handle_fuse(&request(INIT, 0, &init_payload_offering_everything()), 4096);
        assert_eq!(get_u32(&out, 4), Some(0));
        assert_eq!(
            get_u16(&out, OUT_HEADER_LEN + 28),
            Some(188),
            "max_pages: 256 entries, less 64 for waiters, less 4 of headers"
        );
        assert_eq!(
            get_u32(&out, OUT_HEADER_LEN + 20),
            Some(188 * 4096),
            "max_write agrees"
        );

        // No queue programmed yet: the full size, as before.
        let (dir2, mut bare) = fixture();
        let out = bare.handle_fuse(&request(INIT, 0, &init_payload_offering_everything()), 4096);
        assert_eq!(get_u16(&out, OUT_HEADER_LEN + 28), Some(256));
        assert_eq!(get_u32(&out, OUT_HEADER_LEN + 20), Some(MAX_WRITE));
        let _ = fs::remove_dir_all(dir);
        let _ = fs::remove_dir_all(dir2);
    }

    /// The guest never releases a handle with a lock request in flight on it,
    /// but a waiter whose handle is gone has nothing to lock, and an answer
    /// beats a chain that is never completed.
    #[test]
    fn a_waiter_whose_handle_is_released_is_answered_ebadf() {
        let (dir, mut dev) = fixture_with_access(true);
        fs::write(dir.join("f"), b"").unwrap();
        let node = lookup_node(&mut dev, FUSE_ROOT_ID, b"f");
        let holder = open_rw(&mut dev, node);
        let waiter = open_rw(&mut dev, node);
        let out = dev.handle_fuse(
            &request(SETLK, node, &whole_file_write_lock(holder, true)),
            4096,
        );
        assert_eq!(get_u32(&out, 4), Some(0));

        let (dev, mem, (_, _, used), out) = park_a_setlkw(dev, waiter, node, true);
        let mut release = vec![0u8; 24];
        release[0..8].copy_from_slice(&waiter.to_le_bytes());
        let out_release = dev
            .lock()
            .handle_fuse(&request(RELEASE, node, &release), 4096);
        assert_eq!(get_u32(&out_release, 4), Some(0));

        dev.drain_notified(&mem);
        assert_eq!(mem.read_u16(used + 2).unwrap(), 1);
        assert_eq!(reply_at(&mem, out), (-EBADF, 0x77));
        assert!(!dev.lock().has_lock_waiters());
        let _ = fs::remove_dir_all(dir);
    }

    /// A lock file is opened `O_CREAT|O_RDONLY`: the caller wants an inode to
    /// lock, not the bytes. `flock(1)`, iptables' `xtables.lock` and Go's
    /// `gofrs/flock` all do exactly this. Routing it through `OpenOptions`
    /// rejected the combination before any syscall, and the tools reported it
    /// as `cannot open lock file: Invalid argument` -- which reads as absent
    /// lock support but is nothing of the kind, because the lock is never
    /// reached.
    #[test]
    fn a_read_only_create_can_take_a_lock() {
        let (dir, mut dev) = fixture_with_access(true);
        let mut create = vec![0u8; 16];
        // Access mode O_RDONLY, which is what those callers send.
        create[0..4].copy_from_slice(&0u32.to_le_bytes());
        create[4..8].copy_from_slice(&(S_IFREG | 0o600).to_le_bytes());
        create.extend_from_slice(b"xtables.lock\0");
        let out = dev.handle_fuse(&request(CREATE, FUSE_ROOT_ID, &create), 4096);
        assert_eq!(
            get_u32(&out, 4),
            Some(0),
            "O_CREAT|O_RDONLY has to reach the kernel"
        );
        let node = get_u64(&out, OUT_HEADER_LEN).unwrap();
        let fh = get_u64(&out, OUT_HEADER_LEN + 128).unwrap();
        assert!(dir.join("xtables.lock").exists());

        // flock(2) is indifferent to the access mode, which is the reason
        // lock files can be opened read-only in the first place.
        let mut lock = vec![0u8; 48];
        lock[0..8].copy_from_slice(&fh.to_le_bytes());
        lock[24..32].copy_from_slice(&(i64::MAX as u64).to_le_bytes());
        lock[32..36].copy_from_slice(&LINUX_F_WRLCK.to_le_bytes());
        lock[40..44].copy_from_slice(&FUSE_LK_FLOCK.to_le_bytes());
        let out = dev.handle_fuse(&request(SETLK, node, &lock), 4096);
        assert_eq!(get_u32(&out, 4), Some(0));
        let _ = fs::remove_dir_all(dir);
    }

    // A POSIX lock lives on the host descriptor and the Linux client sends no
    // F_UNLCK for one at close: `fuse_setlk` skips `FL_CLOSE_POSIX` and asks
    // for `FUSE_RELEASE_FLOCK_UNLOCK` only for flock. Parking the descriptor
    // would keep the lock alive with it, and the next opener would be refused.
    #[test]
    fn posix_lock_stops_the_descriptor_from_parking() {
        let (dir, mut dev) = fixture_with_access(true);
        fs::write(dir.join("lock"), b"x").unwrap();
        let node = lookup_node(&mut dev, FUSE_ROOT_ID, b"lock");
        let fh = open_rw(&mut dev, node);

        let mut lock = vec![0u8; 48];
        lock[0..8].copy_from_slice(&fh.to_le_bytes());
        lock[24..32].copy_from_slice(&(i64::MAX as u64).to_le_bytes());
        lock[32..36].copy_from_slice(&LINUX_F_RDLCK.to_le_bytes());
        let out = dev.handle_fuse(&request(SETLK, node, &lock), 4096);
        assert_eq!(get_u32(&out, 4), Some(0), "SETLK failed");

        release_handle(&mut dev, node, fh);
        assert_eq!(
            dev.parked_stats().unwrap().held,
            0,
            "the descriptor that held the lock was closed"
        );

        // The lock is gone with it, so a fresh handle can take a write lock.
        let second = open_rw(&mut dev, node);
        let mut write_lock = lock.clone();
        write_lock[0..8].copy_from_slice(&second.to_le_bytes());
        write_lock[32..36].copy_from_slice(&LINUX_F_WRLCK.to_le_bytes());
        let out = dev.handle_fuse(&request(SETLK, node, &write_lock), 4096);
        assert_eq!(get_u32(&out, 4), Some(0), "the old lock outlived its close");
        let _ = fs::remove_dir_all(dir);
    }

    // A SYNCFS keeps a file open while it syncs it. A lock that the guest made
    // through a handle it releases meanwhile must not last as long as that
    // sync.
    #[test]
    fn release_during_a_syncfs_gives_up_the_handles_lock() {
        let (dir, mut dev) = fixture_with_access(true);
        fs::write(dir.join("f"), b"").unwrap();
        let node = lookup_node(&mut dev, FUSE_ROOT_ID, b"f");
        let holder = open_rw(&mut dev, node);
        let out = dev.handle_fuse(
            &request(SETLK, node, &whole_file_write_lock(holder, false)),
            4096,
        );
        assert_eq!(get_u32(&out, 4), Some(0));
        let base = 0x4000_0000u64;
        let mem = GuestRam::from_ranges(&[(base, 0x4000)]);

        let sync = request(SYNCFS, FUSE_ROOT_ID, &[0u8; 8]);
        let Outcome::Slow(slow) = dev.serve(&mem, 0, 16, 0, request_at(&mem, base, &sync), true)
        else {
            panic!("a SYNCFS with an open handle should leave its sync to the caller");
        };
        release_handle(&mut dev, node, holder);
        let other = open_rw(&mut dev, node);
        let out = dev.handle_fuse(
            &request(SETLK, node, &whole_file_write_lock(other, false)),
            4096,
        );
        assert_eq!(
            get_u32(&out, 4),
            Some(0),
            "the released handle's lock outlived the release"
        );
        finish(&mut dev, &mem, slow);
        assert_eq!(reply_errno(&mem, base), 0);
        let _ = fs::remove_dir_all(dir);
    }

    // A lock request makes host calls that do not block, so a vCPU serves it,
    // and it does not wait for a sync or a copy the worker is in.
    #[test]
    fn vcpu_serves_a_lock_request_that_may_wait() {
        let (dir, mut dev) = fixture_with_access(true);
        fs::write(dir.join("f"), b"").unwrap();
        let node = lookup_node(&mut dev, FUSE_ROOT_ID, b"f");
        let fh = open_rw(&mut dev, node);
        let base = 0x4000_0000u64;
        let mem = GuestRam::from_ranges(&[(base, 0x4000)]);
        let lock = request(SETLKW, node, &whole_file_write_lock(fh, false));
        assert!(!dev.has_slow_work(&request_at(&mem, base, &lock)));
        let _ = fs::remove_dir_all(dir);
    }

    // A handle opened for an unlinked file is a duplicate of another handle's
    // descriptor, and the two share their POSIX locks on the host. A release of
    // either must not unlock what the guest locked through the other.
    #[test]
    fn release_of_a_duplicated_handle_keeps_the_other_handles_lock() {
        for release_the_duplicate in [true, false] {
            let (dir, mut dev) = fixture_with_access(true);
            fs::write(dir.join("f"), vec![0u8; 256]).unwrap();
            let host = File::open(dir.join("f")).unwrap();
            let node = lookup_node(&mut dev, FUSE_ROOT_ID, b"f");
            let first = open_rw(&mut dev, node);
            let out = dev.handle_fuse(&request(UNLINK, FUSE_ROOT_ID, b"f\0"), 4096);
            assert_eq!(get_u32(&out, 4), Some(0));
            let second = open_rw(&mut dev, node);

            let range_lock = |fh: u64, start: u64, end: u64| {
                let mut lock = whole_file_write_lock(fh, false);
                lock[16..24].copy_from_slice(&start.to_le_bytes());
                lock[24..32].copy_from_slice(&end.to_le_bytes());
                lock
            };
            for (fh, start, end) in [(first, 0, 9), (second, 100, 109)] {
                let lock = range_lock(fh, start, end);
                let out = dev.handle_fuse(&request(SETLK, node, &lock), 4096);
                assert_eq!(get_u32(&out, 4), Some(0));
            }
            let (released, kept_start) = if release_the_duplicate {
                (second, 0)
            } else {
                (first, 100)
            };
            release_handle(&mut dev, node, released);

            // SAFETY: all zeros is a valid `flock`.
            let mut probe: libc::flock = unsafe { std::mem::zeroed() };
            probe.l_type = libc::F_RDLCK as libc::c_short;
            probe.l_start = kept_start;
            probe.l_len = 10;
            assert!(
                matches!(host::try_lock(&host, LockCall::Posix(probe)), Err(None)),
                "the other handle should still hold its lock"
            );
            let _ = fs::remove_dir_all(dir);
        }
    }

    // Slow work can keep a file open past the release of its last handle. The
    // locks that the guest made through handles sharing one description go at
    // the release of the last of them, whichever of them made the locks and
    // whenever it did.
    #[test]
    fn release_of_the_last_duplicated_handle_gives_up_the_locks() {
        #[derive(Clone, Copy, PartialEq)]
        enum Locks {
            BeforeTheDuplicate,
            ThroughTheHandleReleasedFirst,
            ThroughTheHandleLeft,
        }
        for locks in [
            Locks::BeforeTheDuplicate,
            Locks::ThroughTheHandleReleasedFirst,
            Locks::ThroughTheHandleLeft,
        ] {
            let (dir, mut dev) = fixture_with_access(true);
            fs::write(dir.join("f"), vec![0u8; 256]).unwrap();
            let host = File::open(dir.join("f")).unwrap();
            let node = lookup_node(&mut dev, FUSE_ROOT_ID, b"f");
            let first = open_rw(&mut dev, node);
            let lock = request(SETLK, node, &whole_file_write_lock(first, false));
            if locks == Locks::BeforeTheDuplicate {
                assert_eq!(get_u32(&dev.handle_fuse(&lock, 4096), 4), Some(0));
            }
            let out = dev.handle_fuse(&request(UNLINK, FUSE_ROOT_ID, b"f\0"), 4096);
            assert_eq!(get_u32(&out, 4), Some(0));
            let second = open_rw(&mut dev, node);

            let last = match locks {
                Locks::BeforeTheDuplicate => {
                    release_handle(&mut dev, node, second);
                    first
                }
                Locks::ThroughTheHandleReleasedFirst => {
                    assert_eq!(get_u32(&dev.handle_fuse(&lock, 4096), 4), Some(0));
                    release_handle(&mut dev, node, first);
                    second
                }
                Locks::ThroughTheHandleLeft => {
                    release_handle(&mut dev, node, second);
                    assert_eq!(get_u32(&dev.handle_fuse(&lock, 4096), 4), Some(0));
                    first
                }
            };
            let base = 0x4000_0000u64;
            let mem = GuestRam::from_ranges(&[(base, 0x4000)]);
            let sync = request(SYNCFS, FUSE_ROOT_ID, &[0u8; 8]);
            let Outcome::Slow(slow) =
                dev.serve(&mem, 0, 16, 0, request_at(&mem, base, &sync), true)
            else {
                panic!("a SYNCFS with an open handle should leave its sync to the caller");
            };
            release_handle(&mut dev, node, last);

            // SAFETY: all zeros is a valid `flock`, and names the whole file.
            let mut probe: libc::flock = unsafe { std::mem::zeroed() };
            probe.l_type = libc::F_RDLCK as libc::c_short;
            assert!(
                host::try_lock(&host, LockCall::Posix(probe)).is_ok(),
                "the locks should go at the release of the last handle"
            );
            finish(&mut dev, &mem, slow);
            let _ = fs::remove_dir_all(dir);
        }
    }

    // The sync can take long, and the freed request must not wait for it.
    #[test]
    fn worker_answers_a_lock_freed_by_a_waiting_unlock_before_a_slow_step() {
        let (dir, mut dev) = fixture_with_access(true);
        fs::write(dir.join("f"), b"").unwrap();
        let node = lookup_node(&mut dev, FUSE_ROOT_ID, b"f");
        let holder = open_rw(&mut dev, node);
        let waiter = open_rw(&mut dev, node);
        let out = dev.handle_fuse(
            &request(SETLK, node, &whole_file_write_lock(holder, false)),
            4096,
        );
        assert_eq!(get_u32(&out, 4), Some(0));
        let (dev, mem, (desc, avail, used), _) = park_a_setlkw(dev, waiter, node, false);

        let base = 0x4000_0000u64;
        let mut sync = fuse_in_header(56, FSYNC, 0x78, node);
        let mut payload = vec![0u8; 16];
        payload[0..8].copy_from_slice(&waiter.to_le_bytes());
        sync.extend_from_slice(&payload);
        queue_chain(&mem, desc, avail, 1, base + 0x2000, base + 0x9000, &sync);
        let mut unlock = fuse_in_header(88, SETLK, 0x79, node);
        unlock.extend_from_slice(&whole_file_lock(holder, LINUX_F_UNLCK, false));
        queue_chain(&mem, desc, avail, 2, base + 0x3000, base + 0xa000, &unlock);

        let (server, shared) = dev.serving_parts();
        let step = serve_next(&shared, &mut server.lock().unwrap(), &mem, 0, false);
        let Step::Slow(pending) = step else {
            panic!("the worker should get the sync's work back");
        };
        run_slow_request(&shared, &server, &mem, *pending);
        assert_eq!(mem.read_u16(used + 2).unwrap(), 3);
        assert_eq!(mem.read_u16(used + 4).unwrap(), 6, "the unlock is first");
        assert_eq!(mem.read_u16(used + 12).unwrap(), 0, "then the waiter");
        assert_eq!(mem.read_u16(used + 20).unwrap(), 3, "then the sync");
        let _ = fs::remove_dir_all(dir);
    }

    // A reset takes the queues back, and the worker drops the parked chains
    // with the session. One left behind would complete into a ring the rebooted
    // guest laid out anew.
    #[test]
    fn a_reset_drops_the_parked_lock_waiters() {
        let (dir, mut dev) = fixture_with_access(true);
        fs::write(dir.join("f"), b"").unwrap();
        let node = lookup_node(&mut dev, FUSE_ROOT_ID, b"f");
        let holder = open_rw(&mut dev, node);
        let waiter = open_rw(&mut dev, node);
        let out = dev.handle_fuse(
            &request(SETLK, node, &whole_file_write_lock(holder, true)),
            4096,
        );
        assert_eq!(get_u32(&out, 4), Some(0));

        let (mut dev, mem, (_, _, used), _) = park_a_setlkw(dev, waiter, node, true);
        dev.take_wake();
        dev.reset();
        assert!(dev.take_wake(), "the reset wakes the worker");
        dev.drain_notified(&mem);
        assert!(!dev.lock().has_lock_waiters());
        assert_eq!(
            mem.read_u16(used + 2).unwrap(),
            0,
            "nothing completes after a reset"
        );
        let _ = fs::remove_dir_all(dir);
    }

    // A lock can be given up while the worker is between two steps of a slow
    // request, and nothing on the queues brings a vCPU in to retry.
    #[test]
    fn worker_retries_a_parked_lock_request_before_a_slow_step() {
        let (dir, mut dev) = fixture_with_access(true);
        fs::write(dir.join("f"), b"").unwrap();
        let node = lookup_node(&mut dev, FUSE_ROOT_ID, b"f");
        let holder = open_rw(&mut dev, node);
        let waiter = open_rw(&mut dev, node);
        let out = dev.handle_fuse(
            &request(SETLK, node, &whole_file_write_lock(holder, false)),
            4096,
        );
        assert_eq!(get_u32(&out, 4), Some(0));
        let (dev, mem, (desc, avail, used), _) = park_a_setlkw(dev, waiter, node, false);
        // The holder unlocks outside the queue, so nothing retries the waiter.
        let unlock = request(SETLK, node, &whole_file_lock(holder, LINUX_F_UNLCK, false));
        let out = dev.lock().handle_fuse(&unlock, 4096);
        assert_eq!(get_u32(&out, 4), Some(0));
        assert!(dev.lock().has_lock_waiters());

        let base = 0x4000_0000u64;
        let mut sync = fuse_in_header(56, FSYNC, 0x78, node);
        let mut payload = vec![0u8; 16];
        payload[0..8].copy_from_slice(&waiter.to_le_bytes());
        sync.extend_from_slice(&payload);
        queue_chain(&mem, desc, avail, 1, base + 0x2000, base + 0x9000, &sync);
        let (server, shared) = dev.serving_parts();
        let step = serve_next(&shared, &mut server.lock().unwrap(), &mem, 0, false);
        let Step::Slow(pending) = step else {
            panic!("the worker should get the sync's work back");
        };
        run_slow_request(&shared, &server, &mem, *pending);
        assert_eq!(mem.read_u16(used + 2).unwrap(), 2);
        assert_eq!(mem.read_u16(used + 4).unwrap(), 0, "the waiter is first");
        assert!(!dev.lock().has_lock_waiters());
        let _ = fs::remove_dir_all(dir);
    }

    // The vCPU that serves a guest holder's unlock answers the parked request
    // itself, whatever the worker is in.
    #[test]
    fn vcpu_answers_a_parked_lock_request_after_the_unlock_it_serves() {
        let (dir, mut dev) = fixture_with_access(true);
        fs::write(dir.join("f"), b"").unwrap();
        let node = lookup_node(&mut dev, FUSE_ROOT_ID, b"f");
        let holder = open_rw(&mut dev, node);
        let waiter = open_rw(&mut dev, node);
        let out = dev.handle_fuse(
            &request(SETLK, node, &whole_file_write_lock(holder, false)),
            4096,
        );
        assert_eq!(get_u32(&out, 4), Some(0));
        let (mut dev, mem, (desc, avail, used), _) = park_a_setlkw(dev, waiter, node, false);

        let base = 0x4000_0000u64;
        let mut unlock = fuse_in_header(88, SETLK, 0x78, node);
        unlock.extend_from_slice(&whole_file_lock(holder, LINUX_F_UNLCK, false));
        queue_chain(&mem, desc, avail, 1, base + 0x2000, base + 0x9000, &unlock);
        dev.notify(&mem, REQ_QUEUE);
        assert_eq!(
            mem.read_u16(used + 2).unwrap(),
            2,
            "the unlock and the waiter it freed"
        );
        assert!(!dev.lock().has_lock_waiters());
        let _ = fs::remove_dir_all(dir);
    }
}
