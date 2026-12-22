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

//! The exports that vhost-user daemons serve, as [`attach`] builds them.

use std::io;
use std::os::fd::RawFd;
use std::sync::{Arc, Mutex};

use super::device::{serve_interrupts, ShutdownFds, VhostUserFs};
use crate::config::FsConfig;
use crate::devices::virtio::mmio::Interrupt;
use crate::io_threads::HostWork;
use crate::sandbox::Thread;
use crate::LOG_PREFIX;

/// One export as a Linux backend wires it.
#[derive(Clone)]
pub struct Export {
    /// The device behind the transport.
    pub dev: Arc<Mutex<VhostUserFs>>,
    /// What a shutdown uses, so it never takes `dev`'s lock.
    pub stop: ShutdownFds,
}

/// Connects one export per socket and returns them in order.
///
/// Each export is attached to the daemon listening on its socket, which the
/// caller started. The connect and the handshake happen here, before the
/// seccomp filters go in.
///
/// # Errors
///
/// Errors if a socket cannot be reached in time, or if a daemon does not offer
/// `VIRTIO_F_VERSION_1`, refuses the vhost-user handshake or serves fewer
/// queues than its export asks for.
pub fn attach(sockets: &[FsConfig], ram_fd: RawFd) -> io::Result<Vec<Export>> {
    let mut exports = Vec::with_capacity(sockets.len());
    for (index, export) in sockets.iter().enumerate() {
        // The directory and the mode are the daemon's, which hvi never sees, so
        // the line names the socket alone.
        stderrln!(
            "{LOG_PREFIX} virtio-fs[{index}]: {:?} on {}",
            export.tag,
            export.socket.display()
        );
        let dev = VhostUserFs::connect(
            &export.socket,
            &export.tag,
            export.num_queues,
            export.queue_size,
            ram_fd,
        )?;
        exports.push(Export {
            stop: dev.shutdown_fds(),
            dev: Arc::new(Mutex::new(dev)),
        });
    }
    Ok(exports)
}

impl Export {
    /// Queues the export's threads in `host`: the one that serves its
    /// connection to the daemon, and those `queue_interrupts` adds for
    /// `interrupt`.
    ///
    /// The threads end when the I/O threads stop.
    ///
    /// # Errors
    ///
    /// Errors as `queue_interrupts` does.
    pub(crate) fn queue_threads(
        &self,
        interrupt: &Arc<Interrupt>,
        host: &mut HostWork,
    ) -> io::Result<()> {
        self.queue_interrupts(interrupt, host)?;
        if let Some(connection) = self.dev.lock().unwrap().take_connection() {
            host.spawn("virtio-fs connection", Thread::Fs, move |stop| {
                connection.serve(&stop);
            });
        }
        Ok(())
    }

    /// Makes the daemon's signal on each queue's call descriptor raise
    /// `interrupt`.
    ///
    /// Each call descriptor is registered as an irqfd on `interrupt`, so KVM
    /// delivers the interrupt with no thread in hvi. When the interrupt cannot
    /// take an eventfd, a [`serve_interrupts`] thread per queue is queued in
    /// `host` instead, which ends when the I/O threads stop.
    ///
    /// # Errors
    ///
    /// Errors if the call descriptors cannot be duplicated, or if a
    /// registration fails. The first queue's answer of
    /// [`ErrorKind::Unsupported`](io::ErrorKind::Unsupported) is not a failure,
    /// since no queue has an irqfd then. A later queue's is one, so an export
    /// never has an irqfd on one queue and a thread on another.
    pub(super) fn queue_interrupts(
        &self,
        interrupt: &Arc<Interrupt>,
        host: &mut HostWork,
    ) -> io::Result<()> {
        let calls =
            self.dev.lock().unwrap().call_fds().map_err(|e| {
                io::Error::new(e.kind(), format!("duplicating a call descriptor: {e}"))
            })?;
        let registered = calls
            .iter()
            .enumerate()
            .try_for_each(|(index, call)| interrupt.register_irqfd(call).map_err(|e| (index, e)));
        match registered {
            Ok(()) => Ok(()),
            Err((0, e)) if e.kind() == io::ErrorKind::Unsupported => {
                for call in calls {
                    let interrupt = Arc::clone(interrupt);
                    host.spawn("virtio-fs interrupts", Thread::Fs, move |stop| {
                        serve_interrupts(&interrupt, &call, &stop);
                    });
                }
                Ok(())
            }
            Err((index, e)) => Err(io::Error::new(
                e.kind(),
                format!("registering the call descriptor of queue {index}: {e}"),
            )),
        }
    }
}

/// Ends the daemon connection of every export.
///
/// Ending a connection is what lets its daemon exit, and what frees a
/// vhost-user read that is still waiting on it, and with it the vCPU that waits
/// for the connection's thread. It does not take the device lock; see
/// [`VhostUserFs::shutdown_fds`].
pub fn shutdown(exports: &[Export]) {
    for export in exports {
        export.stop.shutdown();
    }
}
