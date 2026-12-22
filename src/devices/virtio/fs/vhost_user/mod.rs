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

//! virtio-fs served by a vhost-user daemon the caller runs, on Linux.
//!
//! The daemon, such as `virtiofsd`, maps guest RAM through the memfd that backs
//! it and walks the virtqueues in its own process. What stays here is the
//! device the virtio-mmio transport serves: the features the daemon offers, the
//! configuration space, and the handshake that hands the rings to the daemon.
//!
//! The daemon signals a used buffer on a queue's call eventfd. Where the
//! device's interrupt takes an irqfd, KVM delivers that signal to the guest.
//! Elsewhere a thread per queue reads it and raises the interrupt.
//!
//! A thread per export sends that handshake's messages and the ones that take
//! the rings back. The vCPU that wrote DRIVER_OK waits a few seconds for it and
//! then lets the guest run on, with the handover still in progress. One that
//! reset the device waits with no limit, since the guest reuses the rings after
//! a reset. One that wrote FAILED does not wait.

mod connection;
mod device;
mod export;

pub use device::{connect_timeout, ShutdownFds, VhostUserFs, CONNECT_TIMEOUT};
pub use export::{attach, shutdown, Export};
