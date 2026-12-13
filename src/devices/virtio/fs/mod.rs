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

//! virtio-fs over MMIO.
//!
//! On macOS a FUSE server inside the VMM serves the exports. `server` holds the
//! device and answers the guest's FUSE requests against the exported host
//! directories. The server holds a host descriptor for every handle the guest
//! has open. `budget` derives how many descriptors the exports may hold from
//! the VM's open-file limit. `worker` builds the exports and runs each device's
//! worker thread, which serves the requests a vCPU leaves to it. `host` is the
//! seam between the server and the host's file system, one arm per host OS, and
//! `fuse` holds the FUSE wire format the arms share.
//!
//! On Linux a vhost-user daemon the caller runs, such as `virtiofsd`, serves
//! each export. `vhost_user` holds the device, which hands the queues to the
//! daemon.

#[cfg(target_os = "macos")]
pub(crate) mod budget;
#[cfg(target_os = "macos")]
pub(crate) mod fuse;
#[cfg(target_os = "macos")]
pub(crate) mod host;
#[cfg(target_os = "macos")]
pub mod server;
pub mod vhost_user;
#[cfg(target_os = "macos")]
pub(crate) mod worker;

#[cfg(target_os = "macos")]
pub use host::GuestIds;
