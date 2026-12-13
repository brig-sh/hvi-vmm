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
//! On macOS and Windows a FUSE server inside the VMM serves the exports.
//! `server` holds the device and answers the guest's FUSE requests against the
//! exported host directories. The server holds a host descriptor for every
//! handle the guest has open. `budget` derives how many descriptors the exports
//! may hold from the VM's open-file limit. `worker` builds the exports and runs
//! each device's worker thread, which serves the requests a vCPU leaves to it.
//! `host` is the seam between the server and the host's file system, one arm
//! per host OS: the types both arms share, the macOS arm (`macos`) and the NTFS
//! arm (`ntfs`), with the NTFS name rules.
//!
//! On Linux a vhost-user daemon the caller runs, such as `virtiofsd`, serves
//! each export. `vhost_user` holds the device, which hands the queues to the
//! daemon.

#[cfg(any(target_os = "macos", target_os = "windows"))]
pub(crate) mod budget;
#[cfg(any(target_os = "macos", target_os = "windows"))]
pub(crate) mod fuse;
#[cfg(any(target_os = "macos", target_os = "windows"))]
pub(crate) mod host;
#[cfg(any(target_os = "macos", target_os = "windows"))]
pub mod server;
pub mod vhost_user;
#[cfg(any(target_os = "macos", target_os = "windows"))]
pub(crate) mod worker;

#[cfg(any(target_os = "macos", target_os = "windows"))]
pub use host::GuestIds;
