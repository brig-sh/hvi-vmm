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

//! virtio-fs served by a FUSE server inside the VMM, on macOS.
//!
//! `device` holds the device behind the transport. [`server`] answers the
//! guest's FUSE requests against the exported host directories, and holds a
//! host descriptor for every handle the guest has open. `budget` derives how
//! many descriptors the exports may hold from the VM's open-file limit.
//! `export` builds the exports. `queues` holds the device's queues, takes the
//! requests off them and completes them, for a vCPU and for the device's thread
//! in `worker`, which serves the requests a vCPU leaves to it.

pub(crate) mod budget;
mod device;
pub(crate) mod export;
mod queues;
pub mod server;
mod worker;

pub use server::GuestIds;
