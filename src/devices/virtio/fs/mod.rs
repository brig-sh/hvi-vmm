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

//! virtio-fs over MMIO, in two implementations.
//!
//! On macOS a server built into the VMM serves the exports; see `builtin`. On
//! Linux a vhost-user daemon the caller runs, such as `virtiofsd`, serves each
//! export; see `vhost_user`. `config_space` holds the configuration space that
//! both serve.

#[cfg(target_os = "macos")]
pub mod builtin;
mod config_space;
#[cfg(target_os = "linux")]
pub mod vhost_user;

pub(crate) use config_space::TAG_LEN;

#[cfg(target_os = "macos")]
pub use builtin::GuestIds;
