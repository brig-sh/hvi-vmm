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

//! The console reader, which feeds host stdin to the guest's serial console.

use std::sync::Arc;

use super::raw::{read_byte, stdin_waitable, Input};
use crate::plugin::Plugin;
use crate::teardown::StopToken;
use crate::LOG_PREFIX;

/// The host key that asks an attached plugin for an observation, Ctrl-] (GS).
const REQUEST_KEY: u8 = 0x1d;

/// Reads host stdin on the calling thread and hands each byte to `deliver`.
///
/// With a plugin attached, [`REQUEST_KEY`] is intercepted. It asks the plugin
/// for an observation and calls `kick` instead of reaching the guest. With no
/// plugin the key reaches the guest like any other byte.
///
/// It waits for stdin beside `stop`, then reads one byte with no buffering,
/// so a byte the guest has not asked for is never held back. It returns when
/// `stop` is requested, at the end of stdin, or when a read fails. The kick
/// of the I/O threads' stop ends a read in progress, and the loop then sees
/// the stop.
pub(crate) fn run(
    plugin: Option<Arc<dyn Plugin>>,
    stop: &StopToken,
    kick: impl Fn(),
    mut deliver: impl FnMut(u8),
) {
    let stdin = std::io::stdin();
    loop {
        match stop.wait(stdin_waitable(&stdin)) {
            Ok(true) => {}
            Ok(false) => break,
            Err(e) => {
                stderrln!("{LOG_PREFIX} console: {e}; console input stopped");
                break;
            }
        }
        let byte = match read_byte() {
            Input::Byte(byte) => byte,
            // The kick: the stop is seen at the top of the loop.
            Input::Kicked => continue,
            Input::End => break,
        };
        if byte == REQUEST_KEY {
            if let Some(obs) = &plugin {
                obs.on_request();
                kick();
                continue;
            }
        }
        deliver(byte);
    }
}
