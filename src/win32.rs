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

//! The Win32 pieces the Windows host layer shares, one copy each: an error
//! with what failed in front of it.

use std::io;

use windows_sys::core::HRESULT;

/// Returns `Ok` for a successful `hr`, and otherwise an error that names
/// `what` and the `HRESULT`.
///
/// # Errors
///
/// Errors when `hr` is negative, as a failed `HRESULT` is.
pub(crate) fn check_hresult(hr: HRESULT, what: &str) -> io::Result<()> {
    if hr < 0 {
        // The cast shows the HRESULT in the hex form Windows documents it in.
        return Err(io::Error::other(format!(
            "{what}: HRESULT {:#010x}",
            hr as u32
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_failed_hresult_names_the_call() {
        assert!(check_hresult(0, "WHvSetupPartition").is_ok());
        let error = check_hresult(0x8007_0005_u32 as HRESULT, "WHvCreatePartition").unwrap_err();
        assert_eq!(error.to_string(), "WHvCreatePartition: HRESULT 0x80070005");
    }
}
