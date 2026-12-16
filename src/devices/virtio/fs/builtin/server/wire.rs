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

//! The helpers that read the fields of a FUSE request and write those of a
//! reply, which are little-endian.

use std::io;

use super::fuse::OUT_HEADER_LEN;
use crate::memory::GuestRam;

/// Writes a success `fuse_out_header` (`total_len`, error 0, `unique`)
/// scattered across `output`'s leading `OUT_HEADER_LEN` bytes.
///
/// `dispatch::direct_buffers(..., OUT_HEADER_LEN, ...)` excludes those bytes,
/// so this never overlaps the direct-path payload it is called after.
pub(super) fn write_direct_out_header(
    mem: &GuestRam,
    output: &[(u64, u32)],
    unique: u64,
    total_len: u32,
) -> io::Result<()> {
    let mut header = [0u8; OUT_HEADER_LEN];
    header[0..4].copy_from_slice(&total_len.to_le_bytes());
    header[8..16].copy_from_slice(&unique.to_le_bytes());
    let mut copied = 0usize;
    for &(addr, len) in output {
        if copied == header.len() {
            break;
        }
        let n = (len as usize).min(header.len() - copied);
        mem.write(addr, &header[copied..copied + n])?;
        copied += n;
    }
    Ok(())
}

pub(super) fn success_response(unique: u64, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(OUT_HEADER_LEN + payload.len());
    put_u32(&mut out, (OUT_HEADER_LEN + payload.len()) as u32);
    put_i32(&mut out, 0);
    put_u64(&mut out, unique);
    out.extend_from_slice(payload);
    out
}

pub(super) fn error_response(unique: u64, errno: i32) -> Vec<u8> {
    let mut out = Vec::with_capacity(OUT_HEADER_LEN);
    put_u32(&mut out, OUT_HEADER_LEN as u32);
    put_i32(&mut out, -errno.abs());
    put_u64(&mut out, unique);
    out
}

pub(super) fn align8(value: usize) -> usize {
    (value + 7) & !7
}

pub(super) fn get_u32(input: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        input.get(offset..offset + 4)?.try_into().ok()?,
    ))
}

pub(super) fn get_u64(input: &[u8], offset: usize) -> Option<u64> {
    Some(u64::from_le_bytes(
        input.get(offset..offset + 8)?.try_into().ok()?,
    ))
}

pub(super) fn put_u16(out: &mut Vec<u8>, value: u16) {
    out.extend_from_slice(&value.to_le_bytes());
}

pub(super) fn put_u32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_le_bytes());
}

pub(super) fn put_i32(out: &mut Vec<u8>, value: i32) {
    out.extend_from_slice(&value.to_le_bytes());
}

pub(super) fn put_i64(out: &mut Vec<u8>, value: i64) {
    out.extend_from_slice(&value.to_le_bytes());
}

pub(super) fn put_u64(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&value.to_le_bytes());
}
