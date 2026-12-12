// SPDX-License-Identifier: GPL-3.0-or-later
// mtk-dtbo-toolkit - MTK DTBO image toolchain (derived from mtk-logo-toolkit)
// Copyright (C) 2025 ELF-RC
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with this program.  If not, see <https://www.gnu.org/licenses/>.
//
// ACKNOWLEDGMENT: The CERT2 fake certificate injection logic (both legacy
// bypass_mode=1 and modern 0xA0 override) is inspired by the pwnage24mtk
// project (https://github.com/kasnria001/pwnage24mtk). This implementation
// is an independent Rust rewrite, not a derivative translation.

//! Shared CERT2 fake-certificate injection logic.
//!
//! The generic helpers here (hash computation, 0xA0 override block builder,
//! CERT2 blob splicer) are used by the DTBO signing path in `dtbo_sign`.
//!
//! Two bypass modes are supported:
//!
//! - **Legacy** (bypass_mode=1, `--legacy` or default): Prepends
//!   `BIT_STRING(original_DER) + 0xA0(hash_override)` before the original
//!   CERT2 blob. Old libsec enters the BIT STRING payload to find the
//!   original 0x30 SEQUENCE. (CVE-2023-20696)
//!
//! - **Modern** (`--modern`): Prepends only `0xA0(hash_override)` as a
//!   top-level sibling before the original CERT2 DER SEQUENCE. New libsec
//!   reads the 0xA0 override block directly. (CVE-2025-20730)

use crate::part_header;
use crate::asn1_der;
use sha2::{Sha256, Sha384, Digest};

/// Bypass mode for cert injection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BypassMode {
    /// Legacy: `BIT_STRING(original_DER) + 0xA0(hash_override)` (bypass_mode=1).
    Legacy,
    /// Modern: `0xA0(hash_override)` as top-level sibling before original DER.
    Modern,
}

/// Determine the hash algorithm name from digest length.
pub fn algorithm_from_digest_length(len: usize) -> Option<&'static str> {
    match len {
        32 => Some("sha256"),
        48 => Some("sha384"),
        _ => None,
    }
}

/// Compute a hash digest of `data` using the named algorithm.
pub fn compute_hash_digest(data: &[u8], algorithm: &str) -> Vec<u8> {
    match algorithm {
        "sha256" => Sha256::digest(data).to_vec(),
        "sha384" => Sha384::digest(data).to_vec(),
        _ => panic!("unknown algorithm: {}", algorithm),
    }
}

/// Replace the CERT2 blob in the image with a new (potentially different-sized)
/// blob, updating `data_size` in the part header and preserving alignment padding.
pub fn splice_cert2_blob(
    image: &[u8],
    cert2_blob_offset: usize,
    cert2_header_offset: usize,
    cert2_header: &part_header::PartHeader,
    new_blob: &[u8],
) -> Vec<u8> {
    let new_data_size = new_blob.len();
    let old_padded_size = cert2_header.padded_data_size();
    let new_padded_size = part_header::round_up(new_data_size, cert2_header.align_size as usize);
    let padding = new_padded_size - new_data_size;

    let mut padded_blob = new_blob.to_vec();
    padded_blob.extend(std::iter::repeat(0u8).take(padding));

    let old_end = cert2_blob_offset + old_padded_size;
    let mut out = Vec::with_capacity(image.len() - old_padded_size + new_padded_size);
    out.extend_from_slice(&image[..cert2_blob_offset]);
    out.extend_from_slice(&padded_blob);
    if old_end < image.len() {
        out.extend_from_slice(&image[old_end..]);
    }
    out[cert2_header_offset + 4..cert2_header_offset + 8]
        .copy_from_slice(&(new_data_size as u32).to_le_bytes());
    out
}

/// Build the 0xA0 hash override block:
/// `A0 <len> [OID(header_hash) BIT_STRING(new_hdr_digest)] [OID(image_hash) BIT_STRING(new_img_digest)]`
pub fn build_hash_override_block(header_digest: &[u8], image_digest: &[u8]) -> Vec<u8> {
    let mut elements = Vec::new();
    elements.push(asn1_der::build_oid_tlv(asn1_der::OID_IMAGE_HEADER_HASH));
    elements.push(asn1_der::build_bit_string_tlv(header_digest));
    elements.push(asn1_der::build_oid_tlv(asn1_der::OID_IMAGE_HASH));
    elements.push(asn1_der::build_bit_string_tlv(image_digest));
    let mut inner = Vec::new();
    for element in &elements {
        inner.extend_from_slice(element);
    }
    let mut out = vec![0xA0];
    out.extend(asn1_der::encode_length(inner.len()));
    out.extend(inner);
    out
}

