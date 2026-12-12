// SPDX-License-Identifier: GPL-3.0-or-later
// mtk-dtbo-toolkit - MTK DTBO image toolchain (derived from mtk-logo-toolkit)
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

//! Android DTBO container (`dt_table_header`) parsing and reassembly.
//!
//! Layout (all fields big-endian):
//!
//! ```text
//! [dt_table_header 32B][dt_entry × count][DTB 0][pad][DTB 1][pad]...
//! ```
//!
//! On some MTK devices the DTBO partition additionally carries an appended
//! MTK SEC certificate chain (`part_hdr_t` cert1/cert2) after `total_size`;
//! that trailing region is handled by `dtbo_sign` and is not part of this
//! container.

use anyhow::{bail, Context};

pub const DTBO_MAGIC: u32 = 0xD7B7AB1E; // stored big-endian on disk

/// One `dt_table_entry` (32 bytes known fields; extra bytes preserved raw).
///
/// All fields mirror the on-disk format; the authoritative value is `raw`, the
/// decoded fields are kept for metadata completeness.
#[allow(dead_code)]
#[derive(Debug, Clone)]
pub struct DtEntry {
    /// Verbatim entry bytes (`dt_entry_size` long), with dt_size/dt_offset
    /// updated on reassembly.
    pub raw: Vec<u8>,
    pub dt_size: u32,
    pub dt_offset: u32,
    pub id: u32,
    pub rev: u32,
    pub custom: [u32; 4],
}

/// Parsed DTBO container (header fields + entries + DTB blobs).
#[derive(Debug, Clone)]
pub struct DtboImage {
    pub header_size: u32,
    pub entry_size: u32,
    pub page_size: u32,
    pub version: u32,
    pub entries: Vec<DtEntry>,
    pub blobs: Vec<Vec<u8>>,
}

fn be32(b: &[u8], off: usize) -> u32 {
    u32::from_be_bytes(b[off..off + 4].try_into().unwrap())
}

/// Read and validate the `dt_table_header`; returns (total_size, header_size).
pub fn read_header(image: &[u8]) -> anyhow::Result<(usize, usize)> {
    if image.len() < 32 {
        bail!("image too small for a DTBO header ({} bytes)", image.len());
    }
    let magic = be32(image, 0);
    if magic != DTBO_MAGIC {
        bail!("bad DTBO magic 0x{:08x} (expected 0xD7B7AB1E)", magic);
    }
    let total_size = be32(image, 4) as usize;
    let header_size = be32(image, 8) as usize;
    if total_size < 32 || total_size > image.len() {
        bail!("bad DTBO total_size {} (file is {} bytes)", total_size, image.len());
    }
    // A dt_table_header smaller than its own 32-byte fixed core violates the
    // format spec and makes the signed hash coverage ambiguous (the device may
    // hash [0..header_size] differently) - refuse instead of guessing.
    if header_size < 32 {
        bail!(
            "bad DTBO header_size {} (spec requires >= 32; hash coverage would be ambiguous)",
            header_size
        );
    }
    if header_size > total_size {
        bail!(
            "bad DTBO header_size {} (exceeds total_size {})",
            header_size,
            total_size
        );
    }
    Ok((total_size, header_size))
}

/// Parse a DTBO container. Bytes after `total_size` (cert chain) are ignored.
pub fn parse(image: &[u8]) -> anyhow::Result<DtboImage> {
    let (total_size, header_size) = read_header(image)?;
    let entry_size = be32(image, 12);
    let entry_count = be32(image, 16) as usize;
    let entries_offset = be32(image, 20) as usize;
    let page_size = be32(image, 24);
    let version = be32(image, 28);

    if entry_count == 0 || entry_count > 4096 {
        bail!("bad DTBO entry count {}", entry_count);
    }
    if entry_size < 32 || entries_offset + entry_count * entry_size as usize > total_size {
        bail!("DTBO entry table out of bounds");
    }

    let mut entries = Vec::with_capacity(entry_count);
    let mut blobs = Vec::with_capacity(entry_count);
    for i in 0..entry_count {
        let base = entries_offset + i * entry_size as usize;
        let raw = image[base..base + entry_size as usize].to_vec();
        let dt_size = be32(&raw, 0);
        let dt_offset = be32(&raw, 4) as usize;
        if dt_offset + dt_size as usize > total_size {
            bail!("DTBO entry {} points outside the image (off=0x{:x} size={})", i, dt_offset, dt_size);
        }
        entries.push(DtEntry {
            id: be32(&raw, 8),
            rev: be32(&raw, 12),
            custom: [
                be32(&raw, 16),
                be32(&raw, 20),
                be32(&raw, 24),
                be32(&raw, 28),
            ],
            raw,
            dt_size,
            dt_offset: dt_offset as u32,
        });
        blobs.push(image[dt_offset..dt_offset + dt_size as usize].to_vec());
    }

    Ok(DtboImage {
        // bounded by total_size (a u32), so this cast is lossless
        header_size: header_size as u32,
        entry_size,
        page_size,
        version,
        entries,
        blobs,
    })
}

/// Rebuild a DTBO container from entry metadata and fresh DTB blobs.
///
/// Entry ordering and id/rev/custom fields are preserved from `meta.entries`;
/// dt_size/dt_offset are recomputed. DTB blobs are laid out sequentially after
/// the entry table, each starting at a 4-byte boundary. `total_size` ends at
/// the last byte of the last DTB (matching stock MTK layout).
pub fn assemble(meta: &DtboImage, blobs: &[Vec<u8>]) -> anyhow::Result<Vec<u8>> {
    if blobs.len() != meta.entries.len() {
        bail!(
            "entry count mismatch: meta has {} entries, got {} DTBs",
            meta.entries.len(),
            blobs.len()
        );
    }
    if blobs.is_empty() {
        bail!("no DTB entries to assemble");
    }

    let entry_size = meta.entry_size.max(32) as usize;
    let header_size = meta.header_size.max(32) as usize;
    // Sanity-cap metadata from dtbo.meta so a corrupt/hostile meta cannot
    // drive multi-gigabyte allocations (header/entry regions are tiny in
    // practice: 32..64 bytes).
    if header_size > 64 * 1024 {
        bail!("implausible header_size {} in meta", header_size);
    }
    if entry_size > 64 * 1024 {
        bail!("implausible entry_size {} in meta", entry_size);
    }
    let entries_offset = header_size;
    let mut data_off = entries_offset + entry_size * blobs.len();
    data_off = (data_off + 3) & !3;

    let mut out: Vec<u8> = Vec::new();
    // Header (patched after the layout is known).
    out.resize(32, 0);
    out[0..4].copy_from_slice(&DTBO_MAGIC.to_be_bytes());
    out[8..12].copy_from_slice(&(header_size as u32).to_be_bytes());
    out[12..16].copy_from_slice(&(entry_size as u32).to_be_bytes());
    out[16..20].copy_from_slice(&(blobs.len() as u32).to_be_bytes());
    out[20..24].copy_from_slice(&(entries_offset as u32).to_be_bytes());
    out[24..28].copy_from_slice(&meta.page_size.to_be_bytes());
    out[28..32].copy_from_slice(&meta.version.to_be_bytes());
    if header_size > 32 {
        out.resize(header_size, 0);
    }

    // Entry table with placeholder offsets, then the blobs.
    let mut blob_offsets = Vec::with_capacity(blobs.len());
    for blob in blobs.iter() {
        while out.len() < data_off {
            out.push(0);
        }
        blob_offsets.push(data_off);
        out.extend_from_slice(blob);
        data_off = out.len();
    }

    for (i, (entry, &blob_off)) in meta.entries.iter().zip(blob_offsets.iter()).enumerate() {
        let mut raw = entry.raw.clone();
        if raw.len() < entry_size {
            raw.resize(entry_size, 0);
        }
        raw[0..4].copy_from_slice(&(blobs[i].len() as u32).to_be_bytes());
        raw[4..8].copy_from_slice(&(blob_off as u32).to_be_bytes());
        let base = entries_offset + i * entry_size;
        out[base..base + entry_size].copy_from_slice(&raw[..entry_size]);
    }

    // Pad the container so total_size is 16-byte aligned. When a cert chain is
    // appended it then begins exactly at total_size, making the signed-content
    // boundary unambiguous (stock images pad to 4/8/16 indistinguishably).
    let total_size = (out.len() + 15) & !15;
    out.resize(total_size, 0);
    out[4..8].copy_from_slice(&(total_size as u32).to_be_bytes());
    Ok(out)
}

/// Create default entry metadata (id=0, rev=0, custom=0) for `count` entries.
/// Kept for from-scratch builds without a template image.
#[allow(dead_code)]
pub fn default_meta(count: usize, page_size: u32) -> DtboImage {
    DtboImage {
        header_size: 32,
        entry_size: 32,
        page_size,
        version: 0,
        entries: (0..count)
            .map(|_| DtEntry {
                raw: vec![0u8; 32],
                dt_size: 0,
                dt_offset: 0,
                id: 0,
                rev: 0,
                custom: [0; 4],
            })
            .collect(),
        blobs: Vec::new(),
    }
}

/// Round-trip helper used by tests/verification: parse then re-assemble and
/// compare the DTB blobs.
#[allow(dead_code)]
pub fn reparse_check(image: &[u8]) -> anyhow::Result<()> {
    let parsed = parse(image).context("parse")?;
    let rebuilt = assemble(&parsed, &parsed.blobs).context("assemble")?;
    let reparsed = parse(&rebuilt).context("reparse")?;
    if reparsed.blobs != parsed.blobs {
        bail!("DTB blobs changed after reassembly");
    }
    Ok(())
}
