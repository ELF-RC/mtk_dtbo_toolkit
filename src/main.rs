// SPDX-License-Identifier: GPL-3.0-or-later
// mtk-dtbo-toolkit - MTK DTBO image toolchain
// Derived from mtk-logo-toolkit, Copyright (C) 2025 ELF-RC
// Copyright (C) 2026 mtk-dtbo-toolkit contributors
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

mod part_header;
mod asn1_der;
mod cert_inject;
mod dtbo_format;
mod dts_codec;
mod dtbo_sign;
mod version;
mod logctl;

use std::path::{Path, PathBuf};
use clap::{Parser, Subcommand};
use cert_inject::BypassMode;

/// Returns the program basename from argv[0], for use in help hints.
fn prog_name() -> String {
    std::env::args()
        .next()
        .as_deref()
        .map(|s| {
            std::path::Path::new(s)
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_else(|| s.to_string())
        })
        .unwrap_or_else(|| "mtk-dtbo-toolkit".to_string())
}

/// MTK DTBO image toolchain: unpack / build / sign / verify.
#[derive(Parser)]
#[command(
    version = version::VERSION,
    long_version = version::FULL_VERSION,
)]
struct Cli {
    /// Verbose diagnostic output (hashes, offsets, per-entry detail)
    #[arg(short, long, global = true)]
    verbose: bool,
    #[command(subcommand)]
    cmd: Option<Commands>,
}

#[derive(Subcommand)]
enum Commands {
    /// Unpack DTBO image entries into editable .dtsi files (+ dtbo.meta)
    #[command(alias = "dtbo-unpack")]
    Unpack {
        /// Input DTBO image file (appended cert chain, if any, is ignored)
        image: String,
        /// Output directory (default <stem>_dtbo_out)
        #[arg(short = 'o', long)]
        out: Option<String>,
    },
    /// Rebuild a DTBO image from .dtsi files (optionally sign in one step)
    #[command(alias = "dtbo-build")]
    Build {
        /// Directory with NN_*.dtsi files and dtbo.meta
        dir: String,
        /// Output DTBO image file
        out: String,
        /// Original signed DTBO image (cert chain template, required with --sign)
        #[arg(long)]
        template: Option<String>,
        /// Also inject the fake cert (ready-to-flash)
        #[arg(long)]
        sign: bool,
        /// Use modern bypass (CVE-2025-20730)
        #[arg(long)]
        modern: bool,
        /// Use legacy bypass (CVE-2023-20696, default)
        #[arg(long)]
        legacy: bool,
    },
    /// Inject fake cert into a DTBO image with an appended cert chain
    #[command(alias = "dtbo-sign")]
    Sign {
        /// Input DTBO image file
        image: String,
        /// Output file (default <input>.signed)
        #[arg(short = 'o', long)]
        out: Option<String>,
        /// Cert chain template (original signed image) if input has no chain
        #[arg(long)]
        template: Option<String>,
        /// Use modern bypass (CVE-2025-20730)
        #[arg(long)]
        modern: bool,
        /// Use legacy bypass (CVE-2023-20696, default)
        #[arg(long)]
        legacy: bool,
    },
    /// Verify injected fake cert on a DTBO image (auto-detect mode)
    #[command(alias = "dtbo-verify")]
    Verify {
        /// Input DTBO image file
        image: String,
    },
}

fn resolve_mode(modern: bool, _legacy: bool) -> BypassMode {
    if modern {
        BypassMode::Modern
    } else {
        // default to legacy; --legacy is accepted but redundant
        BypassMode::Legacy
    }
}

/// Write the DTBO unpack metadata file (entry order + raw dt_table_entry bytes).
fn write_meta(
    path: &Path,
    img: &dtbo_format::DtboImage,
    files: &[String],
) -> anyhow::Result<()> {
    use std::fmt::Write as _;
    let mut s = String::new();
    writeln!(s, "format=mtk-dtbo-meta-v1")?;
    writeln!(s, "page_size={}", img.page_size)?;
    writeln!(s, "header_size={}", img.header_size)?;
    writeln!(s, "entry_size={}", img.entry_size)?;
    writeln!(s, "version={}", img.version)?;
    for (i, entry) in img.entries.iter().enumerate() {
        writeln!(
            s,
            "entry={} file={} raw={}",
            i,
            files.get(i).map(|f| f.as_str()).unwrap_or(""),
            hex::encode(&entry.raw)
        )?;
    }
    std::fs::write(path, s)?;
    Ok(())
}

/// Read `dtbo.meta` written by `unpack`. Returns None when absent.
fn read_meta(path: &Path) -> anyhow::Result<Option<dtbo_format::DtboImage>> {
    if !path.exists() {
        return Ok(None);
    }
    let text = std::fs::read_to_string(path)?;
    let mut page_size = 2048u32;
    let mut header_size = 32u32;
    let mut entry_size = 32u32;
    let mut version = 0u32;
    let mut entries: Vec<(usize, dtbo_format::DtEntry)> = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut kv = std::collections::HashMap::new();
        for tok in line.split_whitespace() {
            if let Some((k, v)) = tok.split_once('=') {
                kv.insert(k.to_string(), v.to_string());
            }
        }
        if let Some(v) = kv.get("page_size") {
            page_size = v.parse().map_err(|_| anyhow::anyhow!("bad page_size in meta"))?;
        } else if let Some(v) = kv.get("header_size") {
            header_size = v.parse().map_err(|_| anyhow::anyhow!("bad header_size in meta"))?;
        } else if let Some(v) = kv.get("entry_size") {
            entry_size = v.parse().map_err(|_| anyhow::anyhow!("bad entry_size in meta"))?;
        } else if let Some(v) = kv.get("version") {
            version = v.parse().map_err(|_| anyhow::anyhow!("bad version in meta"))?;
        }
        if let (Some(idx), Some(raw_hex)) = (kv.get("entry"), kv.get("raw")) {
            let idx: usize = idx.parse().map_err(|_| anyhow::anyhow!("bad entry index in meta"))?;
            let mut raw = hex::decode(raw_hex).map_err(|_| anyhow::anyhow!("bad entry raw hex in meta"))?;
            if raw.len() < 32 {
                raw.resize(32, 0);
            }
            let be = |off: usize| -> u32 {
                u32::from_be_bytes(raw[off..off + 4].try_into().unwrap())
            };
            let entry = dtbo_format::DtEntry {
                id: be(8),
                rev: be(12),
                custom: [be(16), be(20), be(24), be(28)],
                dt_size: be(0),
                dt_offset: be(4),
                raw,
            };
            entries.push((idx, entry));
        }
    }
    entries.sort_by_key(|(i, _)| *i);
    Ok(Some(dtbo_format::DtboImage {
        header_size,
        entry_size,
        page_size,
        version,
        entries: entries.into_iter().map(|(_, e)| e).collect(),
        blobs: Vec::new(),
    }))
}

/// Collect `NN_*.dtsi` / `NN_*.dts` files from a directory, sorted by NN.
fn collect_sources(dir: &Path) -> anyhow::Result<Vec<(u64, PathBuf)>> {
    let mut items: Vec<(u64, PathBuf)> = Vec::new();
    for entry in std::fs::read_dir(dir)? {
        let path = entry?.path();
        let ext = path
            .extension()
            .map(|e| e.to_string_lossy().to_ascii_lowercase())
            .unwrap_or_default();
        if ext != "dtsi" && ext != "dts" {
            continue;
        }
        let stem = path
            .file_stem()
            .map(|s| s.to_string_lossy().to_string())
            .unwrap_or_default();
        let prefix = stem.split('_').next().unwrap_or("");
        match prefix.parse::<u64>() {
            Ok(n) => items.push((n, path)),
            Err(_) => println!("[WARN] skipping {:?}: name must start with NN_", path),
        }
    }
    items.sort_by_key(|(n, _)| *n);
    for w in items.windows(2) {
        if w[0].0 == w[1].0 {
            anyhow::bail!(
                "duplicate entry prefix {} in {:?} and {:?}",
                w[0].0,
                w[0].1,
                w[1].1
            );
        }
    }
    if items.is_empty() {
        anyhow::bail!("no NN_*.dtsi files found in {:?}", dir);
    }
    Ok(items)
}

fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    logctl::set_verbose(cli.verbose);

    let cmd = match cli.cmd {
        Some(c) => c,
        None => {
            use clap::CommandFactory;
            Cli::command().print_help()?;
            std::process::exit(2);
        }
    };

    match cmd {
        Commands::Unpack { image, out } => {
            let data = std::fs::read(&image)?;
            let img = dtbo_format::parse(&data)?;
            let default_out = {
                let stem = Path::new(&image)
                    .file_stem()
                    .map(|s| s.to_string_lossy().to_string())
                    .unwrap_or_else(|| "dtbo".to_string());
                format!("{}_dtbo_out", stem)
            };
            let out_dir = PathBuf::from(out.as_deref().unwrap_or(&default_out));
            std::fs::create_dir_all(&out_dir)?;

            let mut file_names = Vec::new();
            for (i, blob) in img.blobs.iter().enumerate() {
                let dts = dts_codec::dtb_to_dts(blob)
                    .map_err(|e| anyhow::anyhow!("entry {}: {}", i, e))?;
                let fname = format!("{:02}_entry.dtsi", i);
                std::fs::write(out_dir.join(&fname), &dts)?;
                crate::vprintln!(
                    "  entry {}: {} ({} B DTB -> {} B dtsi)",
                    i,
                    fname,
                    blob.len(),
                    dts.len()
                );
                file_names.push(fname);
            }
            let meta_path = out_dir.join("dtbo.meta");
            write_meta(&meta_path, &img, &file_names)?;
            crate::vprintln!("  meta: {}", meta_path.display());
            println!("[OK] unpacked {} entry(s) -> {}", file_names.len(), out_dir.display());
            match dtbo_sign::read_layout(&data) {
                Ok(layout) => println!(
                    "[INFO] cert chain @0x{:x} ({} B) — sign: --template <stock image>",
                    layout.chain_start,
                    data.len() - layout.chain_start
                ),
                Err(_) => crate::vprintln!("  no appended cert chain"),
            }
        }
        Commands::Build { dir, out, template, sign, modern, legacy } => {
            let dir_path = Path::new(&dir);
            let items = collect_sources(dir_path)?;
            let meta = read_meta(&dir_path.join("dtbo.meta"))?;
            let mut base = match meta {
                Some(m) => m,
                None => {
                    crate::vprintln!("  no dtbo.meta; using default entry metadata");
                    dtbo_format::default_meta(items.len(), 2048)
                }
            };
            if base.entries.len() != items.len() {
                anyhow::bail!(
                    "dtbo.meta has {} entries but {} dtsi files found",
                    base.entries.len(),
                    items.len()
                );
            }

            let mut blobs = Vec::with_capacity(items.len());
            for (idx, path) in &items {
                let text = std::fs::read_to_string(path)?;
                let dtb = dts_codec::dts_to_dtb(&text)
                    .map_err(|e| anyhow::anyhow!("{:?}: {}", path, e))?;
                crate::vprintln!("  compiled {}: {:?} ({} B DTB)", idx, path, dtb.len());
                blobs.push(dtb);
            }
            base.blobs = blobs.clone();
            let assembled = dtbo_format::assemble(&base, &blobs)?;
            crate::vprintln!("  assembled: {} B, {} entries", assembled.len(), blobs.len());

            let final_img = if sign {
                let mode = resolve_mode(modern, legacy);
                let tpl = match template {
                    Some(t) => Some(std::fs::read(t)?),
                    None => None,
                };
                dtbo_sign::inject(&assembled, tpl.as_deref(), mode)?
            } else {
                assembled
            };
            std::fs::write(&out, &final_img)?;
            if sign {
                println!("[OK] built & signed {} entry(s) -> {} ({} B)", items.len(), out, final_img.len());
            } else {
                println!("[OK] built {} entry(s) -> {} ({} B)", items.len(), out, final_img.len());
                println!("next: {} sign {} --template <stock signed image>", prog_name(), out);
            }
        }
        Commands::Sign { image, out, template, modern, legacy } => {
            let mode = resolve_mode(modern, legacy);
            let data = std::fs::read(&image)?;
            let tpl = match template {
                Some(t) => Some(std::fs::read(t)?),
                None => None,
            };
            let signed = dtbo_sign::inject(&data, tpl.as_deref(), mode)?;
            let default_out = format!("{}.signed", image);
            let out_path = out.as_deref().unwrap_or(&default_out);
            std::fs::write(out_path, &signed)?;
            println!("[OK] fake CERT2 injected ({:?}) -> {} ({} B)", mode, out_path, signed.len());
        }
        Commands::Verify { image } => {
            let data = std::fs::read(&image)?;
            let image_name = std::path::Path::new(&image)
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or(image);
            dtbo_sign::verify(&data, &image_name)?;
        }
    }

    Ok(())
}
