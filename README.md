# MTK DTBO ToolKit

English | [中文](README_zh.md)

A standalone Rust toolchain for unpacking, editing, rebuilding, and signing MediaTek (MTK) Android DTBO images (`dt_table_header`, magic `0xD7B7AB1E`), including the MTK appended-signature layout (a `part_hdr_t` cert1/cert2 chain appended after the DTBO payload, as used on MT6853 / CANNON stock `dtbo.img`).

This project is an independent tool split out of the [mtk_logo_toolkit](https://github.com/ELF-RC/mtk_logo_toolkit) `dtbo-sign` branch and trimmed down to DTBO images only (the logo unpack/pack pipeline has been removed). **The CLI mirrors mtk-logo-toolkit** — same subcommands (`unpack` / `pack` / `install` / `build` / `verify`) and same argument shapes.

The signing step exploits the CERT2 certificate verification vulnerability (CVE-2023-20696 / CVE-2025-20730) to bypass signature checks on the DTBO partition, allowing modified DTBO images to be flashed onto supported MTK devices.

## Features

- **Unpack** — Decompile every `dt_entry` of a `dtbo.img` into readable `.dtsi` files (single- and multi-entry images supported) plus `dtbo.meta` (entry id/rev/custom metadata)
- **Pack** — Recompile `NN_*.dtsi` / `NN_*.dts` files and reassemble the DTBO container (unsigned); entry metadata comes from `dtbo.meta`, falling back to the template image
- **Install** — Inject a fake CERT2 certificate into a DTBO image with an appended MTK SEC cert chain (legacy & modern bypass modes)
- **Build** — Pack + install in one step, producing a ready-to-flash image
- **Verify** — Auto-detect the injected certificate layout and check the hash values against the current image content

### Supported Bypass Modes

| Mode | CVE | Flag | Mechanism |
|------|-----|------|-----------|
| **Legacy** (default) | CVE-2023-20696 | *(none)* / `--legacy` | `BIT_STRING(original_DER) + 0xA0(hash_override)` prepended before the CERT2 blob. Old libsec (`bypass_mode=1`) enters the BIT STRING payload to find the original `0x30` SEQUENCE. |
| **Modern** | CVE-2025-20730 | `--modern` | `0xA0(hash_override)` prepended as a top-level sibling before the original CERT2 DER. New libsec reads the override block directly. |

Both modes are **idempotent** — re-running `install` on an already-signed image strips the previous injection and re-injects cleanly.

## Build

```bash
cargo build --release
```

The binary will be at `target/release/mtk-dtbo-toolkit`.

## Usage

### Unpack

```bash
mtk-dtbo-toolkit unpack dtbo.img -o outdir/
```

Each `dt_entry` is decompiled into `NN_entry.dtsi` plus `dtbo.meta`. If an appended cert chain is present, its offset is reported (use the original image as the `--template` for installing).

### Pack

```bash
mtk-dtbo-toolkit pack outdir/ dtbo.img -o new_dtbo.img
```

Compiles all `NN_*.dtsi` / `NN_*.dts` files (sorted by numeric prefix) and reassembles the DTBO container. Entry metadata is restored from `dtbo.meta` when present, otherwise taken from the template image. Default output: `<template>.packed`.

### Install

```bash
mtk-dtbo-toolkit install new_dtbo.img --template dtbo.img -o new_dtbo.signed.img
```

If the input image already carries an appended cert chain it is used directly; otherwise the chain is copied from `--template` (the original signed image). Default output: `<input>.signed`.

### Build (one-step)

```bash
mtk-dtbo-toolkit build outdir/ dtbo.img -o new_dtbo.signed.img
```

Pack + install in a single command using the same template image for entry metadata and the cert chain. Default output: `<template>.signed` (ready-to-flash).

### Verify

```bash
mtk-dtbo-toolkit verify new_dtbo.signed.img
```

Hash coverage (verified against the stock image):

- image header hash (OID `2.16.886.2454.2.4`) = SHA-256(`[0 .. header_size]`)
- image hash (OID `2.16.886.2454.2.1`) = SHA-256(`[header_size .. chain_start]`)

Rebuilt images align `total_size` to 16 bytes so the cert chain starts exactly at `total_size`, removing padding-boundary ambiguity.

### Options & compatibility

- `-v / --verbose` — print diagnostic detail (hash dumps, offsets, per-entry sizes) in addition to the concise result lines
- `--modern` / `--legacy` — bypass mode selection (default: legacy), same flags as mtk-logo-toolkit
- Aliases kept from earlier revisions: `sign` / `dtbo-sign` (= `install`), `dtbo-unpack`, `dtbo-build`, `dtbo-verify`

### dtsi editing scope

The decompiled dtsi is a standard-DTS subset; edit property values / nodes and rebuild with `pack` (decompile/compile round-trips byte-identically).
**Not supported**: `/include/`, macros/`#define`, the C preprocessor, `&label` references and automatic phandle generation — phandles appear numeric (as stored in the DTB); new cross-references need manual `phandle` values. Label prefixes (`label: name {}`) are accepted and discarded.

⚠️ Flashing modified partitions can brick the device. Keep an unlocked bootloader and a flash-tool rescue path handy. Whether the bypass works depends on the device's libsec version.

## Project Structure

```
src/
├── main.rs          — CLI entry point (clap derive)
├── dtbo_format.rs   — Android DTBO container (dt_table_header) parse/assemble
├── dts_codec.rs     — DTB ↔ DTS conversion (dtsi decompile/recompile)
├── dtbo_sign.rs     — CERT2 injection & verification for appended-chain DTBO
├── cert_inject.rs   — Shared CERT2 fake-certificate injection logic
├── asn1_der.rs      — ASN.1 DER TLV encoding/decoding (pure Rust)
├── part_header.rs   — part_hdr_t binary format parsing & rebuilding
├── logctl.rs        — Verbosity control (concise default, -v for detail)
└── version.rs       — Version and project metadata
```

## Technical Details

### DTBO Container Layout

```text
[dt_table_header 32B][dt_entry × count][DTB 0][pad][DTB 1][pad]...
[part_hdr cert1 512B][cert1 DER][part_hdr cert2 512B][cert2 DER]   ← optional, MTK SEC chain
```

All `dt_table_header` fields are big-endian; `part_hdr_t` fields are little-endian (magic `0x58881688`, 512-byte headers).

## License

GPL-3.0-or-later. See [COPYING](COPYING) and [NOTICE](NOTICE) for attribution.
