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

//! Self-consistent DTB ↔ DTS converter for DTBO entries.
//!
//! `dtb_to_dts` decompiles a flattened device tree into readable DTS text;
//! `dts_to_dtb` compiles that text back into a binary DTB. The two functions
//! round-trip byte-identically for everything `dtb_to_dts` emits.
//!
//! Supported DTS subset (enough for editing DTBO overlays):
//! - `/dts-v1/;`, optional `/plugin/;`, optional `/memreserve/ <addr> <size>;`
//! - nodes (`name { ... };`), quoted node/property names, `label:` prefixes
//!   (labels are accepted and discarded)
//! - properties: bare (`name;`), strings (`name = "a", "b";`),
//!   cells (`name = <0x1 0x2>;`), byte arrays (`name = [ab cd];`),
//!   comma-mixed values (concatenated)
//! - `//` and `/* */` comments
//!
//! NOT supported: `/include/`, macros/`#define`, C preprocessor, `&label`
//! references and phandle auto-generation. Decompiled trees reference phandles
//! numerically (as stored in the DTB), so edits that add NEW cross-references
//! must assign `phandle` values manually.

use anyhow::bail;

const FDT_MAGIC: u32 = 0xD00DFEED;
const FDT_BEGIN_NODE: u32 = 1;
const FDT_END_NODE: u32 = 2;
const FDT_PROP: u32 = 3;
const FDT_NOP: u32 = 4;
const FDT_END: u32 = 9;

const FDT_HEADER_SIZE: usize = 40;

// ---------------------------------------------------------------------------
// Tree model
// ---------------------------------------------------------------------------

#[derive(Debug, Default, Clone)]
pub struct DtsNode {
    pub name: String,
    pub props: Vec<(String, Vec<u8>)>,
    pub children: Vec<DtsNode>,
}

#[derive(Debug, Default, Clone)]
pub struct DtsTree {
    pub root: DtsNode,
    pub memreserve: Vec<(u64, u64)>,
    pub boot_cpuid_phys: u32,
}

// ---------------------------------------------------------------------------
// DTB -> DTS
// ---------------------------------------------------------------------------

fn be32(b: &[u8], off: usize) -> u32 {
    u32::from_be_bytes(b[off..off + 4].try_into().unwrap())
}

fn be64(b: &[u8], off: usize) -> u64 {
    u64::from_be_bytes(b[off..off + 8].try_into().unwrap())
}

/// Decompile a binary DTB into DTS text.
pub fn dtb_to_dts(dtb: &[u8]) -> anyhow::Result<String> {
    if dtb.len() < FDT_HEADER_SIZE {
        bail!("DTB too small ({} bytes)", dtb.len());
    }
    let magic = be32(dtb, 0);
    if magic != FDT_MAGIC {
        bail!("bad FDT magic 0x{:08x} (not a DTB?)", magic);
    }
    let total_size = be32(dtb, 4) as usize;
    let off_struct = be32(dtb, 8) as usize;
    let off_strings = be32(dtb, 12) as usize;
    let off_rsv = be32(dtb, 16) as usize;
    let version = be32(dtb, 20);
    let size_strings = be32(dtb, 32) as usize;
    let size_struct = be32(dtb, 36) as usize;

    if total_size > dtb.len() {
        bail!("DTB totalsize {} exceeds file size {}", total_size, dtb.len());
    }
    if off_strings + size_strings > dtb.len() || off_struct + size_struct > dtb.len() {
        bail!("DTB header points outside the file");
    }
    let strings = &dtb[off_strings..off_strings + size_strings];
    let sblk = &dtb[off_struct..off_struct + size_struct];

    let mut tree = DtsTree::default();

    // Memory reservation block (pairs of u64 address/size, terminated by 0/0).
    if off_rsv + 16 <= dtb.len() {
        let mut p = off_rsv;
        while p + 16 <= dtb.len() {
            let addr = be64(dtb, p);
            let size = be64(dtb, p + 8);
            p += 16;
            if addr == 0 && size == 0 {
                break;
            }
            tree.memreserve.push((addr, size));
        }
    }
    tree.boot_cpuid_phys = be32(dtb, 28);

    let mut pos = 0usize;
    tree.root = parse_fdt_node(sblk, strings, &mut pos)?;
    loop {
        if pos + 4 > sblk.len() {
            bail!("DTB structure block missing FDT_END (version {})", version);
        }
        match be32(sblk, pos) {
            FDT_NOP => pos += 4,
            FDT_END => break,
            other => bail!("unexpected FDT token {} after root node", other),
        }
    }

    Ok(emit_dts(&tree))
}

fn parse_fdt_node(sblk: &[u8], strings: &[u8], pos: &mut usize) -> anyhow::Result<DtsNode> {
    let tok = be32(sblk, *pos);
    *pos += 4;
    if tok != FDT_BEGIN_NODE {
        bail!("expected FDT_BEGIN_NODE, got token {} at 0x{:x}", tok, *pos - 4);
    }
    let name_start = *pos;
    while *pos < sblk.len() && sblk[*pos] != 0 {
        *pos += 1;
    }
    if *pos >= sblk.len() {
        bail!("unterminated node name in DTB");
    }
    let name = String::from_utf8_lossy(&sblk[name_start..*pos]).into_owned();
    *pos += 1;
    *pos = (*pos + 3) & !3;

    let mut node = DtsNode {
        name,
        ..Default::default()
    };
    loop {
        if *pos + 4 > sblk.len() {
            bail!("truncated DTB structure block in node {:?}", node.name);
        }
        match be32(sblk, *pos) {
            FDT_PROP => {
                *pos += 4;
                let len = be32(sblk, *pos) as usize;
                let nameoff = be32(sblk, *pos + 4) as usize;
                *pos += 8;
                let mut e = nameoff;
                if nameoff >= strings.len() {
                    bail!("bad property name offset {} in node {:?}", nameoff, node.name);
                }
                while e < strings.len() && strings[e] != 0 {
                    e += 1;
                }
                let pname = String::from_utf8_lossy(&strings[nameoff..e]).into_owned();
                if *pos + len > sblk.len() {
                    bail!("property {:?} value overruns DTB", pname);
                }
                let value = sblk[*pos..*pos + len].to_vec();
                *pos += len;
                *pos = (*pos + 3) & !3;
                node.props.push((pname, value));
            }
            FDT_BEGIN_NODE => {
                // The match above read the token without advancing `pos`,
                // so the child parse starts right at the BEGIN_NODE token.
                node.children.push(parse_fdt_node(sblk, strings, pos)?);
            }
            FDT_END_NODE => {
                *pos += 4;
                break;
            }
            FDT_NOP => *pos += 4,
            FDT_END => bail!("unexpected FDT_END inside node {:?}", node.name),
            other => bail!("unknown FDT token {} in node {:?}", other, node.name),
        }
    }
    Ok(node)
}

// ---------------------------------------------------------------------------
// DTS text emission
// ---------------------------------------------------------------------------

fn is_bare_name_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b',' | b'.' | b'_' | b'+' | b'*' | b'#' | b'?' | b'@' | b'-')
}

fn format_name(name: &str) -> String {
    if !name.is_empty() && name.bytes().all(is_bare_name_char) {
        name.to_string()
    } else {
        format!("\"{}\"", escape_dts_string(name.as_bytes()))
    }
}

fn escape_dts_string(bytes: &[u8]) -> String {
    let mut s = String::new();
    for &b in bytes {
        match b {
            b'"' => s.push_str("\\\""),
            b'\\' => s.push_str("\\\\"),
            b'\n' => s.push_str("\\n"),
            b'\t' => s.push_str("\\t"),
            0x20..=0x7e => s.push(b as char),
            _ => s.push_str(&format!("\\x{:02x}", b)),
        }
    }
    s
}

/// Try to interpret raw property data as a NUL-separated string list.
/// Eligibility: last byte NUL, every other byte printable ASCII / tab / LF.
fn as_string_list(v: &[u8]) -> Option<Vec<Vec<u8>>> {
    if v.is_empty() || *v.last().unwrap() != 0 {
        return None;
    }
    let mut parts = Vec::new();
    let mut cur = Vec::new();
    for &b in &v[..v.len() - 1] {
        if b == 0 {
            parts.push(std::mem::take(&mut cur));
        } else if matches!(b, 0x09 | 0x0a | 0x20..=0x7e) {
            cur.push(b);
        } else {
            return None;
        }
    }
    parts.push(cur);
    Some(parts)
}

/// Format raw property data as a DTS value (`"str"`, `<cells>` or `[bytes]`).
///
/// The choice between encodings never affects round-trip fidelity (each
/// encoding re-encodes to the same bytes); it only affects readability.
fn format_value(v: &[u8]) -> String {
    if v.is_empty() {
        return String::new();
    }
    // Strings first for readability, unless the value is all-NUL (that is a
    // zeroed cell array in practice, e.g. `pwm_config = <0x0 0x0 ...>`).
    if let Some(parts) = as_string_list(v) {
        if parts.iter().any(|p| !p.is_empty()) {
            return parts
                .iter()
                .map(|p| format!("\"{}\"", escape_dts_string(p)))
                .collect::<Vec<_>>()
                .join(", ");
        }
    }
    if v.len() % 4 == 0 {
        let cells: Vec<String> = v
            .chunks(4)
            .map(|c| format!("0x{:x}", u32::from_be_bytes(c.try_into().unwrap())))
            .collect();
        return format!("<{}>", cells.join(" "));
    }
    let bytes: Vec<String> = v.iter().map(|b| format!("{:02x}", b)).collect();
    format!("[{}]", bytes.join(" "))
}

fn emit_node(out: &mut String, node: &DtsNode, depth: usize, is_root: bool) {
    let indent = "\t".repeat(depth);
    let display_name = if is_root {
        "/".to_string()
    } else {
        format_name(&node.name)
    };
    out.push_str(&format!("{}{} {{\n", indent, display_name));
    for (pname, value) in &node.props {
        if value.is_empty() {
            out.push_str(&format!("{}\t{};\n", indent, format_name(pname)));
        } else {
            out.push_str(&format!(
                "{}\t{} = {};\n",
                indent,
                format_name(pname),
                format_value(value)
            ));
        }
    }
    for child in &node.children {
        emit_node(out, child, depth + 1, false);
    }
    if is_root {
        out.push_str("};\n");
    } else {
        out.push_str(&format!("{}}};\n", indent));
    }
}

fn emit_dts(tree: &DtsTree) -> String {
    let mut out = String::new();
    out.push_str("/dts-v1/;\n\n");
    for &(addr, size) in &tree.memreserve {
        out.push_str(&format!("/memreserve/ 0x{:x} 0x{:x};\n", addr, size));
    }
    if !tree.memreserve.is_empty() {
        out.push('\n');
    }
    emit_node(&mut out, &tree.root, 0, true);
    out
}

// ---------------------------------------------------------------------------
// DTS text parsing
// ---------------------------------------------------------------------------

struct Lexer<'a> {
    src: &'a [u8],
    pos: usize,
}

impl<'a> Lexer<'a> {
    fn new(src: &'a str) -> Self {
        Lexer {
            src: src.as_bytes(),
            pos: 0,
        }
    }

    fn error(&self, msg: &str) -> anyhow::Error {
        // Report 1-based line/column for easier debugging of hand edits.
        let mut line = 1;
        let mut col = 1;
        for &b in &self.src[..self.pos.min(self.src.len())] {
            if b == b'\n' {
                line += 1;
                col = 1;
            } else {
                col += 1;
            }
        }
        anyhow::anyhow!("DTS parse error at line {}, column {}: {}", line, col, msg)
    }

    fn skip_ws(&mut self) {
        loop {
            while self.pos < self.src.len() && self.src[self.pos].is_ascii_whitespace() {
                self.pos += 1;
            }
            if self.pos + 1 < self.src.len() && self.src[self.pos] == b'/' && self.src[self.pos + 1] == b'/' {
                while self.pos < self.src.len() && self.src[self.pos] != b'\n' {
                    self.pos += 1;
                }
            } else if self.pos + 1 < self.src.len()
                && self.src[self.pos] == b'/'
                && self.src[self.pos + 1] == b'*'
            {
                self.pos += 2;
                while self.pos + 1 < self.src.len()
                    && !(self.src[self.pos] == b'*' && self.src[self.pos + 1] == b'/')
                {
                    self.pos += 1;
                }
                self.pos = (self.pos + 2).min(self.src.len());
            } else {
                break;
            }
        }
    }

    fn peek(&self) -> Option<u8> {
        self.src.get(self.pos).copied()
    }

    fn expect(&mut self, ch: u8) -> anyhow::Result<()> {
        self.skip_ws();
        if self.peek() == Some(ch) {
            self.pos += 1;
            Ok(())
        } else {
            Err(self.error(&format!("expected '{}'", ch as char)))
        }
    }

    fn eat_str(&mut self, s: &str) -> bool {
        self.skip_ws();
        if self.src[self.pos..].starts_with(s.as_bytes()) {
            self.pos += s.len();
            true
        } else {
            false
        }
    }

    /// Parse a bare or quoted name (node/property name).
    fn parse_name(&mut self) -> anyhow::Result<String> {
        self.skip_ws();
        match self.peek() {
            Some(b'"') => {
                let bytes = self.parse_quoted()?;
                Ok(String::from_utf8(bytes).map_err(|_| self.error("name is not UTF-8"))?)
            }
            Some(b) if is_bare_name_char(b) => {
                let start = self.pos;
                while let Some(b) = self.peek() {
                    if is_bare_name_char(b) {
                        self.pos += 1;
                    } else {
                        break;
                    }
                }
                Ok(String::from_utf8_lossy(&self.src[start..self.pos]).into_owned())
            }
            _ => Err(self.error("expected a name")),
        }
    }

    fn parse_quoted(&mut self) -> anyhow::Result<Vec<u8>> {
        self.expect(b'"')?;
        let mut out = Vec::new();
        loop {
            match self.peek() {
                None => return Err(self.error("unterminated string")),
                Some(b'"') => {
                    self.pos += 1;
                    return Ok(out);
                }
                Some(b'\\') => {
                    self.pos += 1;
                    let c = self.peek().ok_or_else(|| self.error("bad escape"))?;
                    self.pos += 1;
                    match c {
                        b'n' => out.push(b'\n'),
                        b't' => out.push(b'\t'),
                        b'r' => out.push(b'\r'),
                        b'"' => out.push(b'"'),
                        b'\\' => out.push(b'\\'),
                        b'x' => {
                            let mut val = 0u8;
                            let mut n = 0;
                            while n < 2 {
                                match self.peek().and_then(|b| (b as char).to_digit(16)) {
                                    Some(d) => {
                                        val = (val << 4) | d as u8;
                                        self.pos += 1;
                                        n += 1;
                                    }
                                    None => break,
                                }
                            }
                            if n == 0 {
                                return Err(self.error("bad \\x escape"));
                            }
                            out.push(val);
                        }
                        other => out.push(other),
                    }
                }
                Some(b) => {
                    out.push(b);
                    self.pos += 1;
                }
            }
        }
    }

    fn parse_number(&mut self) -> anyhow::Result<u64> {
        self.skip_ws();
        let start = self.pos;
        if self.eat_str("0x") || self.eat_str("0X") {
            let digits_start = self.pos;
            while let Some(b) = self.peek() {
                if (b as char).is_ascii_hexdigit() {
                    self.pos += 1;
                } else {
                    break;
                }
            }
            if self.pos == digits_start {
                return Err(self.error("expected hex digits"));
            }
            let text = std::str::from_utf8(&self.src[digits_start..self.pos]).unwrap();
            u64::from_str_radix(text, 16).map_err(|_| self.error("bad hex number"))
        } else {
            while let Some(b) = self.peek() {
                if b.is_ascii_digit() {
                    self.pos += 1;
                } else {
                    break;
                }
            }
            if self.pos == start {
                return Err(self.error("expected a number"));
            }
            let text = std::str::from_utf8(&self.src[start..self.pos]).unwrap();
            text.parse::<u64>().map_err(|_| self.error("bad number"))
        }
    }

    /// Parse one DTS value item: string, `<cells>` or `[bytes]`.
    fn parse_value_item(&mut self) -> anyhow::Result<Vec<u8>> {
        self.skip_ws();
        match self.peek() {
            Some(b'"') => {
                let mut out = self.parse_quoted()?;
                out.push(0); // strings are NUL-terminated in the DTB
                Ok(out)
            }
            Some(b'<') => {
                self.pos += 1;
                let mut out = Vec::new();
                loop {
                    self.skip_ws();
                    if self.peek() == Some(b'>') {
                        self.pos += 1;
                        break;
                    }
                    let n = self.parse_number()?;
                    if n > u32::MAX as u64 {
                        return Err(self.error("cell value exceeds 32 bits"));
                    }
                    out.extend_from_slice(&(n as u32).to_be_bytes());
                }
                Ok(out)
            }
            Some(b'[') => {
                self.pos += 1;
                let mut out = Vec::new();
                loop {
                    self.skip_ws();
                    match self.peek() {
                        Some(b']') => {
                            self.pos += 1;
                            break;
                        }
                        Some(b',') => {
                            self.pos += 1;
                        }
                        Some(b) if (b as char).is_ascii_hexdigit() => {
                            self.pos += 1;
                            let hi = (b as char).to_digit(16).unwrap() as u8;
                            let lo_b = self
                                .peek()
                                .and_then(|b| (b as char).to_digit(16))
                                .ok_or_else(|| self.error("bad byte value in [..]"))?;
                            self.pos += 1;
                            out.push((hi << 4) | lo_b as u8);
                        }
                        _ => return Err(self.error("bad byte array")),
                    }
                }
                Ok(out)
            }
            _ => Err(self.error("expected a string, <cells> or [bytes]")),
        }
    }

    /// Parse `= value, value, ...;` value list (concatenated).
    fn parse_value_list(&mut self) -> anyhow::Result<Vec<u8>> {
        let mut out = Vec::new();
        loop {
            out.extend(self.parse_value_item()?);
            self.skip_ws();
            if self.peek() == Some(b',') {
                self.pos += 1;
            } else {
                break;
            }
        }
        Ok(out)
    }

    /// Parse a node body (properties and child nodes) until the closing `}`.
    fn parse_node_body(&mut self, node_name: &str) -> anyhow::Result<DtsNode> {
        let mut node = DtsNode {
            name: node_name.to_string(),
            ..Default::default()
        };
        loop {
            self.skip_ws();
            match self.peek() {
                None => return Err(self.error(&format!("unterminated node {:?}", node_name))),
                Some(b'}') => break,
                Some(_) => {}
            }
            // Optional label prefix: `label: name { ... }`
            let mut name = self.parse_name()?;
            self.skip_ws();
            while self.peek() == Some(b':') {
                self.pos += 1;
                name = self.parse_name()?;
                self.skip_ws();
            }
            match self.peek() {
                Some(b'{') => {
                    self.pos += 1;
                    let child = self.parse_node_body(&name)?;
                    self.expect(b'}')?;
                    self.expect(b';')?;
                    node.children.push(child);
                }
                Some(b'=') => {
                    self.pos += 1;
                    let value = self.parse_value_list()?;
                    self.expect(b';')?;
                    node.props.push((name, value));
                }
                Some(b';') => {
                    self.pos += 1;
                    node.props.push((name, Vec::new()));
                }
                _ => return Err(self.error(&format!("expected '{{', '=' or ';' after {:?}", name))),
            }
        }
        Ok(node)
    }
}

/// Compile DTS text into a binary DTB.
pub fn dts_to_dtb(dts: &str) -> anyhow::Result<Vec<u8>> {
    let mut lx = Lexer::new(dts);

    if !lx.eat_str("/dts-v1/") {
        return Err(lx.error("missing /dts-v1/; header"));
    }
    lx.expect(b';')?;

    let mut tree = DtsTree::default();
    loop {
        lx.skip_ws();
        if lx.eat_str("/plugin/") {
            lx.expect(b';')?;
        } else if lx.eat_str("/memreserve/") {
            let addr = lx.parse_number()?;
            let size = lx.parse_number()?;
            lx.expect(b';')?;
            tree.memreserve.push((addr, size));
        } else {
            break;
        }
    }

    // Root node: `/ { ... };`
    lx.skip_ws();
    if !lx.eat_str("/") {
        return Err(lx.error("expected root node \"/\""));
    }
    lx.expect(b'{')?;
    tree.root = lx.parse_node_body("")?;
    lx.expect(b'}')?;
    lx.expect(b';')?;
    lx.skip_ws();
    if lx.pos < lx.src.len() {
        return Err(lx.error("trailing content after root node"));
    }

    build_fdt(&tree)
}

// ---------------------------------------------------------------------------
// DTB building
// ---------------------------------------------------------------------------

struct FdtBuilder {
    strings: Vec<u8>,
    nameoffs: std::collections::HashMap<String, u32>,
}

impl FdtBuilder {
    fn new() -> Self {
        FdtBuilder {
            strings: Vec::new(),
            nameoffs: std::collections::HashMap::new(),
        }
    }

    fn nameoff(&mut self, name: &str) -> u32 {
        if let Some(&off) = self.nameoffs.get(name) {
            return off;
        }
        let nb = name.as_bytes();
        // Suffix sharing (like dtc): reuse an existing string entry that ends
        // with `name`, e.g. "dsi_te" inside "mtkfb_pins_lcm_dsi_te".
        if !nb.is_empty() {
            let bytes = self.strings.as_slice();
            if bytes.len() > nb.len() {
                for i in 0..bytes.len() - nb.len() {
                    if bytes[i + nb.len()] == 0
                        && &bytes[i..i + nb.len()] == nb
                    {
                        let off = i as u32;
                        self.nameoffs.insert(name.to_string(), off);
                        return off;
                    }
                }
            }
        }
        let off = self.strings.len() as u32;
        self.strings.extend_from_slice(nb);
        self.strings.push(0);
        self.nameoffs.insert(name.to_string(), off);
        off
    }
}

fn pad4(buf: &mut Vec<u8>) {
    while buf.len() % 4 != 0 {
        buf.push(0);
    }
}

fn emit_fdt_node(buf: &mut Vec<u8>, node: &DtsNode, bld: &mut FdtBuilder) {
    buf.extend_from_slice(&FDT_BEGIN_NODE.to_be_bytes());
    buf.extend_from_slice(node.name.as_bytes());
    buf.push(0);
    pad4(buf);
    for (pname, value) in &node.props {
        let nameoff = bld.nameoff(pname);
        buf.extend_from_slice(&FDT_PROP.to_be_bytes());
        buf.extend_from_slice(&(value.len() as u32).to_be_bytes());
        buf.extend_from_slice(&nameoff.to_be_bytes());
        buf.extend_from_slice(value);
        pad4(buf);
    }
    for child in &node.children {
        emit_fdt_node(buf, child, bld);
    }
    buf.extend_from_slice(&FDT_END_NODE.to_be_bytes());
}

fn build_fdt(tree: &DtsTree) -> anyhow::Result<Vec<u8>> {
    let mut bld = FdtBuilder::new();
    let mut sblk = Vec::new();
    emit_fdt_node(&mut sblk, &tree.root, &mut bld);
    sblk.extend_from_slice(&FDT_END.to_be_bytes());

    // Layout: header(40) | memreserve | struct | strings
    let off_rsv = FDT_HEADER_SIZE;
    let rsv_size = (tree.memreserve.len() + 1) * 16;
    let off_struct = off_rsv + rsv_size;
    let off_strings = off_struct + sblk.len();
    let total = off_strings + bld.strings.len();

    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&FDT_MAGIC.to_be_bytes());
    out.extend_from_slice(&(total as u32).to_be_bytes());
    out.extend_from_slice(&(off_struct as u32).to_be_bytes());
    out.extend_from_slice(&(off_strings as u32).to_be_bytes());
    out.extend_from_slice(&(off_rsv as u32).to_be_bytes());
    out.extend_from_slice(&17u32.to_be_bytes()); // version
    out.extend_from_slice(&16u32.to_be_bytes()); // last compatible version
    out.extend_from_slice(&tree.boot_cpuid_phys.to_be_bytes());
    out.extend_from_slice(&(bld.strings.len() as u32).to_be_bytes());
    out.extend_from_slice(&(sblk.len() as u32).to_be_bytes());

    for &(addr, size) in &tree.memreserve {
        out.extend_from_slice(&addr.to_be_bytes());
        out.extend_from_slice(&size.to_be_bytes());
    }
    out.extend_from_slice(&0u64.to_be_bytes());
    out.extend_from_slice(&0u64.to_be_bytes());

    out.extend_from_slice(&sblk);
    out.extend_from_slice(&bld.strings);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        let dts = r#"
/dts-v1/;
/plugin/;

/ {
	model = "TEST\0";
	cells = <0x1 0xdeadbeef>;
	data = [ab cd ef];
	list = "a\000b", "c\000";
	empty;
	frag@0 {
		target = <0xffffffff>;
		__overlay__ {
			sub@1 {
				#address-cells = <0x1>;
			};
		};
	};
};
"#;
        let dtb = dts_to_dtb(dts).expect("compile");
        let out = dtb_to_dts(&dtb).expect("decompile");
        let dtb2 = dts_to_dtb(&out).expect("recompile");
        assert_eq!(dtb, dtb2, "DTB round-trip mismatch");
    }
}
