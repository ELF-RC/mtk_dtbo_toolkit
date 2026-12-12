# MTK DTBO ToolKit

[English](README.md) | 中文

一个独立的 Rust 工具链，用于解包、编辑、重建和签名 MediaTek（MTK）Android DTBO 镜像（`dt_table_header`，magic `0xD7B7AB1E`），支持 MTK 追加签名布局（DTBO 数据后追加 `part_hdr_t` cert1/cert2 证书链，如 MT6853 / CANNON 机型原厂 `dtbo.img`）。

本项目从 [mtk_logo_toolkit](https://github.com/ELF-RC/mtk_logo_toolkit) 的 `dtbo-sign` 分支独立拆分而来，仅保留 DTBO 相关功能（logo 解包/打包流水线已移除）。

签名步骤利用 CERT2 证书验证漏洞（CVE-2023-20696 / CVE-2025-20730）绕过 DTBO 分区的签名校验，允许在支持的 MTK 设备上刷入修改后的 DTBO 镜像。

## 功能

- **解包（unpack）** — 将 `dtbo.img` 中每个 `dt_entry` 反编译为可读的 `.dtsi` 文件（支持单/多 entry 镜像），并生成 `dtbo.meta`（entry id/rev/custom 元数据）
- **构建（build）** — 重新编译 `NN_*.dtsi` / `NN_*.dts` 文件并重组 DTBO 容器，从 `dtbo.meta` 恢复 entry 元数据
- **签名（sign）** — 向带追加 MTK SEC 证书链的 DTBO 镜像注入伪造 CERT2 证书（支持传统/现代两种绕过模式）
- **验证（verify）** — 自动检测注入证书的布局，并校验哈希值与当前镜像内容一致

### 支持的绕过模式

| 模式 | CVE | 参数 | 原理 |
|------|-----|------|------|
| **传统模式**（默认） | CVE-2023-20696 | *（无）* / `--legacy` | 在 CERT2 blob 前添加 `BIT_STRING(原始DER) + 0xA0(哈希覆盖)`。旧版 libsec（`bypass_mode=1`）进入 BIT STRING payload 查找原始 `0x30` SEQUENCE。 |
| **现代模式** | CVE-2025-20730 | `--modern` | 在原始 CERT2 DER 前添加 `0xA0(哈希覆盖)` 作为顶层 sibling。新版 libsec 直接读取覆盖块。 |

两种模式均为**幂等操作** — 对已签名的镜像重复执行 `sign` 会先剥离旧注入再重新注入。

## 构建

```bash
cargo build --release
```

生成的二进制位于 `target/release/mtk-dtbo-toolkit`。

## 使用方法

### 解包

```bash
mtk-dtbo-toolkit unpack dtbo.img -o outdir/
```

每个 `dt_entry` 反编译为 `NN_entry.dtsi`，同时生成 `dtbo.meta`。若镜像带追加证书链，会输出其偏移（签名时将原镜像作为 `--template`）。

### 构建

```bash
mtk-dtbo-toolkit build outdir/ -o new_dtbo.img
mtk-dtbo-toolkit build outdir/ -o new_dtbo.img --sign --template dtbo.img
```

按数字前缀排序编译所有 `NN_*.dtsi` / `NN_*.dts` 文件并重组 DTBO 容器，从 `dtbo.meta` 恢复 entry 元数据。加 `--sign` 时从 `--template`（原厂签名镜像）借用证书链并注入伪造 CERT2。

### 签名

```bash
mtk-dtbo-toolkit sign new_dtbo.img --template dtbo.img -o new_dtbo.signed.img
```

若输入镜像已带追加证书链则直接使用；否则从 `--template`（原厂签名镜像）复制证书链。

### 验证

```bash
mtk-dtbo-toolkit verify new_dtbo.signed.img
```

哈希覆盖范围（已对照原厂镜像验证）：

- image header hash（OID `2.16.886.2454.2.4`）= SHA-256(`[0 .. header_size]`)
- image hash（OID `2.16.886.2454.2.1`）= SHA-256(`[header_size .. chain_start]`)

重建的镜像将 `total_size` 对齐到 16 字节，使证书链恰好从 `total_size` 开始，消除填充边界的歧义。

> **兼容性：** 原分支的 `dtbo-unpack` / `dtbo-build` / `dtbo-sign` / `dtbo-verify` 命令别名仍然可用。

### dtsi 编辑范围

反编译出的 dtsi 是标准 DTS 子集；可直接编辑属性/节点后用 `build` 重建（反编译/编译往返字节一致）。
**不支持**：`/include/`、宏/`#define`、C 预处理器、`&label` 引用和 phandle 自动生成 — phandle 以数字形式出现（按 DTB 中存储的值）；新增交叉引用需手动指定 `phandle` 值。`label:` 前缀可接受但会被丢弃。

⚠️ 刷入修改过的分区有变砖风险。请保持 Bootloader 已解锁，并准备好救砖工具。绕过是否生效取决于设备的 libsec 版本。

## 项目结构

```
src/
├── main.rs          — CLI 入口（clap derive）
├── dtbo_format.rs   — Android DTBO 容器（dt_table_header）解析/重组
├── dts_codec.rs     — DTB ↔ DTS 转换（dtsi 反编译/重编译）
├── dtbo_sign.rs     — 追加证书链 DTBO 的 CERT2 注入与验证
├── cert_inject.rs   — 共享的 CERT2 伪造证书注入逻辑
├── asn1_der.rs      — ASN.1 DER TLV 编解码（纯 Rust）
├── part_header.rs   — part_hdr_t 二进制格式解析/重建
└── version.rs       — 版本与项目元信息
```

## 技术细节

### DTBO 容器布局

```text
[dt_table_header 32B][dt_entry × count][DTB 0][pad][DTB 1][pad]...
[part_hdr cert1 512B][cert1 DER][part_hdr cert2 512B][cert2 DER]   ← 可选，MTK SEC 证书链
```

`dt_table_header` 所有字段为大端；`part_hdr_t` 字段为小端（magic `0x58881688`，512 字节头）。

## 许可证

GPL-3.0-or-later。署名信息见 [COPYING](COPYING) 与 [NOTICE](NOTICE)。
