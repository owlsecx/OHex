<h1 align="center">🦉 OHex</h1>

<p align="center"><b>Hex Editor &amp; Binary Forensics Toolkit</b><br/>
hex viewer · strings/IOC · file-type · entropy · search · stats · diff · patch · structure · converter · hash · carver</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-OForensics-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000" alt="OwlSec Toolkit"/>
  <img src="https://img.shields.io/badge/Version-2.0.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OHex/releases/tag/v2.0.0"><b>⬇️ Download v2.0.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY.** Analyze only files you own or are permitted to
> examine.

## 📌 Overview

> 🔓 Fully open source (GNU GPL-3.0) · pure Python standard library · no runtime dependencies.

OHex is a terminal **hex editor and binary-forensics toolkit**. It bundles a
paged **hex viewer** (hex + ASCII), a **string extractor** with IOC hunting
(URLs, IPs, secrets, Base64), **file-type / magic** detection with
extension-spoof flagging, an **entropy analyzer** (encryption / packing /
compression), a **binary search** (hex / ASCII / regex / wildcard), **byte
statistics** (frequency heatmap, chi-square), a **binary diff**, a
non-destructive **hex patch** with preview, a **structure parser** (PE / ELF /
ZIP / PDF), a **data converter** (Hex/Dec/Bin/ASCII/B64/URL/XOR/Caesar), a
**hash calculator** (MD5/SHA/CRC32/BLAKE2), a **signature carver**, and an
export engine — all pure standard library. A non-interactive CLI quick-analyze
mode (`--info` / `--hash` / `--entropy` / `--carve`) rounds it out.

## 💭 Why I built this

Reaching for a full disassembler or a GUI hex editor just to eyeball a magic
header, extract strings, or check entropy on a suspicious blob is overkill. I
wanted one stdlib-only terminal toolkit that does the everyday binary-forensics
chores — view, search, diff, patch, carve, parse PE/ELF/ZIP/PDF, convert and
hash — in one place, fast, over SSH, with no dependencies to install.

## ✨ Features

- **Hex viewer** — paged hex + ASCII dump
- **String extractor** — IOC hunter: URLs · IPs · secrets · Base64
- **File-type detect** — magic bytes + extension-spoof detection
- **Entropy analyzer** — encryption / packing / compression signals
- **Binary search** — hex · ASCII · regex · wildcard
- **Byte statistics** — frequency heatmap & chi-square
- **Binary diff** — side-by-side byte-level comparison
- **Hex patch** — non-destructive patching with preview
- **Structure parser** — PE / ELF / ZIP / PDF deep parse
- **Data converter** — Hex/Dec/Bin/ASCII/B64/URL/XOR/Caesar
- **Hash calculator** — MD5/SHA1/SHA256/SHA512/CRC32/BLAKE2
- **Signature carver** — JPEG, PNG, GIF, PDF, ZIP, GZIP, ELF, PE, RAR and 7z; the structure
  is followed to its exact end, so an extracted file equals the original
- **Reports** — HTML, JSON and TXT for every module
- Export engine + interactive menu TUI + CLI quick-analyze (`--info/--hash/--entropy/--carve`)

## ⚙️ Requirements

- **OS:** Linux (Debian / Owl OS / Ubuntu / Kali / Arch)
- **Python:** 3.8+
- **Dependencies:** Python standard library only (no external pip packages required)

## 📥 Install

```bash
git clone https://github.com/owlsecx/OHex.git
cd OHex
pip install .          # installs the `OHex` command
# or: python3 -m ohex
```

## 🚀 Usage

```bash
OHex                         # interactive TUI
OHex sample.bin --info       # quick JSON summary
OHex sample.bin --hash       # MD5, SHA-1, SHA-256, SHA-512
OHex sample.bin --entropy    # entropy score
OHex dump.bin --carve        # carve known signatures
```

`--carve` writes to a new folder `ohex_carve_<name>_<time>` in the current directory.

## 🗂️ Project layout

A Python package (`ohex/`): `colours`, `identity_constants`, `banner`, `help`,
`ui_primitives`, `file_io`, `extent`, `htmlkit`, `html_report`, `interrupt`, `export_engine`, `magic_db`, `hex_renderer`, the
module files (`module_hex_viewer`, `module_strings`, `module_filetype`,
`module_entropy`, `module_search`, `module_stats`, `module_diff`,
`module_patch`, `module_structure`, `module_converter`, `module_hash`,
`module_carve`), `menu`, `cli` and `entry_point`.

---

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OHex/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
