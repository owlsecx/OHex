from __future__ import annotations

import hashlib
import os
from pathlib import Path

from .colours import C, color, rule, strip_ansi
from .file_io import fmt_size, get_file_path, read_file_bytes
from .hex_renderer import hex_header, render_hex
from .identity_constants import __version__
from .magic_db import detect_magic
from .ui_primitives import err, get_stamp, ok, print_header, warn

# ─── MODULE 1: HEX VIEWER ────────────────────────────────────────────────────
def module_hex_viewer():
    print_header("Hex Viewer")
    path = get_file_path()
    data = read_file_bytes(path)
    if data is None:
        return
    if not data:
        warn("The file is empty."); return

    size        = len(data)
    ftype, _    = detect_magic(data)
    md5_hash    = hashlib.md5(data).hexdigest()
    sha256_hash = hashlib.sha256(data).hexdigest()

    print()
    print(f"  {color('File    :', C.CYAN)} {color(os.path.basename(path), C.WHITE + C.BOLD)}")
    print(f"  {color('Path    :', C.CYAN)} {path}")
    print(f"  {color('Size    :', C.CYAN)} {fmt_size(size)}  ({size:,} bytes)")
    print(f"  {color('Type    :', C.CYAN)} {color(ftype, C.YELLOW)}")
    print(f"  {color('MD5     :', C.CYAN)} {color(md5_hash, C.DIM)}")
    print(f"  {color('SHA256  :', C.CYAN)} {color(sha256_hash[:32] + '…', C.DIM)}")
    print()

    # Offset input
    offset = 0
    start_str = input(color("  [»] Start offset (hex, e.g. 0x1F0) or Enter for 0: ", C.YELLOW)).strip()
    if start_str:
        try:
            offset = int(start_str, 16 if "x" in start_str.lower() else 10)
            offset = max(0, min(offset, size - 1))
        except ValueError:
            warn("Invalid offset, starting at 0.")
            offset = 0

    # Lines input
    try:
        lines_n = int(input(color("  [»] Lines to display (default 32, max 512): ", C.YELLOW)).strip() or "32")
        lines_n = max(1, min(lines_n, 512))
    except ValueError:
        lines_n = 32

    chunk = data[offset : offset + lines_n * 16]

    print()
    print(rule())
    print(hex_header())
    print(rule())
    for line in render_hex(chunk, offset=offset):
        print(line)
    print(rule())
    print(color(f"  Showing {len(chunk):,} bytes from offset 0x{offset:08X}  "
                f"({lines_n} lines)  |  File: {fmt_size(size)}", C.DIM))

    # Paging prompt
    while True:
        print()
        nav = input(color("  [n]ext page / [p]rev page / [g]oto / [s]ave / [q]uit viewer: ", C.YELLOW)).strip().lower()
        if nav == "q":
            break
        elif nav == "n":
            new_off = min(offset + lines_n * 16, size - 1)
            chunk = data[new_off : new_off + lines_n * 16]
            offset = new_off
        elif nav == "p":
            new_off = max(0, offset - lines_n * 16)
            chunk = data[new_off : new_off + lines_n * 16]
            offset = new_off
        elif nav == "g":
            g = input(color("  [»] Go to offset: ", C.CYAN)).strip()
            try:
                new_off = int(g, 16 if "x" in g.lower() else 10)
                offset  = max(0, min(new_off, size - 1))
                chunk   = data[offset : offset + lines_n * 16]
            except ValueError:
                err("Invalid offset.")
                continue
        elif nav == "s":
            fname = f"ohex_dump_{Path(path).stem}_{get_stamp()}.txt"
            raw_lines = render_hex(data[offset : offset + lines_n * 16], offset=offset)
            try:
                with open(fname, "w", encoding="utf-8") as f:
                    f.write(f"OHex v{__version__} — Hex Dump\n")
                    f.write(f"File  : {path}\n")
                    f.write(f"Size  : {size:,} bytes\n")
                    f.write(f"Type  : {ftype}\n")
                    f.write(f"MD5   : {md5_hash}\n")
                    f.write(f"SHA256: {sha256_hash}\n")
                    f.write("─" * 80 + "\n")
                    for rl in raw_lines:
                        f.write(strip_ansi(rl) + "\n")
                ok(f"Saved: {fname}")
            except OSError as e:
                err(f"Save failed: {e}")
            continue

        print()
        print(rule())
        print(hex_header())
        print(rule())
        for line in render_hex(chunk, offset=offset):
            print(line)
        print(rule())
        print(color(f"  Offset 0x{offset:08X}  |  {len(chunk):,} bytes  |  File: {fmt_size(size)}", C.DIM))
