from __future__ import annotations

import binascii
import hashlib
import os
from pathlib import Path

from .colours import C, color, rule
from .export_engine import export_results
from .file_io import fmt_size, get_file_path, read_file_bytes
from .hex_renderer import render_hex
from .magic_db import detect_magic, extension_fits
from .module_carve import carve_signatures
from .ui_primitives import print_header, section

# ─── MODULE 3: FILE TYPE DETECTOR ────────────────────────────────────────────
def module_filetype():
    print_header("File Type Detector — Magic Bytes & Embedded Signatures")
    path = get_file_path()
    data = read_file_bytes(path)
    if data is None:
        return

    size        = len(data)
    ftype, fext = detect_magic(data)
    ext_actual  = Path(path).suffix.lower()

    # Multi-hash
    md5    = hashlib.md5(data).hexdigest()
    sha1   = hashlib.sha1(data).hexdigest()
    sha256 = hashlib.sha256(data).hexdigest()
    crc32  = binascii.crc32(data) & 0xFFFFFFFF

    print()
    print(rule())
    print(f"  {color('File          :', C.CYAN)} {color(os.path.basename(path), C.WHITE + C.BOLD)}")
    print(f"  {color('Full Path     :', C.CYAN)} {path}")
    print(f"  {color('Size          :', C.CYAN)} {fmt_size(size)}  ({size:,} bytes)")
    print(f"  {color('Extension     :', C.CYAN)} {ext_actual or '(none)'}")
    print(f"  {color('Detected Type :', C.CYAN)} {color(ftype, C.GREEN + C.BOLD)}")
    print(f"  {color('Expected Ext  :', C.CYAN)} {fext or '—'}")
    print()
    print(f"  {color('MD5           :', C.CYAN)} {color(md5,    C.DIM)}")
    print(f"  {color('SHA1          :', C.CYAN)} {color(sha1,   C.DIM)}")
    print(f"  {color('SHA256        :', C.CYAN)} {color(sha256, C.DIM)}")
    print(f"  {color('CRC32         :', C.CYAN)} {color(f'{crc32:08X}', C.DIM)}")
    print(rule())

    # Extension mismatch
    if not extension_fits(fext, ext_actual):
        print()
        print(color("  ╔══════════════════════════════════════════════════╗", C.RED))
        print(color("  ║  ⚠  EXTENSION MISMATCH DETECTED!                ║", C.RED + C.BOLD))
        print(color(f"  ║  Claimed : {ext_actual:<38}║", C.YELLOW))
        print(color(f"  ║  Real    : {ftype:<38}║", C.YELLOW))
        print(color("  ╚══════════════════════════════════════════════════╝", C.RED))

    # First 64 bytes
    section("File Header (64 bytes)")
    for line in render_hex(data[:64]):
        print(line)

    # Embedded signature scan
    section("Files Inside")
    found_embedded = [f for f in carve_signatures(data) if f["offset"]]

    if found_embedded:
        print(color(f"  [!] Found {len(found_embedded)} embedded file(s)!\n", C.YELLOW + C.BOLD))
        for f in found_embedded[:15]:
            where = f"0x{f['offset']:08X}"
            print(f"    {color(where, C.CYAN)}  {color(f['type'], C.WHITE)}  {f['size']:,} bytes  {color(f['state'], C.DIM)}")
        if len(found_embedded) > 15:
            print(color(f"    … {len(found_embedded) - 15} more", C.DIM))
    else:
        print(color("  [–] No embedded files found.", C.DIM))

    export_results({
        "file": path, "size": size,
        "detected_type": ftype, "expected_ext": fext, "actual_ext": ext_actual,
        "extension_mismatch": not extension_fits(fext, ext_actual),
        "hashes": {"md5": md5, "sha1": sha1, "sha256": sha256, "crc32": f"{crc32:08X}"},
        "embedded": [{"offset": f"0x{f['offset']:X}", "type": f["type"], "size": f["size"], "state": f["state"]} for f in found_embedded],
    }, f"ohex_filetype_{Path(path).stem}")
