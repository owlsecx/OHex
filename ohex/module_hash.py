from __future__ import annotations

import binascii
import hashlib
import os
from pathlib import Path

from .colours import C, color, rule
from .export_engine import export_results
from .file_io import fmt_size, get_file_path, read_file_bytes
from .ui_primitives import info, print_header

# ─── MODULE 11: HASH CALCULATOR ──────────────────────────────────────────────
def module_hash():
    print_header("Hash Calculator — Multi-Algorithm File Hashing")
    path = get_file_path()
    data = read_file_bytes(path)
    if data is None:
        return

    size = len(data)
    info(f"Hashing {fmt_size(size)} ...")

    algos = {
        "MD5":     hashlib.md5(data).hexdigest(),
        "SHA1":    hashlib.sha1(data).hexdigest(),
        "SHA224":  hashlib.sha224(data).hexdigest(),
        "SHA256":  hashlib.sha256(data).hexdigest(),
        "SHA384":  hashlib.sha384(data).hexdigest(),
        "SHA512":  hashlib.sha512(data).hexdigest(),
        "SHA3-256":hashlib.sha3_256(data).hexdigest(),
        "SHA3-512":hashlib.sha3_512(data).hexdigest(),
        "BLAKE2b": hashlib.blake2b(data).hexdigest(),
        "BLAKE2s": hashlib.blake2s(data).hexdigest(),
        "CRC32":   f"{binascii.crc32(data) & 0xFFFFFFFF:08X}",
    }

    print()
    print(rule())
    print(f"  {color('File :', C.CYAN)} {os.path.basename(path)}")
    print(f"  {color('Size :', C.CYAN)} {fmt_size(size)}")
    print(rule("─"))
    for algo, digest in algos.items():
        print(f"  {color(f'{algo}', C.CYAN):<14}  {color(digest, C.WHITE)}")
    print(rule())

    # VirusTotal lookup hint
    sha256 = algos["SHA256"]
    vt_url = f"https://www.virustotal.com/gui/file/{sha256}"
    print(color(f"  [↗] VirusTotal: {vt_url}", C.BLUE + C.DIM))

    # Verify against known hash
    print()
    known = input(color("  [?] Paste a known hash to verify (or Enter to skip): ", C.YELLOW)).strip().lower()
    if known:
        match = any(known == h.lower() for h in algos.values())
        if match:
            print(color("  [✔] HASH MATCH — file integrity confirmed.", C.GREEN + C.BOLD))
        else:
            print(color("  [✘] HASH MISMATCH — file may be tampered!", C.RED + C.BOLD))

    export_results({"file": path, "size": size, "hashes": algos}, f"ohex_hash_{Path(path).stem}")
