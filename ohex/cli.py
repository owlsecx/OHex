from __future__ import annotations

import argparse
import hashlib
import json
import textwrap
from pathlib import Path

from . import colours as clr
from .file_io import read_file_bytes
from .identity_constants import __author__, __site__, __version__
from .magic_db import detect_magic
from .module_carve import carve_signatures
from .module_entropy import compute_entropy, entropy_label

# ─── CLI ENTRY POINT ─────────────────────────────────────────────────────────
def _quick_analyze(path: str, mode: str) -> int:
    """Non-interactive quick analysis for scripting (NEW v1.1)."""
    data = read_file_bytes(path)
    if data is None:
        return 2
    if mode == "hash":
        for name, fn in (
            ("md5", hashlib.md5),
            ("sha1", hashlib.sha1),
            ("sha256", hashlib.sha256),
            ("sha512", hashlib.sha512),
        ):
            print(f"{name}: {fn(data).hexdigest()}")
        return 0
    if mode == "entropy":
        e = compute_entropy(data)
        label, _ = entropy_label(e)
        ftype, _ = detect_magic(data)
        print(f"size: {len(data)}")
        print(f"entropy: {e:.6f}")
        print(f"label: {label}")
        print(f"magic: {ftype}")
        return 0
    if mode == "carve":
        finds = carve_signatures(data, Path("/tmp/ohex_carve"))
        print(json.dumps(finds, indent=2))
        return 0
    if mode == "info":
        ftype, detail = detect_magic(data)
        e = compute_entropy(data)
        print(json.dumps({
            "file": path,
            "size": len(data),
            "magic": ftype,
            "detail": detail,
            "entropy": round(e, 6),
            "md5": hashlib.md5(data).hexdigest(),
            "sha256": hashlib.sha256(data).hexdigest(),
        }, indent=2))
        return 0
    return 1


def _parse_args():
    parser = argparse.ArgumentParser(
        prog="OHex",
        description=f"OHex v{__version__} — Professional Hex Editor & Binary Forensics Toolkit",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=textwrap.dedent(f"""\
        Examples:
          OHex                         # interactive TUI
          OHex sample.bin --info       # quick JSON summary
          OHex sample.bin --hash
          OHex sample.bin --entropy
          OHex dump.bin --carve        # carve known signatures to /tmp/ohex_carve

        Author  : {__author__}
        Website : {__site__}
        """),
    )
    parser.add_argument("--version",   action="version", version=f"OHex {__version__}")
    parser.add_argument("--no-color",  action="store_true", help="Disable ANSI color output")
    parser.add_argument("--width",     type=int, default=0, help="Override terminal width")
    parser.add_argument("--info",      action="store_true", help="Quick JSON info for FILE")
    parser.add_argument("--hash",      action="store_true", help="Print hashes for FILE")
    parser.add_argument("--entropy",   action="store_true", help="Print entropy for FILE")
    parser.add_argument("--carve",     action="store_true", help="Carve signatures from FILE")
    parser.add_argument("file",        nargs="?", help="File for quick analysis or TUI context")
    args = parser.parse_args()
    if args.no_color:
        clr._COLOR_ENABLED = False
    if args.width:
        clr._TERM_WIDTH = args.width
    return args
