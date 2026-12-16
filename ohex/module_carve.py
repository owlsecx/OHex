from __future__ import annotations

import hashlib
from pathlib import Path

from .colours import C, color
from .export_engine import export_results
from .file_io import fmt_size, get_file_path, read_file_bytes
from .ui_primitives import ok, print_header, warn

# ─── MODULE 12: SIGNATURE CARVER — NEW v1.1 ──────────────────────────────────
_CARVE_SIGS = [
    ("JPEG",  b"\xff\xd8\xff", b"\xff\xd9", True),
    ("PNG",   b"\x89PNG\r\n\x1a\n", b"IEND\xaeB`\x82", True),
    ("GIF",   b"GIF8", b"\x00;", True),
    ("PDF",   b"%PDF", b"%%EOF", True),
    ("ZIP",   b"PK\x03\x04", None, False),
    ("GZIP",  b"\x1f\x8b\x08", None, False),
    ("ELF",   b"\x7fELF", None, False),
    ("PE",    b"MZ", None, False),
    ("RAR",   b"Rar!\x1a\x07", None, False),
    ("7Z",    b"7z\xbc\xaf'\x1c", None, False),
]


def carve_signatures(data: bytes, out_dir: Path | None = None) -> list[dict]:
    """Scan blob for embedded file signatures and optionally extract them."""
    finds: list[dict] = []
    for name, magic, trailer, has_trailer in _CARVE_SIGS:
        start = 0
        while True:
            idx = data.find(magic, start)
            if idx < 0:
                break
            end = None
            if has_trailer and trailer:
                tidx = data.find(trailer, idx + len(magic))
                if tidx >= 0:
                    end = tidx + len(trailer)
            if end is None:
                # Heuristic window when no trailer
                end = min(len(data), idx + (64 * 1024 if name != "ZIP" else 256 * 1024))
            chunk = data[idx:end]
            entry = {
                "type": name,
                "offset": idx,
                "size": len(chunk),
                "sha256": hashlib.sha256(chunk).hexdigest()[:16],
            }
            if out_dir is not None:
                out_dir.mkdir(parents=True, exist_ok=True)
                fname = out_dir / f"carve_{name.lower()}_{idx:08x}.bin"
                fname.write_bytes(chunk)
                entry["saved"] = str(fname)
            finds.append(entry)
            start = idx + max(1, len(magic))
    return finds


def module_carve():
    print_header("Signature Carver — Extract embedded JPEG/PNG/PDF/ZIP/…")
    path = get_file_path()
    data = read_file_bytes(path)
    if data is None:
        return
    do_save = input(color("  [?] Extract carved blobs to /tmp/ohex_carve/? [Y/N]: ", C.YELLOW)).strip().upper() == "Y"
    out = Path("/tmp/ohex_carve") if do_save else None
    finds = carve_signatures(data, out)
    if not finds:
        warn("No known signatures found.")
        return
    ok(f"Found {len(finds)} signature hit(s)")
    print()
    print(f"  {color('TYPE', C.DIM):<10} {color('OFFSET', C.DIM):<12} {color('SIZE', C.DIM):<12} {color('SHA256', C.DIM)}")
    for f in finds[:64]:
        print(f"  {color(f['type'], C.CYAN):<10} "
              f"{color(hex(f['offset']), C.WHITE):<12} "
              f"{color(fmt_size(f['size']), C.GREEN):<12} "
              f"{color(f['sha256'], C.DIM)}")
        if "saved" in f:
            print(color(f"           → {f['saved']}", C.DIM))
    if len(finds) > 64:
        warn(f"Showing first 64 of {len(finds)}")
    export_results({"file": path, "finds": finds}, f"ohex_carve_{Path(path).stem}")
