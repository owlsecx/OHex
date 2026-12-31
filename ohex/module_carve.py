from __future__ import annotations

import hashlib
from pathlib import Path

from .colours import C, color
from .export_engine import export_results
from .extent import find_files
from .file_io import fmt_size, get_file_path, read_file_bytes
from .ui_primitives import get_stamp, ok, print_header, warn

# ─── MODULE 12: SIGNATURE CARVER ─────────────────────────────────────────────
# (type, first bytes, format to follow, extension)
_CARVE_SIGS = [
    ("JPEG",  b"\xff\xd8\xff", "jpeg", ".jpg"),
    ("PNG",   b"\x89PNG\r\n\x1a\n", "png", ".png"),
    ("GIF",   b"GIF8", "gif", ".gif"),
    ("PDF",   b"%PDF", "pdf", ".pdf"),
    ("ZIP",   b"PK\x03\x04", "zip", ".zip"),
    ("GZIP",  b"\x1f\x8b\x08", "gzip", ".gz"),
    ("ELF",   b"\x7fELF", "elf", ".elf"),
    ("PE",    b"MZ", "pe", ".exe"),
    ("RAR",   b"Rar!\x1a\x07", "rar", ".rar"),
    ("7Z",    b"7z\xbc\xaf'\x1c", "7z", ".7z"),
]


def carve_signatures(data: bytes, out_dir: Path | None = None) -> list[dict]:
    """Files inside a blob, optionally extracted. The structure of each format proves
    the find and gives its exact end."""
    finds: list[dict] = []
    for name, magic, kind, ext in _CARVE_SIGS:
        for idx, size, whole in find_files(data, magic, kind):
            chunk = data[idx:idx + size]
            entry = {
                "type": name,
                "offset": idx,
                "size": size,
                "state": "complete" if whole else "cut or damaged",
                "sha256": hashlib.sha256(chunk).hexdigest(),
            }
            if out_dir is not None:
                out_dir.mkdir(parents=True, exist_ok=True)
                fname = out_dir / f"carve_{name.lower()}_{idx:08x}{ext}"
                fname.write_bytes(chunk)
                entry["saved"] = str(fname)
            finds.append(entry)
    return sorted(finds, key=lambda f: f["offset"])


def carve_folder(path: str) -> Path:
    """A new folder beside the user, never an existing one."""
    return Path(f"ohex_carve_{Path(path).stem}_{get_stamp()}")


def module_carve():
    print_header("Signature Carver — Extract embedded JPEG/PNG/PDF/ZIP/…")
    path = get_file_path()
    data = read_file_bytes(path)
    if data is None:
        return
    do_save = input(color("  [?] Extract the files to a new folder here? [Y/N]: ", C.YELLOW)).strip().upper() == "Y"
    out = carve_folder(path) if do_save else None
    finds = carve_signatures(data, out)
    if not finds:
        warn("No known signatures found.")
        return
    ok(f"Found {len(finds)} signature hit(s)")
    print()
    print(f"  {color('TYPE', C.DIM):<10} {color('OFFSET', C.DIM):<12} {color('SIZE', C.DIM):<12} {color('STATE / SHA256', C.DIM)}")
    for f in finds[:64]:
        print(f"  {color(f['type'], C.CYAN):<10} "
              f"{color(hex(f['offset']), C.WHITE):<12} "
              f"{color(fmt_size(f['size']), C.GREEN):<12} "
              f"{color(f['state'], C.GREEN if f['state'] == 'complete' else C.YELLOW)}  {color(f['sha256'], C.DIM)}")
        if "saved" in f:
            print(color(f"           → {f['saved']}", C.DIM))
    if len(finds) > 64:
        warn(f"Showing first 64 of {len(finds)}")
    export_results({"file": path, "finds": finds}, f"ohex_carve_{Path(path).stem}")
