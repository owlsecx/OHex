from __future__ import annotations

import os
from pathlib import Path
from typing import Optional

from .colours import C, color
from .ui_primitives import err

# ─── FILE I/O ────────────────────────────────────────────────────────────────
def read_file_bytes(path: str, max_bytes: int = 0) -> Optional[bytes]:
    p = path.strip().strip('"').strip("'")
    if not p:
        err("No path provided.")
        return None
    fp = Path(p).expanduser().resolve()
    if not fp.exists():
        err(f"File not found: {fp}")
        return None
    if not fp.is_file():
        err(f"Not a regular file: {fp}")
        return None
    if not os.access(fp, os.R_OK):
        err(f"Permission denied: {fp}")
        return None
    try:
        if max_bytes:
            with open(fp, "rb") as f:
                return f.read(max_bytes)
        with open(fp, "rb") as f:
            return f.read()
    except OSError as e:
        err(f"I/O error: {e}")
        return None

def get_file_path(prompt: str = "[»] File path: ") -> str:
    raw = input(color(prompt, C.CYAN)).strip().strip('"').strip("'")
    return str(Path(raw).expanduser()) if raw else raw

def fmt_size(n: int) -> str:
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024:
            return f"{n:,.1f} {unit}"
        n /= 1024
    return f"{n:.1f} PB"
