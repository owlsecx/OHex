from __future__ import annotations

import hashlib
from pathlib import Path

from .colours import C, color
from .export_engine import export_results
from .file_io import get_file_path, read_file_bytes
from .hex_renderer import render_hex
from .ui_primitives import err, get_stamp, ok, print_header

# ─── MODULE 8: HEX PATCH ─────────────────────────────────────────────────────
def module_patch():
    print_header("Hex Patch — Non-Destructive Binary Editor")
    print(color("  [i] Creates a patched COPY — original file is never modified.\n", C.CYAN + C.DIM))
    path = get_file_path()
    data = read_file_bytes(path)
    if data is None:
        return
    buf = bytearray(data)

    patches: list[dict] = []
    print(color("  Enter patches one by one. Press Enter with no offset to finish.\n", C.YELLOW))

    while True:
        off_str = input(color("  [»] Offset (hex, e.g. 0x100 or 100): ", C.CYAN)).strip()
        if not off_str:
            break
        try:
            off = int(off_str, 16 if off_str.lower().startswith("0x") else 16)
        except ValueError:
            err("Invalid offset (use hex)."); continue

        if off < 0 or off >= len(buf):
            err(f"Offset 0x{off:X} is outside the file (0x{len(buf):X})."); continue

        hex_str = input(color("  [»] New bytes (hex, e.g. 90 90 90): ", C.CYAN)).strip()
        try:
            new_bytes = bytes.fromhex(hex_str.replace(" ", "").replace(":", ""))
        except ValueError:
            err("Invalid hex bytes."); continue

        if not new_bytes:
            err("No bytes given."); continue

        if off + len(new_bytes) > len(buf):
            err(f"Patch extends beyond file end (file size: 0x{len(buf):X})."); continue

        old_bytes = bytes(buf[off : off + len(new_bytes)])

        # Preview
        print()
        ctx_before = render_hex(bytes(buf)[max(0, off - 8) : off + len(new_bytes) + 8],
                                offset=max(0, off - 8))
        print(color("  Before:", C.YELLOW))
        for l in ctx_before: print(l)

        buf[off : off + len(new_bytes)] = new_bytes

        ctx_after = render_hex(bytes(buf)[max(0, off - 8) : off + len(new_bytes) + 8],
                               offset=max(0, off - 8),
                               highlight=set(range(off, off + len(new_bytes))))
        print(color("  After:", C.GREEN))
        for l in ctx_after: print(l)

        patches.append({"offset": f"0x{off:X}", "old": old_bytes.hex(), "new": new_bytes.hex()})
        ok(f"Patch applied: 0x{off:X}  {old_bytes.hex().upper()} → {new_bytes.hex().upper()}")
        print()

    if not patches:
        print(color("  [–] No patches applied.", C.DIM)); return

    suffix = Path(path).suffix
    out    = f"{Path(path).stem}_patched_{get_stamp()}{suffix}"

    # Verify? (re-hash)
    confirm = input(color(f"\n  [?] Save patched file as '{out}'? (Y/N): ", C.YELLOW)).strip().upper()
    if confirm != "Y":
        print(color("  [–] Cancelled.", C.DIM)); return

    try:
        with open(out, "wb") as f:
            f.write(buf)
        ok(f"Patched file: {out}")
        ok(f"{len(patches)} patch(es) applied.")
        sha_new = hashlib.sha256(buf).hexdigest()
        print(f"  {color('New SHA256:', C.CYAN)} {color(sha_new, C.DIM)}")
        export_results({"original": path, "patched": out,
                        "sha256_patched": sha_new, "patches": patches}, "ohex_patch")
    except OSError as e:
        err(f"Failed to write: {e}")
