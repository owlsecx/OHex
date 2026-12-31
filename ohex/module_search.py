from __future__ import annotations

import re
from typing import Optional

from .colours import C, color, rule
from .export_engine import export_results
from .file_io import get_file_path, read_file_bytes
from .hex_renderer import render_hex
from .ui_primitives import err, info, print_header

# ─── MODULE 5: BINARY SEARCH ─────────────────────────────────────────────────
def module_search():
    print_header("Binary Search — Hex / ASCII / Regex")
    path = get_file_path()
    data = read_file_bytes(path)
    if data is None:
        return

    print()
    print(f"  {color('[1]', C.GREEN)}  ASCII string search")
    print(f"  {color('[2]', C.GREEN)}  Hex pattern  (e.g. FF D8 FF or FFFE00)")
    print(f"  {color('[3]', C.GREEN)}  Regex pattern (raw bytes)")
    print(f"  {color('[4]', C.GREEN)}  Wildcard hex  (use ?? for wildcard, e.g. FF ?? FF)")
    print()
    mode = input(color("  [»] Select: ", C.YELLOW)).strip()

    pattern_bytes: Optional[bytes] = None
    pattern_re:    Optional[re.Pattern] = None
    pattern_label: str = ""

    if mode == "1":
        term = input(color("  [»] ASCII: ", C.CYAN)).strip()
        if not term:
            return
        pattern_bytes = term.encode("utf-8")
        pattern_label = repr(term)

    elif mode == "2":
        raw = input(color("  [»] Hex (e.g. FF D8 FF): ", C.CYAN)).strip().replace(" ", "").replace(":", "")
        try:
            pattern_bytes = bytes.fromhex(raw)
            pattern_label = raw.upper()
        except ValueError:
            err("Invalid hex string."); return

    elif mode == "3":
        raw = input(color("  [»] Regex: ", C.CYAN)).strip()
        try:
            pattern_re    = re.compile(raw.encode() if isinstance(raw, str) else raw)
            pattern_label = raw
        except re.error as e:
            err(f"Invalid regex: {e}"); return

    elif mode == "4":
        raw = input(color("  [»] Wildcard hex (e.g. FF ?? 00): ", C.CYAN)).strip()
        tokens = raw.split()
        regex_bytes = b""
        for tok in tokens:
            if tok == "??":
                regex_bytes += rb"."
            else:
                try:
                    regex_bytes += re.escape(bytes.fromhex(tok))
                except ValueError:
                    err(f"Invalid token: {tok}"); return
        try:
            pattern_re    = re.compile(regex_bytes, re.DOTALL)
            pattern_label = raw
        except re.error as e:
            err(f"Regex build error: {e}"); return
    else:
        return

    info("Searching ...")
    offsets: list[int] = []
    lengths: dict[int, int] = {}

    if pattern_bytes:
        pos = 0
        while (idx := data.find(pattern_bytes, pos)) != -1:
            offsets.append(idx)
            pos = idx + 1

    elif pattern_re:
        lengths = {m.start(): min(m.end() - m.start(), 64) for m in pattern_re.finditer(data) if m.end() > m.start()}
        offsets = list(lengths)

    print()
    print(rule())
    if offsets:
        print(color(f"  [✔] {len(offsets)} match(es) for: {pattern_label}\n", C.GREEN + C.BOLD))
        for off in offsets[:25]:
            plen   = len(pattern_bytes) if pattern_bytes else lengths[off]
            ctx    = data[max(0, off - 8) : off + plen + 8]
            hi_set = set(range(off, off + plen))
            lines  = render_hex(ctx, offset=max(0, off - 8), highlight=hi_set)
            print(f"  {color(f'Offset: 0x{off:08X}  ({off:,})', C.YELLOW + C.BOLD)}")
            for ln in lines:
                print(ln)
            print()
        if len(offsets) > 25:
            print(color(f"  … {len(offsets) - 25} more match(es)", C.DIM))
    else:
        print(color("  [–] Pattern not found.", C.DIM))
    print(rule())

    export_results({
        "file": path, "pattern": pattern_label,
        "matches": len(offsets),
        "offsets": [f"0x{o:X}" for o in offsets[:500]],
    }, "ohex_search")
