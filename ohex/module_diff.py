from __future__ import annotations

import hashlib
import os

from .colours import C, color, rule
from .export_engine import export_results
from .file_io import fmt_size, get_file_path, read_file_bytes
from .hex_renderer import render_hex
from .ui_primitives import info, print_header, section

# ─── MODULE 7: BINARY DIFF ───────────────────────────────────────────────────
def module_diff():
    print_header("Binary Diff — Compare Two Files")
    path1 = get_file_path("  [»] File 1: ")
    path2 = get_file_path("  [»] File 2: ")
    data1 = read_file_bytes(path1)
    data2 = read_file_bytes(path2)
    if data1 is None or data2 is None:
        return

    info("Computing differences ...")

    h1 = hashlib.sha256(data1).hexdigest()
    h2 = hashlib.sha256(data2).hexdigest()
    identical = h1 == h2

    print()
    print(rule())
    print(f"  {color('File 1  :', C.CYAN)} {os.path.basename(path1):<40} {fmt_size(len(data1))}")
    print(f"  {color('File 2  :', C.CYAN)} {os.path.basename(path2):<40} {fmt_size(len(data2))}")
    print(f"  {color('SHA256-1:', C.CYAN)} {color(h1, C.DIM)}")
    print(f"  {color('SHA256-2:', C.CYAN)} {color(h2, C.DIM)}")
    print(rule())

    if identical:
        print(color("  [✔] Files are IDENTICAL — SHA256 match.", C.GREEN + C.BOLD))
        return

    min_len    = min(len(data1), len(data2))
    diff_offs  = [i for i in range(min_len) if data1[i] != data2[i]]
    size_diff  = len(data2) - len(data1)

    print(color(f"  [✘] FILES DIFFER — {len(diff_offs):,} byte(s) changed", C.RED + C.BOLD))
    print(f"  {color('Size delta     :', C.CYAN)} {size_diff:+,} bytes")
    print(f"  {color('Changed bytes  :', C.CYAN)} {color(str(len(diff_offs)), C.RED)}")
    pct = len(diff_offs) / min_len * 100 if min_len else 0
    print(f"  {color('Change ratio   :', C.CYAN)} {pct:.4f}%")
    if size_diff:
        print(color("  [!] Different sizes — trailing bytes also differ.", C.YELLOW))

    # Run-length encode differences for summary
    section("Difference Summary (first 30 changes)")
    print(f"  {color('OFFSET', C.DIM):<18} {color('FILE1', C.YELLOW):<12} "
          f"{color('FILE2', C.GREEN):<12} {color('CONTEXT (file 1)', C.DIM)}")
    print(color("  " + "─" * 58, C.DIM))

    shown = 0
    for i in diff_offs[:30]:
        ctx     = data1[max(0, i - 4) : i + 5]
        ctx_hex = " ".join(f"{b:02X}" for b in ctx)
        marker  = ">" * 2  # marks changed byte position in context
        print(f"  {color(f'0x{i:08X}', C.CYAN):<18} "
              f"{color(f'0x{data1[i]:02X}', C.YELLOW):<12} "
              f"{color(f'0x{data2[i]:02X}', C.GREEN):<12} "
              f"{color(ctx_hex, C.DIM)}")
        shown += 1

    if len(diff_offs) > 30:
        print(color(f"  … {len(diff_offs) - 30} more differences", C.DIM))

    # Side-by-side hex of first changed region
    if diff_offs:
        first = diff_offs[0]
        section("Side-by-side view — first changed region")
        chunk1 = data1[max(0, first - 16) : first + 32]
        chunk2 = data2[max(0, first - 16) : first + 32]
        hi     = set(range(first, first + 1))
        lines1 = render_hex(chunk1, offset=max(0, first - 16), highlight=hi)
        lines2 = render_hex(chunk2, offset=max(0, first - 16), highlight=hi)
        print(color("  ── File 1 ──────────────────────────────────────────────", C.YELLOW))
        for l in lines1: print(l)
        print(color("  ── File 2 ──────────────────────────────────────────────", C.GREEN))
        for l in lines2: print(l)

    export_results({
        "file1": path1, "file2": path2,
        "sha256_1": h1, "sha256_2": h2,
        "identical": False,
        "diff_count": len(diff_offs), "size_delta": size_diff,
        "change_ratio": f"{pct:.4f}%",
        "first_diffs": [{"offset": f"0x{o:X}",
                         "file1":  f"0x{data1[o]:02X}",
                         "file2":  f"0x{data2[o]:02X}"} for o in diff_offs[:200]],
    }, "ohex_diff")
