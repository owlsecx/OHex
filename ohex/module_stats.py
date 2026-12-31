from __future__ import annotations

from .ui_primitives import warn
import collections
import os
from pathlib import Path

from .colours import C, color
from .export_engine import export_results
from .file_io import fmt_size, get_file_path, read_file_bytes
from .module_entropy import compute_entropy, entropy_label
from .ui_primitives import print_header, section

# ─── MODULE 6: BYTE STATISTICS ───────────────────────────────────────────────
def module_stats():
    print_header("Byte Statistics & Distribution Heatmap")
    path = get_file_path()
    data = read_file_bytes(path)
    if data is None:
        return
    if not data:
        warn("The file is empty."); return

    size    = len(data)
    cnt     = collections.Counter(data)
    entropy = compute_entropy(data)

    null_bytes   = cnt.get(0, 0)
    printable    = sum(cnt[b] for b in range(0x20, 0x7F))
    ctrl_bytes   = sum(cnt[b] for b in range(0x01, 0x20))
    high_bytes   = sum(cnt[b] for b in range(0x80, 0x100))
    unique_bytes = len(cnt)

    lbl, clr = entropy_label(entropy)

    section("File Statistics")
    print(f"    {color('File            :', C.CYAN)} {os.path.basename(path)}")
    print(f"    {color('Size            :', C.CYAN)} {fmt_size(size)}")
    print(f"    {color('Unique Bytes    :', C.CYAN)} {unique_bytes} / 256")
    print(f"    {color('Null (0x00)     :', C.CYAN)} {null_bytes:,}  ({null_bytes/size*100:.2f}%)")
    print(f"    {color('Printable ASCII :', C.CYAN)} {printable:,}  ({printable/size*100:.2f}%)")
    print(f"    {color('Control Bytes   :', C.CYAN)} {ctrl_bytes:,}  ({ctrl_bytes/size*100:.2f}%)")
    print(f"    {color('High Bytes (>7F):', C.CYAN)} {high_bytes:,}  ({high_bytes/size*100:.2f}%)")
    print(f"    {color('Entropy         :', C.CYAN)} {color(f'{entropy:.4f}', clr)} — {color(lbl, clr)}")

    # 16×16 heatmap
    section("Byte Frequency Heatmap  (16×16 — brighter = more frequent)")
    max_cnt = max(cnt.values(), default=1)
    hdr = "       " + "".join(color(f" {c:X}", C.DIM) for c in range(16))
    print(hdr)
    for row in range(16):
        line = color(f"  {row:X}0  ", C.DIM)
        for col in range(16):
            bval  = row * 16 + col
            ratio = cnt.get(bval, 0) / max_cnt
            if   ratio == 0:     line += color("  ·", C.GREY)
            elif ratio < 0.05:   line += color("  ░", C.BLUE)
            elif ratio < 0.15:   line += color("  ▒", C.CYAN)
            elif ratio < 0.40:   line += color("  ▓", C.YELLOW)
            else:                line += color("  █", C.RED)
        print(line)

    section("Top 12 Most Frequent Bytes")
    for bval, count in cnt.most_common(12):
        ch  = chr(bval) if 0x20 <= bval < 0x7F else "·"
        pct = count / size * 100
        bw  = int(pct / (cnt.most_common(1)[0][1] / size * 100) * 28)
        print(f"    {color(f'0x{bval:02X}', C.CYAN)}  {color(f'({ch})', C.WHITE):<6}"
              f"  {color('█' * bw, C.BLUE):<32}  {color(f'{pct:.3f}%', C.DIM)}  ({count:,}×)")

    export_results({
        "file": path, "size": size,
        "unique_bytes": unique_bytes, "null_bytes": null_bytes,
        "printable": printable, "high_bytes": high_bytes,
        "entropy": round(entropy, 4), "assessment": lbl,
        "top_bytes": {f"0x{b:02X}": c for b, c in cnt.most_common(20)},
    }, f"ohex_stats_{Path(path).stem}")
