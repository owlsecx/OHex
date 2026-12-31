from __future__ import annotations

from .ui_primitives import warn
import collections
import math
import os
from pathlib import Path

from .colours import C, color, rule
from .export_engine import export_results
from .file_io import fmt_size, get_file_path, read_file_bytes
from .magic_db import detect_magic
from .ui_primitives import info, print_header, section

# ─── MODULE 4: ENTROPY ANALYZER ──────────────────────────────────────────────
def compute_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    c = collections.Counter(data)
    n = len(data)
    return -sum((v / n) * math.log2(v / n) for v in c.values())

def entropy_label(e: float) -> tuple[str, str]:
    if e < 1.0: return ("Null / Sparse",       C.GREY)
    if e < 4.0: return ("Plain Text",           C.GREEN)
    if e < 6.0: return ("Structured Binary",    C.CYAN)
    if e < 7.0: return ("Compressed",           C.YELLOW)
    if e < 7.5: return ("Likely Packed",        C.ORANGE)
    return             ("Encrypted / Random",   C.RED + C.BOLD)

def _entropy_bar(e: float, width: int = 40, clr: str = C.GREEN) -> str:
    filled = int(e / 8.0 * width)
    bar    = color("█" * filled, clr) + color("░" * (width - filled), C.GREY)
    return f"[{bar}] {color(f'{e:.4f}', clr)}"

def module_entropy():
    print_header("Entropy Analyzer — Detect Encryption / Packing")
    path = get_file_path()
    data = read_file_bytes(path)
    if data is None:
        return
    if not data:
        warn("The file is empty."); return

    size = len(data)
    info(f"Analyzing {fmt_size(size)} ...")

    overall       = compute_entropy(data)
    label, clr    = entropy_label(overall)
    ftype, _      = detect_magic(data)

    print()
    print(rule())
    print(f"  {color('File        :', C.CYAN)} {os.path.basename(path)}")
    print(f"  {color('Size        :', C.CYAN)} {fmt_size(size)}")
    print(f"  {color('File Type   :', C.CYAN)} {ftype}")
    print(f"  {color('Entropy     :', C.CYAN)} {_entropy_bar(overall, clr=clr)}")
    print(f"  {color('Assessment  :', C.CYAN)} {color(label, clr)}")
    print(rule())

    block_size    = 4096
    block_results = []
    if size >= block_size * 2:
        section("Block-Level Entropy (4 KB blocks)")
        for i in range(0, size, block_size):
            block = data[i : i + block_size]
            e     = compute_entropy(block)
            lbl, c2 = entropy_label(e)
            block_results.append({"offset": f"0x{i:X}", "entropy": round(e, 4), "assessment": lbl})
            bar_w = int(e / 8.0 * 28)
            bar2  = color("█" * bar_w, c2) + color("░" * (28 - bar_w), C.GREY)
            flag  = color("  ← ⚠ HIGH ENTROPY", C.RED + C.BOLD) if e >= 7.5 else ""
            print(f"    {color(f'0x{i:08X}', C.DIM)}  [{bar2}]  {color(f'{e:.3f}', c2)}  {color(lbl, C.DIM)}{flag}")

        avg_e   = sum(b["entropy"] for b in block_results) / len(block_results)
        high_e  = [b for b in block_results if b["entropy"] >= 7.5]
        print()
        print(f"  {color('Average Block Entropy:', C.CYAN)} {avg_e:.4f}")
        print(f"  {color('High-Entropy Blocks  :', C.CYAN)} "
              f"{color(str(len(high_e)), C.RED if high_e else C.GREEN)}")

    # Chi-square test for randomness
    if size >= 256:
        expected = size / 256.0
        seen     = collections.Counter(data)
        counts   = [seen.get(b, 0) for b in range(256)]
        chi2     = sum((c - expected) ** 2 / expected for c in counts)
        section("Chi-Square Randomness Test")
        print(f"    {color('χ² value:', C.CYAN)} {chi2:.2f}  "
              f"(expected ~256 for truly random data)")
        if chi2 < 300:
            print(color("    [→] Appears highly random (possible encryption)", C.RED))
        elif chi2 < 1000:
            print(color("    [→] Moderately random (compressed or packed)", C.YELLOW))
        else:
            print(color("    [→] Not random — structured / plain data", C.GREEN))

    # Top 16 byte frequency
    section("Top 16 Most Common Bytes")
    cnt = collections.Counter(data)
    max_cnt = max(cnt.values()) if cnt else 1
    for bval, count in cnt.most_common(16):
        ch  = chr(bval) if 0x20 <= bval < 0x7F else "·"
        pct = count / size * 100
        bw  = int(pct / (max_cnt / size * 100) * 24)
        print(f"    {color(f'0x{bval:02X}', C.CYAN)}  {color(f'({ch})', C.WHITE):<6}"
              f"  {color('█' * bw, C.BLUE):<28}  {color(f'{pct:6.3f}%', C.DIM)}  ({count:,}×)")

    export_results({
        "file": path, "size": size,
        "entropy": round(overall, 4), "assessment": label,
        "block_entropies": block_results,
    }, f"ohex_entropy_{Path(path).stem}")
