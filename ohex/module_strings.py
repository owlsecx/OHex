from __future__ import annotations

import re
from pathlib import Path

from .colours import C, color, rule
from .export_engine import export_results
from .file_io import fmt_size, get_file_path, read_file_bytes
from .ui_primitives import info, print_header, section

# ─── MODULE 2: STRING EXTRACTOR ──────────────────────────────────────────────
_IOC_PATTERNS = {
    "URLs":         re.compile(r"https?://[^\s\"'<>]{5,}", re.I),
    "IPs":          re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?\b"),
    "Emails":       re.compile(r"[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}"),
    "Domains":      re.compile(r"\b(?:[a-zA-Z0-9\-]{2,}\.){1,4}(?:com|net|org|io|ru|cn|de|uk|cc|pw|xyz)\b", re.I),
    "File Paths":   re.compile(r"(?:[A-Za-z]:\\|/(?:usr|etc|var|home|bin|sbin|opt|tmp|proc|sys|dev)/)[^\s\"';<>]{4,}", re.I),
    "Registry":     re.compile(r"(?:HKEY_[A-Z_]+|HKLM|HKCU|HKCR)\\[^\s\"']{4,}", re.I),
    "Secrets":      re.compile(r"(?i)(?:password|passwd|secret|api[\._-]?key|token|auth|credential|private[\._-]?key|access[\._-]?key)[^\s\"'<>]{0,50}"),
    "Base64 Blobs": re.compile(r"[A-Za-z0-9+/]{32,}={0,2}"),
    "CVEs":         re.compile(r"CVE-\d{4}-\d{4,7}", re.I),
    "MACs":         re.compile(r"\b(?:[0-9a-fA-F]{2}[:\-]){5}[0-9a-fA-F]{2}\b"),
}

def module_strings():
    print_header("String Extractor — IOC Hunter")
    path = get_file_path()
    data = read_file_bytes(path)
    if data is None:
        return

    try:
        min_len = int(input(color("\n  [»] Minimum string length (default 6): ", C.YELLOW)).strip() or "6")
        min_len = max(3, min(min_len, 512))
    except ValueError:
        min_len = 6

    info(f"Extracting strings from {fmt_size(len(data))} (min_len={min_len}) ...")

    # ASCII
    ascii_pat = re.compile(rb'[\x20-\x7e]{' + str(min_len).encode() + rb',}')
    ascii_strs = [(s.decode("ascii", errors="replace"), "ASCII", m.start())
                  for m in ascii_pat.finditer(data) for s in [m.group()]]

    # UTF-16 LE
    uni_pat  = re.compile(rb'(?:[\x20-\x7e]\x00){' + str(min_len).encode() + rb',}')
    uni_strs = []
    for m in uni_pat.finditer(data):
        try:
            uni_strs.append((m.group().decode("utf-16-le"), "UTF16", m.start()))
        except Exception:
            pass

    all_strings = ascii_strs + uni_strs
    raw_texts   = [s for s, _, _ in all_strings]

    # IOC extraction
    iocs: dict[str, list] = {k: [] for k in _IOC_PATTERNS}
    for s, _, offset in all_strings:
        for cat, pat in _IOC_PATTERNS.items():
            for m in pat.finditer(s):
                if cat == "IPs" and any(int(p) > 255 for p in m.group().split(":")[0].split(".")):
                    continue
                iocs[cat].append((m.group(), offset))

    print()
    print(rule())
    print(color(f"  {'Category':<22} {'Count':>7}", C.DIM + C.GREY))
    print(rule("─"))
    total_iocs = 0
    for cat, items in iocs.items():
        count = len(items)
        total_iocs += count
        clr = C.RED if cat in ("Secrets", "Registry") and count else (C.GREEN if count else C.DIM)
        cat_padded   = f"{cat:<22}"
        count_padded = f"{count:>7}"
        print(f"  {color(cat_padded, C.CYAN)} {color(count_padded, clr)}")
    print(rule("─"))
    ts_pad  = f"{'Total Strings':<22}"
    ts_cnt  = f"{len(all_strings):>7}"
    ti_pad  = f"{'Total IOCs':<22}"
    ti_cnt  = f"{total_iocs:>7}"
    print(f"  {color(ts_pad, C.CYAN)} {color(ts_cnt, C.WHITE + C.BOLD)}")
    print(f"  {color(ti_pad, C.CYAN)} {color(ti_cnt, C.YELLOW + C.BOLD)}")
    print(rule())

    def show_ioc(cat: str, limit: int = 20):
        items = iocs[cat]
        if not items:
            return
        section(f"{cat}  ({len(items)} found)")
        for val, off in items[:limit]:
            print(f"    {color('→', C.DIM)} {color(f'0x{off:08X}', C.GREY)} "
                  f"{color(val[:120], C.WHITE)}")
        if len(items) > limit:
            print(color(f"    … {len(items) - limit} more", C.DIM))

    for cat in _IOC_PATTERNS:
        show_ioc(cat)

    section(f"All Strings (first 60 of {len(all_strings)})")
    for s, stype, off in all_strings[:60]:
        t_clr = C.DIM if stype == "UTF16" else C.WHITE
        print(f"    {color(f'[{stype[:5]}]', C.GREY)} {color(f'0x{off:08X}', C.GREY)}  {color(s[:110], t_clr)}")
    if len(all_strings) > 60:
        print(color(f"    … {len(all_strings) - 60} more strings", C.DIM))

    flat_iocs = {}
    for cat, items in iocs.items():
        flat_iocs[cat] = list(set(v for v, _ in items))

    export_results({
        "file": path, "total_strings": len(all_strings),
        "iocs": flat_iocs,
        "all_strings": [s for s, _, _ in all_strings[:1000]],
    }, f"ohex_strings_{Path(path).stem}")
