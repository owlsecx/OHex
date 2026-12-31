from __future__ import annotations

from .colours import C, color

# ─── HELP ────────────────────────────────────────────────────────────────────
HELP_SECTIONS = [
    ("DESCRIPTION", [
        "OHex is a professional forensics-grade hex editor and binary analyzer",
        "designed for Debian Linux environments. Use it to inspect raw bytes,",
        "uncover hidden strings, detect file types, measure entropy, hash files,",
        "patch binaries, diff files, and parse binary structures.",
    ]),
    ("MODULES", [
        "[1]   Hex Viewer          View file as hex + ASCII dump (paged)",
        "[2]   String Extractor    ASCII / Unicode / URLs / IPs / secrets",
        "[3]   File Type Detect    Magic bytes + embedded signature scan",
        "[4]   Entropy Analyzer    Detect encryption, packing, compression",
        "[5]   Binary Search       Hex · ASCII · Regex pattern search",
        "[6]   Byte Statistics     Frequency heatmap & distribution chart",
        "[7]   Binary Diff         Compare two files byte-by-byte",
        "[8]   Hex Patch           Modify bytes at offset (non-destructive)",
        "[9]   Structure Parser    PE / ELF / ZIP / PDF",
        "[10]  Data Converter      Hex/Dec/Bin/ASCII/Base64/URL/ROT13",
        "[11]  Hash Calculator     MD5/SHA/SHA3/BLAKE2/CRC32",
        "[12]  Signature Carver    Extract the files inside a blob",
        "[H]   Help                This help page",
        "[0]   Exit                Quit OHex",
    ]),
    ("ENTROPY GUIDE", [
        "0.0 – 1.0  →  Null/Sparse (mostly zeros)",
        "1.0 – 4.0  →  Plain text / source code",
        "4.0 – 6.0  →  Structured binary (executables, databases)",
        "6.0 – 7.0  →  Compressed data",
        "7.0 – 7.5  →  Likely packed",
        "7.5 – 8.0  →  Encrypted / highly randomized (suspicious!)",
    ]),
    ("FORENSICS USE CASES", [
        "• Identify file type even when extension is spoofed",
        "• Extract IOCs: URLs, IPs, emails, credentials",
        "• Detect encryption or packing in malware samples",
        "• Patch binary files for controlled analysis",
        "• Diff original vs tampered firmware images",
        "• Parse PE/ELF/ZIP/PDF internal structures",
        "• Calculate hashes for file integrity verification",
    ]),
    ("CLI USAGE", [
        "  ohex [options] [file]",
        "  --version    Print version and exit",
        "  --no-color   Disable ANSI colors",
        "  --width N    Set terminal width manually",
        "  --info --hash --entropy --carve   Quick analysis of FILE",
    ]),
    ("DISCLAIMER", [
        "Use OHex only on files you own or are authorized to analyze.",
        "Never use for malicious patching, exploitation, or unauthorized access.",
    ]),
]

def show_help():
    W = 70
    print()
    print(color("╔" + "═" * W + "╗", C.CYAN))
    title = "OHex v2.0.0 — Help & Usage"
    pad = (W - len(title)) // 2
    print(color("║", C.CYAN) + color(" " * pad + title + " " * (W - pad - len(title)), C.BOLD + C.WHITE) + color("║", C.CYAN))
    print(color("╠" + "═" * W + "╣", C.CYAN))
    for sec_title, lines in HELP_SECTIONS:
        hdr = f"  ┌─ {sec_title}"
        print(color("║", C.CYAN) + color(hdr + " " * (W - len(hdr)), C.YELLOW + C.BOLD) + color("║", C.CYAN))
        for line in lines:
            body = f"  │  {line}"
            print(color("║", C.CYAN) + color(body + " " * max(W - len(body), 0), C.WHITE) + color("║", C.CYAN))
        print(color("║", C.CYAN) + " " * W + color("║", C.CYAN))
    print(color("╚" + "═" * W + "╝", C.CYAN))
    print()
