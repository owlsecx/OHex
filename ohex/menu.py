from __future__ import annotations

import sys

from .banner import banner
from .colours import C, color, rule
from .help import show_help
from .identity_constants import __site__
from .module_carve import module_carve
from .module_converter import module_converter
from .module_diff import module_diff
from .module_entropy import module_entropy
from .module_filetype import module_filetype
from .module_hash import module_hash
from .module_hex_viewer import module_hex_viewer
from .module_patch import module_patch
from .module_search import module_search
from .module_stats import module_stats
from .module_strings import module_strings
from .module_structure import module_structure
from .ui_primitives import clear, err, pause

# ─── MAIN MENU ───────────────────────────────────────────────────────────────
MENU_ITEMS = [
    ("1",  "Hex Viewer",       "View file as paged hex + ASCII dump",     C.GREEN),
    ("2",  "String Extractor", "IOC Hunter: URLs · IPs · secrets · B64",  C.GREEN),
    ("3",  "File Type Detect", "Magic bytes + extension spoof detection",  C.GREEN),
    ("4",  "Entropy Analyzer", "Detect encryption, packing, compression",  C.GREEN),
    ("5",  "Binary Search",    "Hex · ASCII · Regex · Wildcard patterns",  C.GREEN),
    ("6",  "Byte Statistics",  "Frequency heatmap & chi-square analysis",  C.GREEN),
    ("7",  "Binary Diff",      "Side-by-side byte-level comparison",       C.GREEN),
    ("8",  "Hex Patch",        "Non-destructive binary patching with preview", C.GREEN),
    ("9",  "Structure Parser", "PE / ELF / ZIP / PDF deep parse",          C.GREEN),
    ("10", "Data Converter",   "Hex/Dec/Bin/ASCII/B64/URL/XOR/Caesar",     C.GREEN),
    ("11", "Hash Calculator",  "MD5/SHA1/SHA256/SHA512/CRC32/BLAKE2",      C.GREEN),
    ("12", "Signature Carver", "Carve JPEG/PNG/PDF/ZIP/ELF from blobs",    C.CYAN),
]

MODULE_MAP = {
    "1":  module_hex_viewer,
    "2":  module_strings,
    "3":  module_filetype,
    "4":  module_entropy,
    "5":  module_search,
    "6":  module_stats,
    "7":  module_diff,
    "8":  module_patch,
    "9":  module_structure,
    "10": module_converter,
    "11": module_hash,
    "12": module_carve,
}

def main_menu():
    while True:
        clear()
        banner()
        for num, name, desc, clr in MENU_ITEMS:
            print(f"  {color(f'[{num}]', clr):<9} {color(name, C.WHITE + C.BOLD):<22} "
                  f"{color('─ ' + desc, C.DIM)}")
        print()
        print(f"  {color('[H]', C.YELLOW):<9} {color('Help', C.WHITE):<22} {color('─ Usage guide & entropy reference', C.DIM)}")
        print(f"  {color('[0]', C.RED):<9} {color('Exit', C.WHITE)}")
        print()
        print(rule())

        choice = input(color("  [»] Option: ", C.YELLOW)).strip().upper()

        if choice == "0":
            print(color(f"\n  [✔] Goodbye. — {__site__}\n", C.GREEN))
            sys.exit(0)
        elif choice == "H":
            clear(); banner(); show_help(); pause()
        elif choice in MODULE_MAP:
            try:
                MODULE_MAP[choice]()
            except (KeyboardInterrupt, EOFError):
                print(color("\n  [!] Module interrupted.", C.YELLOW))
            pause()
        else:
            err("Invalid option. Type H for help.")
            pause()
