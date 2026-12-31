from __future__ import annotations

import base64 as _b64
import struct
import urllib.parse

from .colours import C, color
from .ui_primitives import err, print_header

# ─── MODULE 10: DATA CONVERTER ───────────────────────────────────────────────
def module_converter():
    print_header("Data Converter — Hex / Dec / Bin / ASCII / Base64 / URL / ROT13")

    while True:
        print()
        opts = [
            ("1",  "Hex → Dec / Bin / ASCII"),
            ("2",  "Decimal → Hex / Bin / Oct"),
            ("3",  "Binary → Hex / Dec"),
            ("4",  "ASCII → Hex / Dec / Bin"),
            ("5",  "Base64 Encode / Decode"),
            ("6",  "URL Encode / Decode"),
            ("7",  "ROT13 / Caesar Cipher"),
            ("8",  "XOR Bytes (key byte)"),
            ("9",  "Endian Swap (32/64-bit)"),
            ("0",  "Back"),
        ]
        for num, label in opts:
            clr = C.RED if num == "0" else C.GREEN
            print(f"  {color(f'[{num}]', clr)}  {label}")
        print()
        choice = input(color("  [»] Select: ", C.YELLOW)).strip()

        def show(label: str, val, clr: str = C.GREEN):
            print(f"    {color(f'{label}:', C.CYAN):<24} {color(str(val), clr)}")

        if choice == "0":
            break

        elif choice == "1":
            h = input(color("  [»] Hex (e.g. 48 65 6C 6C 6F): ", C.CYAN)).replace(" ", "").replace(":", "").strip()
            try:
                b  = bytes.fromhex(h)
                print()
                show("Hex (upper)",  h.upper())
                show("Integer",      int(h, 16))
                show("Decimal",      " ".join(str(x) for x in b))
                show("Binary",       " ".join(f"{x:08b}" for x in b))
                show("ASCII",        b.decode("utf-8", errors="replace"))
                show("Base64",       _b64.b64encode(b).decode())
            except ValueError:
                err("Invalid hex input.")

        elif choice == "2":
            d = input(color("  [»] Decimal: ", C.CYAN)).strip()
            try:
                n = int(d)
                print()
                show("Decimal", n)
                show("Hex",     hex(n).upper().replace("X", "x"))
                show("Binary",  bin(n))
                show("Octal",   oct(n))
                if 0 <= n <= 0x10FFFF:
                    try: show("Unicode Char", chr(n))
                    except ValueError: pass
            except ValueError:
                err("Invalid decimal.")

        elif choice == "3":
            b_str = input(color("  [»] Binary (e.g. 01001000): ", C.CYAN)).replace(" ", "").strip()
            try:
                n = int(b_str, 2)
                print()
                show("Binary",  b_str)
                show("Decimal", n)
                show("Hex",     hex(n).upper().replace("X", "x"))
            except ValueError:
                err("Invalid binary string.")

        elif choice == "4":
            s = input(color("  [»] ASCII text: ", C.CYAN))
            enc = s.encode("utf-8")
            print()
            show("ASCII",   s)
            show("Hex",     enc.hex(" ").upper())
            show("Decimal", " ".join(str(b) for b in enc))
            show("Binary",  " ".join(f"{b:08b}" for b in enc))
            show("Base64",  _b64.b64encode(enc).decode())

        elif choice == "5":
            sub = input(color("  [»] [E]ncode / [D]ecode: ", C.YELLOW)).strip().upper()
            inp = input(color("  [»] Input: ", C.CYAN)).strip()
            if sub == "E":
                show("Base64", _b64.b64encode(inp.encode()).decode())
            else:
                try:
                    show("Decoded", _b64.b64decode(inp).decode("utf-8", errors="replace"))
                except Exception:
                    err("Invalid Base64.")

        elif choice == "6":
            sub = input(color("  [»] [E]ncode / [D]ecode: ", C.YELLOW)).strip().upper()
            inp = input(color("  [»] Input: ", C.CYAN)).strip()
            if sub == "E":
                show("URL Encoded", urllib.parse.quote(inp, safe=""))
            else:
                show("URL Decoded", urllib.parse.unquote(inp))

        elif choice == "7":
            inp  = input(color("  [»] Text: ", C.CYAN))
            try:
                shift = int(input(color("  [»] Shift (default 13): ", C.CYAN)).strip() or "13")
            except ValueError:
                shift = 13
            out = []
            for c in inp:
                if c.isascii() and c.isalpha():
                    base = ord("A") if c.isupper() else ord("a")
                    out.append(chr((ord(c) - base + shift) % 26 + base))
                else:
                    out.append(c)
            show(f"Caesar +{shift}", "".join(out), C.GREEN)

        elif choice == "8":
            raw = input(color("  [»] Hex bytes to XOR (e.g. DE AD BE EF): ", C.CYAN)).replace(" ", "")
            try:
                key  = int(input(color("  [»] XOR key byte (hex, e.g. 0x41): ", C.CYAN)).strip(), 16)
                data = bytes.fromhex(raw)
                xored = bytes(b ^ key for b in data)
                show("Input",  raw.upper())
                show(f"XOR 0x{key:02X}", xored.hex(" ").upper())
                show("ASCII",  xored.decode("utf-8", errors="replace"))
            except ValueError:
                err("Invalid input.")

        elif choice == "9":
            raw = input(color("  [»] Hex value (32 or 64-bit): ", C.CYAN)).replace(" ", "").replace("0x", "")
            try:
                n = int(raw, 16)
                if len(raw) <= 8:
                    swapped = struct.unpack("<I", struct.pack(">I", n))[0]
                    show("Original (BE)", f"0x{n:08X}")
                    show("Swapped  (LE)", f"0x{swapped:08X}")
                else:
                    swapped = struct.unpack("<Q", struct.pack(">Q", n))[0]
                    show("Original (BE)", f"0x{n:016X}")
                    show("Swapped  (LE)", f"0x{swapped:016X}")
            except (ValueError, struct.error):
                err("Invalid hex value.")
