from __future__ import annotations

import io
import re
import struct
import zipfile
from datetime import datetime, timezone
from pathlib import Path

from .colours import C, color
from .export_engine import export_results
from .file_io import fmt_size, get_file_path, read_file_bytes
from .hex_renderer import render_hex
from .magic_db import detect_magic
from .ui_primitives import err, print_header, section, warn

# ─── MODULE 9: STRUCTURE PARSER ──────────────────────────────────────────────
def _pe_parse(data: bytes) -> dict:
    result = {}
    try:
        e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
        if e_lfanew + 4 > len(data):
            return result
        pe_sig = data[e_lfanew : e_lfanew + 4]
        section("PE Structure (Windows Executable / DLL)")
        print(f"    {color('DOS Signature  :', C.CYAN)} MZ ✔")
        print(f"    {color('PE Header @    :', C.CYAN)} 0x{e_lfanew:X}")
        if pe_sig != b"PE\x00\x00":
            warn("PE signature mismatch — may be corrupted.")
            return result
        machine   = struct.unpack_from("<H", data, e_lfanew + 4)[0]
        sec_count = struct.unpack_from("<H", data, e_lfanew + 6)[0]
        ts        = struct.unpack_from("<I", data, e_lfanew + 8)[0]
        chars     = struct.unpack_from("<H", data, e_lfanew + 22)[0]
        opt_magic = struct.unpack_from("<H", data, e_lfanew + 24)[0] if len(data) > e_lfanew + 25 else 0

        ts_str   = datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC") if ts else "N/A"
        arch_map = {0x014C: "x86 (32-bit)", 0x8664: "x86-64 (64-bit)",
                    0x01C0: "ARM",          0xAA64: "ARM64 (AArch64)",
                    0x0200: "IA-64",        0x5032: "RISC-V 32",
                    0x5064: "RISC-V 64"}
        arch     = arch_map.get(machine, f"0x{machine:04X}")
        pe_type  = {0x10B: "PE32 (32-bit)", 0x20B: "PE32+ (64-bit)"}.get(opt_magic, f"0x{opt_magic:04X}")
        is_dll   = bool(chars & 0x2000)
        is_sys   = bool(chars & 0x1000)

        print(f"    {color('PE Signature   :', C.CYAN)} PE ✔")
        print(f"    {color('Architecture   :', C.CYAN)} {color(arch, C.GREEN)}")
        print(f"    {color('PE Type        :', C.CYAN)} {pe_type}")
        print(f"    {color('Section Count  :', C.CYAN)} {sec_count}")
        print(f"    {color('Compile Time   :', C.CYAN)} {color(ts_str, C.YELLOW)}")
        print(f"    {color('Is DLL         :', C.CYAN)} {color(str(is_dll), C.WHITE)}")
        print(f"    {color('Is Driver      :', C.CYAN)} {color(str(is_sys), C.WHITE)}")
        print(f"    {color('Characteristics:', C.CYAN)} 0x{chars:04X}")

        # Sections
        sec_offset = e_lfanew + 4 + 20 + struct.unpack_from("<H", data, e_lfanew + 20)[0]
        section("PE Sections")
        hdr_row = f"{'Name':<10} {'VirtAddr':>12} {'VirtSize':>12} {'RawSize':>12} {'Chars':>10}"
        print(f"    {color(hdr_row, C.DIM)}")
        for i in range(min(sec_count, 24)):
            base = sec_offset + i * 40
            if base + 40 > len(data):
                break
            name     = data[base:base+8].rstrip(b"\x00").decode("ascii", errors="replace")
            vsize    = struct.unpack_from("<I", data, base + 8)[0]
            vrva     = struct.unpack_from("<I", data, base + 12)[0]
            raw_size = struct.unpack_from("<I", data, base + 16)[0]
            sec_char = struct.unpack_from("<I", data, base + 36)[0]
            flags    = ""
            if sec_char & 0x20000000: flags += "E"  # executable
            if sec_char & 0x40000000: flags += "R"  # readable
            if sec_char & 0x80000000: flags += "W"  # writable
            sec_name  = f"{name:<10}"
            sec_vrva  = f"0x{vrva:08X}"
            sec_vsize = f"{vsize:>12,}"
            sec_raw   = f"{raw_size:>12,}"
            sec_flags = f"{flags:>10}"
            print(f"    {color(sec_name, C.GREEN)} "
                  f"{color(sec_vrva, C.CYAN):>12} "
                  f"{color(sec_vsize, C.WHITE)} "
                  f"{color(sec_raw, C.WHITE)} "
                  f"{color(sec_flags, C.YELLOW)}")

        result = {"arch": arch, "pe_type": pe_type, "sections": sec_count,
                  "timestamp": ts_str, "is_dll": is_dll, "is_driver": is_sys}
    except Exception as e:
        err(f"PE parse error: {e}")
    return result

def _elf_parse(data: bytes) -> dict:
    result = {}
    try:
        section("ELF Structure (Linux / Unix Executable)")
        bits   = data[4]
        endian = data[5]
        fmt    = "<" if endian == 1 else ">"
        etype  = struct.unpack_from(f"{fmt}H", data, 16)[0]
        mach   = struct.unpack_from(f"{fmt}H", data, 18)[0]
        entry  = struct.unpack_from(f"{fmt}{'Q' if bits == 2 else 'I'}", data, 24)[0]
        ph_num = struct.unpack_from(f"{fmt}H", data, 56 if bits == 2 else 44)[0]

        bits_map    = {1: "32-bit", 2: "64-bit"}
        endian_map  = {1: "Little-Endian", 2: "Big-Endian"}
        type_map    = {1: "Relocatable (.o)", 2: "Executable", 3: "Shared Library (.so)", 4: "Core Dump"}
        machine_map = {0x03: "x86", 0x3E: "x86-64", 0x28: "ARM", 0xB7: "AArch64",
                       0x08: "MIPS", 0x14: "PowerPC", 0x15: "PowerPC 64",
                       0x02: "SPARC", 0xF3: "RISC-V"}

        arch = machine_map.get(mach, f"0x{mach:04X}")

        print(f"    {color('ELF Magic      :', C.CYAN)} ✔")
        print(f"    {color('Class          :', C.CYAN)} {bits_map.get(bits, str(bits))}")
        print(f"    {color('Endianness     :', C.CYAN)} {endian_map.get(endian, str(endian))}")
        print(f"    {color('Type           :', C.CYAN)} {type_map.get(etype, f'0x{etype:04X}')}")
        print(f"    {color('Architecture   :', C.CYAN)} {color(arch, C.GREEN)}")
        print(f"    {color('Entry Point    :', C.CYAN)} {color(f'0x{entry:X}', C.YELLOW)}")
        print(f"    {color('Program Headers:', C.CYAN)} {ph_num}")

        result = {"class": bits_map.get(bits), "type": type_map.get(etype),
                  "machine": arch, "entry": f"0x{entry:X}"}
    except Exception as e:
        err(f"ELF parse error: {e}")
    return result

def _zip_parse(data: bytes) -> dict:
    result = {}
    try:
        section("ZIP Archive Structure")
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            infos      = z.infolist()
            comment    = z.comment.decode("utf-8", errors="replace")
            total_orig = sum(i.file_size for i in infos)
            total_comp = sum(i.compress_size for i in infos)
            ratio      = (1 - total_comp / total_orig) * 100 if total_orig else 0

            print(f"    {color('File Count   :', C.CYAN)} {len(infos)}")
            print(f"    {color('Comment      :', C.CYAN)} {comment or '—'}")
            print(f"    {color('Uncompressed :', C.CYAN)} {fmt_size(total_orig)}")
            print(f"    {color('Compressed   :', C.CYAN)} {fmt_size(total_comp)}  ({ratio:.1f}% savings)")

            section("Contents")
            for info in infos[:30]:
                enc = " [ENC]" if info.flag_bits & 0x1 else ""
                print(f"    {color('→', C.DIM)} {info.filename:<50} "
                      f"{fmt_size(info.file_size):>10} "
                      f"{color(enc, C.RED)}")
            if len(infos) > 30:
                print(color(f"    … {len(infos) - 30} more entries", C.DIM))

            result = {"files": len(infos), "uncompressed": total_orig,
                      "compressed": total_comp, "comment": comment}
    except zipfile.BadZipFile as e:
        err(f"ZIP parse error: {e}")
    return result

def _pdf_parse(data: bytes) -> dict:
    section("PDF Document Structure")
    text    = re.sub(rb"stream\r?\n.*?endstream", b"stream\n", data, flags=re.S).decode("latin-1")
    version = re.search(r"%PDF-(\d+\.\d+)", text)
    pages   = len(re.findall(r"/Type\s*/Page\b", text))
    packed  = len(re.findall(r"/Type\s*/ObjStm\b", text))
    has_js  = bool(re.search(r"/JavaScript\b|/JS\b", text))
    has_enc = bool(re.search(r"/Encrypt", text))
    embeds  = len(re.findall(r"/EmbeddedFile", text))
    streams = len(re.findall(r"stream\r?\n", text))
    forms   = bool(re.search(r"/AcroForm", text))
    actions = bool(re.search(r"/OpenAction\b|/AA\b", text))
    uris    = re.findall(r"/URI\s*\(([^)]+)\)", text)

    print(f"    {color('PDF Version    :', C.CYAN)} {version.group(1) if version else 'Unknown'}")
    print(f"    {color('Pages (approx) :', C.CYAN)} {pages}")
    print(f"    {color('Streams        :', C.CYAN)} {streams}")
    print(f"    {color('Encrypted      :', C.CYAN)} {color(str(has_enc), C.RED if has_enc else C.DIM)}")
    print(f"    {color('JavaScript     :', C.CYAN)} {color(str(has_js), C.RED + C.BOLD if has_js else C.DIM)}")
    print(f"    {color('Embedded Files :', C.CYAN)} {color(str(embeds), C.YELLOW if embeds else C.DIM)}")
    print(f"    {color('Forms (AcroForm):', C.CYAN)} {color(str(forms), C.YELLOW if forms else C.DIM)}")
    print(f"    {color('Auto-Actions   :', C.CYAN)} {color(str(actions), C.RED if actions else C.DIM)}")

    if packed:
        warn(f"{packed} compressed object stream(s): objects inside them are not counted here")
    if uris:
        section("Embedded URIs")
        for u in uris[:10]:
            print(f"    {color('→', C.DIM)} {color(u, C.BLUE)}")

    if has_js:
        print()
        print(color("  ╔════════════════════════════════════════════════╗", C.RED + C.BOLD))
        print(color("  ║  ⚠  JavaScript detected — potential malware!  ║", C.RED + C.BOLD))
        print(color("  ╚════════════════════════════════════════════════╝", C.RED + C.BOLD))

    return {"version": version.group(1) if version else None, "pages": pages,
            "javascript": has_js, "encrypted": has_enc,
            "embedded": embeds, "forms": forms, "auto_actions": actions,
            "compressed_object_streams": packed, "uris": uris[:200]}

def module_structure():
    print_header("Structure Parser — PE / ELF / ZIP / PDF")
    path = get_file_path()
    data = read_file_bytes(path)
    if data is None:
        return

    ftype, _ = detect_magic(data)
    print(color(f"\n  Detected: {ftype}\n", C.CYAN + C.BOLD))

    result: dict = {"file": path, "type": ftype}

    if data[:2] == b"MZ":
        result["pe"]  = _pe_parse(data)
    elif data[:4] == b"\x7fELF":
        result["elf"] = _elf_parse(data)
    elif data[:4] == b"PK\x03\x04":
        result["zip"] = _zip_parse(data)
    elif data[:4] == b"%PDF":
        result["pdf"] = _pdf_parse(data)
    else:
        print(color(f"  [–] No deep parser for: {ftype}", C.DIM))
        print(color("  Showing first 128 bytes:", C.DIM))
        for line in render_hex(data[:128]):
            print(line)

    export_results(result, f"ohex_structure_{Path(path).stem}")
