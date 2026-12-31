from __future__ import annotations

import unicodedata

from .extent import file_extent

# ─── MAGIC SIGNATURES DATABASE ───────────────────────────────────────────────
MAGIC_DB: list[tuple[bytes, str, str]] = [
    # ── Images ────────────────────────────────────────────────
    (b'\xff\xd8\xff',              "JPEG Image",              ".jpg"),
    (b'\x89PNG\r\n\x1a\n',        "PNG Image",               ".png"),
    (b'GIF87a',                    "GIF Image (87a)",         ".gif"),
    (b'GIF89a',                    "GIF Image (89a)",         ".gif"),
    (b'BM',                        "BMP Image",               ".bmp"),
    (b'II*\x00',                   "TIFF (Little-Endian)",    ".tif"),
    (b'MM\x00*',                   "TIFF (Big-Endian)",       ".tif"),
    (b'RIFF',                      "RIFF Container",          ".riff"),
    (b'WEBP',                      "WebP Image",              ".webp"),
    (b'\x00\x00\x01\x00',         "ICO Icon",                ".ico"),
    (b'\x00\x00\x02\x00',         "CUR Cursor",              ".cur"),
    # ── Audio / Video ─────────────────────────────────────────
    (b'ID3',                       "MP3 Audio (ID3 tag)",     ".mp3"),
    (b'\xff\xfb',                  "MP3 Audio",               ".mp3"),
    (b'\xff\xf3',                  "MP3 Audio",               ".mp3"),
    (b'\xff\xf2',                  "MP3 Audio",               ".mp3"),
    (b'fLaC',                      "FLAC Audio",              ".flac"),
    (b'OggS',                      "OGG Container",           ".ogg"),
    (b'\x1aE\xdf\xa3',            "Matroska/WebM Video",      ".mkv"),
    (b'\x00\x00\x00\x18ftypmp4',  "MP4 Video",               ".mp4"),
    (b'\x00\x00\x00\x20ftypiso',  "MP4 Video (ISO)",         ".mp4"),
    (b'FLV\x01',                   "Flash Video",             ".flv"),
    # ── Documents ─────────────────────────────────────────────
    (b'%PDF',                      "PDF Document",            ".pdf"),
    (b'PK\x03\x04',               "ZIP / Office Archive",    ".zip"),
    (b'PK\x05\x06',               "Empty ZIP",               ".zip"),
    (b'\xd0\xcf\x11\xe0',         "OLE2 (Office 97–2003)",   ".doc"),
    (b'<!DOCTYPE',                 "HTML Document",           ".html"),
    (b'<html',                     "HTML Document",           ".html"),
    (b'<!doctype',                 "HTML Document",           ".html"),
    (b'<?xml',                     "XML Document",            ".xml"),
    # ── Executables ───────────────────────────────────────────
    (b'\x7fELF',                   "ELF Executable (Linux)",  ".elf"),
    (b'MZ',                        "PE Executable (Windows)", ".exe"),
    (b'\xca\xfe\xba\xbe',         "Mach-O Fat Binary",       ""),
    (b'\xfe\xed\xfa\xce',         "Mach-O 32-bit",           ""),
    (b'\xfe\xed\xfa\xcf',         "Mach-O 64-bit",           ""),
    (b'\xce\xfa\xed\xfe',         "Mach-O 32-bit (LE)",      ""),
    (b'\xcf\xfa\xed\xfe',         "Mach-O 64-bit (LE)",      ""),
    # ── Archives ──────────────────────────────────────────────
    (b'\x1f\x8b',                  "GZIP Archive",            ".gz"),
    (b'BZh',                       "BZIP2 Archive",           ".bz2"),
    (b'\xfd7zXZ\x00',             "XZ Archive",              ".xz"),
    (b'Rar!\x1a\x07',             "RAR Archive",             ".rar"),
    (b'7z\xbc\xaf\x27\x1c',      "7-Zip Archive",           ".7z"),
    (b'\x04\x22\x4d\x18',         "LZ4 Frame",               ".lz4"),
    (b'\x28\xb5\x2f\xfd',         "Zstandard Archive",       ".zst"),
    # ── Databases ─────────────────────────────────────────────
    (b'SQLite format 3',           "SQLite Database",         ".db"),
    # ── Scripts / Text ────────────────────────────────────────
    (b'#!/bin/sh',                 "POSIX Shell Script",      ".sh"),
    (b'#!/bin/bash',               "Bash Script",             ".sh"),
    (b'#!/usr/bin/env python',     "Python Script",           ".py"),
    (b'#!/usr/bin/python',         "Python Script",           ".py"),
    (b'#!/usr/bin/env node',       "Node.js Script",          ".js"),
    (b'<?php',                     "PHP Script",              ".php"),
    # ── Crypto / Keys ─────────────────────────────────────────
    (b'-----BEGIN OPENSSH',        "OpenSSH Private Key",     ".pem"),
    (b'-----BEGIN RSA PRIVATE',    "RSA Private Key",         ".pem"),
    (b'-----BEGIN EC PRIVATE',     "EC Private Key",          ".pem"),
    (b'-----BEGIN CERTIFICATE',    "X.509 Certificate",       ".crt"),
    (b'-----BEGIN',                "PEM File",                ".pem"),
    # ── Fonts ─────────────────────────────────────────────────
    (b'\x00\x01\x00\x00',         "TrueType Font",           ".ttf"),
    (b'OTTO',                      "OpenType Font (CFF)",     ".otf"),
    (b'wOFF',                      "WOFF Font",               ".woff"),
    (b'wOF2',                      "WOFF2 Font",              ".woff2"),
    # ── Misc ──────────────────────────────────────────────────
    (b'\xca\xfe\xba\xbe',         "Java Class File",         ".class"),
    (b'\x25\x21\x50\x53',         "PostScript Document",     ".ps"),
    (b'\x1f\x9d',                  "Compress (.Z) Archive",   ".Z"),
    (b'CAFEBABE',                  "Java Class (hex literal)", ".class"),
    (b'#!',                        "Script (shebang)",        ".sh"),
]

_RIFF = {b"WAVE": ("WAV Audio", ".wav"), b"AVI ": ("AVI Video", ".avi"), b"WEBP": ("WebP Image", ".webp")}

# other names for the same content: no sign of a hidden type
_SAME_TYPE = {
    ".jpg": {".jpeg", ".jpe", ".jfif"}, ".tif": {".tiff"}, ".html": {".htm", ".xhtml"}, ".ogg": {".oga", ".ogv", ".opus"},
    ".mkv": {".webm", ".mka"}, ".mp4": {".m4a", ".m4v", ".mov", ".3gp"}, ".gz": {".tgz", ".svgz"}, ".bz2": {".tbz2"}, ".xz": {".txz"},
    ".zip": {".docx", ".xlsx", ".pptx", ".odt", ".ods", ".odp", ".jar", ".war", ".apk", ".epub", ".xpi", ".whl", ".ipa", ".docm", ".xlsm"},
    ".doc": {".xls", ".ppt", ".msi", ".msg", ".dot", ".xlt"}, ".exe": {".dll", ".sys", ".ocx", ".scr", ".efi", ".cpl", ".mui"},
    ".elf": {".so", ".o", ".ko", ".bin", ".out", ".a"}, ".db": {".sqlite", ".sqlite3", ".db3"}, ".pem": {".key", ".crt", ".cer"},
    ".crt": {".pem", ".cer"}, ".xml": {".svg", ".xsd", ".xsl", ".rss", ".plist", ".gpx", ".kml", ".xhtml", ".html"},
    ".ps": {".eps", ".ai"}, ".ttf": {".tte", ".ttc"}, ".sh": {".py", ".pl", ".rb", ".bash", ".js", ".php"},
}


def extension_fits(expected: str, actual: str) -> bool:
    """True when the name of the file is normal for its content."""
    if not expected or not actual or expected == actual or expected == ".txt":
        return True
    if actual.startswith(".so") or actual[1:].isdigit():          # libx.so.6
        return expected == ".elf"
    return actual in _SAME_TYPE.get(expected, ())


def detect_magic(data: bytes) -> tuple[str, str]:
    if data[:4] == b"RIFF" and bytes(data[8:12]) in _RIFF:
        return _RIFF[bytes(data[8:12])]
    if data[4:8] == b"ftyp":
        return "MP4 / QuickTime Video", ".mp4"
    if data[:4] == b"\xca\xfe\xba\xbe" and len(data) > 8 and int.from_bytes(data[6:8], "big") >= 45:
        return "Java Class File", ".class"
    for sig, ftype, ext in MAGIC_DB:
        if data[:len(sig)] == sig:
            if len(sig) == 2 and sig in (b"BM", b"MZ") and not file_extent(data, 0, {b"BM": "bmp", b"MZ": "pe"}[sig]):
                if sig == b"BM":
                    continue
                return "DOS / MZ Program", ".exe"
            return ftype, ext
    # Fallback: check for UTF-8 / plain text
    try:
        sample = data[:512].decode("utf-8")
        if all(unicodedata.category(c) not in ("Cs",) for c in sample if c.isprintable()):
            return "UTF-8 Text / Plain Text", ".txt"
    except UnicodeDecodeError:
        pass
    return "Unknown Binary", ""
