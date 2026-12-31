from __future__ import annotations

import os
import re
import shutil
import sys
from typing import Optional

# ─── TERMINAL CAPABILITY DETECTION ──────────────────────────────────────────
def _supports_color() -> bool:
    if os.environ.get("NO_COLOR"):
        return False
    if not hasattr(sys.stdout, "isatty"):
        return False
    if not sys.stdout.isatty():
        return os.environ.get("FORCE_COLOR", "0") != "0"
    term = os.environ.get("TERM", "")
    return "color" in term or term in ("xterm", "xterm-256color", "screen",
                                        "screen-256color", "linux", "rxvt-unicode")

_COLOR_ENABLED = _supports_color()
_TERM_WIDTH    = shutil.get_terminal_size((100, 40)).columns

# ─── COLOR ENGINE ────────────────────────────────────────────────────────────
class C:
    RED     = "\033[91m"
    GREEN   = "\033[92m"
    YELLOW  = "\033[93m"
    CYAN    = "\033[96m"
    WHITE   = "\033[97m"
    BOLD    = "\033[1m"
    RESET   = "\033[0m"
    MAGENTA = "\033[95m"
    BLUE    = "\033[94m"
    DIM     = "\033[2m"
    ORANGE  = "\033[38;5;214m"
    ULINE   = "\033[4m"
    BLINK   = "\033[5m"
    GREY    = "\033[90m"
    BG_RED  = "\033[41m"
    BG_CYAN = "\033[46m"
    ITALIC  = "\033[3m"

# Strip ANSI codes for file export
_ANSI_RE = re.compile(r'\x1B(?:[@-Z\\-_]|\[[0-?]*[ -/]*[@-~])')

def color(text: str, *codes: str) -> str:
    if not _COLOR_ENABLED:
        return str(text)
    return "".join(codes) + str(text) + C.RESET

def strip_ansi(text: str) -> str:
    return _ANSI_RE.sub("", text)

def rule(char: str = "─", width: Optional[int] = None, clr: str = C.CYAN) -> str:
    w = width or min(_TERM_WIDTH, 100)
    return color(char * w, clr)
