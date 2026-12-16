from __future__ import annotations

from typing import Optional

from .colours import C, color

# ─── HEX RENDERER ────────────────────────────────────────────────────────────
def render_hex(data: bytes, offset: int = 0, width: int = 16,
               highlight: Optional[set] = None, style: str = "classic") -> list[str]:
    """
    Render bytes as a formatted hex dump with ASCII sidebar.
    style: 'classic' | 'compact'
    """
    highlight = highlight or set()
    lines: list[str] = []
    for i in range(0, len(data), width):
        chunk    = data[i : i + width]
        addr     = color(f"{offset + i:08X}", C.CYAN)
        hex_parts: list[str] = []
        asc_parts: list[str] = []
        for j, b in enumerate(chunk):
            abs_off = offset + i + j
            hx      = f"{b:02X}"
            ch      = chr(b) if 0x20 <= b < 0x7F else "·"
            if abs_off in highlight:
                hex_parts.append(color(hx, C.BG_RED + C.WHITE + C.BOLD))
                asc_parts.append(color(ch, C.BG_RED + C.WHITE + C.BOLD))
            elif b == 0x00:
                hex_parts.append(color(hx, C.GREY))
                asc_parts.append(color(ch, C.GREY))
            elif 0x20 <= b < 0x7F:
                hex_parts.append(color(hx, C.WHITE))
                asc_parts.append(color(ch, C.GREEN))
            elif b in (0x0A, 0x0D, 0x09):
                hex_parts.append(color(hx, C.MAGENTA))
                asc_parts.append(color("↵", C.MAGENTA))
            elif b >= 0x80:
                hex_parts.append(color(hx, C.BLUE))
                asc_parts.append(color(ch, C.DIM))
            else:
                hex_parts.append(color(hx, C.YELLOW))
                asc_parts.append(color(ch, C.DIM))
            if j == 7:
                hex_parts.append(" ")
        # Padding for incomplete last line
        pad = width - len(chunk)
        hex_str = " ".join(hex_parts) + "   " * pad + (" " if pad > 8 else "")
        asc_str = "".join(asc_parts)
        lines.append(f"  {addr}  {hex_str}  {color('│', C.DIM)} {asc_str}")
    return lines

def hex_header(width: int = 16) -> str:
    col_labels = " ".join(f"{i:02X}" for i in range(width))
    mid = col_labels[:24] + "  " + col_labels[24:]  # gap at byte 8
    return color(f"  {'OFFSET':10}  {mid}   │ ASCII", C.DIM + C.GREY)
