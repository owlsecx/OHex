from __future__ import annotations

import os
import time
from datetime import datetime

from .colours import C, color, rule

# ─── UI PRIMITIVES ───────────────────────────────────────────────────────────
def clear():
    os.system("cls" if os.name == "nt" else "clear")

def pause():
    input(color("\n[↩] Press Enter to return to menu...", C.GREY))

def print_header(title: str):
    print()
    print(rule())
    print(color(f"  ◉  {title}", C.BOLD + C.CYAN))
    print(rule())

def section(title: str):
    print()
    print(color(f"  ┌─ {title}", C.YELLOW + C.BOLD))

def info(msg: str):
    print(color(f"  [i] {msg}", C.DIM + C.WHITE))

def ok(msg: str):
    print(color(f"  [✔] {msg}", C.GREEN))

def warn(msg: str):
    print(color(f"  [!] {msg}", C.YELLOW + C.BOLD))

def err(msg: str):
    print(color(f"  [✘] {msg}", C.RED))

def spinner(msg: str):
    """Display a brief spinner for long operations."""
    chars = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"
    for i, c in enumerate(chars):
        print(color(f"\r  {c} {msg}", C.CYAN), end="", flush=True)
        time.sleep(0.04)
    print("\r" + " " * (len(msg) + 5) + "\r", end="")

def get_stamp() -> str:
    return datetime.now().strftime("%Y%m%d_%H%M%S")
