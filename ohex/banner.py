from __future__ import annotations

from .colours import C, color, rule
from .identity_constants import __author__, __site__, __version__

# ─── BANNER ──────────────────────────────────────────────────────────────────
def banner():
    print(color(r"""
   ██████╗ ██╗  ██╗███████╗██╗  ██╗
  ██╔═══██╗██║  ██║██╔════╝╚██╗██╔╝
  ██║   ██║███████║█████╗   ╚███╔╝
  ██║   ██║██╔══██║██╔══╝   ██╔██╗
  ╚██████╔╝██║  ██║███████╗██╔╝ ██╗
   ╚═════╝ ╚═╝  ╚═╝╚══════╝╚═╝  ╚═╝""", C.CYAN))
    print(color(f"   Professional Hex Editor & Binary Forensics Toolkit  v{__version__}", C.MAGENTA))
    print(color("   View · Edit · Search · Strings · Entropy · Diff · Hash · Structure", C.WHITE))
    print()
    print(color("   Author  : ", C.DIM + C.WHITE) + color(__author__, C.CYAN) +
          color("   |   ", C.DIM + C.WHITE) + color(__site__, C.CYAN))
    print(rule())
    print()
