from __future__ import annotations

import signal
import sys

from . import colours as clr
from .colours import C, color
from .menu import main_menu
from .cli import _parse_args, _quick_analyze
from .ui_primitives import err


# ─── SIGNAL HANDLER ──────────────────────────────────────────────────────────
def _sig_handler(sig, frame):
    print(color("\n\n[!] Interrupted — exiting cleanly.\n", C.YELLOW))
    sys.exit(0)

signal.signal(signal.SIGINT,  _sig_handler)
signal.signal(signal.SIGTERM, _sig_handler)


def main() -> None:
    args = _parse_args()
    mode = None
    if args.info:
        mode = "info"
    elif args.hash:
        mode = "hash"
    elif args.entropy:
        mode = "entropy"
    elif args.carve:
        mode = "carve"
    if mode:
        if not args.file:
            err("FILE required for --info/--hash/--entropy/--carve")
            sys.exit(2)
        sys.exit(_quick_analyze(args.file, mode))
    main_menu()
