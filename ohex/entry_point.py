from __future__ import annotations

from .interrupt import single_interrupt
import sys

from .colours import C, color
from .menu import main_menu
from .cli import _parse_args, _quick_analyze
from .ui_primitives import err


def main() -> None:
    single_interrupt()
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
    try:
        main_menu()
    except (KeyboardInterrupt, EOFError):
        print(color("\n\n[!] Interrupted — exiting cleanly.\n", C.YELLOW))
