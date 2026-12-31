from __future__ import annotations

from .html_report import report_page
import json
from datetime import datetime

from .colours import C, color
from .identity_constants import __version__
from .ui_primitives import err, get_stamp, ok

# ─── EXPORT ENGINE ───────────────────────────────────────────────────────────
def export_results(data: dict, prefix: str = "ohex"):
    print()
    choice = input(color("  [?] Export? [H]TML / [J]SON / [T]XT / [N]one: ", C.YELLOW)).strip().upper()
    stamp  = get_stamp()
    if choice == "H":
        fname = f"{prefix}_{stamp}.html"
        try:
            with open(fname, "w", encoding="utf-8") as f:
                f.write(report_page(data))
            ok(f"HTML saved: {fname}")
        except OSError as e:
            err(f"Export failed: {e}")
    elif choice == "J":
        fname = f"{prefix}_{stamp}.json"
        try:
            with open(fname, "w", encoding="utf-8") as f:
                json.dump(data, f, indent=2, ensure_ascii=False, default=str)
            ok(f"JSON saved: {fname}")
        except OSError as e:
            err(f"Export failed: {e}")
    elif choice == "T":
        fname = f"{prefix}_{stamp}.txt"
        try:
            with open(fname, "w", encoding="utf-8") as f:
                def _write(d: dict, indent: int = 0):
                    for k, v in d.items():
                        if isinstance(v, dict):
                            f.write("  " * indent + f"[{k}]\n")
                            _write(v, indent + 1)
                        elif isinstance(v, list):
                            f.write("  " * indent + f"{k}:\n")
                            for item in v[:500]:
                                f.write("  " * (indent + 1) + f"- {item}\n")
                        else:
                            f.write("  " * indent + f"{k}: {v}\n")
                f.write(f"OHex v{__version__} — Export\n")
                f.write(f"Generated: {datetime.now().isoformat()}\n")
                f.write("─" * 80 + "\n\n")
                _write(data)
            ok(f"TXT saved: {fname}")
        except OSError as e:
            err(f"Export failed: {e}")
