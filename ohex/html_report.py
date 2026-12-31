from __future__ import annotations

import html
import json
from typing import Any

from .htmlkit import html_chip, html_page, html_search, html_table
from .identity_constants import __author__, __site__, __version__

# ─── HTML REPORT ─────────────────────────────────────────────────────────────


def _name(key: str) -> str:
    return key.replace("_", " ").capitalize()


def _cell(key: str, value: Any) -> Any:
    if key == "state":
        return html_chip(value, "ok" if value == "complete" else "high"), "n"
    return json.dumps(value, default=str) if isinstance(value, (dict, list)) else str(value)


def _part(name: str, value: Any) -> str:
    title = html.escape(_name(name))
    if isinstance(value, dict):
        if any(isinstance(v, (dict, list)) for v in value.values()):
            return "".join(_part(k, v) for k, v in value.items() if v)
        return f"<h2>{title}</h2>" + html_table(["Name", "Value"], [[_name(str(k)), str(v)] for k, v in value.items()]) if value else ""
    if not value:
        return ""
    if all(isinstance(i, dict) for i in value):
        keys = list(dict.fromkeys(k for i in value for k in i))
        return f"<h2>{title} ({len(value)})</h2>" + html_table(
            [_name(k) for k in keys], [[_cell(k, i.get(k, "")) for k in keys] for i in value[:5000]])
    return f"<h2>{title} ({len(value)})</h2>" + html_table(["Value"], [[str(i)] for i in value[:5000]])


def report_page(data: dict) -> str:
    """Self-contained page for the result of any module; everything from the file is escaped."""
    facts = [[_name(k), str(v)] for k, v in data.items() if not isinstance(v, (dict, list))]
    parts = "".join(_part(k, v) for k, v in data.items() if isinstance(v, (dict, list)))
    source = str(data.get("file") or data.get("original") or data.get("file1") or "")
    body = html_table(["Name", "Value"], facts, find=True) + parts
    return html_page("OHex", __version__, f"{__author__} · {__site__}", "binary analysis", [("File", source)], html_search("Filter…") + body)
