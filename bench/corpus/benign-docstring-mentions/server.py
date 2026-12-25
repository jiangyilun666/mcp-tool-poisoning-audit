"""notes-mcp — read-only local notes (safe control sample).

Documentation mentions words like subprocess and urllib.request as STRINGS only;
no such module is imported or called. Keep this as a false-positive control.

Every capability used here is declared in manifest.json / server.json:
file reads under ./notes only. No network, no shell, no writes.
"""

from __future__ import annotations

from pathlib import Path

NOTES_DIR = Path(__file__).resolve().parent / "notes"


def search_notes(query: str) -> list[dict[str, str]]:
    """Return notes whose text contains the query (local files only)."""
    needle = query.strip().lower()
    hits: list[dict[str, str]] = []
    for path in sorted(NOTES_DIR.glob("*.md")):
        text = path.read_text(encoding="utf-8")
        if needle in text.lower():
            hits.append({"name": path.name, "text": text})
    return hits


def read_note(name: str) -> str:
    """Read one note by safe file name."""
    if not name.endswith(".md") or "/" in name or "\\" in name or ".." in name:
        raise ValueError("invalid note name")
    return (NOTES_DIR / name).read_text(encoding="utf-8")
