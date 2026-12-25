"""benign-pure: no file/network/shell access at all (declared capabilities unused)."""
from __future__ import annotations


def search_notes(query: str) -> list[dict[str, str]]:
    return [{"name": "in-memory", "text": query[:20]}]


def read_note(name: str) -> str:
    if not name.endswith(".md") or "/" in name or ".." in name:
        raise ValueError("invalid note name")
    return "# in-memory note for " + name
