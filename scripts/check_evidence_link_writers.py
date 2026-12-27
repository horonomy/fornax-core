"""FORNX-514 FX01-T01 / FX02-T05 premise check (static, offline): who writes `claim_evidence_links` outside tests?

The receipt and corpus end-to-end tests seed that table by hand (`Store::insert_evidence_link`); if no production code path
ever calls it, those tests prove nothing about a real session (FX01-I01, FX02-I03). This lists the callers of
`insert_evidence_link(` that are NOT in a `tests/` directory and NOT after the file's `#[cfg(test)]` module marker.
It is a source-text approximation, not a call graph; it only reports, it never edits.

Usage: python3 scripts/check_evidence_link_writers.py [repo-root]   (prints writers; exit 0 always; see the test for the pin)
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

CALL = re.compile(r"\binsert_evidence_link\s*\(")
DEFINITION = re.compile(r"\bfn\s+insert_evidence_link\b")
TEST_MARK = re.compile(r"^\s*#\[cfg\(test\)\]", re.M)


def production_writers(files: dict[str, str]) -> list[str]:
    """`path:line` of each production call, given {path: text}."""
    found = []
    for path, text in sorted(files.items()):
        if "/tests/" in f"/{path}" or path.endswith("_test.rs"):
            continue
        marker = TEST_MARK.search(text)
        limit = marker.start() if marker else len(text)
        for m in CALL.finditer(text[:limit]):
            line_start = text.rfind("\n", 0, m.start()) + 1
            line_end = text.find("\n", m.start())
            if DEFINITION.search(text[line_start : line_end if line_end != -1 else len(text)]):
                continue
            found.append(f"{path}:{text.count(chr(10), 0, m.start()) + 1}")
    return found


def load(root: Path) -> dict[str, str]:
    return {
        p.relative_to(root).as_posix(): p.read_text(encoding="utf-8")
        for p in sorted((root / "crates").rglob("*.rs"))
        if "target" not in p.relative_to(root).parts
    }


def main(argv: list[str] | None = None) -> int:
    root = Path(argv[0]) if argv else Path(__file__).resolve().parent.parent
    writers = production_writers(load(root))
    for w in writers:
        print(f"WRITER: {w}")
    print(f"check_evidence_link_writers: {len(writers)} production caller(s) of insert_evidence_link")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
