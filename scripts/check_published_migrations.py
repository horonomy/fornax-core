"""FORNX-514 FX01-T04 (static, offline): a migration shipped in a release tag is never edited, removed or renamed.

sqlx refuses to open a database whose recorded migration checksum no longer matches, so editing a released migration
strands every upgraded user. This compares, byte for byte, each `crates/fornax-store/migrations/*` at every `v0.0.N`
release tag with the working tree. It uses read-only `git ls-tree`/`git show` only. With no release tag available
(a shallow clone) it reports NOT_EVALUATED (exit 2), never a pass. Opening a real old database file with
`Store::open` still needs a Rust test and a retained fixture; this is only the guard on the migration sources.

Usage: python3 scripts/check_published_migrations.py [repo-root]   (0 = ok, 1 = problem, 2 = NOT_EVALUATED)
"""

from __future__ import annotations

import hashlib
import re
import subprocess
import sys
from pathlib import Path

MIGRATIONS = "crates/fornax-store/migrations"
RELEASE_TAG = re.compile(r"v0\.0\.\d+")


def _git(root: Path, *args: str) -> bytes:
    return subprocess.run(  # noqa: S603, S607 -- fixed read-only git invocation
        ["git", "-C", str(root), *args], capture_output=True, stdin=subprocess.DEVNULL, timeout=60, check=False
    ).stdout


def release_tags(root: Path) -> list[str]:
    tags = _git(root, "tag", "--list", "v0.0.*").decode().split()
    return sorted((t for t in tags if RELEASE_TAG.fullmatch(t)), key=lambda t: int(t.rsplit(".", 1)[1]))


def migration_hashes(root: Path, rev: str | None) -> dict[str, str]:
    """{file name: sha256} at a git revision, or in the working tree when rev is None."""
    if rev is None:
        folder = root / MIGRATIONS
        return {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(folder.glob("*")) if p.is_file()}
    out = {}
    for path in _git(root, "ls-tree", "--name-only", rev, f"{MIGRATIONS}/").decode().split():
        out[path.rsplit("/", 1)[1]] = hashlib.sha256(_git(root, "show", f"{rev}:{path}")).hexdigest()
    return out


def check(root: Path) -> tuple[list[str], list[str]]:
    """(problems, tags checked)."""
    tags = release_tags(root)
    current = migration_hashes(root, None)
    problems = []
    for tag in tags:
        for name, digest in migration_hashes(root, tag).items():
            if name not in current:
                problems.append(f"{name}: shipped in {tag} but removed or renamed since")
            elif current[name] != digest:
                problems.append(f"{name}: shipped in {tag} but edited since")
    versions = [n.split("_", 1)[0] for n in current]
    if len(versions) != len(set(versions)):
        problems.append("duplicate migration version numbers in the working tree")
    return problems, tags


def main(argv: list[str] | None = None) -> int:
    root = Path(argv[0]) if argv else Path(__file__).resolve().parent.parent
    problems, tags = check(root)
    if not tags:
        print("NOT_EVALUATED: no v0.0.N release tag is available (shallow clone?); nothing was compared")
        return 2
    for p in problems:
        print(f"MIGRATION: {p}")
    print(f"check_published_migrations: compared {len(tags)} release tag(s), {len(problems)} problem(s)")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
