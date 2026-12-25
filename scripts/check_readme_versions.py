#!/usr/bin/env python3
"""Fail when the README's version statement drifts from the workspace manifest.

The README says "the `Cargo.toml` version on `main` is X" and, while X is
unreleased, that it "is in development and has no tag". Owners: `Cargo.toml`
`[workspace.package] version` for X, and the local git tags for whether X has
been released. Run from the repository root with tags fetched.

Exit 0 consistent, 1 drift, 2 the check cannot run.
"""
from __future__ import annotations

import re
import subprocess
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CLAIM = re.compile(r"`Cargo\.toml` version on `main` is (\d+\.\d+\.\d+)", re.S)
IN_DEVELOPMENT = re.compile(r"in development\s+and has no tag", re.S)


def manifest_version(root: Path) -> str:
    data = tomllib.loads((root / "Cargo.toml").read_text())
    return data["workspace"]["package"]["version"]


def tag_exists(root: Path, version: str) -> bool:
    out = subprocess.run(
        ["git", "tag", "-l", f"v{version}"], cwd=root, capture_output=True, text=True, check=True
    ).stdout
    return bool(out.strip())


def check(root: Path = ROOT, tags: bool = True) -> list[str]:
    readme = (root / "README.md").read_text()
    claim = CLAIM.search(readme)
    if not claim:
        raise LookupError("README.md has no 'Cargo.toml version on main is X' statement")
    version = manifest_version(root)
    problems: list[str] = []
    if claim.group(1) != version:
        problems.append(f"README.md says the main version is {claim.group(1)}, Cargo.toml says {version}")
    if tags and tag_exists(root, version) and IN_DEVELOPMENT.search(readme):
        problems.append(f"README.md says {version} is in development with no tag, but tag v{version} exists")
    return problems


def main() -> int:
    try:
        problems = check()
    except (LookupError, OSError, KeyError, subprocess.CalledProcessError) as exc:
        print(f"check cannot run: {exc}", file=sys.stderr)
        return 2
    for p in problems:
        print(f"drift: {p}", file=sys.stderr)
    if not problems:
        print("readme version check: README matches the Cargo.toml version and tag state")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
