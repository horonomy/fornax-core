#!/usr/bin/env python3
"""Validate public-product.json against facts this repository already owns (HORO-2648).

public-product.json is the one place Fornax publishes its public identity for
downstream registries. It is checked against the README title (name), the
README versions paragraph (maturity "experimental" while it says Developer
Preview), Cargo.toml `repository` (github_url, which may be null = the public
repo is deliberately not linked from the company listing) and the newest
vX.Y.Z git tag. This repository has no manifest that owns the product URLs, so
canonical_url and docs_url are only checked for shape (https, horonom.com
family); the registry snapshot check and the live-site check own their truth.
Run with tags fetched. Exit 0 consistent, 1 drift, 2 cannot run.
"""
from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MATURITY = {"experimental", "beta", "release_candidate", "available"}
REQUIRED = ("schema_version", "id", "name", "public", "maturity", "canonical_url", "docs_url", "github_url", "latest_published_tag")


def release_tags(root: Path) -> list[str]:
    out = subprocess.run(["git", "tag", "-l", "v*"], cwd=root, capture_output=True, text=True, check=True).stdout.split()
    tags = [t for t in out if re.fullmatch(r"v\d+\.\d+\.\d+", t)]
    return sorted(tags, key=lambda t: tuple(int(p) for p in t[1:].split(".")))


def check(root: Path, tags: list[str]) -> list[str]:
    product = json.loads((root / "public-product.json").read_text(encoding="utf-8"))
    readme = (root / "README.md").read_text(encoding="utf-8")
    cargo = (root / "Cargo.toml").read_text(encoding="utf-8")
    problems = [f"public-product.json is missing {k}" for k in REQUIRED if k not in product]
    if problems:
        return problems
    if product["maturity"] not in MATURITY:
        problems.append(f"maturity {product['maturity']!r} is not one of {sorted(MATURITY)}")
    prose = re.sub(r"^```.*?^```", "", readme, flags=re.M | re.S)
    title = re.search(r"^#\s+(.+?)\s*$", prose, re.M)
    if not title or title.group(1) != product["name"]:
        problems.append(f"name {product['name']!r} differs from the README title {title.group(1) if title else None!r}")
    for key in ("canonical_url", "docs_url"):
        host = re.fullmatch(r"https://([a-z0-9.-]+)(?:/.*)?", product[key])
        if not host or not (host.group(1) == "horonom.com" or host.group(1).endswith(".horonom.com")):
            problems.append(f"{key} {product[key]!r} is not an https horonom.com URL")
    repo = re.search(r'^repository\s*=\s*"([^"]+)"', cargo, re.M)
    if product["github_url"] is not None and (not repo or repo.group(1) != product["github_url"]):
        problems.append(f"github_url {product['github_url']!r} differs from Cargo.toml repository {repo.group(1) if repo else None!r}")
    if product["maturity"] == "experimental" and not re.search(r"\(Developer Preview\)", readme):
        problems.append("maturity is experimental but the README versions paragraph does not say (Developer Preview)")
    newest = tags[-1] if tags else None
    if product["latest_published_tag"] != newest:
        problems.append(f"latest_published_tag {product['latest_published_tag']!r} differs from the newest tag {newest!r}")
    return problems


def main() -> int:
    try:
        problems = check(ROOT, release_tags(ROOT))
    except (OSError, ValueError, KeyError, TypeError, AttributeError, subprocess.CalledProcessError) as exc:
        print(f"check cannot run: {exc}", file=sys.stderr)
        return 2
    for p in problems:
        print(f"drift: {p}", file=sys.stderr)
    if not problems:
        print("public-product.json agrees with README, Cargo.toml and tags")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
