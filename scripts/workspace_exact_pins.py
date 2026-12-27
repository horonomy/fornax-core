"""FORNX-516 FX04-T01 (offline part): exact-pinned (`=x.y.z`) crates must agree across the workspace.

Two crates pinning the same package to different exact versions cannot both resolve (rustix =1.1.5 vs
=1.1.6 once left main unresolvable). This reads Cargo.toml and Cargo.lock text only; no cargo, no network.
"""

from __future__ import annotations

import sys
import tomllib
from collections import defaultdict
from pathlib import Path

DEP_TABLES = ("dependencies", "dev-dependencies", "build-dependencies")


def _tables(doc: dict) -> list[dict]:
    found = [doc.get(t, {}) for t in DEP_TABLES]
    found.append(doc.get("workspace", {}).get("dependencies", {}))
    for target in doc.get("target", {}).values():
        found.extend(target.get(t, {}) for t in DEP_TABLES)
    return found


def exact_pins(manifests: dict[str, str]) -> dict[str, dict[str, set[str]]]:
    """{package: {exact_version: {manifest paths}}} from manifest text keyed by path."""
    pins: dict[str, dict[str, set[str]]] = defaultdict(lambda: defaultdict(set))
    for path, text in manifests.items():
        for table in _tables(tomllib.loads(text)):
            for key, spec in table.items():
                version = spec if isinstance(spec, str) else spec.get("version") if isinstance(spec, dict) else None
                if isinstance(version, str) and version.startswith("="):
                    name = spec.get("package", key) if isinstance(spec, dict) else key
                    pins[name][version.lstrip("= ")].add(path)
    return pins


def conflicts(manifests: dict[str, str], lock_text: str | None = None) -> list[str]:
    """Human-readable problems: a package pinned to two exact versions, or a pin the lock file disagrees with."""
    problems = []
    pins = exact_pins(manifests)
    for name, versions in sorted(pins.items()):
        if len(versions) > 1:
            detail = "; ".join(f"={v} in {sorted(p)}" for v, p in sorted(versions.items()))
            problems.append(f"{name} has conflicting exact pins: {detail}")
    if lock_text is not None:
        locked: dict[str, set[str]] = defaultdict(set)
        for pkg in tomllib.loads(lock_text).get("package", []):
            locked[pkg["name"]].add(pkg["version"])
        for name, versions in sorted(pins.items()):
            if len(versions) == 1 and locked.get(name) and not set(versions) <= locked[name]:
                problems.append(f"{name} is pinned ={next(iter(versions))} but Cargo.lock holds {sorted(locked[name])}")
    return problems


def load_workspace(root: Path) -> tuple[dict[str, str], str | None]:
    manifests = {
        p.relative_to(root).as_posix(): p.read_text(encoding="utf-8")
        for p in sorted(root.rglob("Cargo.toml"))
        if "target" not in p.relative_to(root).parts
    }
    lock = root / "Cargo.lock"
    return manifests, lock.read_text(encoding="utf-8") if lock.is_file() else None


def main(argv: list[str] | None = None) -> int:
    root = Path(argv[0]) if argv else Path(__file__).resolve().parent.parent
    manifests, lock = load_workspace(root)
    problems = conflicts(manifests, lock)
    for problem in problems:
        print(f"CONFLICT: {problem}")
    print(f"workspace_exact_pins: {len(manifests)} manifests, {len(problems)} problem(s)")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
