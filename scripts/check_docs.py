#!/usr/bin/env python3
"""Deterministic documentation checks for the Markdown in this repository.

1. Relative links: every `[text](path#anchor)` outside code must point at an
   existing file, and a `#anchor` into a Markdown file must match one of its
   headings (GitHub slug rules, approximated) or an explicit `<a id=...>`.
   External `http(s)` / `mailto` links are NOT checked (no network).
2. Fenced commands: every command in a fence tagged bash/sh/zsh/shell
   must match a rule in `scripts/docs_command_rules.json`, which assigns it a
   class. A command with no rule fails, so a new documented command has to be
   classified on purpose. Untagged fences are treated as output and skipped.
3. `--run BIN_DIR` (opt-in) executes ONLY commands whose rule class is
   `runnable-synthetic`, against the binaries in BIN_DIR, inside a throwaway
   HOME / FORNAX_HOME with a minimal environment (no inherited variables other
   than a fixed PATH), and checks the exit code. It never
   touches the real home directory and never runs any other class. A recipe or
   exercise that needs a live daemon, a model, the network, a build or an owner
   credential is classified, not run.

Exit 0 clean, 1 problems found, 2 the check cannot run.
Run from anywhere: `python3 -I scripts/check_docs.py [--run BIN_DIR]`.
"""
from __future__ import annotations

import json
import re
import shlex
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RULES = Path(__file__).resolve().parent / "docs_command_rules.json"
SKIP_DIRS = {"target", ".git", "node_modules", ".claude", ".codex", ".venv", "venv", "__pycache__", "dist", "build"}
SHELL_TAGS = {"bash", "sh", "zsh", "shell"}  # not console: its lines mix output with commands
CLASSES = {"runnable-synthetic", "needs-source-build", "owner-only", "needs-production", "illustrative"}
FENCE = re.compile(r"^\s*(```|~~~)\s*([\w-]*)")


def md_files(root: Path) -> list[Path]:
    """Tracked Markdown files (git ls-files); rglob fallback outside a checkout."""
    try:
        out = subprocess.run(
            ["git", "ls-files", "-z", "--", "*.md"], cwd=root, capture_output=True, check=True
        ).stdout.decode("utf-8")
        names = [n for n in out.split("\0") if n]
        if names:
            return sorted(
                root / n for n in names
                if (root / n).is_file() and not set(Path(n).parts) & SKIP_DIRS
            )
    except (OSError, subprocess.CalledProcessError):
        pass
    return sorted(
        p for p in root.rglob("*.md") if not set(p.relative_to(root).parts) & SKIP_DIRS
    )


def slug(heading: str) -> str:
    h = re.sub(r"`([^`]*)`", r"\1", heading).strip().lower()
    h = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", h)
    return re.sub(r"[^\w\- ]", "", h).replace(" ", "-")


def prose_lines(text: str):
    """Yield (line_number, line) for lines outside fenced code."""
    fence = None
    for n, line in enumerate(text.splitlines(), 1):
        m = FENCE.match(line)
        if m:
            fence = None if fence == m.group(1) else (fence or m.group(1))
            continue
        if fence is None:
            yield n, line


def anchors(text: str) -> set[str]:
    seen: dict[str, int] = {}
    found: set[str] = set()
    for _, line in prose_lines(text):
        m = re.match(r"#{1,6}\s+(.*?)\s*#*$", line)
        if m:
            s = slug(m.group(1))
            count = seen.get(s, 0)
            seen[s] = count + 1
            found.add(s if count == 0 else f"{s}-{count}")
    found.update(re.findall(r'<a\s+(?:name|id)="([^"]+)"', text))
    return found


def check_links(root: Path) -> list[str]:
    problems: list[str] = []
    cache: dict[Path, set[str]] = {}
    link = re.compile(r"(?<!!)\[[^\]]*\]\(([^)\s]+)(?:\s+\"[^\"]*\")?\)")
    for f in md_files(root):
        rel = f.relative_to(root)
        for n, line in prose_lines(f.read_text(encoding="utf-8", errors="replace")):
            for target in link.findall(re.sub(r"`[^`]*`", "", line)):
                if re.match(r"^(https?:|mailto:)", target):
                    continue
                path, _, frag = target.partition("#")
                dest = f if not path else (f.parent / path).resolve()
                if path and not dest.is_relative_to(root.resolve()):
                    problems.append(f"{rel}:{n}: link resolves outside the repository {target}")
                elif path and not dest.exists():
                    problems.append(f"{rel}:{n}: broken link path {target}")
                elif frag and dest.suffix == ".md" and dest.is_file():
                    found = cache.setdefault(dest, anchors(dest.read_text(encoding="utf-8", errors="replace")))
                    if frag.lower() not in found:
                        problems.append(f"{rel}:{n}: broken anchor {target}")
    return problems


HEREDOC = re.compile(r"<<-?\s*['\"]?(\w+)['\"]?")


def normalize(raw: str) -> str:
    """Drop a leading `$ `, a repo-relative build prefix and a trailing comment."""
    cmd = re.sub(r"^\$\s+", "", raw).strip()
    cmd = re.sub(r"^\./target/(?:debug|release)/", "", cmd)
    if "'" not in cmd and '"' not in cmd:
        cmd = re.sub(r"\s+#.*$", "", cmd)
    return cmd


def fenced_commands(root: Path) -> list[tuple[str, int, str]]:
    """(file, first line, command) for every command in a shell-tagged fence."""
    out: list[tuple[str, int, str]] = []
    for f in md_files(root):
        lines = f.read_text(encoding="utf-8", errors="replace").splitlines()
        i = 0
        while i < len(lines):
            m = FENCE.match(lines[i])
            if not m:
                i += 1
                continue
            j = i + 1
            while j < len(lines) and not lines[j].lstrip().startswith(m.group(1)):
                j += 1
            if m.group(2) in SHELL_TAGS:
                buf, start, heredoc = "", 0, None
                for k in range(i + 1, j):
                    s = lines[k].strip()
                    if heredoc is not None:  # body lines are data, not commands
                        heredoc = None if s == heredoc else heredoc
                        continue
                    if not buf and (not s or s.startswith("#")):
                        continue
                    start = start or k + 1
                    if s.endswith("\\"):
                        buf += s[:-1] + " "
                        continue
                    cmd = normalize(buf + s)
                    here = HEREDOC.search(cmd)
                    heredoc = here.group(1) if here else None
                    out.append((str(f.relative_to(root)), start, cmd))
                    buf, start = "", 0
                if buf:  # fence ends on a continuation line: keep the command
                    out.append((str(f.relative_to(root)), start, normalize(buf)))
            i = j + 1
    return out


def load_rules(path: Path = RULES) -> list[dict]:
    rules = json.loads(path.read_text())["rules"]
    for r in rules:
        if r["class"] not in CLASSES:
            raise ValueError(f"rule {r['pattern']!r} has unknown class {r['class']!r}")
        re.compile(r["pattern"])
    return rules


def classify(cmd: str, rules: list[dict]) -> dict | None:
    for r in rules:
        if re.search(r["pattern"], cmd):
            return r
    return None


def check_commands(root: Path, rules: list[dict]) -> list[str]:
    return [
        f"{f}:{n}: command has no rule in docs_command_rules.json: {cmd[:80]}"
        for f, n, cmd in fenced_commands(root)
        if classify(cmd, rules) is None
    ]


def run_synthetic(root: Path, rules: list[dict], bin_dir: Path, ran: list[str] | None = None) -> list[str]:
    problems: list[str] = []
    done: set[str] = set()
    ran = [] if ran is None else ran
    with tempfile.TemporaryDirectory(prefix="check-docs-") as tmp:
        home = Path(tmp)
        (home / ".claude").mkdir()
        (home / "fornax-home").mkdir()
        env = {
            "PATH": f"{bin_dir}:/usr/bin:/bin",
            "HOME": str(home),
            "FORNAX_HOME": str(home / "fornax-home"),
            "FORNAX_CLOUD_SYNC_ENABLED": "0",
        }
        for f, n, cmd in fenced_commands(root):
            rule = classify(cmd, rules)
            if rule is None or rule["class"] != "runnable-synthetic" or cmd in done:
                continue
            done.add(cmd)
            if re.search(r"[|&;<>$`]", cmd):
                problems.append(f"{f}:{n}: runnable rule matches a command with shell syntax: {cmd}")
                continue
            try:
                p = subprocess.run(
                    shlex.split(cmd, comments=True), env=env, cwd=home, stdin=subprocess.DEVNULL,
                    capture_output=True, text=True, timeout=30,
                )
            except (OSError, subprocess.TimeoutExpired) as exc:
                problems.append(f"{f}:{n}: could not run {cmd!r}: {exc}")
                continue
            ran.append(f"{cmd} -> exit {p.returncode}")
            want = rule.get("expect_exit", 0)
            if p.returncode != want:
                problems.append(f"{f}:{n}: {cmd!r} exited {p.returncode}, expected {want}")
    return problems


def main(argv: list[str], root: Path = ROOT, rules_path: Path = RULES) -> int:
    try:
        rules = load_rules(rules_path)
        problems = check_links(root) + check_commands(root, rules)
        if "--run" in argv:
            ran: list[str] = []
            problems += run_synthetic(root, rules, Path(argv[argv.index("--run") + 1]).resolve(), ran)
            print(f"ran {len(ran)} runnable-synthetic command(s):", *ran, sep="\n  ")
    except (OSError, ValueError, KeyError, IndexError, json.JSONDecodeError, re.error) as exc:
        print(f"check cannot run: {exc}", file=sys.stderr)
        return 2
    for p in problems:
        print(f"docs: {p}", file=sys.stderr)
    if not problems:
        print("docs check: relative links resolve and every fenced command is classified")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
