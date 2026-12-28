"""FORNX-515/516 offline test-discovery check: every non-cargo test file is run by a workflow or listed with a reason.

Cargo tests are discovered by cargo itself. Python (`test_*.py`, `*_test.py`) and bats (`*.bats`) files are only run if
something invokes them, so a file no workflow mentions is silently never executed. This reads file names and workflow
text only (no network, no execution). "Mentioned" means the workflow text contains the file's path or module name; that
is a coarse static signal, not proof the job passes.

Usage: python3 scripts/check_test_discovery.py [repo-root]     (exit 0 = consistent, 1 = drift)
"""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

TEST_FILE = re.compile(r"(^|/)(test_[^/]*\.py|[^/]*_test\.py|[^/]*\.bats)$")

# Files not run by any workflow today, each with the reason. Removing an entry requires a workflow to run the file;
# adding a test file without either is a failure. The list shrinks as workflows are added.
KNOWN_UNEXECUTED = {
    ".claude/skills/credential-operations/scripts/test_canary_no_leak.py": "agent-skill self-test, run by hand",
    ".claude/skills/repo-scaffold/scripts/test_repo_scaffold.py": "agent-skill self-test, run by hand",
    "exec/fornax-host-trust-exec/review/test_real_home_review.py": "reviewer-tool test; no workflow runs it",
    "scripts/test_soak_262.py": "no workflow runs it (FX04-I04 / FORNX-262 soak evaluator tests)",
    "scripts/test_check_test_discovery.py": "this checker's own tests; no workflow runs them yet (ci.yml edit held)",
    "scripts/test_check_cli_daemon_contract.py": "FORNX-514 offline check (#395); no workflow runs it yet (ci.yml edit held)",
    "scripts/test_check_evidence_link_writers.py": "FORNX-514 offline check (#395); no workflow runs it yet (ci.yml edit held)",
    "scripts/test_check_published_migrations.py": "FORNX-514 offline check (#395); no workflow runs it yet (ci.yml edit held)",
    "scripts/test_workspace_exact_pins.py": "FORNX-516 T01 offline check; no workflow runs it yet (ci.yml edit held)",
    "tests/release-readiness/release_readiness.bats": "FORNX-234 fixture tests; no workflow runs it (FX04-I04)",
    "tests/release-readiness/release_readiness_signoff_binding.bats": "FORNX-516 T02/T03 cases; no workflow runs it yet (ci.yml edit held)",
    "tests/release-execute/release_execute.bats": "FX04-I04: release script tests are in no workflow (FORNX-516 T04)",
    "tests/release-post-verify/release_post_verify.bats": "FX04-I04: release script tests are in no workflow",
}


def tracked_files(root: Path) -> list[str]:
    """Tracked paths, falling back to a directory walk outside a git checkout."""
    try:
        out = subprocess.run(  # noqa: S603, S607 -- fixed git invocation, read-only
            ["git", "-C", str(root), "ls-files"], capture_output=True, text=True, check=True, timeout=30,
            stdin=subprocess.DEVNULL,
        ).stdout
        return out.splitlines()
    except (OSError, subprocess.SubprocessError):
        return sorted(p.relative_to(root).as_posix() for p in root.rglob("*") if p.is_file())


def discover(files: list[str]) -> list[str]:
    return sorted(f for f in files if TEST_FILE.search(f))


def without_comments(workflow_text: str) -> str:
    """Drop YAML comments so a TODO that names a test file does not count as running it."""
    return "\n".join(re.sub(r"(^|\s)#.*$", "", line) for line in workflow_text.splitlines())


def mentioned(test_file: str, workflow_text: str) -> bool:
    workflow_text = without_comments(workflow_text)
    module = Path(test_file).stem
    return test_file in workflow_text or re.search(rf"\b{re.escape(module)}\b", workflow_text) is not None


def check(files: list[str], workflow_text: str, known: dict[str, str] | None = None) -> list[str]:
    """Problems: an unmentioned test file with no reason, a stale reason, or a reason for an executed file."""
    known = KNOWN_UNEXECUTED if known is None else known
    tests = discover(files)
    problems = []
    for f in tests:
        run = mentioned(f, workflow_text)
        if not run and f not in known:
            problems.append(f"UNEXECUTED and unlisted: {f}")
        if run and f in known:
            problems.append(f"now executed, remove from KNOWN_UNEXECUTED: {f}")
    for f in sorted(known):
        if f not in tests:
            problems.append(f"stale exclusion (file absent): {f}")
    return problems


def workflow_text(root: Path) -> str:
    return "\n".join(p.read_text(encoding="utf-8") for p in sorted((root / ".github" / "workflows").glob("*.y*ml")))


def main(argv: list[str] | None = None) -> int:
    root = Path(argv[0]) if argv else Path(__file__).resolve().parent.parent
    problems = check(tracked_files(root), workflow_text(root))
    for problem in problems:
        print(f"DISCOVERY: {problem}")
    print(f"check_test_discovery: {len(discover(tracked_files(root)))} non-cargo test file(s), "
          f"{len(KNOWN_UNEXECUTED)} listed as unexecuted, {len(problems)} problem(s)")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
