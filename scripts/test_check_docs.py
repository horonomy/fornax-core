import io
import json
import os
import stat
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import check_docs as c

RULES = [
    {"class": "runnable-synthetic", "pattern": "^tool ok$"},
    {"class": "runnable-synthetic", "pattern": "^tool fail$", "expect_exit": 3},
    {"class": "illustrative", "pattern": "^export "},
]


def tree(files: dict[str, str]) -> Path:
    root = Path(tempfile.mkdtemp())
    for name, body in files.items():
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_text(body)
    return root


class Links(unittest.TestCase):
    def test_repository_links_resolve(self):
        self.assertEqual(c.check_links(c.ROOT), [])

    def test_broken_path_and_anchor_are_caught(self):
        root = tree({
            "a.md": "[x](missing.md) [y](b.md#nope) [ok](b.md#real-heading) [self](#top)\n# Top\n",
            "b.md": "# Real heading\n",
        })
        problems = c.check_links(root)
        self.assertEqual(len(problems), 2)
        self.assertTrue(any("missing.md" in p for p in problems))
        self.assertTrue(any("b.md#nope" in p for p in problems))

    def test_links_in_code_are_ignored(self):
        root = tree({"a.md": "```\n[x](missing.md)\n```\n`[y](gone.md)`\n"})
        self.assertEqual(c.check_links(root), [])

    def test_duplicate_headings_get_numbered_anchors(self):
        root = tree({"a.md": "# Same\n# Same\n[2](#same-1)\n"})
        self.assertEqual(c.check_links(root), [])


class Commands(unittest.TestCase):
    def test_repository_commands_are_all_classified(self):
        self.assertEqual(c.check_commands(c.ROOT, c.load_rules()), [])

    def test_only_shell_tagged_fences_are_commands(self):
        root = tree({"a.md": "```\noutput line\n```\n```json\n{}\n```\n```bash\ntool ok\n```\n"})
        self.assertEqual([x[2] for x in c.fenced_commands(root)], ["tool ok"])

    def test_unclassified_command_is_reported(self):
        root = tree({"a.md": "```bash\nrm -rf /\n```\n"})
        self.assertEqual(len(c.check_commands(root, RULES)), 1)

    def test_heredoc_body_continuation_and_comment_handling(self):
        root = tree({"a.md": "```bash\nexport A=1 \\\n  B=2\ncat > f <<'EOF'\nnot a command\nEOF\n./target/debug/tool ok   # note\n```\n"})
        self.assertEqual(
            [x[2] for x in c.fenced_commands(root)],
            ["export A=1  B=2", "cat > f <<'EOF'", "tool ok"],
        )

    def test_unknown_rule_class_is_rejected(self):
        path = Path(tempfile.mkdtemp()) / "rules.json"
        path.write_text(json.dumps({"rules": [{"class": "bogus", "pattern": "x"}]}))
        with self.assertRaises(ValueError):
            c.load_rules(path)


class Run(unittest.TestCase):
    def bin_dir(self) -> Path:
        d = Path(tempfile.mkdtemp())
        tool = d / "tool"
        tool.write_text('#!/bin/sh\ncase "$1" in ok) exit 0;; fail) exit 3;; esac\nexit 9\n')
        tool.chmod(tool.stat().st_mode | stat.S_IXUSR)
        return d

    def test_runs_only_runnable_commands_and_checks_exit(self):
        root = tree({"a.md": "```bash\ntool ok\ntool fail\nexport X=1\n```\n"})
        ran: list[str] = []
        self.assertEqual(c.run_synthetic(root, RULES, self.bin_dir(), ran), [])
        self.assertEqual(ran, ["tool ok -> exit 0", "tool fail -> exit 3"])

    def test_wrong_exit_is_reported(self):
        rules = [{"class": "runnable-synthetic", "pattern": "^tool fail$"}]
        root = tree({"a.md": "```bash\ntool fail\n```\n"})
        problems = c.run_synthetic(root, rules, self.bin_dir())
        self.assertEqual(len(problems), 1)
        self.assertIn("exited 3, expected 0", problems[0])

    def test_runnable_rule_never_runs_shell_syntax(self):
        rules = [{"class": "runnable-synthetic", "pattern": "^tool"}]
        root = tree({"a.md": "```bash\ntool ok; tool fail\n```\n"})
        ran: list[str] = []
        problems = c.run_synthetic(root, rules, self.bin_dir(), ran)
        self.assertEqual(ran, [])
        self.assertIn("shell syntax", problems[0])


class Isolation(unittest.TestCase):
    """--run must not leak the real HOME or inherited environment to commands."""

    def test_run_uses_throwaway_home_and_minimal_env(self):
        d = Path(tempfile.mkdtemp())
        dump = d / "env.txt"
        tool = d / "tool"
        tool.write_text(f'#!/bin/sh\n{{ echo "HOME=$HOME"; echo "FORNAX_HOME=$FORNAX_HOME"; env | cut -d= -f1; }} > {dump}\n')
        tool.chmod(tool.stat().st_mode | stat.S_IXUSR)
        rules = [{"class": "runnable-synthetic", "pattern": "^tool run$"}]
        root = tree({"a.md": "```bash\ntool run\n```\n"})
        os.environ["CHECK_DOCS_TEST_SENTINEL_TOKEN"] = "x"
        try:
            self.assertEqual(c.run_synthetic(root, rules, d), [])
        finally:
            del os.environ["CHECK_DOCS_TEST_SENTINEL_TOKEN"]
        lines = dump.read_text().splitlines()
        values = dict(x.split("=", 1) for x in lines if x.startswith(("HOME=", "FORNAX_HOME=")))
        real_home = os.path.expanduser("~")
        self.assertNotEqual(values["HOME"], real_home)
        self.assertTrue(values["HOME"].startswith(tempfile.gettempdir()) or "check-docs-" in values["HOME"])
        self.assertTrue(values["FORNAX_HOME"].startswith(values["HOME"]))
        names = {x for x in lines if "=" not in x}
        self.assertNotIn("CHECK_DOCS_TEST_SENTINEL_TOKEN", names)
        self.assertLessEqual(
            names - {"HOME", "FORNAX_HOME"},
            {"PATH", "FORNAX_CLOUD_SYNC_ENABLED", "PWD", "SHLVL", "_", "OLDPWD"},
        )


class MainExitCodes(unittest.TestCase):
    def run_main(self, argv, root, rules_path):
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            return c.main(argv, root, rules_path)

    def rules_file(self, body="{\"rules\": []}"):
        path = Path(tempfile.mkdtemp()) / "rules.json"
        path.write_text(body)
        return path

    def test_exit_0_when_clean(self):
        root = tree({"a.md": "# A\n"})
        self.assertEqual(self.run_main([], root, self.rules_file()), 0)

    def test_exit_1_on_problem(self):
        root = tree({"a.md": "[x](missing.md)\n"})
        self.assertEqual(self.run_main([], root, self.rules_file()), 1)

    def test_exit_2_when_rules_unreadable(self):
        root = tree({"a.md": "# A\n"})
        self.assertEqual(self.run_main([], root, Path(tempfile.mkdtemp()) / "nope.json"), 2)

    def test_exit_2_when_run_has_no_argument(self):
        root = tree({"a.md": "# A\n"})
        self.assertEqual(self.run_main(["--run"], root, self.rules_file()), 2)


class Parsing(unittest.TestCase):
    def test_trailing_backslash_last_command_is_kept(self):
        root = tree({"a.md": "```bash\ntool ok \\\n```\n"})
        self.assertEqual([x[2] for x in c.fenced_commands(root)], ["tool ok"])

    def test_console_fence_is_not_a_command_source(self):
        root = tree({"a.md": "```console\nsome output\n```\n"})
        self.assertEqual(c.fenced_commands(root), [])

    def test_link_outside_repository_is_reported(self):
        root = tree({"sub/a.md": "[x](../../outside.md)\n"})
        self.assertTrue(any("outside the repository" in p for p in c.check_links(root)))


if __name__ == "__main__":
    unittest.main()
