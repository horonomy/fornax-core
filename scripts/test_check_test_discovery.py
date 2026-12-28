import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import check_test_discovery as d

WF = "run: python3 scripts/test_alpha.py\nrun: bats tests/x/beta.bats\n"
FILES = ["scripts/test_alpha.py", "tests/x/beta.bats", "src/lib.rs", "README.md"]


class Discovery(unittest.TestCase):
    def test_only_test_files_are_discovered(self):
        self.assertEqual(d.discover(FILES), ["scripts/test_alpha.py", "tests/x/beta.bats"])
        self.assertEqual(d.discover(["a/foo_test.py", "a/foo.py", "tests/b.bats"]), ["a/foo_test.py", "tests/b.bats"])

    def test_executed_files_need_no_reason(self):
        self.assertEqual(d.check(FILES, WF, {}), [])

    def test_a_future_unexecuted_test_file_fails(self):
        problems = d.check([*FILES, "scripts/test_future.py"], WF, {})
        self.assertEqual(problems, ["UNEXECUTED and unlisted: scripts/test_future.py"])

    def test_a_listed_reason_excuses_exactly_that_file(self):
        known = {"scripts/test_future.py": "no job yet"}
        self.assertEqual(d.check([*FILES, "scripts/test_future.py"], WF, known), [])
        self.assertEqual(len(d.check([*FILES, "scripts/test_other.py"], WF, known)), 2)  # unlisted + stale reason

    def test_a_reason_for_a_file_that_is_now_executed_is_reported(self):
        known = {"scripts/test_alpha.py": "old reason"}
        self.assertEqual(d.check(FILES, WF, known), ["now executed, remove from KNOWN_UNEXECUTED: scripts/test_alpha.py"])

    def test_a_moved_or_deleted_file_leaves_a_stale_exclusion(self):
        known = {"scripts/test_gone.py": "was unexecuted"}
        self.assertEqual(d.check(FILES, WF, known), ["stale exclusion (file absent): scripts/test_gone.py"])

    def test_a_workflow_that_no_longer_mentions_a_file_makes_it_unexecuted(self):
        problems = d.check(FILES, "run: python3 scripts/test_alpha.py\n", {})
        self.assertEqual(problems, ["UNEXECUTED and unlisted: tests/x/beta.bats"])

    def test_module_name_matches_whole_words_only(self):
        self.assertFalse(d.mentioned("scripts/test_a.py", "run: python3 scripts/test_ab.py"))
        self.assertTrue(d.mentioned("scripts/test_a.py", "python3 -m unittest test_a"))

    def test_a_comment_naming_the_file_does_not_count_as_running_it(self):
        self.assertFalse(d.mentioned("scripts/test_foo.py", "# TODO run test_foo later"))
        self.assertFalse(d.mentioned("scripts/test_foo.py", "  run: echo hi   # scripts/test_foo.py"))
        self.assertTrue(d.mentioned("scripts/test_foo.py", "  run: python3 scripts/test_foo.py  # real"))

    def test_the_real_repository_is_consistent(self):
        root = Path(__file__).resolve().parent.parent
        self.assertEqual(d.check(d.tracked_files(root), d.workflow_text(root)), [])
        self.assertEqual(d.main([str(root)]), 0)


if __name__ == "__main__":
    unittest.main()
