import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import check_published_migrations as m

GIT = ["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false"]


class Published(unittest.TestCase):
    def repo(self):
        d = Path(tempfile.mkdtemp())
        self.addCleanup(lambda: subprocess.run(["rm", "-rf", str(d)], check=False))
        subprocess.run(["git", "init", "-q", str(d)], check=True, stdin=subprocess.DEVNULL)
        (d / m.MIGRATIONS).mkdir(parents=True)
        (d / m.MIGRATIONS / "0001_init.sql").write_text("CREATE TABLE a(x);\n")
        (d / m.MIGRATIONS / "0002_more.sql").write_text("CREATE TABLE b(y);\n")
        self.git(d, "add", "-A")
        self.git(d, "commit", "-q", "-m", "release")
        self.git(d, "tag", "v0.0.1")
        return d

    @staticmethod
    def git(d, *a):
        subprocess.run([*GIT, "-C", str(d), *a], check=True, stdin=subprocess.DEVNULL, capture_output=True)

    def test_unchanged_and_appended_migrations_are_fine(self):
        d = self.repo()
        self.assertEqual(m.check(d), ([], ["v0.0.1"]))
        (d / m.MIGRATIONS / "0003_new.sql").write_text("CREATE TABLE c(z);\n")
        self.assertEqual(m.check(d)[0], [])

    def test_editing_a_shipped_migration_is_reported(self):
        d = self.repo()
        (d / m.MIGRATIONS / "0002_more.sql").write_text("CREATE TABLE b(y, extra);\n")
        self.assertEqual(m.check(d)[0], ["0002_more.sql: shipped in v0.0.1 but edited since"])

    def test_removing_or_renaming_a_shipped_migration_is_reported(self):
        d = self.repo()
        (d / m.MIGRATIONS / "0001_init.sql").rename(d / m.MIGRATIONS / "0001_initial.sql")
        self.assertEqual(m.check(d)[0], ["0001_init.sql: shipped in v0.0.1 but removed or renamed since"])

    def test_duplicate_version_numbers_are_reported(self):
        d = self.repo()
        (d / m.MIGRATIONS / "0002_other.sql").write_text("CREATE TABLE q(w);\n")
        self.assertIn("duplicate migration version numbers in the working tree", m.check(d)[0])

    def test_a_later_release_tag_is_compared_too(self):
        d = self.repo()
        (d / m.MIGRATIONS / "0003_new.sql").write_text("CREATE TABLE c(z);\n")
        self.git(d, "add", "-A")
        self.git(d, "commit", "-q", "-m", "next")
        self.git(d, "tag", "v0.0.2")
        (d / m.MIGRATIONS / "0003_new.sql").write_text("CREATE TABLE c(z, w);\n")
        self.assertEqual(m.check(d), (["0003_new.sql: shipped in v0.0.2 but edited since"], ["v0.0.1", "v0.0.2"]))

    def test_no_release_tag_is_not_evaluated_not_a_pass(self):
        d = Path(tempfile.mkdtemp())
        self.addCleanup(lambda: subprocess.run(["rm", "-rf", str(d)], check=False))
        subprocess.run(["git", "init", "-q", str(d)], check=True, stdin=subprocess.DEVNULL)
        (d / m.MIGRATIONS).mkdir(parents=True)
        self.assertEqual(m.main([str(d)]), 2)

    def test_non_release_tags_are_ignored(self):
        d = self.repo()
        self.git(d, "tag", "v0.0.3-rc1")
        self.git(d, "tag", "other")
        self.assertEqual(m.release_tags(d), ["v0.0.1"])

    def test_the_real_repository_has_not_edited_a_released_migration(self):
        root = Path(__file__).resolve().parent.parent
        problems, tags = m.check(root)
        if not tags:
            self.skipTest("NOT_EVALUATED: no release tags in this checkout")
        self.assertEqual(problems, [])


if __name__ == "__main__":
    unittest.main()
