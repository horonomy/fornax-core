import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import check_readme_versions as c


def fixture() -> Path:
    tmp = Path(tempfile.mkdtemp())
    for name in ("Cargo.toml", "README.md"):
        shutil.copy(c.ROOT / name, tmp / name)
    return tmp


class ReadmeVersionCheck(unittest.TestCase):
    def test_repository_is_consistent(self):
        self.assertEqual(c.check(tags=False), [])

    def test_stale_version_is_caught(self):
        tmp = fixture()
        p = tmp / "README.md"
        p.write_text(p.read_text().replace("on `main` is 0.0.9", "on `main` is 0.0.8"))
        self.assertTrue(any("Cargo.toml says" in x for x in c.check(tmp, tags=False)))

    def test_missing_statement_cannot_run(self):
        tmp = fixture()
        p = tmp / "README.md"
        p.write_text("no versions here\n")
        with self.assertRaises(LookupError):
            c.check(tmp, tags=False)

    def test_released_tag_contradicts_in_development(self):
        tmp = fixture()
        for cmd in (
            ["git", "init", "-q"],
            ["git", "add", "-A"],
            ["git", "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "-m", "x"],
            ["git", "tag", "v0.0.9"],
        ):
            subprocess.run(cmd, cwd=tmp, check=True)
        self.assertTrue(any("tag v0.0.9 exists" in x for x in c.check(tmp)))


if __name__ == "__main__":
    unittest.main()
