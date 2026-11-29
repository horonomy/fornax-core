import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import check_public_product as c

CURRENT = json.loads((c.ROOT / "public-product.json").read_text())["latest_published_tag"]
TAGS = ["v0.0.1", CURRENT]


def fixture(test: unittest.TestCase) -> Path:
    tmp = Path(tempfile.mkdtemp())
    test.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
    for rel in ("public-product.json", "README.md", "Cargo.toml"):
        shutil.copy(c.ROOT / rel, tmp / rel)
    return tmp


def edit(tmp: Path, **changes) -> None:
    p = tmp / "public-product.json"
    data = json.loads(p.read_text())
    data.update(changes)
    p.write_text(json.dumps(data))


class PublicProduct(unittest.TestCase):
    def test_repository_is_consistent(self):
        self.assertEqual(c.check(c.ROOT, c.release_tags(c.ROOT)), [])

    def test_release_tags_sort_numerically_and_skip_other_tags(self):
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        git = ["git", "-c", "commit.gpgsign=false", "-c", "tag.gpgsign=false", "-c", "user.name=t", "-c", "user.email=t@t"]
        subprocess.run(["git", "init", "-q"], cwd=tmp, check=True)
        subprocess.run([*git, "commit", "-q", "--allow-empty", "-m", "x"], cwd=tmp, check=True)
        for t in ["v0.0.9", "v0.0.10", "v0.0.8-rc.1", "archive-v0.0.1-bootstrap"]:
            subprocess.run([*git, "tag", t], cwd=tmp, check=True)
        self.assertEqual(c.release_tags(tmp), ["v0.0.9", "v0.0.10"])

    def test_stale_tag_is_caught(self):
        tmp = fixture(self)
        edit(tmp, latest_published_tag="v0.0.1")
        self.assertTrue(any(p.startswith("latest_published_tag 'v0.0.1' differs") for p in c.check(tmp, TAGS)))

    def test_wrong_name_is_caught(self):
        tmp = fixture(self)
        edit(tmp, name="Fornax Pro")
        self.assertTrue(any(p.startswith("name 'Fornax Pro'") for p in c.check(tmp, TAGS[-1:])))

    def test_invalid_maturity_is_caught(self):
        tmp = fixture(self)
        edit(tmp, maturity="stable")
        self.assertTrue(any("maturity 'stable'" in p for p in c.check(tmp, TAGS[-1:])))

    def test_non_horonom_url_is_caught(self):
        tmp = fixture(self)
        edit(tmp, docs_url="https://example.com/docs")
        self.assertTrue(any(p.startswith("docs_url") for p in c.check(tmp, TAGS[-1:])))

    def test_non_https_url_is_caught(self):
        tmp = fixture(self)
        edit(tmp, canonical_url="http://fornax.horonom.com")
        self.assertTrue(any(p.startswith("canonical_url") for p in c.check(tmp, TAGS[-1:])))

    def test_github_url_may_be_null_but_must_match_when_set(self):
        tmp = fixture(self)
        self.assertEqual(c.check(tmp, TAGS[-1:]), [])
        edit(tmp, github_url="https://github.com/horonomy/other")
        self.assertTrue(any(p.startswith("github_url") for p in c.check(tmp, TAGS[-1:])))
        edit(tmp, github_url="https://github.com/horonomy/fornax-core")
        self.assertEqual(c.check(tmp, TAGS[-1:]), [])

    def test_readme_without_developer_preview_is_caught(self):
        tmp = fixture(self)
        r = tmp / "README.md"
        r.write_text(r.read_text().replace("(Developer Preview)", "(stable)"))
        self.assertTrue(any("Developer Preview" in p for p in c.check(tmp, TAGS[-1:])))

    def test_no_tags_means_tag_must_be_null(self):
        tmp = fixture(self)
        self.assertTrue(any("newest tag None" in p for p in c.check(tmp, [])))
        edit(tmp, latest_published_tag=None)
        self.assertEqual(c.check(tmp, []), [])

    def test_missing_field_is_caught(self):
        tmp = fixture(self)
        p = tmp / "public-product.json"
        data = json.loads(p.read_text())
        del data["maturity"]
        p.write_text(json.dumps(data))
        self.assertEqual(c.check(tmp, []), ["public-product.json is missing maturity"])


if __name__ == "__main__":
    unittest.main()
