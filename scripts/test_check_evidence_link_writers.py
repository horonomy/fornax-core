import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import check_evidence_link_writers as w

PROD = "pub async fn insert_evidence_link(&self, l: &L) {}\nfn f() {\n    s.insert_evidence_link(&x).await;\n}\n"
WITH_TESTS = "fn g() {}\n#[cfg(test)]\nmod tests {\n    fn t() { s.insert_evidence_link(&x); }\n}\n"


class Writers(unittest.TestCase):
    def test_a_production_call_is_reported_with_its_line(self):
        self.assertEqual(w.production_writers({"crates/a/src/lib.rs": PROD}), ["crates/a/src/lib.rs:3"])

    def test_the_definition_itself_is_not_a_caller(self):
        self.assertEqual(w.production_writers({"crates/a/src/lib.rs": "pub async fn insert_evidence_link(&self) {}\n"}), [])

    def test_calls_after_the_cfg_test_marker_are_test_code(self):
        self.assertEqual(w.production_writers({"crates/a/src/lib.rs": WITH_TESTS}), [])

    def test_calls_before_the_marker_still_count(self):
        text = "fn p() { s.insert_evidence_link(&x); }\n" + WITH_TESTS
        self.assertEqual(w.production_writers({"crates/a/src/lib.rs": text}), ["crates/a/src/lib.rs:1"])

    def test_files_under_a_tests_directory_are_test_code(self):
        self.assertEqual(w.production_writers({"crates/a/tests/e2e.rs": PROD}), [])

    def test_the_real_repository_has_no_production_writer_today(self):
        """Pins FX01-I01/FX02-I03: when a real writer lands this must change to name it (and the e2e tests can stop seeding)."""
        writers = w.production_writers(w.load(Path(__file__).resolve().parent.parent))
        self.assertEqual(writers, [], "a production caller of insert_evidence_link now exists: update FORNX-514 and this pin")


if __name__ == "__main__":
    unittest.main()
