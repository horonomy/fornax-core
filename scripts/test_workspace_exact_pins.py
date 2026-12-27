import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import workspace_exact_pins as w

STORE = '[package]\nname = "store"\n[dependencies]\nrustix = { version = "=1.1.6", features = ["fs"] }\n'
TYPES_OLD = '[package]\nname = "types"\n[dependencies]\nrustix = { version = "=1.1.5", features = ["fs"] }\n'
TYPES_OK = '[package]\nname = "types"\n[dependencies]\nrustix = { version = "=1.1.6", features = ["fs"] }\n'
LOCK = '[[package]]\nname = "rustix"\nversion = "1.1.6"\n'


class ExactPins(unittest.TestCase):
    def test_two_prs_that_each_resolve_but_conflict_together_are_reported(self):
        # The FX04-T01 shape: store pins =1.1.6, types pins =1.1.5; each alone is fine.
        self.assertEqual(w.conflicts({"store/Cargo.toml": STORE}), [])
        self.assertEqual(w.conflicts({"types/Cargo.toml": TYPES_OLD}), [])
        found = w.conflicts({"store/Cargo.toml": STORE, "types/Cargo.toml": TYPES_OLD})
        self.assertEqual(len(found), 1)
        self.assertIn("rustix has conflicting exact pins", found[0])
        self.assertIn("=1.1.5", found[0])
        self.assertIn("=1.1.6", found[0])

    def test_one_exact_version_everywhere_is_accepted(self):
        self.assertEqual(w.conflicts({"store/Cargo.toml": STORE, "types/Cargo.toml": TYPES_OK}, LOCK), [])

    def test_every_dependency_table_form_is_seen(self):
        forms = {
            "dev": '[dev-dependencies]\nrustix = "=1.1.5"\n',
            "build": '[build-dependencies]\nrustix = { version = "=1.1.5" }\n',
            "ws": '[workspace.dependencies]\nrustix = { version = "=1.1.5" }\n',
            "tgt": '[target.\'cfg(unix)\'.dependencies]\nrustix = { version = "=1.1.5" }\n',
            "renamed": '[dependencies]\nrx = { package = "rustix", version = "=1.1.5" }\n',
        }
        for label, text in forms.items():
            with self.subTest(form=label):
                self.assertEqual(len(w.conflicts({"a/Cargo.toml": STORE, "b/Cargo.toml": text})), 1)

    def test_ranges_and_non_exact_requirements_are_ignored(self):
        loose = '[dependencies]\nrustix = "1.1.5"\nserde = { version = "^1" }\n'
        self.assertEqual(w.conflicts({"a/Cargo.toml": STORE, "b/Cargo.toml": loose}), [])

    def test_a_pin_that_disagrees_with_the_lock_file_is_reported(self):
        stale_lock = '[[package]]\nname = "rustix"\nversion = "1.1.5"\n'
        found = w.conflicts({"store/Cargo.toml": STORE}, stale_lock)
        self.assertEqual(len(found), 1)
        self.assertIn("pinned =1.1.6", found[0])
        self.assertIn("1.1.5", found[0])

    def test_the_real_workspace_has_one_exact_version_per_package(self):
        manifests, lock = w.load_workspace(Path(__file__).resolve().parent.parent)
        self.assertGreater(len(manifests), 5)
        self.assertEqual(w.conflicts(manifests, lock), [])

    def test_cli_exit_codes(self):
        self.assertEqual(w.main([str(Path(__file__).resolve().parent.parent)]), 0)

    def test_a_second_major_in_the_lock_does_not_hide_or_fake_the_pinned_one(self):
        two_versions = LOCK + '[[package]]\nname = "rustix"\nversion = "0.38.4"\n'
        self.assertEqual(w.conflicts({"store/Cargo.toml": STORE}, two_versions), [])
        stale = '[[package]]\nname = "rustix"\nversion = "0.38.4"\n[[package]]\nname = "rustix"\nversion = "1.1.5"\n'
        self.assertEqual(len(w.conflicts({"store/Cargo.toml": STORE}, stale)), 1)


if __name__ == "__main__":
    unittest.main()
