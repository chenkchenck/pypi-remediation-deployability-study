import unittest
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src" / "pypi_remediation_audit"))
from audit import extract_targets, iter_fixed_events, canonicalize_name

class ParserTests(unittest.TestCase):
    def test_explicit_fixed_only(self):
        record = {"id":"TEST-1", "affected":[{"package":{"ecosystem":"PyPI","name":"Demo_Pkg"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"1.2.0"},{"introduced":"2.0"},{"last_affected":"2.1"},{"limit":"3.0"}]}]}]}
        targets = extract_targets(record)
        self.assertEqual(len(targets), 1)
        self.assertEqual(targets[0]["fixed_version"], "1.2.0")
        self.assertEqual(targets[0]["package"], "Demo_Pkg")

    def test_ignore_non_pypi_and_git(self):
        record = {"affected":[
            {"package":{"ecosystem":"npm","name":"demo"},"ranges":[{"type":"ECOSYSTEM","events":[{"fixed":"2.0"}]}]},
            {"package":{"ecosystem":"PyPI","name":"demo"},"ranges":[{"type":"GIT","events":[{"fixed":"abc"}]}]},
        ]}
        self.assertEqual(extract_targets(record), [])

    def test_deduplicate_fixed_targets(self):
        record = {"affected":[{"package":{"ecosystem":"PyPI","name":"demo"},"ranges":[
            {"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"1.0"}]},
            {"type":"ECOSYSTEM","events":[{"introduced":"2.0"},{"fixed":"1.0"}]}
        ]}]}
        self.assertEqual(len(extract_targets(record)), 1)

    def test_name_normalization(self):
        self.assertEqual(canonicalize_name("Demo_pkg.Name"), "demo-pkg-name")

if __name__ == "__main__":
    unittest.main()
