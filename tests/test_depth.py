"""Audit depth: every check has a tier, depth filters checks, report marks skipped checks."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from lib_audit import checks_in_depth, load_catalog, norm_depth  # noqa: E402
import render_report as rr  # noqa: E402


class Depth(unittest.TestCase):
    def setUp(self):
        self.catalog = load_catalog()

    def test_every_check_has_a_tier(self):
        missing = [c["id"] for m in self.catalog for c in m["checks"] if c["tier"] not in ("P1", "P2", "P3")]
        self.assertEqual(missing, [])

    def test_depths_are_nested(self):
        for m in self.catalog:
            b, s, g = (len(checks_in_depth(m, d)) for d in ("basis", "standard", "gruendlich"))
            self.assertTrue(b <= s <= g == len(m["checks"]), m["id"])

    def test_basis_is_a_real_subset(self):
        total = sum(len(m["checks"]) for m in self.catalog)
        basis = sum(len(checks_in_depth(m, "basis")) for m in self.catalog)
        self.assertTrue(0.2 * total < basis < 0.6 * total, (basis, total))

    def test_aliases(self):
        self.assertEqual(norm_depth("deep"), "gruendlich")
        self.assertEqual(norm_depth("quick"), "basis")
        self.assertEqual(norm_depth(None), "standard")
        with self.assertRaises(ValueError):
            norm_depth("ultra")

    def test_coverage_marks_skipped_tiers(self):
        mod = {"id": "X", "title": "X", "checks": [{"id": "X-01", "title": "a", "tier": "P1"},
                                                    {"id": "X-02", "title": "b", "tier": "P3"}]}
        rows = rr.build_coverage([mod], {"X-01": {"status": "pass"}}, {}, [], "basis")[0]["rows"]
        self.assertEqual([r["status"] for r in rows], ["pass", "out_of_depth"])


if __name__ == "__main__":
    unittest.main()
