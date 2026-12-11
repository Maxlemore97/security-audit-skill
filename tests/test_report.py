"""Report: operator runbook, rotation order, short/full split, texts that must not leak."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import render_report as rr  # noqa: E402


def f(fid, sev="medium", **rem):
    return {"id": fid, "severity": sev, "title": fid, "remediation": rem}


class HumanSteps(unittest.TestCase):
    def test_rotation_before_code_warns(self):
        w = []
        rr.validate_human_steps([f("F-001", human_steps=[{"step": "Rotate the pepper", "when": "before"}])], w)
        self.assertTrue(any("rotates" in x for x in w))

    def test_rotation_after_code_is_fine(self):
        w = []
        rr.validate_human_steps([f("F-001", human_steps=[{"step": "Rotate the pepper", "when": "after"}])], w)
        self.assertEqual(w, [])

    def test_operator_step_in_agent_task_warns_but_sql_revoke_does_not(self):
        w = []
        rr.validate_human_steps([f("F-001", steps=["Rotate SECRET_KEY_BASE in the production secret store"]),
                                 f("F-002", steps=["Add migration 0007.sql that revokes INSERT on the server role"])], w)
        self.assertEqual(len(w), 1)
        self.assertIn("F-001", w[0])


class Texts(unittest.TestCase):
    def setUp(self):
        rr.LANG, rr.LBL = "de", rr.L["de"]

    def tearDown(self):
        rr.LANG, rr.LBL = "en", rr.L["en"]

    def test_no_comparison_claim_on_first_audit(self):
        self.assertFalse(any("vorherigen Audit verglichen" in s for s in rr.approach_steps(None)))
        self.assertTrue(any("vorherigen Audit verglichen" in s for s in rr.approach_steps({"new": []})))

    def test_english_defense_in_depth_not_in_german_report(self):
        self.assertEqual(rr.defense_in_depth({"remediation": {"defense_in_depth": ["Use a WAF"]}}), [])
        self.assertEqual(rr.defense_in_depth({"defense_in_depth": ["Least Privilege"]}), ["Least Privilege"])

    def test_short_report_hides_low_details_only(self):
        ctx = {"short": True, "findings": [f("F-001", "high"), f("F-002", "low"), f("F-003", "info")]}
        shown, hidden = rr.split_details(ctx)
        self.assertEqual([x["id"] for x in shown], ["F-001"])
        self.assertEqual(len(hidden), 2)

    def test_mermaid_without_source_is_skipped(self):
        self.assertIsNone(rr.render_mermaid_svg(""))


if __name__ == "__main__":
    unittest.main()
