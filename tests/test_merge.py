"""Duplicate handling: nothing may disappear silently (clubcorner run, 2026-12)."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import merge_findings as mf  # noqa: E402
import render_report as rr  # noqa: E402


def f(fid, sev="medium", dup=None, check="VAL-01", file="a.py", line=10, cwe=("CWE-20",)):
    d = {"id": fid, "severity": sev, "cvss_score": 5.0, "confidence": "likely", "modules": [fid.split("-")[0]],
         "check_id": check, "cwe": list(cwe), "owasp": [], "fingerprint": fid,
         "locations": [{"file": file, "start_line": line}]}
    if dup:
        d["_dup_of"] = dup
    return d


class ResolveDuplicates(unittest.TestCase):
    def test_cycle_keeps_one(self):
        w = []
        kept = mf.resolve_duplicates([f("VAL-B004", dup="VAL-C003"), f("VAL-C003", sev="high", dup="VAL-B004")], set(), w)
        self.assertEqual([k["id"] for k in kept], ["VAL-C003"])
        self.assertEqual(kept[0]["absorbed"], ["VAL-B004"])
        self.assertTrue(any("cycle" in x for x in w))

    def test_chain_ends_in_last_holder(self):
        kept = mf.resolve_duplicates([f("A-001", dup="B-001"), f("B-001", dup="C-001"), f("C-001")], set(), [])
        self.assertEqual([k["id"] for k in kept], ["C-001"])
        self.assertEqual(sorted(kept[0]["absorbed"]), ["A-001", "B-001"])

    def test_duplicate_of_rejected_stays(self):
        w = []
        kept = mf.resolve_duplicates([f("VAL-F009", dup="INJ-B-002")], {"INJ-B-002"}, w)
        self.assertEqual([k["id"] for k in kept], ["VAL-F009"])
        self.assertTrue(any("rejected" in x for x in w))

    def test_same_cwe_other_check_is_not_auto_merged(self):
        a, b = f("CFG-005", check="CFG-03"), f("FILE-E001", check="FILE-02")
        self.assertFalse(mf.same_issue(a, b))
        self.assertTrue(mf.same_issue(f("X-001"), f("X-002")))


class Consolidation(unittest.TestCase):
    def test_nested_absorbed_survives(self):
        cands = {"findings": [f("XSS-B-008"), f("XSS-B-009"), f("XSS-C-001")]}
        cons = {"merge": [{"keep": "XSS-B-009", "absorb": ["XSS-B-008"]},
                          {"keep": "XSS-C-001", "absorb": ["XSS-B-009"]}]}
        out, _ = rr.apply_consolidation(cands, cons, [])
        self.assertEqual([x["id"] for x in out], ["XSS-C-001"])
        self.assertEqual(sorted(out[0]["absorbed"]), ["XSS-B-008", "XSS-B-009"])

    def test_merge_into_already_absorbed_keep(self):
        cands = {"findings": [f("A-001"), f("B-001"), f("C-001")]}
        cons = {"merge": [{"keep": "B-001", "absorb": ["A-001"]}, {"keep": "A-001", "absorb": ["C-001"]}]}
        out, w = rr.apply_consolidation(cands, cons, [])
        self.assertEqual([x["id"] for x in out], ["B-001"])
        self.assertEqual(sorted(out[0]["absorbed"]), ["A-001", "C-001"])

    def test_verification_correctable(self):
        cands = {"findings": [dict(f("A-001"), verification={"verdict": "confirmed", "reasoning": "old"})]}
        out, w = rr.apply_consolidation(cands, {"overrides": [{"id": "A-001", "corrections": {"verification": {"reasoning": "new"}}}]}, [])
        self.assertEqual(out[0]["verification"], {"verdict": "confirmed", "reasoning": "new"})
        self.assertEqual(w, [])


class Text(unittest.TestCase):
    def test_partition_ids_mapped(self):
        m = {"INJ-F001": "F-001", "XSS-E-001": "F-002", "AUTHZ-B001": "F-003"}
        self.assertEqual(rr.remap_ids("INJ-F001, XSS-E-001 und AUTHZ-B001", m), "F-001, F-002 und F-003")

    def test_self_reference_removed(self):
        out = rr.drop_self_refs({"id": "F-122", "description": "Wie F-122 (Duplikat von F-122). Siehe F-123. F-1220."})
        self.assertNotIn("F-122 ", out["description"] + " ")
        self.assertIn("F-123", out["description"])
        self.assertIn("F-1220", out["description"])


if __name__ == "__main__":
    unittest.main()
