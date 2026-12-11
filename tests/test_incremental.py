"""Incremental audit: ledger, scope, carry-over of findings in unchanged files."""
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"


def py(*args):
    r = subprocess.run([sys.executable] + [str(a) for a in args], capture_output=True, text=True)
    if r.returncode != 0:
        raise AssertionError("%s failed:\n%s\n%s" % (args[0], r.stdout, r.stderr))
    return r.stdout


def git(repo, *args):
    subprocess.run(["git", "-c", "user.email=t@t", "-c", "user.name=t"] + list(args), cwd=repo, check=True,
                   capture_output=True)


def finding(fid, path, title):
    return {"id": fid, "check_id": "VAL-01", "title": title, "description": "d", "likelihood": "medium",
            "impact_rating": "medium", "cwe": ["CWE-20"], "confidence": "likely",
            "locations": [{"file": path, "start_line": 1, "end_line": 1}], "evidence": [{"file": path, "code": "x"}]}


class Incremental(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.repo = Path(self.tmp.name) / "repo"
        self.repo.mkdir()
        for name in ("a.py", "b.py", "c.py"):
            (self.repo / name).write_text("v = input()  # %s\n" % name)
        git(self.repo, "init", "-q")
        git(self.repo, "add", ".")
        git(self.repo, "commit", "-qm", "one")
        self.runs = []

    def tearDown(self):
        for r in self.runs:
            subprocess.run([sys.executable, SCRIPTS / "run_status.py", "cleanup", r], capture_output=True)
        self.tmp.cleanup()

    def audit(self, findings, *init_args):
        meta = json.loads(py(SCRIPTS / "run_status.py", "init", self.repo, "--depth", "basis", *init_args))
        run = Path(meta["RUN"])
        self.runs.append(run)
        py(SCRIPTS / "inventory.py", meta["SRC"], "--repo", self.repo, "--commit", meta["COMMIT"],
           "--out", run / "inventory.json", "--files-out", run / "files.json")
        scope_out = py(SCRIPTS / "run_status.py", "scope", run)
        mods = json.loads(py(SCRIPTS / "run_status.py", "modules", run))
        val = next(m for m in mods if m["id"] == "VAL")
        cov = [{"check_id": c, "status": "pass"} for c in val["check_ids"]]
        (run / "raw" / "VAL.json").write_text(json.dumps({"module": "VAL", "findings": findings, "coverage": cov}))
        py(SCRIPTS / "merge_findings.py", run)
        py(SCRIPTS / "render_report.py", run)
        py(SCRIPTS / "run_status.py", "ledger", run)
        return run, scope_out

    def test_second_run_audits_only_changes_and_carries_the_rest(self):
        run1, out1 = self.audit([finding("VAL-001", "a.py", "Input in a"), finding("VAL-002", "b.py", "Input in b")])
        self.assertIn("full", out1)
        (self.repo / "b.py").write_text("v = int(input())\n")
        git(self.repo, "commit", "-qam", "fix b")
        run2, out2 = self.audit([], "--since", "last")
        scope = json.loads((run2 / "scope.json").read_text())
        self.assertEqual(scope["mode"], "incremental")
        self.assertEqual(scope["changed"], ["b.py"])
        report = json.loads((run2 / "findings.json").read_text())
        status = {f["title"]: f["status"] for f in report["findings"]}
        self.assertEqual(status, {"Input in a": "carried"})
        md = (run2 / "report.md").read_text()
        self.assertIn("Incremental: 1 of 3 files audited", md)
        self.assertIn("Carried over", md)
        ledger = json.loads((self.repo / "security-audit" / "ledger.json").read_text())
        self.assertEqual(ledger["last_run"], run2.name)

    def test_deeper_audit_rechecks_unchanged_files(self):
        self.audit([])
        meta = json.loads(py(SCRIPTS / "run_status.py", "init", self.repo, "--depth", "standard", "--since", "last"))
        run = Path(meta["RUN"])
        self.runs.append(run)
        py(SCRIPTS / "inventory.py", meta["SRC"], "--repo", self.repo, "--out", run / "inventory.json",
           "--files-out", run / "files.json")
        py(SCRIPTS / "run_status.py", "scope", run)
        scope = json.loads((run / "scope.json").read_text())
        self.assertEqual(sorted(scope["changed"]), ["a.py", "b.py", "c.py"])
        self.assertEqual(scope["reasons"], {"deeper": 3})

    def test_paths_limit(self):
        meta = json.loads(py(SCRIPTS / "run_status.py", "init", self.repo, "--paths", "a.py,c*"))
        run = Path(meta["RUN"])
        self.runs.append(run)
        py(SCRIPTS / "inventory.py", meta["SRC"], "--repo", self.repo, "--out", run / "inventory.json",
           "--files-out", run / "files.json")
        py(SCRIPTS / "run_status.py", "scope", run)
        scope = json.loads((run / "scope.json").read_text())
        self.assertEqual(sorted(scope["in_paths"]), ["a.py", "c.py"])


if __name__ == "__main__":
    unittest.main()
