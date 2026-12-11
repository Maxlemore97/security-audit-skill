"""Run directory: frozen snapshot, partition coverage, cleanup, secret masking."""
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"
sys.path.insert(0, str(SCRIPTS))
from lib_audit import mask_secrets  # noqa: E402


def sh(*args, cwd=None):
    return subprocess.run([sys.executable] + [str(a) for a in args], cwd=cwd, capture_output=True, text=True)


class RunDir(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.repo = Path(self.tmp.name) / "repo"
        for rel, text in {"app/api/r.py": "y=2\n", "app/models/u.py": "x=1\n", "lib/h.py": "z=3\n"}.items():
            (self.repo / rel).parent.mkdir(parents=True, exist_ok=True)
            (self.repo / rel).write_text(text)
        git = ["git", "-c", "user.email=t@t", "-c", "user.name=t"]
        subprocess.run(["git", "init", "-q"], cwd=self.repo, check=True)
        subprocess.run(["git", "add", "."], cwd=self.repo, check=True)
        subprocess.run(git + ["commit", "-qm", "i"], cwd=self.repo, check=True)
        (self.repo / "lib/h.py").write_text("changed after commit\n")
        out = sh(SCRIPTS / "run_status.py", "init", self.repo)
        self.assertEqual(out.returncode, 0, out.stderr)
        self.meta = json.loads(out.stdout)
        self.run_dir = Path(self.meta["RUN"])

    def tearDown(self):
        sh(SCRIPTS / "run_status.py", "cleanup", self.run_dir)
        self.tmp.cleanup()

    def test_snapshot_is_the_commit_not_the_working_tree(self):
        self.assertTrue(self.meta["dirty"])
        self.assertEqual((Path(self.meta["SRC"]) / "lib/h.py").read_text(), "z=3\n")

    def test_partitions_report_uncovered_files(self):
        sh(SCRIPTS / "inventory.py", self.meta["SRC"], "--repo", self.repo, "--out", self.run_dir / "inventory.json",
           "--files-out", self.run_dir / "files.json")
        (self.run_dir / "recon.json").write_text(json.dumps({"partitions": [{"name": "app", "paths": ["app"]}]}))
        out = sh(SCRIPTS / "run_status.py", "partitions", self.run_dir)
        self.assertEqual(out.returncode, 1)
        self.assertIn("lib/", out.stdout)

    def test_cleanup_removes_snapshot_only(self):
        src = Path(self.meta["SRC"])
        sh(SCRIPTS / "run_status.py", "cleanup", self.run_dir)
        self.assertFalse(src.exists())
        self.assertTrue((self.repo / "lib/h.py").exists())


class Masking(unittest.TestCase):
    def test_masks_known_tokens_and_assignments(self):
        for secret in ('AKIAABCDEFGHIJKLMNOP', 'password = "Sup3rS3cretValue"', "postgres://app:geheim123@db/x",
                       "ghp_abcdefghijklmnopqrstuvwxyz0123456789"):
            out = mask_secrets(secret)
            self.assertIn("masked", out, secret)
        self.assertNotIn("geheim123", mask_secrets("postgres://app:geheim123@db/x"))

    def test_leaves_placeholders_and_code(self):
        for text in ('password = "${DB_PASSWORD}"', 'pw = request.form["password"]', 'key: "changeme"'):
            self.assertEqual(mask_secrets(text), text)

    def test_idempotent(self):
        once = mask_secrets('token = "abcdefgh12345678"')
        self.assertEqual(mask_secrets(once), once)


if __name__ == "__main__":
    unittest.main()
