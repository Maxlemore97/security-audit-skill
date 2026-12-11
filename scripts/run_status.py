#!/usr/bin/env python3
"""Run-directory management for the security-audit skill.

  python3 run_status.py init  <target> [--resume]   create (or with --resume: reuse latest) run dir, print paths
  python3 run_status.py check <run_dir>             validate outputs of every phase, coverage completeness, next step
  python3 run_status.py modules <run_dir>           list modules to audit (catalog x recon applicability) as JSON
  python3 run_status.py hints <run_dir>             collect "[for MODULE]" hints and established facts -> RUN/hints.json
  python3 run_status.py partitions <run_dir>        every code file must belong to a recon partition (exit 1 if not)
  python3 run_status.py cleanup <run_dir>           delete RUN/tmp and the source snapshot (end of the run)
  python3 run_status.py scope <run_dir>             which files to audit (paths=, since=) -> RUN/scope.json
  python3 run_status.py ledger <run_dir>            after a finished run: record audited files in security-audit/ledger.json

init options: --snapshot head|worktree|none (default head)
              --depth basis|standard|gruendlich (default standard; aliases quick, deep)
              --paths <glob>[,<glob>]   limit the audit to these paths
              --since last|<YYYY-MM-DD>|<commit>   incremental: only files changed since then
              --max-age <months>        with --since: re-audit files not checked for longer (default 12)

Stdlib only.
"""
import datetime as dt
import fnmatch
import json
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from lib_audit import SKILL_DIR, as_list, checks_in_depth, load_catalog, load_json, norm_depth  # noqa: E402


def runs_root(target):
    return Path(target).resolve() / "security-audit"


# Snapshots live outside the project: agents read a frozen copy, so a branch switch or staged
# change by the user during a multi-hour run cannot mix states (clubcorner run, 2026-12).
SNAP_ROOT = Path(tempfile.gettempdir()).resolve() / "security-audit-src"


def _git(args, cwd):
    try:
        r = subprocess.run(["git"] + args, cwd=cwd, capture_output=True, timeout=300)
        return r.returncode, r.stdout
    except Exception:  # noqa: BLE001
        return 1, b""


def make_snapshot(target, run, mode):
    """Copy the audited state out of the repo; returns (src_dir, commit, note)."""
    target = Path(target).resolve()
    code, out = _git(["rev-parse", "HEAD"], target)
    if code != 0 or mode == "none":
        return str(target), None, "no git repository - agents read the live tree" if code else "snapshot disabled"
    commit = out.decode().strip()
    dest = SNAP_ROOT / ("%s-%s-%s" % (target.name, run.name, commit[:12]))
    marker = dest.parent / (dest.name + ".json")  # beside, not inside: it must not show up as project file
    if marker.exists():
        return str(dest), commit, "reused existing snapshot"
    if dest.exists():
        shutil.rmtree(dest)
    dest.mkdir(parents=True)
    if mode == "worktree":
        code, out = _git(["ls-files", "-co", "--exclude-standard", "-z"], target)
        for rel in filter(None, out.decode(errors="replace").split("\0")):
            src = target / rel
            if src.is_file() and not rel.startswith("security-audit/"):
                (dest / rel).parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(src, dest / rel)
        note = "working tree incl. uncommitted changes, based on %s" % commit[:12]
    else:
        arch = subprocess.run(["git", "archive", "--format=tar", commit], cwd=target, capture_output=True)
        subprocess.run(["tar", "-x", "-C", str(dest)], input=arch.stdout, check=True)
        note = "commit %s" % commit[:12]
    marker.write_text(json.dumps({"target": str(target), "commit": commit, "mode": mode}), encoding="utf-8")
    return str(dest), commit, note


def cmd_init(target, resume=False, snapshot=None, options=None):
    root = runs_root(target)
    root.mkdir(parents=True, exist_ok=True)
    today = dt.date.today().isoformat()
    existing = sorted(d for d in root.iterdir() if d.is_dir() and d.name[:4].isdigit())
    if resume and existing:
        run = existing[-1]
    else:
        run = root / today
        n = 2
        while run.exists():
            run = root / ("%s-%d" % (today, n))
            n += 1
    (run / "raw").mkdir(parents=True, exist_ok=True)
    previous = [d for d in existing if d != run and (d / "findings.json").exists()]
    cfg = Path(target).resolve() / ".security-audit" / "config.json"
    run_meta = load_json(run / "run.json", {}, warn=False) or {}
    stale = snapshot and run_meta.get("snapshot") and snapshot != run_meta["snapshot"]
    if stale or not run_meta.get("src") or not Path(run_meta["src"]).exists():
        snapshot = snapshot or run_meta.get("snapshot") or "head"
        if stale and SNAP_ROOT in Path(run_meta["src"]).resolve().parents and Path(run_meta["src"]).exists():
            shutil.rmtree(run_meta["src"])
        src, commit, note = make_snapshot(target, run, snapshot)
        code, dirty = _git(["status", "--porcelain"], Path(target).resolve())
        run_meta.update({"target": str(Path(target).resolve()), "src": src, "commit": commit, "snapshot": snapshot, "snapshot_note": note,
                         "dirty": bool(dirty.strip()) if code == 0 else None, "started": dt.datetime.now().isoformat(timespec="seconds")})
        (run / "run.json").write_text(json.dumps(run_meta, indent=2), encoding="utf-8")
    for key, val in (options or {}).items():
        if val is not None:
            run_meta[key] = val
    run_meta["depth"] = norm_depth(run_meta.get("depth"))
    (run / "run.json").write_text(json.dumps(run_meta, indent=2), encoding="utf-8")
    (run / "tmp").mkdir(exist_ok=True)
    gi = Path(target).resolve() / ".gitignore"
    ignored = gi.exists() and any(l.strip().rstrip("/") in ("security-audit", "/security-audit") for l in gi.read_text(errors="ignore").splitlines())
    print(json.dumps({
        "RUN": str(run),
        "TARGET": str(Path(target).resolve()),
        "SRC": run_meta.get("src"),
        "COMMIT": run_meta.get("commit"),
        "snapshot": run_meta.get("snapshot_note"),
        "dirty": run_meta.get("dirty"),
        "depth": run_meta.get("depth"),
        "paths": run_meta.get("paths"),
        "since": run_meta.get("since"),
        "SKILL": str(SKILL_DIR),
        "previous_run": str(previous[-1]) if previous else None,
        "project_config": str(cfg) if cfg.exists() else None,
        "extra_checks_dir": str(cfg.parent / "checks") if (cfg.parent / "checks").is_dir() else None,
        "gitignored": bool(ignored),
        "resumed": bool(resume and existing),
    }, indent=2))
    return 0


def _valid(path):
    if not path.exists():
        return "missing"
    try:
        json.loads(path.read_text(encoding="utf-8"))
        return "ok"
    except Exception as exc:  # noqa: BLE001
        return "INVALID JSON: %s" % str(exc)[:120]


# --------------------------------------------------------------------------
# Scope: paths= and incremental audits (since=)
# --------------------------------------------------------------------------
# The ledger remembers per file which content (git blob hash) was audited when and how deep.
# Hashes instead of dates: rebases, branch switches and cherry-picks change dates but not
# content, and a file that is byte-identical to an audited version needs no second look.

DEPTH_RANK = {"basis": 1, "standard": 2, "gruendlich": 3}
# Changes here can weaken controls far away from the changed line, so the owning modules run
# over the whole scope instead of only the changed files.
CORE_PATTERNS = [
    (["*auth*", "*login*", "*session*", "*middleware*", "*security*", "*permission*", "*policy*",
      "*polic*", "*guard*", "*acl*", "*rbac*", "*csrf*", "*cors*", "*routes*", "*router*", "*urls.py"],
     ["AUTHN", "SESS", "AUTHZ", "WEB"]),
    (["package.json", "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "requirements*.txt", "pyproject.toml",
      "uv.lock", "poetry.lock", "Pipfile*", "Gemfile*", "go.mod", "go.sum", "pom.xml", "build.gradle*",
      "Cargo.toml", "Cargo.lock", "composer.json", "composer.lock", "*.csproj"], ["CFG"]),
    ([".github/workflows/*", ".gitlab-ci.yml", "Jenkinsfile", "*Dockerfile*", "*compose*.y*ml", "*.tf",
      "k8s/*", "helm/*", "*Caddyfile*", "*nginx*.conf", "*traefik*"], ["CFG", "INFRA"]),
    (["*crypto*", "*cipher*", "*encrypt*", "*hash*", "*token*", "*jwt*"], ["CRYPTO", "SESS"]),
]


def ledger_path(target):
    return runs_root(target) / "ledger.json"


def catalog_hashes(run):
    import hashlib
    _, catalog = modules_for(Path(run))
    return {m["id"]: hashlib.sha256(Path(m["file"]).read_bytes()).hexdigest()[:16] for m in catalog}


def _match(path, globs):
    name = path.rsplit("/", 1)[-1]
    return any(fnmatch.fnmatch(path, g) or fnmatch.fnmatch(name, g) or fnmatch.fnmatch(path.lower(), g.lower())
               for g in globs)


def cmd_scope(run):
    run = Path(run)
    meta = load_json(run / "run.json", {}, warn=False) or {}
    target = Path(meta.get("target") or runs_root_parent(run))
    files = as_list((load_json(run / "files.json", {}) or {}).get("files"))
    if not files:
        print("ERROR: RUN/files.json missing - run inventory.py with --files-out", file=sys.stderr)
        return 1
    paths = as_list(meta.get("paths"))
    in_paths = [f for f in files if not paths or _in_partition(f["path"], paths)]
    since = (meta.get("since") or "").strip()
    depth = norm_depth(meta.get("depth"))
    out = {"mode": "full", "since": since or None, "paths": paths or None, "depth": depth,
           "base": None, "changed": [], "core_changed": [], "modules_full": [], "notes": []}
    changed = None
    if since.lower() in ("last", "letztes", "letzte", "previous"):
        ledger = load_json(ledger_path(target), None, warn=False)
        if not ledger:
            out["notes"].append("no ledger from an earlier audit - full audit")
        else:
            max_age = int(meta.get("max_age_months") or 12)
            cutoff = (dt.date.today() - dt.timedelta(days=30 * max_age)).isoformat()
            led = ledger.get("files") or {}
            changed, reasons = [], {}
            for f in in_paths:
                e = led.get(f["path"])
                why = ("new" if not e else "changed" if e.get("blob") != f.get("blob")
                       else "deeper" if DEPTH_RANK.get(e.get("depth"), 0) < DEPTH_RANK[depth]
                       else "stale" if (e.get("date") or "") < cutoff else None)
                if why:
                    changed.append(f["path"])
                    reasons[why] = reasons.get(why, 0) + 1
            cur = catalog_hashes(run)
            old = ledger.get("catalog") or {}
            out["modules_full"] = sorted(m for m, h in cur.items() if old.get(m) != h)
            out["base"] = {"run": ledger.get("last_run"), "date": ledger.get("last_date"), "commit": ledger.get("last_commit")}
            out["reasons"] = reasons
            out["modules_seen"] = sorted(ledger.get("modules_seen") or [])
    elif since:
        commit = meta.get("commit") or "HEAD"
        if re.match(r"^\d{4}-\d{2}-\d{2}$", since):
            code, raw = _git(["log", "--since=" + since, "--name-only", "--format=", commit], target)
        else:
            code, raw = _git(["diff", "--name-only", since, commit], target)
        if code != 0:
            print("ERROR: git could not resolve since=%s" % since, file=sys.stderr)
            return 1
        touched = set(filter(None, raw.decode(errors="replace").splitlines()))
        changed = [f["path"] for f in in_paths if f["path"] in touched]
        out["base"] = {"since": since}
    if changed is not None:
        out["mode"] = "incremental"
        out["changed"] = sorted(changed)
        full = set(out["modules_full"])
        for f in changed:
            for globs, mods in CORE_PATTERNS:
                if _match(f, globs):
                    out["core_changed"].append(f)
                    full |= set(mods)
                    break
        out["modules_full"] = sorted(full)
    out["counts"] = {"files": len(files), "in_paths": len(in_paths),
                     "to_audit": len(in_paths) if out["mode"] == "full" else len(out["changed"]),
                     "unchanged": 0 if out["mode"] == "full" else len(in_paths) - len(out["changed"])}
    out["in_paths"] = [f["path"] for f in in_paths] if paths else None
    (run / "scope.json").write_text(json.dumps(out, indent=1), encoding="utf-8")
    c = out["counts"]
    print("scope: %s, depth %s%s" % (out["mode"], depth, (", paths " + ",".join(paths)) if paths else ""))
    if out["mode"] == "incremental":
        print("  base: %s" % json.dumps(out["base"]))
        print("  audit %d of %d files (%d unchanged since then)%s" % (c["to_audit"], c["in_paths"], c["unchanged"],
              (" - " + ", ".join("%s %d" % kv for kv in sorted(out.get("reasons", {}).items()))) if out.get("reasons") else ""))
        print("  security core changed: %d file(s); modules over the whole scope: %s"
              % (len(out["core_changed"]), ", ".join(out["modules_full"]) or "-"))
    else:
        print("  audit all %d files in scope" % c["in_paths"])
    for n in out["notes"]:
        print("  note: " + n)
    print("Wrote %s" % (run / "scope.json"))
    return 0


def runs_root_parent(run):
    # RUN = <target>/security-audit/<date>
    return Path(run).resolve().parent.parent


def cmd_ledger(run):
    """Record what this finished run audited; incremental runs start from here."""
    run = Path(run)
    if not (run / "findings.json").exists():
        print("ERROR: run not finished (findings.json missing) - ledger unchanged", file=sys.stderr)
        return 1
    meta = load_json(run / "run.json", {}, warn=False) or {}
    target = Path(meta.get("target") or runs_root_parent(run))
    scope = load_json(run / "scope.json", {}, warn=False) or {}
    files = {f["path"]: f for f in as_list((load_json(run / "files.json", {}) or {}).get("files"))}
    if meta.get("snapshot") == "worktree":
        print("NOTE: worktree snapshot - recorded hashes include uncommitted changes")
    audited = scope.get("changed") if scope.get("mode") == "incremental" else (scope.get("in_paths") or list(files))
    path = ledger_path(target)
    ledger = load_json(path, None, warn=False) or {"version": 1, "files": {}, "catalog": {}, "modules_seen": []}
    today = dt.date.today().isoformat()
    depth = norm_depth(meta.get("depth"))
    for p in audited or []:
        f = files.get(p)
        if f and f.get("blob"):
            ledger["files"][p] = {"blob": f["blob"], "date": today, "run": run.name, "depth": depth}
    mods, _ = modules_for(run)
    ran = [m["id"] for m in mods if m["applicable"]]
    ledger["modules_seen"] = sorted(set(ledger.get("modules_seen") or []) | set(ran))
    cur = catalog_hashes(run)
    # a checklist version counts as applied only where the module ran over the whole scope
    for m in ran:
        if scope.get("mode") != "incremental" or m in set(scope.get("modules_full") or []):
            ledger["catalog"][m] = cur.get(m)
    ledger.update({"last_run": run.name, "last_date": today, "last_commit": meta.get("commit")})
    path.write_text(json.dumps(ledger, indent=1), encoding="utf-8")
    print("ledger: %d file(s) recorded, %d total -> %s" % (len(audited or []), len(ledger["files"]), path))
    return 0


def run_depth(run):
    return norm_depth((load_json(Path(run) / "run.json", {}, warn=False) or {}).get("depth"))


def modules_for(run):
    depth = run_depth(run)
    scope = load_json(run / "scope.json", {}, warn=False) or {}
    recon = load_json(run / "recon.json", {}) or {}
    inv = load_json(run / "inventory.json", {}) or {}
    target = Path(inv.get("target") or ".")
    extra = [str(target / ".security-audit" / "checks")] if (target / ".security-audit" / "checks").is_dir() else []
    catalog = load_catalog(extra)
    app = {str(m.get("id", "")).upper(): m for m in as_list(recon.get("applicable_modules"))}
    out = []
    for m in catalog:
        a = app.get(m["id"].upper())
        applicable = True if a is None else bool(a.get("applicable", True))
        if m["id"].upper() in ("CFG", "DESIGN"):
            applicable = True
        in_depth = checks_in_depth(m, depth)
        reason = (a or {}).get("reason", "")
        if applicable and not in_depth:
            applicable, reason = False, "no checks at depth %s" % depth
        mid = m["id"]
        if scope.get("mode") == "incremental":
            # never audited before (new module, newly applicable) -> it has no baseline to build on
            full = mid in set(scope.get("modules_full") or []) or mid not in set(scope.get("modules_seen") or [mid])
            mscope = "full" if full else "changed"
        else:
            mscope = "full"
        out.append({"id": m["id"], "title": m["title"], "file": m["file"], "checks": len(in_depth), "scope": mscope,
                    "check_ids": [c["id"] for c in in_depth], "checks_total": len(m["checks"]),
                    "partitioned": m.get("partitioned", True),
                    "applicable": applicable, "reason": reason})
    return out, catalog


def cmd_modules(run):
    mods, _ = modules_for(Path(run))
    print(json.dumps(mods, indent=2))
    return 0


def cmd_check(run):
    run = Path(run)
    print("RUN %s" % run)
    for name in ("inventory.json", "recon.json"):
        print("  %-22s %s" % (name, _valid(run / name)))
    print("  %-22s %s" % ("recon.md", "ok" if (run / "recon.md").exists() else "missing"))
    mods, catalog = modules_for(run)
    print("  depth %s" % run_depth(run))
    checks_by_mod = {m["id"]: m["check_ids"] for m in mods}
    missing_audits, missing_verify, incomplete = [], [], []
    print("\n  module  applicable  audit            findings  coverage            verify")
    for m in mods:
        mid = m["id"]
        raws = sorted(p for p in (run / "raw").glob("%s*.json" % mid) if not p.name.startswith("verify-"))
        raws = [p for p in raws if p.stem == mid or p.stem.startswith(mid + "--")]
        status = "-" if not m["applicable"] else ("missing" if not raws else ",".join(_valid(p) for p in raws))
        nf, covered = 0, set()
        for p in raws:
            d = load_json(p, {}, warn=False) or {}
            nf += len(as_list(d.get("findings")))
            covered |= {c.get("check_id") for c in as_list(d.get("coverage"))}
        expected = set(checks_by_mod.get(mid, []))
        miss = sorted(expected - covered)
        cov = "-" if not raws else ("complete" if not miss else "missing %d" % len(miss))
        vstat = "-"
        if raws and nf:
            # big modules are verified in slices: verify-<MOD>.json, verify-<MOD>--2.json, ...
            vps = [run / "raw" / ("verify-%s.json" % mid)] + sorted((run / "raw").glob("verify-%s--*.json" % mid))
            vps = [p for p in vps if p.exists()]
            vstat = ",".join(_valid(p) for p in vps) if vps else "missing"
            if vstat == "missing":
                missing_verify.append(mid)
            elif len(vps) > 1:
                vstat = "%s (%d files)" % ("ok" if all(_valid(p) == "ok" for p in vps) else vstat, len(vps))
        if m["applicable"] and not raws:
            missing_audits.append(mid)
        if raws and miss:
            incomplete.append((mid, miss))
        print("  %-7s %-11s %-16s %-9s %-19s %s" % (mid, "yes" if m["applicable"] else "no", status[:16], nf if raws else "-", cov, vstat))
    for extra in sorted((run / "raw").glob("*.json")):
        if extra.name.startswith("verify-"):
            continue
        if not any(extra.stem == m["id"] or extra.stem.startswith(m["id"] + "--") for m in mods):
            print("  (extra) %s %s" % (extra.name, _valid(extra)))
    for name in ("candidates.json", "consolidation.json", "findings.json"):
        print("  %-22s %s" % (name, _valid(run / name)))
    for name in ("report.html", "report.md", "remediation-tasks.md", "report.pdf"):
        print("  %-22s %s" % (name, "ok" if (run / name).exists() else "missing"))
    if incomplete:
        print("\nINCOMPLETE COVERAGE (ask the auditor to add these checks):")
        for mid, miss in incomplete:
            print("  %s: %s" % (mid, ", ".join(miss)))
    # next step
    if _valid(run / "recon.json") != "ok":
        step = "Phase 1: run the recon agent"
    elif missing_audits:
        step = "Phase 2: run auditors for " + ", ".join(missing_audits)
    elif missing_verify:
        step = "Phase 3: run verifiers for " + ", ".join(missing_verify)
    elif _valid(run / "candidates.json") != "ok":
        step = "Phase 4: python3 merge_findings.py RUN"
    elif _valid(run / "consolidation.json") != "ok":
        step = "Phase 4: run the lead agent (consolidation.json)"
    elif not (run / "report.html").exists():
        step = "Phase 5: python3 render_report.py RUN"
    else:
        step = "done"
    print("\nNEXT: %s" % step)
    return 0


def cmd_hints(run):
    """Collect cross-module hints ("[for XSS] ...") and verified facts from all raw outputs."""
    import re
    run = Path(run)
    hints, facts = {}, []
    for p in sorted((run / "raw").glob("*.json")):
        d = load_json(p, {}, warn=False) or {}
        src = p.stem
        for q in as_list(d.get("open_questions")):
            m = re.match(r"\s*\[for\s+([A-Z][A-Z0-9]{1,7})\]\s*(.+)", str(q))
            if m:
                hints.setdefault(m.group(1), []).append("%s (from %s)" % (m.group(2), src))
        for f in as_list(d.get("facts")):
            facts.append(dict(f, source_agent=src) if isinstance(f, dict) else {"fact": str(f), "source_agent": src})
        for r in as_list(d.get("results")):
            for f in as_list(r.get("facts")):
                facts.append(dict(f, source_agent=src) if isinstance(f, dict) else {"fact": str(f), "source_agent": src})
    out = {"hints": hints, "facts": facts}
    (run / "hints.json").write_text(json.dumps(out, indent=2, ensure_ascii=False), encoding="utf-8")
    for mod, hs in sorted(hints.items()):
        print("%s:" % mod)
        for h in hs:
            print("  - " + h)
    if facts:
        print("FACTS (pass to every later agent):")
        for f in facts:
            print("  - %s [%s]" % (f.get("fact"), f.get("evidence") or f.get("source_agent")))
    print("Wrote %s" % (run / "hints.json"))
    return 0


def _in_partition(path, part_paths):
    for p in part_paths:
        p = str(p).rstrip("/")
        if any(ch in p for ch in "*?["):
            if fnmatch.fnmatch(path, p) or fnmatch.fnmatch(path, p + "/*"):
                return True
        elif path == p or path.startswith(p + "/") or p in ("", "."):
            return True
    return False


def cmd_partitions(run):
    run = Path(run)
    recon = load_json(run / "recon.json", {}) or {}
    parts = as_list(recon.get("partitions"))
    if not parts:
        print("no partitions - every auditor covers the whole repository")
        return 0
    files = [f for f in as_list((load_json(run / "files.json", {}) or {}).get("files")) if f.get("code")]
    if not files:
        print("ERROR: RUN/files.json missing - run inventory.py with --files-out", file=sys.stderr)
        return 1
    uncovered = [f["path"] for f in files if not any(_in_partition(f["path"], as_list(p.get("paths"))) for p in parts)]
    for p in parts:
        n = sum(1 for f in files if _in_partition(f["path"], as_list(p.get("paths"))))
        print("  %-20s %5d code files" % (p.get("name"), n))
    if not uncovered:
        print("OK: all %d code files are in a partition" % len(files))
        return 0
    by_dir = {}
    for path in uncovered:
        d = path.rsplit("/", 1)[0] if "/" in path else "."
        by_dir[d] = by_dir.get(d, 0) + 1
    print("UNCOVERED: %d of %d code files are in no partition - add them to recon.json partitions:" % (len(uncovered), len(files)))
    for d, n in sorted(by_dir.items(), key=lambda kv: -kv[1])[:40]:
        print("  %5d  %s/" % (n, d))
    return 1


def cmd_cleanup(run):
    """Remove what the run produced only for itself: agent scratch files and the source copy."""
    run = Path(run)
    meta = load_json(run / "run.json", {}, warn=False) or {}
    removed = []
    if (run / "tmp").exists():
        shutil.rmtree(run / "tmp")
        removed.append(str(run / "tmp"))
    src = Path(meta.get("src") or "")
    # only ever delete inside our own snapshot root, never the project itself
    if meta.get("src") and SNAP_ROOT in src.resolve().parents and src.exists():
        shutil.rmtree(src)
        removed.append(str(src))
        marker = src.parent / (src.name + ".json")
        if marker.exists():
            marker.unlink()
    print("removed: " + (", ".join(removed) or "nothing"))
    stray = [p for p in run.rglob("*") if p.is_file() and p.suffix.lower() in (".sqlite", ".sqlite3", ".db", ".dump", ".bundle", ".pack")]
    if stray:
        print("WARNING: possible data dumps left in the run directory (check and delete by hand):")
        for p in stray:
            print("  " + str(p))
        return 1
    return 0


def main():
    if len(sys.argv) < 3:
        print(__doc__)
        return 2
    cmd, arg = sys.argv[1], sys.argv[2]
    if cmd == "init":
        def opt(name):
            return sys.argv[sys.argv.index(name) + 1] if name in sys.argv else None
        options = {"depth": opt("--depth"), "since": opt("--since"),
                   "paths": [p for p in (opt("--paths") or "").split(",") if p] or None,
                   "max_age_months": int(opt("--max-age")) if opt("--max-age") else None}
        return cmd_init(arg, "--resume" in sys.argv, opt("--snapshot"), options)
    if cmd == "partitions":
        return cmd_partitions(arg)
    if cmd == "cleanup":
        return cmd_cleanup(arg)
    if cmd == "scope":
        return cmd_scope(arg)
    if cmd == "ledger":
        return cmd_ledger(arg)
    if cmd == "check":
        return cmd_check(arg)
    if cmd == "modules":
        return cmd_modules(arg)
    if cmd == "hints":
        return cmd_hints(arg)
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main())
