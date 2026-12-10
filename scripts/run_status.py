#!/usr/bin/env python3
"""Run-directory management for the security-audit skill.

  python3 run_status.py init  <target> [--resume]   create (or with --resume: reuse latest) run dir, print paths
  python3 run_status.py check <run_dir>             validate outputs of every phase, coverage completeness, next step
  python3 run_status.py modules <run_dir>           list modules to audit (catalog x recon applicability) as JSON
  python3 run_status.py hints <run_dir>             collect "[for MODULE]" hints and established facts -> RUN/hints.json

Stdlib only.
"""
import datetime as dt
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from lib_audit import SKILL_DIR, as_list, load_catalog, load_json  # noqa: E402


def runs_root(target):
    return Path(target).resolve() / "security-audit"


def cmd_init(target, resume=False):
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
    gi = Path(target).resolve() / ".gitignore"
    ignored = gi.exists() and any(l.strip().rstrip("/") in ("security-audit", "/security-audit") for l in gi.read_text(errors="ignore").splitlines())
    print(json.dumps({
        "RUN": str(run),
        "TARGET": str(Path(target).resolve()),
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


def modules_for(run):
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
        out.append({"id": m["id"], "title": m["title"], "file": m["file"], "checks": len(m["checks"]),
                    "applicable": applicable, "reason": (a or {}).get("reason", "")})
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
    checks_by_mod = {m["id"]: [c["id"] for c in m["checks"]] for m in catalog}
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
            vp = run / "raw" / ("verify-%s.json" % mid)
            vstat = _valid(vp)
            if vstat == "missing":
                missing_verify.append(mid)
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


def main():
    if len(sys.argv) < 3:
        print(__doc__)
        return 2
    cmd, arg = sys.argv[1], sys.argv[2]
    if cmd == "init":
        return cmd_init(arg, "--resume" in sys.argv)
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
