#!/usr/bin/env python3
"""Merge auditor + verifier outputs of one audit run into candidates.json.

Usage:  python3 merge_findings.py <run_dir>

Reads   <run_dir>/raw/<MODULE>.json          (auditor outputs, see reference/finding-schema.md)
        <run_dir>/raw/verify-<MODULE>.json   (verifier outputs, optional)
Writes  <run_dir>/candidates.json
Prints  a compact index (one line per finding) + duplicate hints + warnings, for the
        orchestrator to write consolidation.json.

Deterministic steps: schema sanity checks, CVSS 3.1 scoring, verifier verdicts,
automatic de-duplication (same file + overlapping lines + same CWE/check),
coverage aggregation. Stdlib only.
"""
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from lib_audit import (CONFIDENCES, SEV_RANK, SEVERITIES, as_list, compute_severity,  # noqa: E402
                       dump_json, fingerprint, load_json, norm_path, primary_location,
                       severity_from_cvss, similarity)

CORRECTABLE = {"title", "description", "attack_scenario", "impact", "recommendation", "data_flow",
               "evidence", "locations", "remediation", "security_requirement", "references", "threat_agent"}
KNOWN_VERIFIER_KEYS = {"id", "verdict", "reasoning", "duplicate_of", "likelihood", "impact_rating", "cvss_vector",
                       "owasp_rr", "severity", "severity_override", "confidence", "rating_rationale",
                       "additional_locations", "remediation_notes", "corrections", "facts"}
COVERAGE_RANK = {"fail": 0, "partial": 1, "not_verified": 2, "pass": 3, "na": 4}


def _int(v):
    try:
        return int(v)
    except (TypeError, ValueError):
        return None


def normalize_finding(f, module, warnings):
    f = dict(f)
    f.setdefault("module", module)
    f["modules"] = sorted(set(as_list(f.get("modules")) + [f["module"]]))
    f["title"] = (f.get("title") or "Untitled finding").strip()
    f["cwe"] = [str(c).upper().replace("CWE ", "CWE-") for c in as_list(f.get("cwe"))]
    f["owasp"] = as_list(f.get("owasp"))
    f["stride"] = as_list(f.get("stride"))
    locs = []
    for loc in as_list(f.get("locations")):
        if isinstance(loc, str):
            path, _, line = loc.partition(":")
            loc = {"file": path, "start_line": _int(line.split("-")[0]) if line else None}
        loc = dict(loc)
        loc["file"] = norm_path(loc.get("file"))
        loc["start_line"] = _int(loc.get("start_line") or loc.get("line"))
        loc["end_line"] = _int(loc.get("end_line")) or loc["start_line"]
        locs.append(loc)
    f["locations"] = locs
    if not locs:
        warnings.append("%s: finding has no locations" % f.get("id"))
    ev = []
    for e in as_list(f.get("evidence")):
        if isinstance(e, str):
            e = {"code": e}
        e = dict(e)
        if e.get("file"):
            e["file"] = norm_path(e["file"])
        ev.append(e)
    f["evidence"] = ev
    # severity: course risk matrix first, CVSS as secondary technical score
    proposed = (f.get("severity") or "").lower()
    f["severity_proposed"] = proposed if proposed in SEVERITIES else None
    compute_severity(f, warnings)
    if f["severity_proposed"] and f["severity_proposed"] != f["severity"]:
        f.setdefault("notes", []).append("auditor proposed %s, %s gives %s" % (
            f["severity_proposed"], f["severity_basis"], f["severity"]))
    if not f.get("likelihood") or not f.get("impact_rating"):
        warnings.append("%s: no likelihood/impact rating - severity falls back to %s" % (f.get("id"), f["severity_basis"]))
    cvss_band = severity_from_cvss(f.get("cvss_score"))
    if cvss_band and f["severity_basis"] == "risk-matrix" and abs(SEV_RANK[cvss_band] - SEV_RANK[f["severity"]]) >= 2:
        warnings.append("%s: risk-matrix severity %s differs strongly from CVSS band %s - check rating" % (
            f.get("id"), f["severity"], cvss_band))
    f["confidence"] = (f.get("confidence") or "possible").lower()
    if f["confidence"] not in CONFIDENCES:
        f["confidence"] = "possible"
    f.setdefault("remediation", {})
    for key in ("description", "impact", "recommendation"):
        if not f.get(key):
            warnings.append("%s: missing '%s'" % (f.get("id"), key))
    f["fingerprint"] = fingerprint(f)
    return f


def overlaps(a, b, slack=3):
    la, lb = primary_location(a), primary_location(b)
    if not la or not lb or la.get("file") != lb.get("file") or not la.get("file"):
        return False
    sa, ea = la.get("start_line"), la.get("end_line")
    sb, eb = lb.get("start_line"), lb.get("end_line")
    if None in (sa, sb):
        return la.get("symbol") and la.get("symbol") == lb.get("symbol")
    return sa <= (eb or sb) + slack and sb <= (ea or sa) + slack


def same_issue(a, b, keep_separate=frozenset()):
    if frozenset((a["id"], b["id"])) in keep_separate:
        return False
    if a["fingerprint"] == b["fingerprint"]:
        return True
    # Same CWE in overlapping lines is not enough: in the clubcorner run that merged findings
    # that needed different fixes (CFG-005/006 into FILE-E001). Those pairs are only hinted to
    # the lead now (possible_duplicates), who decides with the full text.
    return overlaps(a, b) and bool(a.get("check_id")) and a.get("check_id") == b.get("check_id")


def absorb(keep, other):
    keep["modules"] = sorted(set(keep["modules"]) | set(other["modules"]))
    keep.setdefault("absorbed", []).append(other["id"])
    # other may already hold findings (A -> B -> C); they must stay traceable to C
    keep["absorbed"].extend(a for a in as_list(other.pop("absorbed", None)) if a not in keep["absorbed"])
    known = {(l.get("file"), l.get("start_line")) for l in keep["locations"]}
    for loc in other["locations"]:
        if (loc.get("file"), loc.get("start_line")) not in known:
            keep["locations"].append(loc)
    keep["cwe"] = sorted(set(keep["cwe"]) | set(other["cwe"]))
    keep["owasp"] = sorted(set(map(str, keep["owasp"])) | set(map(str, other["owasp"])))
    if CONFIDENCES.index(other["confidence"]) < CONFIDENCES.index(keep["confidence"]):
        keep["confidence"] = other["confidence"]


def resolve_duplicates(findings, rejected_ids, warnings):
    """Apply verifier `duplicate_of` verdicts; return the findings that stay.

    Verifiers run in parallel and do not see each other's verdicts, so two of them can mark
    X as duplicate of Y and Y as duplicate of X, or point at a finding a third one rejected.
    Applied naively, both sides of such a pair vanish without a trace. Every finding therefore
    either stays or ends up in exactly one surviving holder, and each repair is reported.
    """
    by_id = {f["id"]: f for f in findings}
    for f in findings:
        target = f.get("_dup_of")
        if not target or target in by_id:
            continue
        f.pop("_dup_of")
        why = "was rejected as false positive" if target in rejected_ids else "does not exist"
        warnings.append("%s: duplicate_of %s, but %s %s - %s kept as its own finding" % (f["id"], target, target, why, f["id"]))
    for f in findings:
        path, cur = [], f
        while cur.get("_dup_of") and cur["id"] not in path:
            path.append(cur["id"])
            cur = by_id[cur["_dup_of"]]
        if cur["id"] in path:
            cycle = path[path.index(cur["id"]):]
            holder = cycle[0]
            for cid in cycle[1:]:
                if better(by_id[cid], by_id[holder]):
                    holder = cid
            by_id[holder].pop("_dup_of", None)
            warnings.append("duplicate cycle %s - kept %s, merged the others into it" % (" -> ".join(cycle + [cycle[0]]), holder))
    kept = []
    for f in findings:
        if not f.get("_dup_of"):
            kept.append(f)
            continue
        final = f
        while final.get("_dup_of"):
            final = by_id[final["_dup_of"]]
        absorb(final, f)
    return kept


_OLD_ID_RE = re.compile(r"\bF-(\d{3})\b")


def previous_findings(run):
    runs = sorted(d for d in run.resolve().parent.iterdir()
                  if d.is_dir() and d.name[:4].isdigit() and d.name < run.resolve().name and (d / "findings.json").exists())
    return (runs[-1], load_json(runs[-1] / "findings.json", {}) or {}) if runs else (None, {})


def carry_over(run, warnings):
    """Incremental audit: keep earlier findings whose code nobody looked at this time.

    Only files that changed (plus recon's neighbours) were audited. A finding of the previous
    audit that lives entirely in untouched files is still open - dropping it would report it as
    resolved. It is carried over unverified and marked as such; modules that ran over the whole
    scope re-find or resolve their findings themselves, so theirs are not carried.
    """
    scope = load_json(run / "scope.json", {}, warn=False) or {}
    if scope.get("mode") != "incremental":
        return []
    prev_dir, prev = previous_findings(run)
    if not prev:
        warnings.append("incremental audit without a previous findings.json - nothing carried over")
        return []
    recon = load_json(run / "recon.json", {}, warn=False) or {}
    audited = set(scope.get("changed") or [])
    audited |= {norm_path(n.get("path") if isinstance(n, dict) else n) for n in as_list(recon.get("neighbors"))}
    full = set(scope.get("modules_full") or [])
    out = []
    for p in as_list(prev.get("findings")):
        if p.get("status") == "resolved":
            continue
        files = {norm_path(l.get("file")) for l in as_list(p.get("locations")) if isinstance(l, dict)}
        if not files or files & audited or set(as_list(p.get("modules"))) & full:
            continue
        old = str(p.get("id") or "")
        f = {k: v for k, v in p.items() if k not in ("candidate_id", "status", "previous_id", "absorbed")}
        f = _rename_old_ids(f)
        f["id"] = "CARRY-%s" % old.split("-")[-1]
        f.setdefault("cvss_score", None)
        f.setdefault("confidence", "likely")
        f["carried"] = True
        f["carried_from"] = {"run": prev_dir.name, "id": old, "date": (prev.get("meta") or {}).get("audit_date")}
        f.setdefault("notes", []).append("carried over from audit %s (%s): code unchanged, not re-checked" % (prev_dir.name, old))
        out.append(f)
    return out


def _rename_old_ids(value):
    # old report ids (F-012) mean something else in the new report; CARRY-012 is remapped by the
    # renderer to the new id, or labelled with the old audit date if that finding is gone
    if isinstance(value, str):
        return _OLD_ID_RE.sub(r"CARRY-\1", value)
    if isinstance(value, list):
        return [_rename_old_ids(v) for v in value]
    if isinstance(value, dict):
        return {k: (v if k in ("id", "fingerprint", "check_id") else _rename_old_ids(v)) for k, v in value.items()}
    return value


def better(a, b):
    """True if a should be kept over b."""
    ka = (SEV_RANK[a["severity"]], -(a["cvss_score"] or 0), CONFIDENCES.index(a["confidence"]))
    kb = (SEV_RANK[b["severity"]], -(b["cvss_score"] or 0), CONFIDENCES.index(b["confidence"]))
    return ka <= kb


def main():
    if len(sys.argv) != 2:
        print(__doc__)
        return 2
    run = Path(sys.argv[1])
    raw = run / "raw"
    warnings, findings, rejected, positives, open_questions = [], [], [], [], []
    coverage = {}
    # consolidation.json (if the lead already wrote one) may veto automatic merges:
    #   "keep_separate": [["RACE-003", "ERR-005"], ...]  -> re-run this script afterwards
    cons = load_json(run / "consolidation.json", {}) or {}
    keep_separate = {frozenset(map(str, pair)) for pair in as_list(cons.get("keep_separate")) if len(pair) == 2}
    auto_merges = []
    seen_ids = set()
    auditor_files = sorted(p for p in raw.glob("*.json") if not p.name.startswith("verify-"))
    if not auditor_files:
        print("ERROR: no auditor outputs in %s" % raw, file=sys.stderr)
        return 1

    verdicts = {}
    for vp in sorted(raw.glob("verify-*.json")):
        data = load_json(vp, {}) or {}
        for r in as_list(data.get("results")):
            if r.get("id"):
                verdicts[str(r["id"])] = r
        for nf in as_list(data.get("new_findings")):
            nf = dict(nf)
            nf.setdefault("module", data.get("module", vp.stem.replace("verify-", "")))
            nf.setdefault("found_by", "verifier")
            nf.setdefault("_new_from_verifier", True)
            findings.append(("verifier", nf))

    for ap in auditor_files:
        data = load_json(ap)
        if not isinstance(data, dict):
            warnings.append("%s: unreadable or not an object - skipped" % ap.name)
            continue
        module = str(data.get("module") or ap.stem).upper()
        for f in as_list(data.get("findings")):
            findings.append((module, f))
        for c in as_list(data.get("coverage")):
            cid = c.get("check_id")
            if not cid:
                continue
            c = dict(c, module=module)
            prev = coverage.get(cid)
            if prev is None or COVERAGE_RANK.get(c.get("status"), 9) < COVERAGE_RANK.get(prev.get("status"), 9):
                coverage[cid] = c
        for p in as_list(data.get("positives")):
            positives.append(dict(p, module=module))
        for q in as_list(data.get("open_questions")):
            open_questions.append({"module": module, "question": q})

    normalized = []
    counter = {}
    for module, f in findings:
        mod = str(f.get("module") or module).upper()
        fid = str(f.get("id") or "")
        if not fid or fid in seen_ids:
            counter[mod] = counter.get(mod, 0) + 1
            new_id = "%s-%03d" % (mod, counter[mod])
            while new_id in seen_ids:
                counter[mod] += 1
                new_id = "%s-%03d" % (mod, counter[mod])
            if fid:
                warnings.append("duplicate id %s renamed to %s" % (fid, new_id))
            fid = new_id
        seen_ids.add(fid)
        f = dict(f, id=fid)
        nf = normalize_finding(f, mod, warnings)
        v = verdicts.get(fid)
        if v:
            nf["verification"] = {k: v.get(k) for k in ("verdict", "reasoning", "duplicate_of") if v.get(k)}
            before = (nf["severity"], nf.get("likelihood"), nf.get("impact_rating"), nf.get("cvss_vector"))
            for key in ("likelihood", "impact_rating", "cvss_vector", "owasp_rr", "severity_override"):
                if v.get(key):
                    nf[key] = v[key]
            if (v.get("severity") or "").lower() in SEVERITIES and not v.get("likelihood"):
                nf["severity_override"] = v["severity"].lower()
            compute_severity(nf, warnings)
            after = (nf["severity"], nf.get("likelihood"), nf.get("impact_rating"), nf.get("cvss_vector"))
            if after != before:
                nf.setdefault("notes", []).append("verifier re-rated: %s/%s/%s -> %s/%s/%s" % (
                    before[0], before[1], before[2], after[0], after[1], after[2]))
            if v.get("rating_rationale"):
                nf["rating_rationale"] = v["rating_rationale"]
            # verifier text corrections (e.g. a refuted premise) replace the auditor's wording
            corr = v.get("corrections") if isinstance(v.get("corrections"), dict) else {}
            for key, val in corr.items():
                if key in CORRECTABLE:
                    if key == "remediation" and isinstance(val, dict):
                        nf["remediation"] = dict(nf.get("remediation") or {}, **val)
                    else:
                        nf[key] = val
                    nf.setdefault("notes", []).append("verifier corrected '%s'" % key)
                else:
                    warnings.append("%s: verifier correction for unsupported field '%s' ignored" % (fid, key))
            if corr and ("remediation" in corr) != any(k in corr for k in ("recommendation", "description")):
                warnings.append("%s: verifier corrected only part of the text (%s) - description, recommendation and "
                                "remediation/code_example must describe the same fix" % (fid, ", ".join(sorted(corr))))
            extra = {k: val for k, val in v.items() if k not in KNOWN_VERIFIER_KEYS}
            if extra:
                nf["verification"]["extra"] = extra
            if (v.get("confidence") or "").lower() in CONFIDENCES:
                nf["confidence"] = v["confidence"].lower()
            for loc in as_list(v.get("additional_locations")):
                if isinstance(loc, dict):
                    nf["locations"].append(dict(loc, file=norm_path(loc.get("file"))))
            if v.get("remediation_notes"):
                nf["remediation"]["verifier_notes"] = v["remediation_notes"]
            verdict = (v.get("verdict") or "").lower()
            if verdict == "false_positive":
                rejected.append(nf)
                continue
            if verdict == "needs_runtime":
                nf["confidence"] = "possible"
            if verdict == "duplicate" and v.get("duplicate_of"):
                nf["_dup_of"] = str(v["duplicate_of"])
        elif not nf.get("_new_from_verifier"):
            nf["verification"] = {"verdict": "unverified"}
        normalized.append(nf)

    # explicit duplicates from verifiers
    kept = resolve_duplicates(normalized, {r["id"] for r in rejected}, warnings)

    # automatic de-duplication
    kept.sort(key=lambda x: (SEV_RANK[x["severity"]], -(x["cvss_score"] or 0)))
    merged = []
    for f in kept:
        for m in merged:
            if same_issue(m, f, keep_separate):
                if better(m, f):
                    absorb(m, f)
                    auto_merges.append((m["id"], f["id"]))
                else:
                    absorb(f, m)
                    auto_merges.append((f["id"], m["id"]))
                    merged[merged.index(m)] = f
                break
        else:
            merged.append(f)

    # possible duplicates (heuristic hint only)
    hints = []
    for i, a in enumerate(merged):
        for b in merged[i + 1:]:
            la, lb = primary_location(a), primary_location(b)
            same_file = la.get("file") and la.get("file") == lb.get("file")
            if (set(a["cwe"]) & set(b["cwe"]) and same_file) or similarity(a["title"], b["title"]) >= 0.6:
                hints.append([a["id"], b["id"], "same CWE in same file" if same_file else "similar titles"])

    carried = carry_over(run, warnings)
    merged.extend(carried)
    merged.sort(key=lambda x: (SEV_RANK[x["severity"]], -(x["cvss_score"] or 0), x["id"]))
    for f in merged:
        f.pop("_dup_of", None)
        f.pop("_new_from_verifier", None)
    stats = {s: sum(1 for f in merged if f["severity"] == s) for s in SEVERITIES}
    out = {
        "auto_merges": [{"keep": a, "absorbed": b} for a, b in auto_merges],
        "findings": merged,
        "rejected": rejected,
        "coverage": coverage,
        "positives": positives,
        "open_questions": open_questions,
        "possible_duplicates": hints,
        "stats": stats,
        "warnings": warnings,
    }
    dump_json(out, run / "candidates.json")

    print("candidates.json: %d findings (%s), %d rejected as false positive, %d coverage entries"
          % (len(merged), ", ".join("%s %d" % (s, stats[s]) for s in SEVERITIES if stats[s]),
             len(rejected), len(coverage)))
    if carried:
        print("carried over from %s (files unchanged, not re-checked): %d" % (carried[0]["carried_from"]["run"], len(carried)))
    print("\nINDEX  id | severity | cvss | confidence | verdict | title | location")
    for f in merged:
        loc = primary_location(f)
        print("  %s | %s | %s | %s | %s | %s | %s:%s" % (
            f["id"], f["severity"], f["cvss_score"] if f["cvss_score"] is not None else "-",
            f["confidence"], (f.get("verification") or {}).get("verdict", "-"), f["title"],
            loc.get("file", "?"), loc.get("start_line") or ""))
    if auto_merges:
        print("\nAUTO-MERGED (keep <- absorbed). If two of these need different fixes, add the pair to")
        print("consolidation.json \"keep_separate\" and re-run this script:")
        for a, b in auto_merges:
            print("  %s <- %s" % (a, b))
    if hints:
        print("\nPOSSIBLE DUPLICATES (decide in consolidation.json -> merge):")
        for a, b, why in hints:
            print("  %s ~ %s (%s)" % (a, b, why))
    if warnings:
        print("\nWARNINGS:")
        for w in warnings[:80]:
            print("  - " + w)
    return 0


if __name__ == "__main__":
    sys.exit(main())
