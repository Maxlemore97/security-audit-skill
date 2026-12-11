#!/usr/bin/env python3
"""Shared helpers for the security-audit skill.

Standard library only. Python >= 3.8. Imported by merge_findings.py and
render_report.py (both live in the same directory).
"""
import hashlib
import html
import json
import math
import os
import re
import sys
from pathlib import Path

SKILL_DIR = Path(__file__).resolve().parent.parent
SKILL_VERSION = "1.0.0"

SEVERITIES = ["critical", "high", "medium", "low", "info"]
SEV_RANK = {s: i for i, s in enumerate(SEVERITIES)}
CONFIDENCES = ["confirmed", "likely", "possible"]
LEVELS3 = ["low", "medium", "high"]


# --------------------------------------------------------------------------
# IO helpers
# --------------------------------------------------------------------------

def load_json(path, default=None, warn=True):
    p = Path(path)
    if not p.exists():
        return default
    try:
        with p.open("r", encoding="utf-8") as fh:
            return json.load(fh)
    except Exception as exc:  # noqa: BLE001 - report and continue
        if warn:
            print("WARN: could not parse %s: %s" % (p, exc), file=sys.stderr)
        return default


def dump_json(obj, path):
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    with p.open("w", encoding="utf-8") as fh:
        json.dump(obj, fh, indent=2, ensure_ascii=False)
        fh.write("\n")


def as_list(value):
    if value is None:
        return []
    if isinstance(value, list):
        return value
    return [value]


def norm_path(p):
    p = (p or "").strip().replace("\\", "/")
    while p.startswith("./"):
        p = p[2:]
    return p


# --------------------------------------------------------------------------
# CVSS v3.1 base score (FIRST specification, section 7)
# --------------------------------------------------------------------------

_CVSS_W = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "UI": {"N": 0.85, "R": 0.62},
    "C": {"H": 0.56, "L": 0.22, "N": 0.0},
    "I": {"H": 0.56, "L": 0.22, "N": 0.0},
    "A": {"H": 0.56, "L": 0.22, "N": 0.0},
}
_CVSS_ORDER = ["AV", "AC", "PR", "UI", "S", "C", "I", "A"]


def _roundup(x):
    i = int(round(x * 100000))
    if i % 10000 == 0:
        return i / 100000.0
    return (math.floor(i / 10000) + 1) / 10.0


def cvss31(vector):
    """Return (base_score, normalized_vector). Raises ValueError if invalid."""
    if not vector or not isinstance(vector, str):
        raise ValueError("empty vector")
    v = vector.strip()
    if v.upper().startswith("CVSS:3.0/") or v.upper().startswith("CVSS:3.1/"):
        v = v.split("/", 1)[1]
    parts = {}
    for item in v.split("/"):
        if not item:
            continue
        if ":" not in item:
            raise ValueError("bad metric %r" % item)
        k, val = item.split(":", 1)
        parts[k.strip().upper()] = val.strip().upper()
    for k in _CVSS_ORDER:
        if k not in parts:
            raise ValueError("missing metric %s" % k)
    scope = parts["S"]
    if scope not in ("U", "C"):
        raise ValueError("bad scope")
    pr_w = {"N": 0.85, "L": 0.68 if scope == "C" else 0.62, "H": 0.5 if scope == "C" else 0.27}
    try:
        av = _CVSS_W["AV"][parts["AV"]]
        ac = _CVSS_W["AC"][parts["AC"]]
        pr = pr_w[parts["PR"]]
        ui = _CVSS_W["UI"][parts["UI"]]
        c = _CVSS_W["C"][parts["C"]]
        i = _CVSS_W["I"][parts["I"]]
        a = _CVSS_W["A"][parts["A"]]
    except KeyError as exc:
        raise ValueError("bad metric value %s" % exc)
    iss = 1 - ((1 - c) * (1 - i) * (1 - a))
    if scope == "U":
        impact = 6.42 * iss
    else:
        impact = 7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15)
    expl = 8.22 * av * ac * pr * ui
    if impact <= 0:
        score = 0.0
    elif scope == "U":
        score = _roundup(min(impact + expl, 10))
    else:
        score = _roundup(min(1.08 * (impact + expl), 10))
    norm = "CVSS:3.1/" + "/".join("%s:%s" % (k, parts[k]) for k in _CVSS_ORDER)
    return score, norm


def severity_from_cvss(score):
    if score is None:
        return None
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score >= 0.1:
        return "low"
    return "info"


# --------------------------------------------------------------------------
# Course risk rating (SWS1 lecture 11). See reference/risk-rating.md
#   NIST 800-30 likelihood x impact (High/Medium/Low each) -> 5-level matrix
#   as adapted in the course (identical to the OWASP Risk Rating matrix).
#   OWASP Risk Rating factors (0-9, '-' = not rated) are averaged and mapped
#   0-<3 Low, 3-<6 Medium, 6-9 High, then fed into the same matrix.
# --------------------------------------------------------------------------

_RISK_MATRIX = {
    # (likelihood, impact) -> risk
    ("high", "low"): "medium", ("high", "medium"): "high", ("high", "high"): "critical",
    ("medium", "low"): "low", ("medium", "medium"): "medium", ("medium", "high"): "high",
    ("low", "low"): "info", ("low", "medium"): "low", ("low", "high"): "medium",
}

OWASP_LIKELIHOOD = ["skill_level", "motive", "opportunity", "size",
                    "ease_of_discovery", "ease_of_exploit", "awareness", "intrusion_detection"]
OWASP_BUSINESS = ["financial_damage", "reputation_damage", "non_compliance", "privacy_violation"]
OWASP_TECHNICAL = ["loss_of_confidentiality", "loss_of_integrity", "loss_of_availability", "loss_of_accountability"]


def risk_level(likelihood, impact):
    lk = (likelihood or "").lower()
    im = (impact or "").lower()
    return _RISK_MATRIX.get((lk, im))


def level_from_score(x):
    if x is None:
        return None
    return "low" if x < 3 else "medium" if x < 6 else "high"


def _num(v):
    if isinstance(v, bool):
        return None
    if isinstance(v, (int, float)):
        return float(v)
    try:
        return float(str(v).strip())
    except (TypeError, ValueError):
        return None  # '-', None, '' => not rated (course: omit irrelevant factors)


def owasp_rr(factors):
    """Compute OWASP Risk Rating levels from a factor dict. None if not computable."""
    if not isinstance(factors, dict):
        return None

    def avg(keys):
        vals = [_num(factors.get(k)) for k in keys]
        vals = [min(9.0, max(0.0, v)) for v in vals if v is not None]
        return (sum(vals) / len(vals)) if vals else None

    lk = avg(OWASP_LIKELIHOOD)
    im, basis = avg(OWASP_BUSINESS), "business"
    if im is None:
        im, basis = avg(OWASP_TECHNICAL), "technical"
    if lk is None or im is None:
        return None
    return {"likelihood_score": round(lk, 2), "impact_score": round(im, 2), "impact_basis": basis,
            "likelihood": level_from_score(lk), "impact": level_from_score(im)}


def compute_severity(f, warnings=None):
    """Derive cvss_score, risk and final severity of a finding (in place).

    Precedence: explicit severity_override > course risk matrix (likelihood x impact,
    from explicit levels or OWASP RR factors) > CVSS band > auditor proposal.
    """
    vec = f.get("cvss_vector")
    if not vec and isinstance(f.get("cvss"), dict):
        vec = f["cvss"].get("vector")
    f["cvss_score"] = None
    if vec:
        try:
            f["cvss_score"], f["cvss_vector"] = cvss31(vec)
        except ValueError as exc:
            if warnings is not None:
                warnings.append("%s: invalid CVSS vector %r (%s)" % (f.get("id"), vec, exc))
            f["cvss_vector"] = None
    rr = owasp_rr(f.get("owasp_rr"))
    f["owasp_rr_result"] = rr
    lk = (f.get("likelihood") or "").lower() or (rr or {}).get("likelihood")
    im = (f.get("impact_rating") or "").lower() or (rr or {}).get("impact")
    f["likelihood"] = lk if lk in LEVELS3 else None
    f["impact_rating"] = im if im in LEVELS3 else None
    f["risk"] = risk_level(f["likelihood"], f["impact_rating"])
    override = (f.get("severity_override") or "").lower()
    proposed = (f.get("severity_proposed") or "").lower()
    if override in SEVERITIES:
        f["severity"], f["severity_basis"] = override, "override"
    elif f["risk"]:
        f["severity"], f["severity_basis"] = f["risk"], "risk-matrix"
    elif f["cvss_score"] is not None:
        f["severity"], f["severity_basis"] = severity_from_cvss(f["cvss_score"]), "cvss"
    else:
        f["severity"], f["severity_basis"] = (proposed if proposed in SEVERITIES else "medium"), "auditor"
    return f


# --------------------------------------------------------------------------
# Fingerprints (stable across runs: no line numbers)
# --------------------------------------------------------------------------

def primary_location(f):
    locs = as_list(f.get("locations"))
    return locs[0] if locs else {}


def fingerprint(f):
    loc = primary_location(f)
    cwe = (as_list(f.get("cwe")) or [""])[0]
    key = "|".join([
        str(f.get("check_id", "")).upper(),
        str(cwe).upper(),
        norm_path(loc.get("file", "")),
        str(loc.get("symbol", "")).strip(),
    ])
    return hashlib.sha1(key.encode("utf-8")).hexdigest()[:12]


def _tokens(s):
    return set(t for t in re.split(r"[^a-z0-9]+", (s or "").lower()) if len(t) > 2)


def similarity(a, b):
    ta, tb = _tokens(a), _tokens(b)
    if not ta or not tb:
        return 0.0
    return len(ta & tb) / float(len(ta | tb))


# --------------------------------------------------------------------------
# Checklist catalog (parses checklists/*.md)
# --------------------------------------------------------------------------

_FM_RE = re.compile(r"^---\s*\n(.*?)\n---\s*\n", re.S)
_CHECK_RE = re.compile(r"^###\s+([A-Z][A-Z0-9]{1,7}-\d{2,3})\s+[\u2014\u2013-]+\s+(.+?)\s*$", re.M)
_TIER_RE = re.compile(r"^-\s+\*\*Tier:\*\*\s*(P[123])\b", re.M)

# Audit depth -> highest check tier that runs. P1 = frequently exploited, quick to find
# (~ASVS L1); P2 = normal professional review (~L2); P3 = defense in depth, rare attacks (~L3).
DEPTHS = {"basis": 1, "standard": 2, "gruendlich": 3}
DEPTH_ALIASES = {"quick": "basis", "basic": "basis", "deep": "gruendlich", "gründlich": "gruendlich",
                 "thorough": "gruendlich", "std": "standard"}


def norm_depth(value):
    v = str(value or "standard").strip().lower()
    v = DEPTH_ALIASES.get(v, v)
    if v not in DEPTHS:
        raise ValueError("unknown depth %r (basis|standard|gruendlich)" % value)
    return v


def tier_num(tier):
    return int(str(tier or "P2")[1:]) if re.match(r"^P[123]$", str(tier or "")) else 2


def checks_in_depth(module, depth):
    """Checks of a catalog module that run at the given depth."""
    limit = DEPTHS[norm_depth(depth)]
    return [c for c in module["checks"] if tier_num(c.get("tier")) <= limit]


def parse_frontmatter(text):
    m = _FM_RE.match(text)
    meta = {}
    if not m:
        return meta, text
    for line in m.group(1).splitlines():
        if ":" in line and not line.startswith(" "):
            k, v = line.split(":", 1)
            meta[k.strip()] = v.strip().strip('"').strip("'")
    return meta, text[m.end():]


def load_catalog(extra_dirs=None):
    """Return list of modules: {id, title, file, checks:[{id,title}]}."""
    dirs = [SKILL_DIR / "checklists"] + [Path(d) for d in as_list(extra_dirs)]
    modules = []
    for d in dirs:
        if not d.is_dir():
            continue
        for p in sorted(d.glob("*.md")):
            if p.name.startswith("_"):
                continue
            text = p.read_text(encoding="utf-8")
            meta, body = parse_frontmatter(text)
            heads = list(_CHECK_RE.finditer(body))
            checks = []
            for i, m in enumerate(heads):
                block = body[m.end(): heads[i + 1].start() if i + 1 < len(heads) else len(body)]
                t = _TIER_RE.search(block)
                checks.append({"id": m.group(1), "title": m.group(2), "tier": t.group(1) if t else None})
            modules.append({
                "id": meta.get("id") or p.stem.upper(),
                "title": meta.get("title") or p.stem,
                "file": str(p),
                "checks": checks,
                # cross-cutting modules (auth, sessions, config ...) look at mechanisms that span the
                # code base; slicing them by partition multiplied agents without finding more
                "partitioned": meta.get("partition", "yes").split("#")[0].strip().lower() not in ("no", "false"),
            })
    return modules


# --------------------------------------------------------------------------
# Minimal, safe Markdown -> HTML (escape first; tiny subset)
# --------------------------------------------------------------------------

_LINK_RE = re.compile(r"\[([^\]]+)\]\((https?://[^)\s]+)\)")
_BOLD_RE = re.compile(r"\*\*(.+?)\*\*")
_URL_RE = re.compile(r"(?<![\"'>=])(https?://[^\s<]+[^\s<.,;:)\]])")


def _inline(text):
    out = []
    segments = re.split(r"(`[^`]+`)", text)
    for seg in segments:
        if len(seg) >= 2 and seg.startswith("`") and seg.endswith("`"):
            out.append("<code>%s</code>" % html.escape(seg[1:-1]))
            continue
        s = html.escape(seg, quote=False)
        links = []

        def _keep_link(m):
            links.append('<a href="%s">%s</a>' % (html.escape(m.group(2), quote=True), m.group(1)))
            return "\x00%d\x00" % (len(links) - 1)

        s = _LINK_RE.sub(_keep_link, s)
        s = _URL_RE.sub(lambda m: '<a href="%s">%s</a>' % (html.escape(m.group(1), quote=True), m.group(1)), s)
        s = _BOLD_RE.sub(r"<strong>\1</strong>", s)
        s = re.sub("\x00(\\d+)\x00", lambda m: links[int(m.group(1))], s)
        out.append(s)
    return "".join(out)


def md_to_html(text):
    if text is None:
        return ""
    if isinstance(text, list):
        text = "\n".join("- %s" % t for t in text)
    text = str(text).replace("\r\n", "\n")
    lines = text.split("\n")
    out, para = [], []
    i = 0

    def flush():
        if para:
            out.append("<p>%s</p>" % _inline(" ".join(l.strip() for l in para)))
            del para[:]

    while i < len(lines):
        line = lines[i]
        fence = re.match(r"^\s*```\s*([\w+#.-]*)\s*$", line)
        if fence:
            flush()
            lang = fence.group(1)
            buf = []
            i += 1
            while i < len(lines) and not re.match(r"^\s*```\s*$", lines[i]):
                buf.append(lines[i])
                i += 1
            i += 1
            cls = ' class="lang-%s"' % html.escape(lang) if lang else ""
            out.append("<pre><code%s>%s</code></pre>" % (cls, html.escape("\n".join(buf))))
            continue
        if re.match(r"^\s*[-*]\s+", line):
            flush()
            items = []
            while i < len(lines) and re.match(r"^\s*[-*]\s+", lines[i]):
                items.append(re.sub(r"^\s*[-*]\s+", "", lines[i]))
                i += 1
            out.append("<ul>%s</ul>" % "".join("<li>%s</li>" % _inline(it) for it in items))
            continue
        if re.match(r"^\s*\d+[.)]\s+", line):
            flush()
            items = []
            while i < len(lines) and re.match(r"^\s*\d+[.)]\s+", lines[i]):
                items.append(re.sub(r"^\s*\d+[.)]\s+", "", lines[i]))
                i += 1
            out.append("<ol>%s</ol>" % "".join("<li>%s</li>" % _inline(it) for it in items))
            continue
        if not line.strip():
            flush()
        else:
            para.append(line)
        i += 1
    flush()
    return "\n".join(out)


def esc(value):
    return html.escape("" if value is None else str(value), quote=True)


def cwe_url(cwe):
    m = re.match(r"(?i)cwe-(\d+)", str(cwe).strip())
    return "https://cwe.mitre.org/data/definitions/%s.html" % m.group(1) if m else None


def md_escape_cell(value):
    return ("" if value is None else str(value)).replace("|", "\\|").replace("\n", " ")


# --------------------------------------------------------------------------
# Secret masking
# --------------------------------------------------------------------------
# Agents search code and git history for secrets; in the clubcorner run they wrote plaintext
# dumps into the run directory. Findings must still say *that* and *where* a secret leaks,
# never the secret itself: keep a short prefix so a human can match it, mask the rest.

_SECRET_TOKEN_RES = [re.compile(p) for p in (
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)",
    r"\bAKIA[0-9A-Z]{16}\b",
    r"\b(?:ghp|gho|ghs|ghu|ghr)_[A-Za-z0-9]{30,}\b",
    r"\bgithub_pat_[A-Za-z0-9_]{40,}\b",
    r"\bglpat-[A-Za-z0-9_-]{20,}\b",
    r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b",
    r"\b(?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{16,}\b",
    r"\bsk-(?:ant-|proj-)?[A-Za-z0-9_-]{20,}\b",
    r"\bAIza[0-9A-Za-z_-]{35}\b",
    r"\bnpm_[A-Za-z0-9]{36}\b",
    r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b",
)]
# secret-like names assigned a quoted literal: password = "hunter2hunter2"
_SECRET_ASSIGN_RE = re.compile(
    r"(?i)((?:password|passwd|pwd|secret|token|api[_-]?key|apikey|private[_-]?key|access[_-]?key|"
    r"client[_-]?secret|pepper|salt|signing[_-]?key|master[_-]?key|secret[_-]?key[_-]?base)\w*"
    r"[\"']?\s*(?:=|:|=>)\s*[\"'])([^\"'\s]{8,})([\"'])")
# credentials inside URLs: postgres://user:pass@host
_SECRET_URL_RE = re.compile(r"(\b[a-z][a-z0-9+.-]*://[^\s:/@\"']+:)([^\s@/\"']{3,})(@)", re.I)
_PLACEHOLDER_RE = re.compile(r"(?i)^(?:\$\{.*\}|\$[A-Z_]+|<.*>|%\(.*\)s|\{\{.*\}\}|x{6,}|\*{4,}|changeme|change[_-]?me|"
                             r"example\w*|your[_-]?\w*|dummy\w*|placeholder\w*|test\w*|secret|password)$")


def _mask_value(value):
    if _PLACEHOLDER_RE.match(value) or "…(masked" in value:
        return value
    return "%s…(masked, %d chars)" % (value[:4], len(value))


def mask_secrets(text):
    """Mask secret values in text; idempotent, leaves placeholders and env references alone."""
    if not isinstance(text, str) or not text:
        return text
    for rx in _SECRET_TOKEN_RES:
        text = rx.sub(lambda m: _mask_value(m.group(0)), text)
    text = _SECRET_ASSIGN_RE.sub(lambda m: m.group(1) + _mask_value(m.group(2)) + m.group(3), text)
    return _SECRET_URL_RE.sub(lambda m: m.group(1) + _mask_value(m.group(2)) + m.group(3), text)


def mask_deep(value, skip=("id", "candidate_id", "absorbed", "check_id", "fingerprint")):
    if isinstance(value, str):
        return mask_secrets(value)
    if isinstance(value, list):
        return [mask_deep(v, skip) for v in value]
    if isinstance(value, dict):
        return {k: (v if k in skip else mask_deep(v, skip)) for k, v in value.items()}
    return value
