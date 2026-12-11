#!/usr/bin/env python3
"""Lint the skill's extensible content (run after adding/changing checklists or language profiles).

  python3 lint_skill.py [extra_checks_dir ...]

Checks: frontmatter ids unique and matching check-id prefixes, check ids unique and sequential,
required bullets present in every check, required sections present, language profiles keep the
template headings. Exit code 1 on errors. Stdlib only.
"""
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from lib_audit import SKILL_DIR, parse_frontmatter  # noqa: E402

REQUIRED_BULLETS = ["Classification", "Tier", "Look for", "Pass criteria", "Verify before reporting", "Secure pattern", "Fix constraints"]
REQUIRED_SECTIONS = ["## Mindset", "## Hunting method", "## Checks"]
CHECK_RE = re.compile(r"^###\s+([A-Z][A-Z0-9]{1,7})-(\d{2,3})\s+[—–-]+\s+(.+?)\s*$", re.M)


def lint_checklists(dirs):
    errors, warnings, ids_seen = [], [], {}
    for d in dirs:
        for p in sorted(Path(d).glob("*.md")):
            if p.name.startswith("_"):
                continue
            text = p.read_text(encoding="utf-8")
            meta, body = parse_frontmatter(text)
            mid = meta.get("id")
            if not mid:
                errors.append("%s: frontmatter 'id' missing" % p.name)
                continue
            if mid in ids_seen:
                errors.append("%s: module id %s already used by %s" % (p.name, mid, ids_seen[mid]))
            ids_seen[mid] = p.name
            for key in ("title", "applies_when"):
                if not meta.get(key):
                    warnings.append("%s: frontmatter '%s' missing" % (p.name, key))
            for sec in REQUIRED_SECTIONS:
                if sec not in body:
                    errors.append("%s: section '%s' missing" % (p.name, sec))
            checks = list(CHECK_RE.finditer(body))
            if not checks:
                errors.append("%s: no checks found (heading format: '### %s-01 — Title')" % (p.name, mid))
                continue
            nums = []
            for i, m in enumerate(checks):
                prefix, num = m.group(1), int(m.group(2))
                if prefix != mid:
                    errors.append("%s: check %s-%s has wrong prefix (module id %s)" % (p.name, prefix, m.group(2), mid))
                nums.append(num)
                end = checks[i + 1].start() if i + 1 < len(checks) else len(body)
                block = body[m.end():end]
                missing = [b for b in REQUIRED_BULLETS if ("**%s" % b) not in block]
                if not re.search(r"(?m)^-\s+\*\*Tier:\*\*\s*P[123]\b", block):
                    # without a tier the check silently drops out of depth=basis/standard filters
                    errors.append("%s: %s-%s has no valid '- **Tier:** P1|P2|P3' line" % (p.name, prefix, m.group(2)))
                if missing:
                    warnings.append("%s: %s-%s lacks bullets: %s" % (p.name, prefix, m.group(2), ", ".join(missing)))
            if len(set(nums)) != len(nums):
                errors.append("%s: duplicate check numbers" % p.name)
            if nums != sorted(nums):
                warnings.append("%s: check numbers not ascending" % p.name)
            print("  %-7s %-45s %2d checks" % (mid, p.name, len(checks)))
    return errors, warnings


def lint_languages():
    errors, warnings = [], []
    tpl = (SKILL_DIR / "reference" / "languages" / "_TEMPLATE.md").read_text(encoding="utf-8")
    headings = re.findall(r"^## .+$", tpl, re.M)
    for p in sorted((SKILL_DIR / "reference" / "languages").glob("*.md")):
        if p.name == "_TEMPLATE.md":
            continue
        text = p.read_text(encoding="utf-8")
        missing = [h for h in headings if h not in text]
        if missing:
            warnings.append("%s: missing template headings: %s" % (p.name, ", ".join(h[3:] for h in missing)))
        print("  lang    %-45s %4d lines" % (p.name, text.count("\n")))
    return errors, warnings


def main():
    dirs = [SKILL_DIR / "checklists"] + [Path(a) for a in sys.argv[1:]]
    print("Checklists:")
    e1, w1 = lint_checklists(dirs)
    print("Language profiles:")
    e2, w2 = lint_languages()
    for w in w1 + w2:
        print("WARN  " + w)
    for e in e1 + e2:
        print("ERROR " + e)
    print("%d error(s), %d warning(s)" % (len(e1 + e2), len(w1 + w2)))
    return 1 if (e1 or e2) else 0


if __name__ == "__main__":
    sys.exit(main())
