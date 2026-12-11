---
id: XMPL
title: Example Module Title
version: 1.0
applies_when: One sentence the orchestrator uses to decide applicability (e.g. "Any code that passes data to an interpreter"). Write "always" if it applies to every project.
course_refs: L03 K1; L04 P1; L08; Lab 3        # where the course teaches this (lecture/lab ids, see reference/taxonomy.md)
standards: OWASP A03:2021; OWASP ASVS V5; CWE-74
---

<!--
HOW TO WRITE / EXTEND A CHECKLIST MODULE
- One file = one security domain = one auditor agent. Files starting with "_" are ignored.
- The `id` (2-7 uppercase letters) prefixes every check id: XMPL-01, XMPL-02, ... Never renumber
  existing checks (reports are compared across audits by check id); append new ones at the end.
- Every check MUST start with a heading of exactly this form (parsed by scripts/lib_audit.py):
      ### XMPL-01 — Short title
  (em dash, en dash or hyphen accepted). Keep titles short; they appear in the coverage matrix.
- Write language-agnostic first; put language/framework specifics in the "Language hints" bullet
  and in reference/languages/*.md.
- Every check needs a `- **Tier:** P1|P2|P3` bullet right after Classification; the audit depth
  chosen at invocation runs only checks up to that tier.
- Mark content that goes beyond what the SWS1 course taught with [added]. Course content wins
  when they conflict.
- Project-specific extra modules can live in <project>/.security-audit/checks/*.md (same format).
-->

# Example Module Title

## Mindset
2-6 sentences: how the course frames this domain, what the root cause of this vulnerability family
is, and what an auditor must keep in mind (e.g. "never trust client-side checks").

## Hunting method
Numbered, concrete procedure an auditor agent follows for this module in an unknown codebase:
1. Enumerate sinks / security-relevant constructs (pointing to reference/languages/*.md sections).
2. Trace data from sources (trust boundaries) to sinks; note sanitizers/validators on the way.
3. Check configuration / framework defaults.
4. Decide per check: pass / fail / partial / na / not_verified - with evidence.

## Checks

### XMPL-01 — Short title of the check

- **Classification:** Kingdom K1 Input Validation and Representation · STRIDE T, I · CWE-89 · OWASP A03:2021 · typically a *bug* (or *flaw* if the control is missing by design)
- **Tier:** P1|P2|P3 — one-line reason. P1 = frequently exploited, high impact, quick to find in code (~ASVS L1, runs at depth `basis`); P2 = normal professional review, needs data-flow/config/business-logic work (~ASVS L2, depth `standard`); P3 = defense in depth, hardening, rare or expensive attacks (~ASVS L3, only depth `gruendlich`). Required (lint).
- **Course:** where and how the course covers it (lecture/slide/lab), incl. course-specific lessons.
- **Applies when:** condition (e.g. "project talks to a SQL database").
- **Look for:**
  - Language-agnostic indicator 1 (what pattern in code / config means danger)
  - Indicator 2 ...
- **Language hints:** Java `Statement.executeQuery("..." + x)` · Python `cursor.execute(f"...")` · JS `` db.query(`...${x}`) `` · PHP ... · Go ... · C# ... (keep to one line per language or refer to reference/languages/<lang>.md#section)
- **Pass criteria:** what must be true to mark the check `pass`.
- **Verify before reporting:** what to confirm to avoid false positives (attacker control, reachability, existing framework protection, dead code, test-only code).
- **Secure pattern:** preferred → acceptable (as taught), short code sketch if helpful.
- **Insufficient fixes / anti-patterns:** what the course explicitly calls insufficient (e.g. blacklists, client-side validation, WAF as the fix).
- **Rating hints:** typical likelihood/impact reasoning (NIST 800-30 levels) and when to go up/down.
- **Fix constraints (for remediation tasks):** what must be preserved so functionality does not change; typical regression test.
