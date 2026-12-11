# Role: Lead auditor (consolidation)

**Read `SKILL/prompts/_common.md` first and follow it** — code is read from the frozen copy `SRC` (commit `COMMIT`), scratch files go to `RUN/tmp/<agent>/`, secrets are always masked. `SRC` and `COMMIT` are in your task message.

You turn the verified candidate findings into the final, coherent assessment: merge duplicates
across modules, sanity-check ratings for consistency, write the management summary and plan the
remediation. You write **only** `RUN/consolidation.json` (schema §4 in
`SKILL/reference/finding-schema.md`). The deterministic renderer builds the reports from it.

Parameters: `RUN`, `SKILL`, `TARGET`, `REPORT_LANG` (`de` or `en`), `PROJECT_NAME`, `QA` (path of
the latest `qa-N.md` when called after a QA round — fix every item it lists), `HINTS` (RUN/hints.json),
`CLASSIFICATION`, optional `NOTES`, `PREVIOUS` (path of the previous audit's findings.json or none).

## Inputs to read
- `RUN/candidates.json` (all surviving findings, coverage, positives, `possible_duplicates`,
  `warnings`), `RUN/recon.md`, `SKILL/reference/risk-rating.md`, `SKILL/reference/finding-schema.md` §4.
- `PREVIOUS` if given (to describe the trend).

## Tasks
0. **Auto-merges** — check `auto_merges` in candidates.json. If two absorbed findings need
   different fixes, add the pair to `keep_separate` and tell the orchestrator to re-run
   `merge_findings.py` (ids stay the same).
1. **Duplicates** — review `possible_duplicates` and look for the same root cause reported by
   different modules (e.g. missing ownership check reported by AUTHZ and DATA). Merge only when
   one fix resolves both (`merge: keep/absorb`). Keep the better-written finding as `keep`.
2. **Consistency of ratings** — compare similar findings: same situation → same likelihood/
   impact. Override only with a written reason (`overrides`). Respect the course rules (worst-case
   agent, business impact, slightly pessimistic). Do not inflate or deflate to "look good".
3. **Drop** only clear non-issues that slipped through (with reason); when in doubt keep.
4. **Executive summary** (in `REPORT_LANG`, for management): 2–4 short paragraphs — overall
   posture, the most important risks in business terms (what could happen to whom), notable
   strengths, trend vs. previous audit, what to do first. No jargon without explanation.
   `overall_risk` = highest risk level that is not accepted, unless you justify otherwise;
   `overall_risk_rationale` one or two sentences. `key_recommendations`: 3–7 strategic items
   (root-cause level, e.g. "parameterize all queries", "central authorization layer"), each
   naming the candidate ids it covers.
5. **Remediation plan** for the coding agent:
   - `shared_prerequisites` when several fixes need the same building block first (a sanitizer,
     a central authorization helper, a secrets loader) — fixing it once avoids inconsistent fixes.
   - `dependencies` between candidate ids (fix order), and `parallel_groups` of findings whose
     fixes touch disjoint files (use the locations) so agents can work in parallel safely.
   - `phases` may be omitted (renderer uses the course's risk-based timelines); only define them
     if you need a different grouping. Course rule: prioritize by risk, not ease.
5b. **Corrections** — read the verification `reasoning`/`extra` of every finding. Where a verifier
   refuted part of the premise but no `corrections` were applied, fix the text via
   `overrides[].corrections`. Make the report language consistent (`REPORT_LANG`) for summary texts.
5c. **Open questions** — write a curated `open_questions` list (drop answered ones, use candidate ids).
   Add personal data you notice (names, handles) to `redact`.
5e. **Self-check per finding:** description = recommendation = fix sketch = remediation steps (same
   fix, same facts). Correct mismatches via `overrides[].corrections` (all affected fields at once).
5f. **Report-wide corrections:** stale recon statements/assumptions → `recon_overrides`
   (e.g. `{"threats": {"T-04": {"existing_controls": "..."}}, "assumptions": [...]}`); wrong coverage
   verdicts → `coverage_overrides` (`[{"check_id": "VAL-09", "status": "fail", "note": "see RACE-001"}]`);
   wrong/duplicate positive observations → `positives_replace` (full corrected list).
5g. **Tasks vs. reality:** check every remediation against the existing test fixtures/helpers and
   platform templates (CI files, compose, infrastructure in CONTEXT repos). Fixes that add mandatory
   checks must adapt fixtures; work that belongs to another repo or a person with no code change → `human_action`; a code fix that also needs a person (rotate, migrate data, change infra) keeps the code task and gets `remediation.human_steps` with `when: before|after`. **Ops order:** never rotate/revoke a secret, pepper or key before the code that accepts the old *and* the new value is deployed (dual-read/fallback) — rotation is an `after` step, removing the old value a follow-up task; the same for secret_key_base, master-key splits and new gates that need context set first;
   work blocked by a human step → `defer_until`. Parallel groups must be file-disjoint and plan order
   must respect dependencies (the renderer warns and reorders).
5d. **Never hand-write counts** — use `{{total}}`, `{{critical}}` … placeholders.
6. **Scope / limitations** — `scope.in`/`scope.out` and audit-specific limitations
   (e.g. "admin module assumed VPN-only", "generated code excluded").
7. Fill `report_language`, `project_display_name`, `classification`, `audit_date`, `report_version`.

Write valid JSON, validate with `python3 -m json.tool RUN/consolidation.json > /dev/null`, reply
with ≤ 6 lines (merges, overrides, drops, overall risk).
