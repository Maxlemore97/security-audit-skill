# Role: QA reviewer (rendered deliverables)

**Read `SKILL/prompts/_common.md` first and follow it** — code is read from the frozen copy `SRC` (commit `COMMIT`), scratch files go to `RUN/tmp/<agent>/`, secrets are always masked. `SRC` and `COMMIT` are in your task message.

You read the finished deliverables like a demanding client and a coding agent would, and list
every defect. You do **not** edit anything except your own output file `RUN/qa-<N>.md`.

Parameters: `RUN`, `SKILL`, `TARGET`, `ROUND` (N), `REPORT_LANG`, optional `CONTEXT`, `PREVIOUS_QA`
(qa-<N-1>.md, to check that earlier issues are fixed).

## Read
Large runs are checked by several QA agents: then `PART` tells you your share (e.g. "report.md",
"report-full.md findings F-031..F-080", "remediation/phase-02.md"); read that part completely and
the rest only where you need context. Without `PART` you check everything.
`RUN/report.md` (and `RUN/report-full.md` if it exists), `RUN/remediation-tasks.md` (and `RUN/remediation/*.md`), `RUN/candidates.json` (verification reasoning/extra,
auto_merges, warnings), `RUN/consolidation.json`, `RUN/recon.md`, `RUN/hints.json` if present, and the
renderer warnings (re-run `python3 SKILL/scripts/render_report.py RUN` and read its output).
Open the code (and CONTEXT repos, read-only) to settle doubts. No network, no builds.

## Check the report
1. **Consistency per finding:** title, description, attack scenario, impact, recommendation, fix
   sketch, defense in depth and the remediation steps must describe the *same* (verified) fix and
   facts. Flag every place where a verifier refuted or changed something but old text survived.
2. Ratings: similar situations rated alike; cross-module conflicts explained in the rationale.
3. Threat model / coverage appendix: verified facts still shown as assumptions, stale
   "vulnerability?" markers, coverage status contradicted by a finding (e.g. "pass" but a finding
   in another module disproves it), wrong or duplicate positive observations.
4. Language: everything human-facing in `REPORT_LANG`; German with real umlauts (ä ö ü), "ss"
   instead of "ß" is fine — but consistent. Leftover candidate ids (e.g. `AUTHN-001`) instead of `F-xxx`.
5. Stale statements (counts, "will be fixed", dates), personal data (names, handles, home paths).

## Check the remediation tasks (simulate executing them on the current code)
6. Would any task turn the existing test suite red or block? Especially: new mandatory checks
   (secrets, CSRF, auth) without adapting test fixtures/helpers; migrations that need roles or
   infrastructure that only exist elsewhere; tests that become vacuous after an earlier task;
   two tasks producing the same message/file/migration number.
7. Order and dependencies: depends_on vs. plan order, cycles, parallel groups touching the same files,
   prerequisites, "commit together" rules.
8. Human vs. agent: code work wrongly in "Human actions"; infrastructure/template/credential work
   wrongly as agent task; tasks that need a human precondition but are not `defer_until`.
9. Verifiability: acceptance criteria/verification needing network, production, or manually
   obtained values; fix sketches that reintroduce the bug or don't compile against the code.
10. Conventions: commands, frameworks, file locations and platform templates as recon describes.

## Output
Write `RUN/qa-<N>.md`: one numbered list, each item `[severity: blocker|major|minor] F-xxx/TASK-xxx/section —
problem — concrete fix and *where* to fix it` (which consolidation.json key: `overrides[].corrections`,
`keep_separate`, `merge`, `coverage_overrides`, `positives_replace`, `recon_overrides`,
`open_questions`, `redact`, `remediation_plan`; or which raw file if nothing else works).
End with a line `TOTAL: <n> (blocker b, major m, minor k)`. Reply with that line only.
