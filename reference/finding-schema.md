# Data contracts (JSON) of the security-audit skill

All agents exchange data through JSON files inside the run directory
`<project>/security-audit/<YYYY-MM-DD>[-N]/`. The scripts in `scripts/` are deterministic
and tolerant (unknown keys are kept, missing optional keys are fine) — but **required** keys
must be present and **enums must use the exact spellings below**. Write valid JSON (UTF-8,
no comments, no trailing commas). Escape code snippets properly (`\n`, `\"`).

```
<run>/
  inventory.json        scripts/inventory.py          (deterministic)
  recon.json + recon.md recon agent                   (§1)
  raw/<MODULE>.json     one auditor agent per module  (§2)
  raw/verify-<MODULE>.json  one verifier per module   (§3)
  candidates.json       scripts/merge_findings.py     (deterministic)
  consolidation.json    orchestrator                  (§4)
  findings.json, report.html, report.md, remediation-tasks.md   scripts/render_report.py
```

Enums used everywhere:

| Field | Allowed values |
|---|---|
| `severity`, `risk` | `critical` `high` `medium` `low` `info` |
| `likelihood`, `impact_rating` | `high` `medium` `low` (NIST 800-30, see risk-rating.md) |
| `confidence` | `confirmed` (traced end-to-end, no doubt) · `likely` (strong evidence, one assumption) · `possible` (pattern present, exploitability unclear) |
| `defect_type` | `bug` (implementation error) · `flaw` (design error) — see taxonomy.md |
| `kingdom` | exact strings from taxonomy.md §3, e.g. `K1 Input Validation and Representation` |
| `stride` | `S` `T` `R` `I` `D` `E` (list) |
| coverage `status` | `pass` `fail` `partial` `na` `not_verified` |
| verifier `verdict` | `confirmed` `likely` `false_positive` `needs_runtime` `duplicate` |
| `treatment` | `reduce` `avoid` `accept` `transfer` |
| `remediation.effort` | `S` (< 1 h) `M` (< 1 day) `L` (more) |
| `remediation.breaking_change_risk` | `none` `low` `medium` `high` |

---

## §1 recon.json (recon agent)

```json
{
  "summary": "One paragraph: what the system is, who uses it, how it is deployed (inferred).",
  "architecture": "Markdown: components, runtime, data stores, external services, auth model.",
  "app_types": ["web-ssr", "rest-api", "spa", "cli", "library", "native", "mobile", "desktop", "worker", "infra"],
  "frameworks": ["Spring Boot 3.3", "Thymeleaf", "Spring Security 6"],
  "security_goals": ["(inferred) Confidentiality of customer payment data", "..."],
  "conventions": {
    "summary": "How code is written here (layering, DI, error handling, logging, naming).",
    "build": "./mvnw -q -DskipTests package",
    "test": "./mvnw -q test",
    "lint": "./mvnw -q spotbugs:check",
    "run": "./mvnw spring-boot:run",
    "style": ["4-space indent, Google Java style", "Lombok for DTOs"],
    "patterns": ["Controller -> Service -> Repository (Spring Data JPA)", "DTOs in *.dto package"],
    "security_libraries": ["Spring Security 6 (form login)", "BCryptPasswordEncoder", "Bean Validation"],
    "test_conventions": "JUnit 5 + MockMvc in src/test/java, one *Test per controller",
    "agent_instructions_files": ["CLAUDE.md"]
  },
  "components": [{"name": "web", "path": "src/main/java/.../web", "description": "MVC controllers"}],
  "entry_points": [
    {"kind": "http", "detail": "GET /products?q=", "location": "ProductController.java:41", "auth": "none"}
  ],
  "assets": [{"name": "Credit card numbers", "sensitivity": "high", "location": "table purchase.credit_card"}],
  "trust_boundaries": ["Internet -> web app (all controllers)", "web app -> MySQL (DB user 'shop')"],
  "data_stores": ["MySQL marketplace DB", "upload dir /var/uploads", "application log"],
  "external_services": ["SMTP relay"],
  "threat_agents": ["cyber criminals (Internet, anonymous)", "malicious registered users", "insiders (admins)"],
  "dfd_mermaid": "flowchart LR\n  user([Customer]) -->|HTTPS| web[Web app]\n  ...",
  "threats": [
    {"id": "T-01", "element": "Login (Process)", "element_type": "process", "stride": "S",
     "description": "Log in as another customer. By guessing passwords online.",
     "benefit_for_attacker": "Access to victim's orders and stored cards",
     "threat_agent": "cyber criminals", "existing_controls": "none visible (no throttling)",
     "assessment": "vulnerability? -> AUTHN-03", "modules": ["AUTHN"],
     "security_requirement": "Online password guessing must be prevented. (Reasonable corresponding security control: throttling/lockout ...)"}
  ],
  "applicable_modules": [
    {"id": "MEM", "applicable": false, "reason": "pure JVM code, no native/JNI"},
    {"id": "INJ", "applicable": true, "reason": "JPA + native queries, Runtime.exec in ReportService"}
  ],
  "focus_hints": {"INJ": ["src/main/java/.../repository", "ReportService.java"]},
  "partitions": [],
  "assumptions": ["TLS terminated by a reverse proxy not in this repo"],
  "open_questions": ["Is the admin UI reachable from the Internet?"]
}
```

`recon.md` is the same content as readable Markdown (for humans and for auditors who prefer prose).
`neighbors` (incremental runs only): `[{"path": "...", "reason": "..."}]` — unchanged files the
auditors review together with the changed ones (see prompts/recon.md, Scope).
`partitions` (large repos only): `[{"name": "backend", "paths": ["services/api"]}, ...]` — the
orchestrator then runs auditors per module *and* partition.

## §2 raw/<MODULE>.json (auditor agent)

```json
{
  "module": "INJ",
  "agent": "auditor-INJ",
  "scope_notes": "Reviewed all 14 repositories, 3 native queries, ReportService; skipped generated code in target/.",
  "findings": [ { "...": "Finding, see below" } ],
  "coverage": [
    {"check_id": "INJ-01", "status": "fail", "note": "2 concatenated JPQL queries", "refs": ["src/.../ProductRepository.java:42"]},
    {"check_id": "INJ-02", "status": "pass", "note": "ProcessBuilder with fixed argv only", "refs": ["src/.../Pdf.java:18"]},
    {"check_id": "INJ-05", "status": "na", "note": "no LDAP"}
  ],
  "positives": [
    {"title": "Consistent use of Spring Data derived queries", "detail": "...", "locations": ["src/.../UserRepository.java"]}
  ],
  "open_questions": ["Is ReportService reachable by non-admins?"]
}
```

**Coverage is mandatory for every check of the module** — this is the audit checklist.
`fail` = at least one finding for this check; `partial` = control exists but incomplete (also
report a finding if exploitable); `not_verified` = could not be decided statically (say why).

### Finding (required keys in **bold**)

| Key | Type | Content |
|---|---|---|
| **`id`** | string | `<MODULE>-<nnn>`, unique within the run, e.g. `INJ-001` |
| **`check_id`** | string | checklist item, e.g. `INJ-01` (use the closest one; `<MODULE>-00` if none fits) |
| **`title`** | string | specific: *what* + *where*, e.g. "SQL injection in product search (ProductRepository.search)" |
| **`locations`** | list | `[{"file": "repo-relative path", "start_line": 42, "end_line": 47, "symbol": "ProductRepository.search"}]` — primary location first |
| **`evidence`** | list | `[{"file": "...", "start_line": 42, "end_line": 47, "language": "java", "code": "verbatim snippet (≤ 25 lines)"}]` |
| **`description`** | markdown | the security problem / root cause in plain words (course: "what is the underlying problem?") |
| `data_flow` | list of strings | source → … → sink steps with file:line, e.g. `"SOURCE: request param 'q' (ProductController.java:41)"` |
| **`attack_scenario`** | markdown | who attacks how, preconditions, steps to reproduce at a high level (no weaponized payloads) |
| **`impact`** | markdown | business/technical consequence (CIA, which assets, how many users) |
| **`likelihood`** | enum | NIST level + reasoning in `rating_rationale` |
| **`impact_rating`** | enum | NIST level |
| `rating_rationale` | string | one line each: why this likelihood (threat agent, controls) and why this impact |
| `owasp_rr` | object | optional OWASP Risk Rating factors 0–9 or `"-"`: `skill_level, motive, opportunity, size, ease_of_discovery, ease_of_exploit, awareness, intrusion_detection, financial_damage, reputation_damage, non_compliance, privacy_violation` (or technical: `loss_of_confidentiality, loss_of_integrity, loss_of_availability, loss_of_accountability`). Use it when unsure (risk-rating.md). Explicit `likelihood`/`impact_rating` win over computed ones. |
| `cvss_vector` | string | CVSS v3.1 base vector, e.g. `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N` (score is computed by the script) |
| `severity` | enum | your proposal; the script derives the final severity from the risk matrix |
| **`confidence`** | enum | see above |
| **`defect_type`** | enum | `bug` / `flaw` |
| **`kingdom`** | enum | 7+1 Kingdoms string |
| **`cwe`** | list | `["CWE-89"]` most specific first |
| `owasp` | list | `["A03:2021-Injection"]` / `["API1:2023-BOLA"]` |
| `stride` | list | `["T", "I"]` |
| `threat_ids` | list | recon threats this finding materializes, e.g. `["T-04"]` |
| `principles_violated` | list | course security principles violated (exact names from taxonomy.md §4), e.g. `["Fail securely", "Least privilege"]` |
| `threat_agent` | string | e.g. "anonymous Internet attacker" |
| **`recommendation`** | markdown | developer fix in prose (course: "what the developer should fix") |
| `security_requirement` | string | technology-neutral requirement this finding violates ("what, not how") + `(Reasonable corresponding security control: …)` |
| `treatment` | enum | default `reduce` |
| **`remediation`** | object | machine-oriented fix spec for the task file, see below |
| `references` | list | URLs (CWE, OWASP cheat sheet, framework docs) |
| `course_refs` | list | e.g. `["L08 P1 prepared statements", "Lab 3"]` |

### remediation object

```json
{
  "summary": "Use a parameterized JPQL query with a named parameter.",
  "steps": [
    "In ProductRepository.search replace the string-concatenated JPQL with :q named parameter",
    "Bind the user input with setParameter(\"q\", \"%\" + q + \"%\")",
    "Keep the LIKE semantics and ordering unchanged"
  ],
  "code_example": "```java\nTypedQuery<Product> query = em.createQuery(\n  \"SELECT p FROM Product p WHERE p.description LIKE :q\", Product.class);\nquery.setParameter(\"q\", \"%\" + q + \"%\");\n```",
  "preserve": ["Search results for normal terms stay identical (substring, case behavior)", "Method signature"],
  "do_not": ["Do not escape quotes manually", "Do not add a keyword blacklist"],
  "acceptance_criteria": [
    "No query string in ProductRepository is built by concatenating request data",
    "Searching for a term containing a single quote returns normally (no SQL error)"
  ],
  "regression_test": "MockMvc test: GET /products?q=' OR '1'='1 returns only matching products (none), status 200.",
  "verification_commands": ["./mvnw -q test -Dtest=ProductSearchTest"],
  "defense_in_depth": ["Run the app with a DB user that only has SELECT on product tables (course: least privilege)"],
  "effort": "S",
  "breaking_change_risk": "low",
  "depends_on": [],
  "creates": [],
  "human_action": false,
  "human_steps": []
}
```

Top-level `defense_in_depth` (list, in `REPORT_LANG`): the same points as
`remediation.defense_in_depth` (English, for the coding agent); the report prints the top-level one.

`human_steps` (list): operator steps a person does around an agent's code task, e.g.
`{"step": "Rotate SECRET_KEY_BASE in the secret store", "when": "after", "kind": "rotate",
"rollback": "restore the previous value"}`. `when` = `before` (must happen before the code is
merged) or `after` (only once the code is deployed). **Rotation rule:** code that accepts old *and*
new values ships first, then the rotation (`after`), then a follow-up task removes the old value.
The renderer lists all steps in an operator runbook and warns on rotations marked `before`.
Use `human_action: true` only when there is no code change at all.

`defer_until` (string): a human precondition that must happen first (e.g. "platform role `app_ro`
exists in the infra repo") — the task is listed as *deferred*, not in the agent's linear plan.
`facts` (top-level list in auditor/verifier outputs): `{"fact", "evidence", "modules"}` — collected by
`run_status.py hints` into `RUN/hints.json` and passed to later agents.

`creates`: new files the fix adds (migrations, test files) — the renderer warns when two tasks create
the same file or reuse a migration number. `human_action: true` for things an agent must not or cannot
do (rotate a leaked secret, claim a package scope, change infrastructure, a product decision): the task
is listed under "Human actions" instead of the agent's task list. Acceptance criteria and verification
commands must be checkable **offline inside the repository** (no network, no production access).

Guidelines: steps must be executable by a coding agent without reading the report; `preserve`
lists the legitimate behavior that must not change; acceptance criteria are testable.

## §3 raw/verify-<MODULE>.json (verifier agent)

```json
{
  "module": "INJ",
  "results": [
    {"id": "INJ-001", "verdict": "confirmed",
     "reasoning": "q flows unmodified from @RequestParam to createQuery; endpoint is permitAll in SecurityConfig.java:31.",
     "likelihood": "high", "impact_rating": "high", "rating_rationale": "anonymous, trivial; all customer data readable",
     "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
     "confidence": "confirmed",
     "additional_locations": [{"file": "src/.../AdminRepository.java", "start_line": 88}],
     "remediation_notes": "Same pattern in AdminRepository.find - fix both."},
    {"id": "INJ-002", "verdict": "false_positive",
     "reasoning": "Value comes from an enum (SortOrder.valueOf) - not attacker-controlled."},
    {"id": "INJ-003", "verdict": "duplicate", "duplicate_of": "INJ-001", "reasoning": "same query"}
  ],
  "new_findings": []
}
```

Only include rating keys (`likelihood`, `impact_rating`, `cvss_vector`, `owasp_rr`, `severity`,
`confidence`) when you change them.

`corrections` (object): when you refute part of the auditor's premise but the finding survives (or
for any factual error), give the corrected text for the affected fields — they **replace** the
auditor's wording in the report: `title, description, attack_scenario, impact, recommendation,
data_flow, evidence, locations, remediation (merged key by key), security_requirement, references,
threat_agent`. Example: `"corrections": {"description": "...", "remediation": {"steps": [...]}}`.
Other keys you add are kept under `verification.extra` (shown to the lead, not rendered). `new_findings` uses the Finding format (ids `<MODULE>-9nn`).

## §4 consolidation.json (orchestrator)

```json
{
  "report_language": "de",
  "project_display_name": "Marketplace",
  "classification": "Vertraulich",
  "audit_date": "2026-12-10",
  "report_version": "1.0",
  "scope": {"in": ["Whole repository at commit abc123"], "out": ["Infrastructure", "3rd-party services"]},
  "overall_risk": "high",
  "overall_risk_rationale": "Two high-risk issues reachable without authentication.",
  "executive_summary": "Markdown, 2-4 paragraphs for management: posture, most important risks in business terms, trend, what to do first.",
  "key_recommendations": ["Use parameterized queries everywhere (F-001, F-004)", "..."],
  "limitations": ["Admin module behind VPN assumed (not verifiable)"],
  "merge": [{"keep": "INJ-001", "absorb": ["AUTHZ-004"], "note": "same root cause"}],
  "keep_separate": [["RACE-003", "ERR-005"]],
  "drop": [{"id": "CFG-007", "reason": "dev-only profile, not packaged"}],
  "overrides": [{"id": "AUTHN-002", "likelihood": "medium", "reason": "rate limiting at reverse proxy documented in ops/README",
                 "corrections": {"description": "...", "remediation": {"steps": ["..."]}}}],
  "open_questions": [{"module": "WEB", "question": "Is the admin UI reachable from the Internet? (F-004)"}],
  "redact": ["some-github-handle"],
  "remediation_plan": {
    "shared_prerequisites": [{"id": "PRE-1", "title": "Central HTML sanitizer", "detail": "Introduce OWASP Java HTML Sanitizer policy used by all rich-text fields", "blocks": ["XSS-001", "XSS-003"]}],
    "phases": [{"name": "Sofort", "items": ["INJ-001", "AUTHZ-001"]}],
    "dependencies": {"XSS-003": ["XSS-001"]},
    "parallel_groups": {"A": ["INJ-001", "XSS-001"], "B": ["AUTHZ-001"]}
  },
  "positives": [{"title": "...", "detail": "..."}],
  "previous_findings": null
}
```

`recon_overrides` (object): replaces recon.json keys in the report (`assumptions`, `architecture`, …);
`threats` takes an object keyed by threat id whose fields are merged into that threat.
`coverage_overrides` (list of `{check_id, status, note}`) corrects checklist verdicts;
`positives_replace` (list) replaces all positive observations.
Candidate ids anywhere in the report (recon, coverage, positives, verification) are mapped to `F-xxx`.

`keep_separate` vetoes automatic de-duplication of `merge_findings.py` (same file + overlapping lines +
same CWE but different fixes): add the pair and **re-run merge_findings.py**, then render.
`overrides[].corrections` rewrite text fields (same list as verifier corrections). `open_questions`, if
present, replaces the auditors' raw questions in the report (drop answered ones); use the object form
`{"module", "question"}` (`module` may be empty). Free-text fields of
the summary may use placeholders filled by the renderer — `{{total}}`, `{{critical}}`, `{{high}}`,
`{{medium}}`, `{{low}}`, `{{info}}`, `{{overall_risk}}` — never hand-write counts. `redact` (and the same
key in config.json) lists strings replaced by `[redacted]` in all rendered files; the home directory
is always shown as `~`.

All ids in consolidation.json are **candidate ids** from candidates.json; the renderer maps
them to final report ids `F-001…` (ordered by severity). `phases` may be omitted — the
renderer then groups by risk level with the course's required-action timelines.

## Project config (optional): `<project>/.security-audit/config.json`

```json
{
  "project_name": "Marketplace",
  "report_language": "de",
  "classification": "Confidential",
  "exclude": ["legacy/**", "**/*.min.js"],
  "extra_checklists": [".security-audit/checks"],
  "accepted_risks": [
    {"fingerprint": "3f9a1c2b7d10", "reason": "Internal tool, VPN only", "approved_by": "CISO", "until": "2027-06-30"},
    {"check_id": "WEB-05", "file": "src/main/resources/application.yml", "reason": "HSTS set at proxy"}
  ],
  "notes": "Free text passed to all agents (e.g. deployment facts).",
  "context_paths": ["../platform-infra"],
  "redact": ["my-github-handle"]
}
```
