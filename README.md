# security-audit — multi-agent, checklist-driven source-code security audit

A personal Claude Code skill that audits **any project in any language** the way the course
*Software and System Security 1* (ZHAW) teaches it: threat model first, then a domain-by-domain
checklist review (7+1 Kingdoms, OWASP), adversarial verification of every finding, risk rating
with NIST 800-30 / OWASP Risk Rating, and two deliverables:

1. **A professional security assessment report** — `report.html` (self-contained, print-ready,
   optional `report.pdf`) and `report.md`: cover, document information, management summary with
   overall risk and risk matrix, scope & methodology, rating methodology, system overview & STRIDE
   threat model, findings overview, detailed findings (evidence, data flow, attack scenario,
   impact, recommendation, defense in depth, security requirement), positive observations,
   remediation roadmap, and appendices (checklist coverage matrix, comparison with the previous
   audit, rejected false positives, open questions).
2. **`remediation-tasks.md`** — written for a coding agent: ground rules (preserve functionality,
   minimal diffs, project conventions, allowlists, no new deps…), project context (build/test
   commands, conventions, security libraries already in use), execution plan with dependencies
   and parallel groups, and one task per finding with a YAML meta block, anchor code, required
   steps, reference sketch, *preserve* / *do not* lists, acceptance criteria, regression test and
   verification commands, plus a completion log.

It is intentionally thorough and expensive (≈ 1 recon + 1 auditor per applicable module (up to
16) + 1 verifier per module with findings + 1 lead agent). Run it every few months, not on every commit.

## Usage

```
/security-audit                       # asks for depth, scope and output, then audits the current project
/security-audit ok                    # defaults, no questions (standard depth, whole project)
/security-audit path/to/project lang=en pdf
/security-audit tiefe=basis           # only P1 checks: quick, ~a third of the work
/security-audit tiefe=gruendlich      # P1-P3 + deep mode + attack-chain agent (alias depth=deep)
/security-audit seit=letztes          # only files changed since the last audit (ledger)
/security-audit seit=2026-06-01       # ... since a date (git), or seit=<commit>
/security-audit pfade=app/api,lib/auth/**   # limit to paths
/security-audit modules=INJ,XSS,AUTHZ # only some modules
/security-audit skip=MOB,MEM
/security-audit resume                # continue an interrupted run
```

**Depth.** Every check has a tier: **P1** frequently exploited and quick to find (~ASVS L1),
**P2** a normal professional review (~L2), **P3** defense in depth and rare attacks (~L3).
`basis` runs P1, `standard` (default) P1+P2, `gruendlich` everything plus attack chains.
Skipped checks appear as "out of scope (depth)" in the coverage appendix.

**Incremental audits.** Each finished run records in `security-audit/ledger.json` which content
(git blob hash) of each file was audited, when and how deep. `seit=letztes` audits files that are
new, changed, were audited at a lower depth or longer ago than 12 months (`--max-age`), plus their
direct neighbours; modules whose checklist changed, and modules owning changed security-core files
(auth, routing, manifests, CI, containers), run over the whole scope. Earlier findings in untouched
files are carried over and marked "not re-checked".

**Frozen state.** The audit reads a snapshot of the current commit outside the repo, so you can
keep working (switch branches, commit) while it runs; uncommitted changes are only included if you
choose so. Secrets found in code or history are always masked (`scripts/mask.py`).

Output: `<project>/security-audit/<YYYY-MM-DD>/` with `report.html`, `report.md`,
`remediation-tasks.md`, `findings.json` (+ all intermediate agent outputs in `raw/`).
**The reports describe exploitable weaknesses — treat them as confidential** and add
`security-audit/` to `.gitignore` (the skill reminds you).

Fixing afterwards (in a fresh session, ideally on a branch):

```
Work through security-audit/2026-12-10/remediation-tasks.md task by task as described in its
"How to use this file" section. Do not change intended functionality.
```

Re-running later compares against the newest previous run: findings are marked **new**,
**persisting** or **resolved**.

## Project configuration (optional)

`<project>/.security-audit/config.json`:

```json
{
  "project_name": "Marketplace",
  "report_language": "de",
  "classification": "Vertraulich",
  "exclude": ["legacy/**", "**/generated/**"],
  "extra_checklists": [".security-audit/checks"],
  "accepted_risks": [
    {"fingerprint": "3f9a1c2b7d10", "reason": "Internal tool, VPN only", "approved_by": "Team lead", "until": "2027-06-30"}
  ],
  "notes": "Deployed behind Traefik with TLS and rate limiting (see ops repo)."
}
```

- `accepted_risks` — the `fingerprint` of a finding is in `findings.json`. Accepted findings stay
  visible in the report (status *Risk accepted*) but are excluded from the overall risk and from
  the remediation tasks. Use it for course-style *risk acceptance* decisions; set `until` to
  force a re-decision.
- `notes` — facts the agents cannot see in the repo (deployment, network, compensating controls).
- Project-specific checks: put modules in `<project>/.security-audit/checks/*.md` (same format as
  `checklists/_TEMPLATE.md`, with a unique `id`).

## How it works

```
Phase 0  run_status.py init + inventory.py ............ run dir, deterministic inventory
Phase 1  recon agent .................................. stack, conventions, entry points, assets,
                                                         DFD + STRIDE threats, module applicability
Phase 2  N auditor agents (parallel, 1 per module) .... every checklist item: pass/fail/partial/na
Phase 3  N verifier agents (parallel) ................. try to refute each finding, re-rate, fix review
         (+ depth=deep: attack-chain agent)
Phase 4  merge_findings.py ............................ CVSS math, risk matrix, verdicts, dedupe
         lead agent ................................... merges across modules, consistency,
                                                         management summary, remediation plan
Phase 5  render_report.py ............................. findings.json, report.html/.md/.pdf,
                                                         remediation-tasks.md, diff vs previous run
```

Design decisions:
- **Agents produce data, scripts produce documents.** Findings are JSON (contract in
  `reference/finding-schema.md`); all scoring (CVSS 3.1, OWASP RR averages, risk matrix), ID
  assignment, de-duplication, run comparison and rendering are deterministic Python (stdlib only).
- **Course risk method is authoritative.** Severity = risk level from likelihood × impact (NIST
  800-30 5-level matrix as adapted in the course, OWASP RR when unsure). CVSS is shown as a
  supplementary score because external readers expect it.
- **Independent verification** reduces false positives; rejected candidates stay visible in an appendix.
- **Coverage is explicit** — the appendix shows every checklist item with its verdict, so the
  report doubles as the audit checklist.
- **Project conventions first** — recon extracts build/test commands, style and the security
  libraries already in use, so remediation tasks are idiomatic and testable.

## Extending

| You want to… | Do this |
|---|---|
| add a security domain | copy `checklists/_TEMPLATE.md` to `checklists/NN-name.md`, new unique `id`; it is picked up automatically (one more auditor) |
| add checks to a domain | append `### <ID>-NN — Title` sections (never renumber existing ids — runs are compared by id) |
| support a new language | copy `reference/languages/_TEMPLATE.md` to `reference/languages/<lang>.md` |
| change rating rules | `reference/risk-rating.md` (agents) and `scripts/lib_audit.py` (`_RISK_MATRIX`, `owasp_rr`) |
| change report layout/texts | `scripts/render_report.py` (`CSS`, `L` = labels for `en`/`de`; add a language by adding a key) |
| change agent behavior | `prompts/*.md` |
| project-specific rules | `<project>/.security-audit/checks/*.md` and `config.json` |

Test the scripts without agents: build a run directory with `inventory.json`, `recon.json`,
`raw/*.json` (see the schema), then `python3 scripts/merge_findings.py RUN && python3 scripts/render_report.py RUN --pdf`.

## Files

```
SKILL.md                      orchestrator instructions (the /security-audit command)
prompts/                      _common.md (rules for all agents), recon, auditor, verifier, lead, qa
checklists/                   01-input-validation … 16-mobile-clients, 17-llm-and-agents (AI),
                              18-ci-cd-containers-iac (INFRA) (+ _TEMPLATE.md)
reference/finding-schema.md   JSON contracts
reference/risk-rating.md      NIST 800-30 + OWASP Risk Rating as taught, CVSS guidance
reference/taxonomy.md         terminology, bug vs flaw, 7+1 Kingdoms, principles, STRIDE, OWASP ids
reference/ai-frameworks.md    security-relevant APIs of LLM SDKs, agent frameworks and MCP (for module AI)
reference/threat-modeling.md  DFD/STRIDE-per-element procedure for code audits
reference/languages/          per-language dangerous APIs, safe alternatives, tooling
scripts/                      inventory.py, run_status.py (init, scope, check, partitions, ledger,
                              cleanup), merge_findings.py, render_report.py, mask.py, lib_audit.py,
                              lint_skill.py, vendor/ (mermaid for the DFD, see VENDOR.md)
tests/                        python3 -m unittest discover -s tests
```

Requirements: Claude Code with the Agent tool, Python ≥ 3.8 (stdlib only), optional
Chrome/Chromium/Edge/Brave for the PDF.
