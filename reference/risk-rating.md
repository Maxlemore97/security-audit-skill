# Risk rating — how every finding is rated

Source: SWS1 lecture 11 *Security Risk Analysis* (NIST 800-30 as adapted in the course + OWASP
Risk Rating Methodology). The course says risk analysis is how a **code review rates a
discovered security bug**. CVSS is *not* taught in the course; the skill adds a CVSS v3.1
vector only as a supplementary, industry-standard technical score for external readers.

**Final severity = course risk level** (computed by `scripts/lib_audit.py` from your
`likelihood` × `impact_rating`, or from `owasp_rr` factors). Never hand-compute scores — give
the levels/factors and the vector; the scripts do the math.

## 1. Before rating: describe the scenario (course step 1)

For every finding you rate, be explicit about:
- the **actual attack** (how it is carried out, from where: Internet / authenticated user / insider / local),
- the **threat agent** (who: anonymous Internet attacker, registered user, insider/admin, partner system…; use the most capable realistic agent — worst case),
- the **vulnerability** exploited,
- the **controls already in place** that make it harder (framework protections, authentication in front, rate limiting, WAF, network restrictions documented in the repo).

"Don't make security assumptions": a control that is not visible in code, config or repo docs
does not count — if you believe it exists outside the repo, state it as an assumption in
`rating_rationale`.

## 2. NIST 800-30 levels (default method)

**Likelihood** of a successful attack:

| Level | Definition (course) | Typical code-audit cues |
|---|---|---|
| **high** | Threat agent highly motivated and sufficiently capable; controls to prevent the risk are ineffective. | Reachable without auth or by any registered user; trivial/automatable (scanners find it); no effective control. |
| **medium** | Threat agent motivated and capable, but controls are in place that **may impede** successful materialization. | Needs authentication/specific role, non-trivial preconditions, partial controls (WAF, rate limit, input length limit) that make it harder but don't fix it. |
| **low** | Threat agent lacks motivation or capability, or controls prevent/significantly impede the risk. | Requires admin/insider with logged access, local access, very unusual configuration, or strong compensating controls. |

The course example: a WAF in front of an SQL-injectable app **may impede** the attack (→ at most
*medium*), it does **not** fix it (WAF evasion, attacks from inside remain).

**Impact** (aim for *business* impact, not technical impact):

| Level | Definition (course) | Typical code-audit cues |
|---|---|---|
| **high** | Highly costly loss of major tangible assets/resources; significantly violates/harms the organization's mission, reputation or interest; or human death/serious injury. | Full DB read/write, account takeover of any user/admin, RCE, mass PII/payment-data exposure, financial fraud at scale. |
| **medium** | Costly loss of tangible assets/resources; violates/harms mission, reputation or interest; or human injury. | Data of single users, limited data modification, targeted account takeover requiring victim interaction, partial DoS. |
| **low** | Loss of some tangible assets/resources or noticeably affects mission, reputation or interest. | Minor info disclosure (versions, internal paths), hardening gaps, issues with little data at stake. |

## 3. Risk matrix (course, 5 levels — identical to the OWASP RR matrix)

| Likelihood \ Impact | Low | Medium | High |
|---|---|---|---|
| **High** | Medium | High | **Critical** |
| **Medium** | Low | Medium | High |
| **Low** | **Info** | Low | Medium |

| Risk | Required action (course) |
|---|---|
| **Critical** | Absolute need for corrective measures; an existing system should no longer be operated until fixed. |
| **High** | Strong need; system may continue only if really needed; fix as soon as possible (days to a few weeks). |
| **Medium** | Corrective actions needed within a reasonable time (e.g. next major release). |
| **Low** | Decision authorities decide whether to fix or accept the risk. |
| **Info** | The risk can be accepted. |

## 4. OWASP Risk Rating Methodology (use when unsure)

Use it when the vulnerability or attacker type is unfamiliar, attackers are insiders, controls
are partially effective, or the rating needs a detailed explanation. Put the factors in
`owasp_rr`; unrated/irrelevant factors are `"-"` (the course omits them from the average).

Likelihood factors (0–9): `skill_level` (none 1 · some 3 · advanced user 4 · network/programming 6 · penetration skills 9), `motive` (low 1 · possible reward 4 · high reward 9), `opportunity` (full access/expensive 0 · special access 4 · some access 7 · no access needed 9 — *reachability*, not authentication), `size` (developers 2 · sysadmins 2 · intranet users 4 · partners 5 · authenticated users 6 · anonymous Internet users 9 — this is where authentication shows up), `ease_of_discovery` (practically impossible 1 · difficult 3 · easy 7 · automated tools 9), `ease_of_exploit` (theoretical 1 · difficult 3 · easy 7 · automated tools 9), `awareness` (unknown 1 · hidden 4 · obvious 6 · public knowledge 9), `intrusion_detection` (active detection 1 · logged and reviewed 3 · logged without review 8 · not logged 9).

Business impact factors (preferred): `financial_damage` (less than fix cost 1 · minor effect on annual profit 3 · significant 7 · bankruptcy 9), `reputation_damage` (minimal 1 · loss of major accounts 4 · loss of goodwill 5 · brand damage 9), `non_compliance` (minor 2 · clear 5 · high profile 7), `privacy_violation` (one individual 3 · hundreds 5 · thousands 7 · millions 9).

Technical impact factors (only if business impact can't be judged — omit irrelevant ones, e.g. integrity for a read-only SQLi): `loss_of_confidentiality` (minimal non-sensitive 2 · minimal critical / extensive non-sensitive 6 · extensive critical 7 · all 9), `loss_of_integrity` (1/3/5/7/9), `loss_of_availability` (1/5/5/7/9), `loss_of_accountability` (fully traceable 1 · possibly 7 · anonymous 9).

Averages map to **low (0 to <3)**, **medium (3 to <6)**, **high (6 to 9)** → same matrix.
Course examples: e-shop SQLi exploitable from the Internet without login, all 50 000 stored
cards readable, public forum post about it, logging reviewed → L 6.0 high / I 5.25 medium → **High**.

## 5. Course rules to apply

- Be **a bit pessimistic** when unsure; don't be over-precise (4 vs 5 doesn't matter).
- Use the **worst-case (most capable) threat agent**, or rate per agent group if very different.
- Prefer **business impact**; technical impact can mislead (all data disclosed = 9 even if worthless).
- After a fix, likelihood computed by OWASP stays too high → override with common sense.
- **Prioritize by risk, not by ease of fixing.**
- Treatment: `reduce` (default), `avoid` (remove feature/data, e.g. don't store cards), `accept` (Info/Low only, needs a decision), `transfer`. Never silently ignore.
- Rating from static review is a reviewable estimate — write a one-line `rating_rationale`
  (`"L high: anonymous, trivial, no control; I high: all customer cards readable"`).

## 6. CVSS v3.1 vector (supplementary)

Provide `cvss_vector` for every finding with a concrete technical attack (omit for pure
hardening/info items). Metrics: `AV` N/A/L/P · `AC` L/H · `PR` N/L/H · `UI` N/R · `S` U/C ·
`C`/`I`/`A` H/L/N. Score the vulnerability as found (base metrics only). If CVSS band and
course risk differ by two or more levels, re-check both and explain in `rating_rationale`.

## 7. Calibration examples

| Finding | Likelihood | Impact | Risk |
|---|---|---|---|
| SQLi in public search, DB holds customer PII/cards | high | high | **Critical** |
| Stored XSS in admin-visible field, session cookie HttpOnly, CSP absent | medium | high | **High** |
| IDOR: any logged-in user reads others' invoices (sequential ids) | high | medium–high | **High/Critical** |
| Missing login throttling, bcrypt used, no lockout | medium | medium | **Medium** |
| Stack trace in error page (framework + versions) | medium | low | **Low** |
| Missing `X-Content-Type-Options` header | low | low | **Info** |
| Salary changes by insiders not logged (course tax example, repudiation) | medium | medium | **Medium** |
