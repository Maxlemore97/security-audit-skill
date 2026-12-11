---
id: DESIGN
title: Security Design Principles, Threat Model and Design Flaws
version: 1.1
partition: no            # cross-cutting: one auditor over the whole repo, also in partitioned runs
applies_when: always
course_refs: L01/s4-5, s24-29 (CIA, bug vs flaw, vulnerability, threat, risk; Planet Poker); L02/s9-16 (security requirements, threat modeling, security design/controls, code review finds ~50%); L03 K2 wrong security assumptions (s.11), K3, K7 (s.18); L04 P3 s.45 (logic flaws, negative quantities), App s.18-22; L06 S06-2..30 (the 10 Fundamental Security Principles); L07/Lab 7 (unauthenticated schemes, replay); L08/L09 (server-side prices, UI hiding is not access control, alternate-path bypass); L10 (5-step process, assets, DFD, trust boundaries, STRIDE per element, threat agents, attack trees, abuse cases, University Library, FunnyMoney); L11 (NIST 800-30, OWASP RR, risk treatment, black swans, 4-eyes example); Lab 1.2/1.3; Lab 2; Lab 5.3; Lab 8 Ch4/Ch7; Lab 9; Exam Q3, Q4b, Q5, Q6b
standards: OWASP A06:2025 Insecure Design (A04:2021); OWASP API6:2023; OWASP ASVS 5.0 V2 Validation and Business Logic, V15 Secure Coding and Architecture, documentation requirements in V2/V5/V11/V13/V14/V15/V16 (4.0 V1 Architecture); OWASP SAMM Threat Assessment; CWE-657; CWE-840; CWE-693
---

# Security Design Principles, Threat Model and Design Flaws

## Mindset
The course splits security problems "about 50/50 between bugs and flaws" (L01/s24). A **bug** is
introduced during implementation; a **flaw** during design — e.g. a poorly designed password reset.
Code review finds "up to about 50%" of all problems; flaws are "virtually impossible to uncover by
looking at code" (L02/s16) although they are often "visible" in it. This auditor receives the recon
threat model (business/security goals, assets, DFD with trust boundaries, threat agents, STRIDE
threat list) and makes the flaws visible by reasoning from that model to the code. Classification
rule (L01/s24 notes): a control **missing or inconsistent by design** (no input-validation
mechanism, access control not designed to check every access, Planet Poker's time-seeded PRNG) is
a *flaw*; a correctly designed control implemented wrongly is a *bug*. Findings of this module
therefore normally carry `defect_type: flaw`. Think like an attacker ("put on the black hat"),
remember "the attacker just needs ONE working attack point", "Don't make security assumptions" and
"Don't forget insiders" (L10). Principles are judged concretely — the exam gives no points for
generic statements (Exam Q3): every assessment names the component, the asset and the code
location where the principle is met or violated, and uses the principle's exact course name
("Violates Fail Securely: ...").

## Hunting method
1. **Read the recon threat model** (`recon.json`/`recon.md`) and `reference/threat-modeling.md`.
   If security goals are missing, infer 3–6 (CIA + accountability) and label them `[assumption]`
   (L10 step 1).
2. **Validate the DFD against the code** (DESIGN-12): add missing assets, stores and flows (key
   files, logs, caches, queues, admin tools, third-party SDKs, IPC); note every boundary crossing.
3. **Build a control inventory** with file:line: authentication mechanism(s), authorization
   mechanism(s) (central vs scattered), validation layer, output encoding, crypto and key storage,
   audit logging, rate limiting, approval workflows, secret management, error handling.
4. **STRIDE per element** (DESIGN-13): every DFD element × applicable category → threat → existing
   controls → vulnerability yes/no with justification. Draw an attack tree for the 2–3 most
   valuable attack goals (e.g. "make a payment from a victim's account", "obtain admin access",
   "read all customer data") to find cross-element paths and the cheapest path (weakest link).
5. **Walk the ten principles** (DESIGN-01..10, numbered as in the course, S06-4) with the design
   questions; answer each with code evidence.
6. **Trace critical business transactions end to end** (DESIGN-14): every client-supplied value and
   every state transition.
7. **Requirements gap** (DESIGN-11): what a system of this kind needs vs what exists.
8. **Rate** with NIST 800-30 (threat-agent motivation/capability + control effectiveness), OWASP RR
   when unsure (insiders, partially effective controls); give a security requirement ("what"), a
   reasonable control ("how"), the treatment (reduce/avoid/accept/transfer) and the residual risk.
9. **One root cause = one finding.** All auditors run in parallel. When a threat materializes
   through a concrete bug owned by another module (each check below names the owner), reference
   that check id in the threat assessment / coverage note instead of filing a second finding. DESIGN
   files the finding when the root cause is the design: missing mechanism, inconsistent strategy,
   wrong trust assumption, missing requirement.

## Checks

### DESIGN-01 — Secure the Weakest Link

- **Classification:** Kingdom of the weak component (often K3 Security Features) · STRIDE all · CWE-657 · OWASP A06:2025 Insecure Design (A04:2021) · *flaw*
- **Tier:** P2 — weaker alternate paths need system view
- **Course:** S06-5/6: "The overall security is determined by the weakest component"; components include client, network, servers, database and **people and processes** (users, administrators, support personnel, support processes); "security is not an «average value» over all the security measures". Method: threat modeling + pentests + risk analysis; "address the highest risks first and not the ones that are easy to mitigate". E-shop example: `Server:` header (Low), no password policy + unlimited login attempts (High), customers see shop statistics (Medium) → fix the password weakness first. L10: "The attacker just needs ONE working attack point" (nine ways to steal stored cards, incl. backups, the repository, bribing the DBA).
- **Applies when:** always.
- **Look for (design question → where the answer shows up):**
  - Which path to each top asset is cheapest? List all paths and compare their controls: main login vs password reset/recovery, "remember me", magic links, API/mobile login vs web login (Lab 9 needed throttling in **both**), legacy `/v1` endpoints, SSO vs local fallback accounts, admin login vs support impersonation, exports/reports/backups/CSV imports. Grep `login|signin|authenticate|token|reset|recover|forgot|magic|otp|impersonat|sudo|export|backup`.
  - Is one component much weaker than the rest? An unauthenticated endpoint among authenticated siblings, MD5 in one module while others use bcrypt, a debug interface, an internal service without TLS.
  - Are human/process paths as strong as the technical path? Support/admin "reset MFA", "unlock account", "change e-mail" endpoints; helpdesk tools.
- **Pass criteria:** every high-value asset is protected with comparable strength on all paths; no path is obviously weaker than the intended one.
- **Verify before reporting:** the weaker path really reaches the same asset; compensating controls on it. A concrete weak recovery flow is AUTHN-06 and a weaker alternate login path AUTHN-07 — DESIGN-01 records the weakest-link assessment across paths and files a finding only for weaknesses no module owns (e.g. support/impersonation processes).
- **Secure pattern:** one shared authentication component for all channels; recovery as strong as login; MFA also on recovery and admin paths.
- **Insufficient fixes / anti-patterns:** hardening the main path further while the recovery/support path stays weak; executive summaries that average findings ("mostly secure").
- **Rating hints:** the system is as weak as its weakest path; prioritize remediation by risk, not by ease (S06-5).
- **Fix constraints (for remediation tasks):** align the weaker path by reusing the stronger mechanism; if legacy clients depend on the weak path, plan a deprecation and document a temporary risk acceptance.

### DESIGN-02 — Defense in Depth

- **Classification:** K3 Security Features · STRIDE all · CWE-693, CWE-657 · OWASP A06:2025 Insecure Design (A04:2021) · *flaw*
- **Tier:** P3 — layered controls, defence in depth
- **Course:** S06-7..11: "risks should be managed with multiple diverse defensive strategies"; misconception — many measures is **not** DiD; DiD means "more than one security measure to protect from specific attacks" (locked room + disk encryption = DiD; TLS + packet filter + hardening ≠ DiD); think beyond prevention: **prevent / detect / contain / recover** (online password guessing: quality rules + delay / log monitoring / lock accounts, block IPs / force password change); network example: cleartext internal traffic and "soft" internal servers = one layer only; diversity in defense. L10 (deriving requirements): STRIDE leads to DiD — prevent each threat "without relying on requirements written for other threats" (strong admin passwords **and** admins without root). L08: URL rules + `@PreAuthorize`; CSRF token + SameSite; least-privilege DB user. Lab 9: DB grants stopped an over-posting UPDATE. App s.10 / Exam Q4c: card data encrypted in the app with the key in the file system → a DB-only compromise yields ciphertext.
- **Applies when:** always.
- **Look for:**
  - For each high-impact threat from DESIGN-13, count **independent** controls: SQLi → prepared statements + least-privilege DB user (+ column encryption); XSS → output encoding + CSP + HttpOnly; authorization → route rules + method-level/ownership checks; data theft → encryption at rest with the key outside the DB; account takeover → password policy + throttling + MFA + alerting; internal calls → authentication even inside the network.
  - Detect/contain/recover capabilities: security event logging and alerting (ERR-11/ERR-14), temporary blocking, session/token revocation, forced password reset, key rotation, backups.
  - Single points: one filter `if` protecting all admin data; a JWT secret as the only protection of all identities with no expiry/revocation; gateway-only authentication with services trusting every internal call.
- **Pass criteria:** each high-impact threat has at least two independent controls or a documented risk acceptance; detection and recovery exist for the critical assets.
- **Verify before reporting:** controls must be really independent (one bug bypassing both is not DiD); controls outside the repo (WAF, segmentation) → assumption. The individual missing layers are usually owned elsewhere (CFG-05, XSS-15, AUTHZ-10, CRYPTO-17) — DESIGN-02 files a finding when a critical asset depends on a single control and no module covers the missing layer, or to explain an amplification across modules.
- **Secure pattern:** the course examples; place the second layer at a different point (DB grants vs query code; method security vs URL rules; in-app encryption vs DB encryption).
- **Insufficient fixes / anti-patterns:** listing unrelated measures as "defense in depth"; a WAF as the only real layer; a second layer sharing the first one's code path.
- **Rating hints:** a missing second layer is usually Medium/Low on its own; raise it when the single control already shows weaknesses. Black swans (Low likelihood × High impact = Medium) still deserve detection and containment (L11).
- **Fix constraints (for remediation tasks):** add the new layer without changing the existing one; test each layer independently (e.g. the method-level check denies even when the URL rule is removed in a test configuration).

### DESIGN-03 — Fail Securely

- **Classification:** K5 Error Handling · STRIDE E, S, T · CWE-636, CWE-755, CWE-757 · OWASP A06:2025 Insecure Design (A04:2021) · *flaw* when the fallback is designed, *bug* when one handler is wrong
- **Tier:** P2 — designed fallbacks; ERR-01 covers the basics
- **Course:** S06-12..14: "a failure (which will happen in complex systems) must not compromise the security of the system"; violations come from poor code (`boolean isAdmin = true; try { isAdmin = doAdminLogin(); } catch (Exception ex) { log.write(ex.toString()); }`), poor operational procedures ("keep things running at all costs": the spare firewall set to "let through everything") and poor configuration/downgrades (NTLM→LM, TLS 1.2→SSL 3.0/POODLE, 4G→GSM); credit-card imprinter as offline fallback. L10 drill-down (slide 29): "omit the password parameter" and the code fails into an insecure state. Exam Q3: if the authorization check or a backend errors, **deny** the trade.
- **Applies when:** always.
- **Look for (design question → where it shows up):**
  - Designed fallbacks when a dependency fails: IdP/LDAP/auth service unreachable → allow or local fallback accounts; rate limiter/Redis down → no limit; feature-flag/config service down → security feature off; OCSP/CRL error → soft-fail; payment provider timeout → order marked paid; malware scanner error → upload accepted; "maintenance/offline mode" that skips checks.
  - Degraded or legacy modes kept "for compatibility": older protocol/API versions without the new controls, MFA falling back to SMS/e-mail/none, signature verification optional for old clients.
  - Missing configuration → insecure behaviour (`JWT_SECRET || 'secret'`, `auth.enabled` default `false`, `verify_ssl` default `False`, empty allow-list meaning "allow all").
  - Default branches in policy code: `switch`/`match` on roles/actions with a permissive `default`, unknown role mapped to a privileged one, policy engines with default allow.
  - Partial failures in multi-step money/state changes without transaction or compensation (debit without credit).
- **Language hints:** Java `catch (... )` around `verify(`/`checkAccess`/`isAdmin` with `return true` · Python `except Exception: return True` · JS `.catch(() => next())` · Go `if err != nil { log.Print(err) }` then continue · C# `catch { return true; }` · config `os.getenv("X", "<insecure default>")`.
- **Pass criteria:** security decisions default to deny; dependency failures fail closed or into a documented degraded mode that stays secure; no attacker-selectable downgrade; missing configuration stops the start instead of weakening security.
- **Verify before reporting:** whether the failure is attacker-triggerable (malformed input, omitted parameter, flooding a dependency) — then it is exploitable. Ownership: a single fail-open `catch` is a bug for **ERR-01** (generic), **AUTHN-02** (login) or **AUTHZ-15** (authorization); downgrade via untrusted crypto metadata → **CRYPTO-14**; insecure secret fallbacks → **DATA-03**. DESIGN-03 files designed fallbacks, degraded modes and fail-open configuration semantics.
- **Secure pattern:** `boolean isAdmin = false;` and grant only on explicit success; deny on exception; exhaustive enum handling with `default: deny`; startup fails if a security setting is missing; pinned algorithms/versions; documented secure degraded mode (e.g. read-only).
- **Insufficient fixes / anti-patterns:** logging the error without changing the decision; "keep things running at all costs".
- **Rating hints:** attacker-triggerable fail-open in authentication/authorization → High/Critical; fail-open needing an infrastructure outage → Medium/Low (likelihood).
- **Fix constraints (for remediation tasks):** document the availability trade-off of failing closed and get product approval for user-visible behaviour; tests that inject dependency failures (mocks throwing/timeouts) and assert deny.

### DESIGN-04 — Principle of Least Privilege

- **Classification:** K3 Security Features · STRIDE E · CWE-250, CWE-269, CWE-272 · OWASP A06:2025 Insecure Design (A04:2021), A01:2025 Broken Access Control (A01:2021) · *flaw*
- **Tier:** P2 — least privilege across components, configuration
- **Course:** S06-15/16: "A user or program should be given the least amount of privileges necessary to accomplish a task"; often violated because it "makes things easier"; bad examples: programs with full rights; all user groups' functionality in one web app (a customer reaches shop-admin functions via any access-control bug → for critical applications split admin functions into a separate application restricted to internal/VPN access); employees with local admin rights; good example Postfix. L02/s14, L10 slide 62 (separate admin web app sharing only the DB). L10 library R9 ("The web application must not directly access the underlying operating system ... don't use classes such as `Files` or `Runtime`"), R10, R13. Exam Q3 example: app server gets only minimal file-access privileges.
- **Applies when:** always. Deployment-level privilege (DB grants, process/container user, file permissions) → CFG-05/CFG-06/FILE-11; here: roles, components, tokens, integrations, admin functionality.
- **Look for (design question → where it shows up):**
  - Role model: one `ADMIN` role for everything; support staff with full admin rights; coarse roles where scoped permissions are needed.
  - Admin functionality: `/admin/**` in the same deployable, same login and same Internet exposure as customer functions; admins authenticating with a password only (L10 iteration example → second factor + separate admin application).
  - Tokens/integrations: requested OAuth scopes (`admin:org`, full Drive/Graph scopes), cloud SDK clients with admin credentials, one shared API key for all integrations, read-write tokens where read-only suffices, service tokens without expiry.
  - Component capabilities: web tier invoking OS commands or arbitrary file access (`Runtime.exec`, `ProcessBuilder`, `child_process`, `subprocess`, `os.system`, file APIs with request data) without need; microservices holding credentials for other services' schemas.
  - Risky components and dangerous functions in the main process with full rights: document, image and media converters, template or script engines, native parsers, plugin hosts, LLM tool execution. They belong in a sandbox, a separate low-privilege service or a container (ASVS 5.0 15.1.4, 15.1.5, 15.2.5) `[added]`.
- **Pass criteria:** each role, component and token has the minimal rights for its task; admin functionality isolated in proportion to its criticality; no direct OS access from the web tier unless required and constrained.
- **Verify before reporting:** business necessity (a small internal tool may bundle admin features); isolation via VPN/network outside the repo → assumption. Missing role checks on single routes → AUTHZ-02; privilege escalation via account management → AUTHZ-11.
- **Secure pattern:** separate admin application reachable only from the admin network/VPN (course); fine-grained permissions; scoped, expiring tokens.
- **Insufficient fixes / anti-patterns:** hiding admin links in the UI (L08: UI hiding is not access control); an obscure admin path (S06-27).
- **Rating hints:** an impact amplifier — with any authorization weakness → High; on its own Medium/Low.
- **Fix constraints (for remediation tasks):** role splits need a data migration of existing users' permissions; keep admin features working; per-role tests.

### DESIGN-05 — Separation of Privileges (four-eyes) and insider threats

- **Classification:** K3 Security Features · STRIDE E, R, T · CWE-654, CWE-284 · OWASP A06:2025 Insecure Design (A04:2021) · *flaw*
- **Tier:** P3 — four-eyes, ASVS L3 (2.3.5)
- **Course:** S06-17..19: prevent "that a single user can carry out and conceal an action (or an attack) completely on his own" → four-eyes principle; separate the entity that **approves**, the one that **carries out** and the one that **monitors**; e-banking transfers ≥ 10'000 CHF checked by a manager — "can usually easily be integrated into the application code"; developers must not deploy to production; DBA ≠ OS root, logs writable only by the DBMS user; backup-admin separation. Least privilege (limit damage) ≠ separation of privileges (prevent the attack). L10: "Don't forget insiders"; insiders "often just abuse legitimate access"; requirement refinement "A 4-eyes principle ... must be used for highly security-critical activities". L11 slide 36: 4-eyes for salary changes lowers Opportunity 7→2; an automatic e-mail to HR on every change lowers Intrusion detection 9→1. Exam Q3: dual control for high-value trades.
- **Applies when:** the system has critical operations (money, privileges, sensitive data, security configuration) or privileged staff roles.
- **Look for (design question → where it shows up):**
  - Which operations are critical for this business (transfers/payouts/refunds above thresholds, role grants, user deletion, price/salary/limit changes, security configuration, key export, bulk PII export, audit-retention changes, production data fixes) and does the design require a second person for them?
  - Can one actor **conceal** an action: admin UI or API to delete/modify audit records, audit table writable by the audited identity, logs only on the host the admin controls?
  - Insider paths: support "impersonate user" without approval, logging or customer notification; DBAs/operators reading sensitive data in plaintext (App s.10 → application-level encryption); master passwords, "god mode" flags; self-service grant of privileged roles.
  - `[added]` Threshold splitting: many requests just below the approval limit without aggregation.
- **Pass criteria:** critical operations require independent approval (or a documented exception); actors cannot conceal their actions; insider access to sensitive data is minimized and monitored.
- **Verify before reporting:** criticality is tied to recon assets/goals; approvals may live in an external system (ERP, bank back office) → assumption. Ownership: enforcement bugs of an existing approval workflow (self-approval, executing unapproved requests) → **AUTHZ-17**; audit logging and log integrity → **ERR-11/ERR-13**. DESIGN-05 files the missing four-eyes requirement, concealment by design and insider access paths.
- **Secure pattern:** `request → approve(requestId)` with `approver != initiator` checked by user id → `execute` only from `APPROVED`; notification of a monitoring party (HR e-mail example); append-only audit store written by a separate identity; encrypted sensitive data with keys the DBA cannot read.
- **Insufficient fixes / anti-patterns:** UI-only approval; one person holding both roles; approval flag sent by the client; logging into a table the actor can delete.
- **Rating hints:** insiders are "hard-to-grasp" attackers → prefer OWASP RR (Skill may be "-", Opportunity high, Intrusion detection 9 without logging); the tax-company repudiation example rated Medium.
- **Fix constraints (for remediation tasks):** a new approval step changes the business process → `breaking_change_risk` medium/high, product-owner decision, feature-flagged rollout; tests that self-approval and direct execution are rejected.

### DESIGN-06 — Secure by Default

- **Classification:** K3 Security Features · STRIDE E, I · CWE-1188, CWE-276, CWE-453 · OWASP A06:2025 Insecure Design (A04:2021), A02:2025 Security Misconfiguration (A05:2021) · *flaw*
- **Tier:** P2 — insecure defaults need configuration review
- **Course:** S06-20: "Programs and operating systems should be implemented / delivered / installed with secure default configurations": 2FA on by default; TLS libraries only secure versions; **new users get minimal rights by default**; **no default passwords**, force a change on initial configuration. Review questions: what role does a new user or API key get when none is specified? are security flags off by default? does the code rely on insecure library defaults (`Cipher.getInstance("AES")` → ECB)? L08: `.anyRequest().denyAll()` is the "secure default behavior, in case something was forgotten above". Exam Q3: new employee accounts start without trading rights.
- **Applies when:** always. Explicit opt-outs of framework defaults → CFG-07; here: defaults of the application's own features and data model.
- **Look for:**
  - Registration/invitation/provisioning: default role (`role = 'admin'`, `is_staff=True`, `isAdmin` column default `true`), roles copied from the request (Lab 1.2), invited users inheriting the inviter's rights.
  - Visibility/sharing defaults: `is_public = True`, `visibility = PUBLIC`, new documents/projects readable by the whole tenant, default ACL "everyone".
  - Opt-in security: 2FA optional for privileged roles, e-mail verification optional, "remember me" on by default with long lifetime, session timeout configurable to "never", password policy configurable to empty.
  - New API keys/tokens with `*` scope or no expiry by default.
  - The product's own configuration schema shipping insecure defaults (`allowInsecure: true`, `verifySignatures: false`).
- **Language hints:** JPA `@Column(columnDefinition = "boolean default true")` · Django `BooleanField(default=True)` on privilege/visibility fields · Rails migrations `default: true` · Prisma `@default(ADMIN)` · Mongoose `default: 'admin'` · C# property initializers `public bool IsPublic { get; set; } = true;`.
- **Pass criteria:** new principals, objects, tokens and configurations start with minimal rights and exposure; security features are on by default; weakening requires an explicit, audited admin action.
- **Verify before reporting:** business intent (public-by-default blog posts are a requirement — then it's documented risk acceptance). Ownership: deny-by-default routing → AUTHZ-03; mass assignment of roles → AUTHZ-07; crypto library defaults → CRYPTO-07/11.
- **Secure pattern:** least-privileged default role; private-by-default objects; mandatory MFA for privileged roles; deny-all authorization fallback.
- **Insufficient fixes / anti-patterns:** documenting "please change the default"; UI defaults that differ from API defaults.
- **Rating hints:** privileged default role or public sensitive objects → High; optional 2FA for admins → Medium.
- **Fix constraints (for remediation tasks):** changing defaults affects existing data — apply to new objects and plan a migration; tests asserting the default role/visibility/scope.

### DESIGN-07 — Minimize Attack Surface

- **Classification:** K* Environment / K6 Code Quality (leftover code) · STRIDE all · CWE-657, CWE-749, CWE-1164 · OWASP A06:2025 Insecure Design (A04:2021), A02:2025 Security Misconfiguration (A05:2021) · *flaw*
- **Tier:** P2 — attack surface, leftover functions, ASVS L2
- **Course:** S06-21: the attack surface is "the sum of the different points where an attacker can try to perform his attacks" — ports, APIs, forms, "basically any piece of code on a system that can somehow be reached by an attacker (directly or indirectly)"; develop only necessary features ("fewer features → less code → smaller attack surface"); turn off rarely used features; install only necessary software; firewall internal services; "Complexity is the Enemy of Security". L04 P1 s.8: every request carrying user-chosen data is attack surface, also for mobile backends; App s.31: APIs are often less well protected. Lab 9 Task 2.1: the framework's default endpoint stayed reachable and bypassed validation. Labs: prefer simpler formats (JSON over XML).
- **Applies when:** always.
- **Look for:**
  - Enumerate entry points (routes, controllers, RPC/gRPC services, GraphQL resolvers, WebSockets, message consumers, scheduled jobs reading external data, file importers, IPC, CLI) and compare with recon `entry_points`; each must serve a needed function.
  - Unused/legacy/test surface: `/v1` kept beside `/v2`, `/old`, `/legacy`, `/test`, `/debug`, `/internal`, `@Deprecated` controllers still mapped, feature-flagged-off features whose routes are still registered.
  - Generic power endpoints: `/query?sql=`, `/proxy?url=`, `/render?template=`, `/exec`, `/eval`, unrestricted GraphQL depth/complexity, an "admin API" that can do everything.
  - `[added]` Framework auto-exposure: Spring Data REST `@RepositoryRestResource` exporting all repositories, Django admin public, Rails scaffolds, auto-CRUD (PostgREST/Hasura) on all tables, OData `$expand` everywhere.
  - Unneeded HTTP methods (`@RequestMapping` without `method`), unused upload/download features, rich parsers enabled where not needed (XML with DTDs, YAML tags, native serialization), unused dependencies that add parsers or endpoints.
- **Pass criteria:** every exposed entry point is needed; legacy/test surface removed; internal endpoints unreachable externally; no generic "do anything" endpoints.
- **Verify before reporting:** actual exposure (routing, gateway, ingress); "unused" really unused (front-ends, mobile app versions in the field, partner integrations). Ownership: management/debug endpoints → CFG-04/AUTHZ-14; test-only endpoints → CFG-02; parser features → VAL-14/INJ-08.
- **Secure pattern:** explicit route allow-lists, removal of dead features, separate internal listener, JSON instead of XML where possible.
- **Insufficient fixes / anti-patterns:** hiding unused endpoints (obscurity); keeping them "because nobody knows them".
- **Rating hints:** generic exec/query endpoint → Critical; a legacy endpoint lacking newer controls → rate as weakest link (DESIGN-01); unused but harmless surface → Low/Info.
- **Fix constraints (for remediation tasks):** deprecate with telemetry before removal; coordinate with clients (old mobile app versions may still call `/v1`).

### DESIGN-08 — Keep Security Simple

- **Classification:** K3 Security Features · STRIDE all · CWE-657, CWE-1220 · OWASP A06:2025 Insecure Design (A04:2021) · *flaw*
- **Tier:** P3 — complexity judgement, low direct evidence
- **Course:** S06-22..26: security "as simple as possible and only as complex as necessary"; simple to use securely — don't expect users to be security experts; "Don't give the users the option to circumvent security"; re-use proven components (protocols, crypto, frameworks, memory-safe languages); **"Implement security-critical functions only once and place them in easily identifiable components ... single `checkPassword()` or `checkAccess()`"** — "when access control is spread throughout the code in different ways, the probability of vulnerabilities rises significantly"; don't let users turn off important features (no 2FA opt-out); enforce password quality + strength meter; offer only secure options (macOS ≥ 2048-bit RSA vs GPG allowing 1024); no temporary circumvention (~50% click through certificate warnings). L02/s14, L03 K3: without an early access-control requirement it "will be done differently in different areas of the application and it's almost guaranteed that this will lead to security problems". L08: use the framework's mechanism — "much less code must be written". Lab 9: "implementing security features can be tricky". Exam Q3: one central authentication/authorization mechanism.
- **Applies when:** always.
- **Look for (design question → where it shows up):**
  - How many authorization strategies exist? Annotations + middleware + ad-hoc `if (user.getRole().equals(...))` + SQL `WHERE owner = ?` filters + front-end checks; handlers missing the check their siblings have; different rules for web, API and mobile channels.
  - Is validation centralized (DTO + Bean Validation/pydantic/zod/FluentValidation) or re-implemented per controller?
  - Home-grown security instead of proven components: custom session management, password hashing, token formats, CSRF schemes, crypto (XOR, Base64 "encryption"), HTML escaping, authentication protocols.
  - User- or request-controllable bypasses: "disable 2FA", "trust this device forever", "allow insecure connections", "skip certificate check" settings; `?debug=true`, `?noauth=1`, `X-Skip-Auth` headers.
  - Insecure choices offered: key sizes incl. 1024, algorithm choice incl. MD5/none (Lab 7 `N` option), password policy that can be emptied; password strength only checked in the browser.
- **Pass criteria:** security-critical functions implemented once, centrally, with proven framework mechanisms; no user/request option bypasses required controls; only secure options are offered.
- **Verify before reporting:** scattered checks may be equivalent (still a maintainability flaw, lower risk); admin-only toggles with audit may be acceptable. Ownership: the individual unprotected route → AUTHZ-02; alternate paths skipping a control → AUTHZ-09/AUTHN-07/VAL-11; home-made crypto → CRYPTO-21. DESIGN-08 files the **missing central strategy** (one finding, linking the concrete bugs) and user-facing bypass options.
- **Secure pattern:** framework security (Spring Security, ASP.NET Core policies, Django permissions, Pundit/CanCanCan, CASL) configured in one place; policy objects; one validation layer at the boundary.
- **Insufficient fixes / anti-patterns:** adding yet another check variant to fix one handler; documenting a bypass toggle as "for support only".
- **Rating hints:** scattered access control = Medium flaw (it explains concrete AUTHZ bugs — link them); user-reachable bypass toggles → High.
- **Fix constraints (for remediation tasks):** centralize incrementally (introduce the central policy, migrate handlers one by one with tests); removing configuration options needs a product decision.

### DESIGN-09 — Avoid Security by Obscurity

- **Classification:** K7 Encapsulation (client-side security decisions) / K3 Security Features · STRIDE I, E, S · CWE-656, CWE-602 · OWASP A06:2025 Insecure Design (A04:2021) · *flaw*
- **Tier:** P2 — client-side secrets and decisions
- **Course:** S06-27/28: "the security of the system mainly relies on the secrecy of the design or implementation"; reverse engineering makes it fail; "Hiding a secret such as a cryptographic key in a code binary is virtually impossible"; obfuscation only raises the effort; failures: DVD CSS, copy protection, **root/jailbreak detection**; "virtually any security mechanism integrated in software components that are installed on the device of users ... can be defeated"; test: "**If I were publishing the entire design and source code of my software, would it still be secure?**"; obscurity is acceptable only on top of real security. L04 P3 s.5 notes, App s.31: assume the attacker knows all URLs and API details. L03/s18 (K7): authorization state in hidden fields. Lab 5.2: guessable IDs instead of authorization. FunnyMoney R6: obfuscation only as an additional measure.
- **Applies when:** always.
- **Look for (apply the publication test to each control):**
  - Security that depends on hidden URLs/parameters: unguessable admin paths without authorization, undocumented "internal" flags (`?debug=1`, `X-Internal: true`, `isInternal=true`), `[added]` capability links without expiry/revocation/sufficient entropy.
  - Custom encodings/ciphers or secret algorithms as protection: Base64, XOR, ROT13, proprietary schemes.
  - Security decisions made in client code (browser, desktop, mobile): license checks, role checks, price/discount calculation, feature gating, validation only in the UI, root detection — without server-side enforcement.
  - Secrets shipped to clients (SPA bundles, desktop/mobile binaries).
  - Arguments like "nobody will guess the ID" for sequential identifiers.
- **Pass criteria:** publishing design and source would not break security; only keys/passwords are secret and they are stored properly; every client-side check is mirrored server-side.
- **Verify before reporting:** whether the hidden element is merely an extra layer on top of real authorization (acceptable). Ownership: secrets in client code/source maps → DATA-14 (mobile → MOB-03); hidden-UI-only authorization → AUTHZ-04; client-controlled security state → VAL-06; home-made ciphers → CRYPTO-21. DESIGN-09 files designs whose security rests on secrecy as such (e.g. a client-trusting protocol, a secret algorithm, a shared key in every client).
- **Secure pattern:** server-side enforcement; standard algorithms; secrets only server-side or provisioned per user/device at runtime.
- **Insufficient fixes / anti-patterns:** stronger obfuscation, longer hidden paths, splitting an embedded key.
- **Rating hints:** a secret or algorithm in public clients that grants access → High; hidden admin URL without authorization → High; missing obfuscation alone → not a finding.
- **Fix constraints (for remediation tasks):** move logic/secrets server-side; rotate exposed secrets; keep client UX (client checks may remain for usability).

### DESIGN-10 — Don't Trust User Input and Services

- **Classification:** K1 Input Validation and Representation · STRIDE T, I, E · CWE-20, CWE-602, CWE-1173 · OWASP A06:2025 Insecure Design (A04:2021), A05:2025 Injection (A03:2021) · *flaw* when no validation architecture exists ("Input validation is missing entirely → design flaw", L01 notes); a missing check on one field is a *bug* for VAL
- **Tier:** P1 — server-side validation architecture, ASVS L1
- **Course:** S06-29/30: "Don't implicitly trust the received data and always consider it potentially harmful" — "the user may be an attacker and the service may be malicious or compromised"; always validate (length, format, e.g. numeric 0..1'000'000); loyalty-points service injecting JavaScript; **whitelisting** over blacklisting; "Be strict and don't try to fix it" (reject). L03/s8: data from users **or other systems**; encodings. L10 library R12 "All data received from users or other systems are considered non-trusted and must first be validated before processed further"; FunnyMoney R7 lists the sources (payment slip, customer input, inter-app communication, banking-server data, SharedPreferences data, optical code); trust boundary web app ↔ DB in both directions. L08: sanitize data from all external components (DB, files, CSV imports, admin tools, third parties). Lab 7: algorithm and IV taken from an untrusted header.
- **Applies when:** always.
- **Look for (design question → where it shows up):**
  - Is there a validation architecture (boundary DTOs with constraints, schema validation, global validation pipes) and does it cover **every** boundary input — HTTP params/headers/cookies/bodies, files, queue consumers (`@KafkaListener`, `@RabbitListener`, SQS handlers), webhooks, scheduled imports, third-party API responses (`fetch(`, `axios`, `requests.get(`, `RestTemplate`, `WebClient`, `HttpClient`, `http.Get`), DB data written by other systems, IPC, environment/config?
  - Are third-party/service responses used for security or business decisions, or rendered, without validation/encoding?
  - Is the strategy allow-list + reject, or deny-list/repair (`replace("<script>","")`, keyword blacklists)?
- **Pass criteria:** every trust-boundary input is validated server-side with allow-lists and rejected on failure; validation happens on the canonical form; outputs are still encoded for their sink (defense in depth).
- **Verify before reporting:** global framework validation may cover handlers implicitly. Ownership: concrete validation gaps → VAL-01..14 (VAL-10 for data from other systems); injection/XSS sinks → INJ/XSS. DESIGN-10 files the missing validation architecture or a design that implicitly trusts a service (e.g. rendering partner content as HTML by design).
- **Secure pattern:** boundary DTOs with constraints (`@NotNull @Pattern("^[a-zA-Z']{2,32}$")`, `@Size`, `@Min/@Max`), schema validation for messages/webhooks, reject on failure; course example: numeric 0..1'000'000.
- **Insufficient fixes / anti-patterns:** client-side validation only; blacklists; "repairing" input; trusting a partner because a contract exists.
- **Rating hints:** missing validation architecture → Medium–High depending on reachable sinks; implicit trust in an external service that can inject content/values → Medium–High.
- **Fix constraints (for remediation tasks):** collect legitimate value ranges first so valid data is not rejected; tests with valid edge cases and invalid inputs.

### DESIGN-11 — Security goals, assets and missing security requirements

- **Classification:** K3 Security Features · STRIDE all · CWE-657, CWE-306, CWE-862, CWE-311, CWE-778 · OWASP A06:2025 Insecure Design (A04:2021) · *flaw*
- **Tier:** P2 — missing requirements need asset analysis
- **Course:** L01/s4-5: CIA and their application-specific priority (e-shop, SBB timetable, Evento); IAS octave adds privacy, authenticity, non-repudiation, accountability, auditability. L10 step 1: business goal + 3–6 security goals; step 2: assets ("crown jewels") driven by the goals; library goal "Any system activity is logged and can be linked to the user". Missing requirements → the design lacks controls → flaws; focused security tests become impossible; "If you don't know what you want, it's hard to do it right". L02/s9 checklist requirements ("Communication must be done over a cryptographically protected channel"; "An access control mechanism must be used, and authorization must be checked with every single access"). L10 library R1–R14 as the typical requirement set; threat agents determine the needed strength (2FA only for the financial example, slides 39-40); regulations (PCI-DSS, HIPAA).
- **Applies when:** always.
- **Method:** derive the baseline a system of this kind needs and compare it with the control inventory:
  - Authentication of every non-public function; password policy; online-guessing protection; MFA for high-value/admin access (agent-dependent).
  - Authorization mechanism checked on every request (function and object level).
  - Confidentiality: TLS for all sensitive data; sensitive data at rest encrypted with the key outside the DB; password hashing.
  - Integrity: validation of all data from users/systems; integrity and anti-replay of security-relevant messages.
  - Accountability: security-relevant activity logged and linked to individual users; logs protected.
  - Availability: only where the business goal needs it (library: no HA requirement → DoS acceptable).
  - Privacy/regulation: e.g. PCI-DSS when card data is stored.
- **Look for:** absence of authentication middleware on route groups, of any authorization library/policy, of security event/audit logging (`audit`, `login.*fail`, `access denied`), of encryption for sensitive columns (`card`, `iban`, `ssn`, `health`), of password hashing, of rate limiting, of CSRF protection in cookie apps, of retention/deletion; documentation: `SECURITY.md`, threat model, requirements, ADRs.
- **Pass criteria:** each asset/security goal is covered by implemented controls against its realistic threats; remaining gaps are documented as accepted risks.
- **Verify before reporting:** controls outside the repo (gateway authentication, SIEM) → assumption; system type (an offline batch job needs no login throttling). A requirement gap that shows up as a concrete missing control in one place is that module's bug; DESIGN-11 files a finding when a **whole requirement area** is absent (e.g. no audit logging anywhere, no authorization concept, no encryption of any sensitive data).
- **Secure pattern:** requirement + control in the FunnyMoney format: "Sensitive data must not be logged on the device (Reasonable corresponding security control: ...)".
- **Insufficient fixes / anti-patterns:** generic checklists only ("better than nothing" but "usually not enough", L10).
- **Rating hints:** rate the threat the missing requirement leaves open (e.g. no audit of admin actions → Repudiation, tax example Medium).
- **Fix constraints (for remediation tasks):** state the requirement ("what") separately from the control ("how"); large requirements (effort L) are split into tasks with dependencies.

### DESIGN-12 — Data-flow diagram, assets and trust boundaries match the code

- **Classification:** K7 Encapsulation · STRIDE all · CWE-501, CWE-653 · OWASP A06:2025 Insecure Design (A04:2021) · *flaw*
- **Tier:** P2 — DFD versus code needs architecture tracing
- **Course:** L10 step 3: decompose with a DFD containing users, components, interactions, external systems and **all assets**; reasonable level of detail. Notation (slides 25–27): process, multiple process, external entity, data store, data flow, trust boundary. Trust boundaries separate components "that should not automatically trust each other"; consider both directions incl. the **return channel**; they exist at external entry points, between systems (the web app must not change the DB schema; data from the DB is not blindly trusted) and between privilege-separated local processes (Postfix); a boundary implies **access control, input validation and measures against information leakage**; boundaries themselves are not STRIDE-analysed. Drill-down (slide 29): a key file becomes a visible data store; the omitted password parameter. FunnyMoney DFD (exercise slide 7) as client template (SharedPreferences, Logcat, External Storage, inter-app communication).
- **Applies when:** always.
- **Look for:**
  - Elements the recon DFD may miss: key files/keystores (`*.p12`, `db-key`), secret stores, log files and audit tables (R* applies), caches (Redis), queues, temp/upload dirs, backups/exports, client-side stores (cookies, localStorage, SharedPreferences, Keychain), CI/CD and artifact registry, admin scripts/tools, third-party SDKs receiving data (analytics, crash reporting), inbound webhooks, scheduled jobs, e-mail/SMS gateways.
  - Boundary crossings without boundary controls: internal service endpoints without authentication or validation; DB → template without encoding; return channels leaking other users' or internal data (serializers returning full entities, Lab 5.4); lower-privileged workers/sidecars sending unvalidated data to privileged components.
  - Critical processes worth a drill-down (login, payment, admin, crypto, upload): follow the code path and add single processes/data stores where threats hide.
- **Pass criteria:** the DFD covers all assets and boundaries visible in code; each boundary crossing has appropriate access control, validation and anti-leakage measures.
- **Verify before reporting:** don't over-detail (high-level is usually enough; drill down only for critical processes). Record DFD corrections in the coverage note and `open_questions`; file findings only for boundary controls that no other module owns.
- **Secure pattern:** explicit boundary layers (gateway + in-service authentication, DTO validation at ingress, response DTOs at egress).
- **Insufficient fixes / anti-patterns:** treating the internal network as one trusted zone.
- **Rating hints:** rate the specific threat enabled by the missing boundary control.
- **Fix constraints (for remediation tasks):** add boundary controls without changing legitimate data flows; contract tests between components.

### DESIGN-13 — STRIDE-per-element review of the threat model

- **Classification:** all kingdoms · STRIDE S, T, R, I, D, E · CWE per threat · OWASP A06:2025 Insecure Design (A04:2021) · *flaw* for design-level threats; implementation threats map to the owning module
- **Tier:** P3 — full STRIDE pass, high effort
- **Course:** L10 slides 31–33 (STRIDE definitions; per element: External Entity S, R · Data Flow T, I, D · Data Store T, R*, I, D — R* only for logs/audit data · Process S, T, R, I, D, E), slides 34–41 (threat agents, ENISA; use the most capable realistic agent), slide 42 (procedure: per element find threats, focus on realistic ones, rate risk considering existing requirements, too high → vulnerability), slide 51 ("apply each attack goal to all relevant DFD elements" — the attacker needs only one), slides 43–55 (University Library T1–T14 including justified "not a vulnerability" threats T3, T4, T5, T8–T11, T13), slides 59–61 (document **all** threats; columns `No. | Element | Cat. | Description | Benefit for Attacker | Req. | Risk`; description "<attack goal>. By <how>."; benefit "assuming ..."), FunnyMoney Notes ("identify all realistic threats", DFD redundancy is good). Appendix: attack trees (AND/OR, cost, possible/impossible), abuse cases (invisible mitigations are forgotten more often), CAPEC. Exam Q5: only threats that serve the attack goal count, each paired with an effective requirement.
- **Applies when:** always (input: the recon DFD and threat list).
- **Procedure:** for every DFD element × applicable category: (a) confirm/extend the threats with code evidence; (b) list existing controls with file:line; (c) decide vulnerability yes/no with a one-line justification using the most capable realistic threat agent; (d) if yes, name the owning module's check (per the table in `reference/threat-modeling.md`) or file a DESIGN finding when the root cause is design; (e) record "not a vulnerability" threats with their justification in the coverage note (course: document all threats).
- **Look for (per element type):**
  - External entity — S: authentication on every non-public entry point, credential policy, shared/default accounts, reset flows, missing-parameter handling, service-to-service authentication, webhook signatures. R: actions attributable to individuals with timestamps; shared accounts (Library T2).
  - Data flow — T/I: TLS enforced, certificate validation not disabled, pinning (mobile), secrets in URLs, interceptable IPC (URL schemes, implicit intents), integrity and anti-replay of security messages (FunnyMoney R13). D: size limits, timeouts, rate limits.
  - Data store — T: app writes where it should not (traversal, uploads into the web root), least-privilege access. I: plaintext credentials, hard-coded keys (FunnyMoney T5), sensitive data in logs (T10), world-readable/external storage (T21), weak password hashing. R*: logs modifiable/deletable by the app or admins; separate log host (library R5/T11). D: unbounded log/disk growth.
  - Process — S: impersonation (server authentication, URL-scheme hijacking). T: code injection, deserialization, memory corruption, supply chain, runtime modification. R: logging bypass. I: SQLi, XSS, IDOR, verbose errors. D: crash on malformed input, ReDoS, exhaustion. E: authorization on every request (library R14), privilege boundaries, running as root, direct OS access (R9).
- **Pass criteria:** every element × applicable category is assessed; every realistic threat is mitigated (with evidence) or reported/assigned; the coverage note states counts (assessed / vulnerabilities / not vulnerabilities) and lists the not-vulnerable threats with justification.
- **Verify before reporting:** "Don't make security assumptions" — a control not visible in code/config/docs is assumed absent (record the assumption); don't report threats outside the stated scope (FunnyMoney: server side out of scope). Repudiation threats are implemented through logging → ERR-11/ERR-13.
- **Secure pattern:** each vulnerability gets a requirement ("what") + reasonable control ("how") + residual risk; STRIDE naturally yields defense in depth.
- **Insufficient fixes / anti-patterns:** one threat per element; only the obvious threats (FunnyMoney T8/T12/T15 were the non-obvious ones); dropping not-vulnerable threats from the record.
- **Rating hints:** NIST 800-30 by default; OWASP RR for insiders, unfamiliar threats or partially effective controls; be slightly pessimistic and not over-precise (L11).
- **Fix constraints (for remediation tasks):** n/a for the review itself; findings follow the per-finding remediation format.

### DESIGN-14 — Business-logic integrity: server-authoritative values and transaction flows

- **Classification:** K7 Encapsulation (security state/decisions on the client) · STRIDE T, E · CWE-840, CWE-602, CWE-472, CWE-841 · OWASP A06:2025 Insecure Design (A04:2021), API6:2023 · *flaw* when the design trusts the client; a single missing range check is a *bug* (VAL-09)
- **Tier:** P1 — client-authoritative prices or values, frequently exploited
- **Course:** Exam Q4b: from one `POST /shop/doPurchase` request — change `price=1399.95` to a tiny value, change `customer_id` to another customer. L04 P3 s.45 notes: tools don't find logic flaws such as **negative product quantities in the shopping cart**. L08: INSERT SQLi produced a negative price ("money via chargeback"). L09 slide 17: prices are taken from the DB (`productService.findById(productID).getPrice()`), "never from the client"; the server derives security-relevant values (prices, owners, roles, IDs of the current user). Lab 5.3: a normal customer called the retailers' discount API method on his own order. Lab 1.2: mass assignment of `product_price`/role. L03/s18 (K7): session/authorization state only on the server. FunnyMoney R13: confirmations bound to the current transaction.
- **Applies when:** the system processes money, quantities, credits, limits, scores, ownership or multi-step transactions.
- **Look for (design question → where it shows up):**
  - Which security-relevant values does the server accept from clients instead of deriving them? Request DTOs/params named `price`, `amount`, `total`, `subtotal`, `discount`, `fee`, `tax`, `currency`, `quantity`, `credit`, `balance`, `points`, `bonus`, `score`, `limit`, `userId`, `ownerId`, `customer_id`, `accountId`, `role`, `status`, `isPaid`, `approved` that are persisted or used in calculations; client-computed totals (`cart.total` from the body); prices/discounts carried in client-readable tokens or hidden fields.
  - Domain rules for money and quantities: negative or zero quantities/amounts, rounding with `double`/`float` for money, overflow in `quantity * price`, currency mismatch, refunds above the original amount, transfers to oneself.
  - Incentive mechanics: coupons/vouchers reusable, stackable or not bound to a user; self-referral; bonus points from cancelled orders.
  - Privileged business operations (discount, price override, refund, credit grant) designed as APIs reachable by ordinary roles (Lab 5.3).
  - Transaction flows (checkout, transfer, approval, verification): is there a server-side state model at all, or does the client drive the steps (`step=3`, `verified=true`)? Are confirmations bound to exactly one transaction?
- **Language hints:** Spring `@RequestBody Order order` → `repository.save(order)` · Django REST `ModelSerializer` with `fields = '__all__'` · Rails `params.require(:order).permit!` · Node `Object.assign(entity, req.body)`, `Model.create(req.body)` · .NET model binding to EF entities · Go `json.NewDecoder(r.Body).Decode(&order)` then save.
- **Pass criteria:** prices, totals, discounts and owners are computed/derived server-side from authoritative data; domain rules (sign, range, precision, once-only) enforced server-side; privileged business operations restricted; transaction state kept and enforced on the server.
- **Verify before reporting:** trace request → persistence/payment; a later server-side recomputation that overrides the client value → `pass`. Ownership: a single missing range/sanity check → **VAL-09**; mass-assignment mechanics → **AUTHZ-07**; client-controlled security state → **VAL-06**; skippable/replayable steps and double spending under concurrency → **RACE-10**/**RACE-03..05**; missing role check on the privileged business method → **AUTHZ-02**. DESIGN-14 files the design decision to trust client-supplied business values or to model a transaction without server-side state.
- **Secure pattern:** course L09: `totalPrice = totalPrice.add(productService.findById(id).getPrice())`; input DTOs without server-controlled fields; `@PositiveOrZero @Digits(integer=6, fraction=2) BigDecimal price` (Lab 9); persisted state machine with allowed transitions; per-transaction nonces for confirmations (FunnyMoney R13).
- **Insufficient fixes / anti-patterns:** client-side validation, disabled/hidden form fields, hiding the discount button (UI hiding ≠ access control), "signing" prices in hidden fields with weak or unchecked signatures `[added]`.
- **Rating hints:** direct financial loss exploitable by any registered user → High (Critical when unauthenticated or automatable at scale).
- **Fix constraints (for remediation tasks):** displayed prices and legitimate flows stay identical; recompute server-side and ignore (or reject on mismatch) client totals; tests: negative quantity rejected, manipulated price ignored, discount method 403 for customers, final step without prior steps rejected.

### DESIGN-15 — Insecure-by-design randomness, secrets and token lifecycle

- **Classification:** K3 Security Features · STRIDE S, I, T · CWE-330, CWE-337, CWE-321, CWE-320, CWE-613 · OWASP A06:2025 Insecure Design (A04:2021), A04:2025 Cryptographic Failures (A02:2021) · *flaw* (Planet Poker is the course's flaw example)
- **Tier:** P2 — token lifecycle design
- **Course:** L01/s26: Planet Poker seeded its PRNG with milliseconds since midnight → shuffle predictable, "virtually impossible to detect" server-side, classified as a **design flaw** because the PRNG implementation itself was fine; Netscape seeded with time of day, PID and PPID → guessable SSL keys. L03/s12: insecure PRNGs or "seeding secure ones with predictable values". FunnyMoney R12: customer-specific key "must be random and strong" (128 bit, AES-GCM); T14: weak key brute-forced after interception; T5: one log-encryption key in all app copies. S06-27: keys in binaries. L09: token requirements — unforgeable/unguessable, expiring, cheap to verify, stateless; JWT key not in code; role not stored in the JWT (changes/revocation). Lab 8 Ch7: dictionary-word JWT secret. L04: session IDs ≥ 128 bits. Exam Q2e: separate keys per purpose. Exam Q6b: launch code `00000000` (availability vs secrecy trade-off).
- **Applies when:** the design relies on random values, secrets, tokens or keys.
- **Look for (design question → where it shows up):**
  - Where does unpredictability come from? Tokens/IDs/OTPs/shuffles/draws derived from time, counters, user data or non-CSPRNGs (`new Random(System.currentTimeMillis())`, `srand(time(NULL))`, `random.seed(`, `Math.random()`, `uuid1()`, `md5(email + time)`, base64(userId + timestamp), sequential invite codes); size of the effective seed space (ms since midnight ≈ 26 bits).
  - Key scope: one global key for all tenants/customers/devices; one key embedded in every app installation; the same key for encryption, MAC and token signing; client-generated secrets the server trusts.
  - Lifecycle: no rotation path (key compiled in, no key id/versioning), tokens without expiry, no revocation on logout/password change/role change, long-lived API keys, refresh tokens without rotation, authorization data frozen into long-lived tokens.
  - Strength by design: short OTPs/PINs without attempt limits, human-chosen keys, dictionary-word secrets.
- **Pass criteria:** security-relevant randomness comes from a CSPRNG with ≥ 128 bits for tokens/keys; keys are separated per purpose and scope and can be rotated; tokens expire and are bound and revocable.
- **Verify before reporting:** whether the value is security-relevant (a random UI color is not); entropy of the actual seed space. Ownership: non-CSPRNG API use → **CRYPTO-03**; embedded keys → **CRYPTO-04**/**DATA-02**; key derivation and per-purpose keys → **CRYPTO-13**; key storage/rotation implementation → **CRYPTO-18**; session ID/token generation, validation, lifetime and revocation → **SESS-01/03/10/13**. DESIGN-15 files the scheme-level flaw (global shared key, unrevocable token design, predictable-by-design identifiers, fairness/lottery relying on server-time seeds).
- **Secure pattern:** `SecureRandom`, `secrets.token_urlsafe(32)`, `crypto.randomBytes(32)`, `random_bytes(32)`; per-purpose keys from a KMS/secret store with key ids; per-user/per-device keys provisioned at enrolment; short-lived access tokens + revocable rotating refresh tokens; authorization data looked up server-side per request (L09).
- **Insufficient fixes / anti-patterns:** obfuscating the seed; longer but still predictable tokens; hiding the shared key better.
- **Rating hints:** predictable reset tokens/session IDs/shuffles → High/Critical; one hard-coded key shared by all clients → High; missing rotation → Low/Medium.
- **Fix constraints (for remediation tasks):** key rotation must keep existing data decryptable (key versioning, re-encryption migration); changing token formats invalidates sessions — plan the rollout; tests for uniqueness, expiry and revocation.

### DESIGN-16 — Trust relationships with other systems and services

- **Classification:** K2 API Abuse (wrong security assumptions) · STRIDE S, T, E · CWE-290, CWE-345, CWE-346, CWE-350, CWE-829 · OWASP A06:2025 Insecure Design (A04:2021), A08:2025 Software or Data Integrity Failures (A08:2021), API10:2023 · *flaw*
- **Tier:** P2 — trust in external systems
- **Course:** S06-29: "the service may be malicious or compromised". L03/s11 (K2): reverse-DNS based access control — "a wrong assumption about the security provided by the inverse DNS lookup". L10: for external entities, T/I/D/E are out of your control — "either trust the 3rd-party system or don't use it" (ask for its security analysis) — but consider **S** (talk to the right service) and **R** (get a confirmation receipt), backup-service example; external dependencies "may have security implications outside the team's control"; "all servers can reach the DB, so the DB must authenticate the web app"; SSH fingerprints must be distributed in a trustworthy way (slide 95). S06-8/9: trusting the internal network. Lab 8 Ch4: the WAF trusted plaintext identity cookies from the backend — they should be signed. FunnyMoney T2/T16: spoofed distribution channel. L09: verify the token on every request and fetch the role server-side.
- **Applies when:** the system integrates with other services (inbound or outbound), IdPs, internal microservices, CDNs, plugins or update channels.
- **Look for (design question → where it shows up):**
  - Trust inventory: for each external system in the DFD — what do we trust it for (identity, payment status, data, code), how is it authenticated, how are its messages integrity-protected and kept fresh, and what happens if it is compromised?
  - Payment/IdP outcomes taken from the browser redirect (`?status=paid`, `?verified=true`) instead of a server-to-server confirmation `[added]`.
  - Identity propagated between services in plain headers (`X-User-Id`, `X-Roles`) or unsigned cookies; services trusting all calls from the internal network.
  - Decisions based on spoofable attributes: reverse DNS (`getHostName`, `gethostbyaddr`, `getRemoteHost`), IP ranges, `Referer`/`Origin` as authentication.
  - Third-party code by design: scripts from CDNs without Subresource Integrity, plugins loaded from writable locations, auto-update/download without signature verification `[added]`.
  - Data from shared databases or partner feeds treated as trusted (stored XSS, deserialization).
  - Service-to-service authentication by one shared static key for all callers instead of individual service accounts, short-lived tokens or mTLS (ASVS 5.0 13.2.1, 12.3.5) `[added]`.
- **Pass criteria:** every external system is authenticated (or trusted by documented decision), its messages are integrity-protected and fresh, its data is validated, and no security decision rests on spoofable attributes.
- **Verify before reporting:** whether the integration is security-relevant; vetted library defaults that already verify. Ownership: webhook/API-key/service authentication implementation → **AUTHN-13**; OAuth/OIDC/SAML validation → **AUTHN-17**; trust in network location/headers → **AUTHZ-13**/**AUTHN-08**; validation of service data → **VAL-10**; SSRF → **FILE-07/08**. DESIGN-16 files trust assumptions built into the architecture (e.g. payment status from the client, unsigned identity propagation as the design, no authentication between services by design).
- **Secure pattern:** server-to-server confirmation of payment status via the provider API; signed service tokens or mTLS between services; provider SDK signature verification with timestamp tolerance; SRI hashes; signed updates.
- **Insufficient fixes / anti-patterns:** IP allow-listing as the only webhook protection; "the partner is trustworthy"; verification that logs and continues on failure (Fail Securely).
- **Rating hints:** forged payment/order confirmations → High/Critical (financial); unauthenticated internal service by design → Medium (needs an internal foothold; defense in depth).
- **Fix constraints (for remediation tasks):** keep compatibility with the provider's retries and formats; tests with forged, unsigned and replayed callbacks.

### DESIGN-17 — Privacy, data minimization and risk avoidance

- **Classification:** K3 Security Features (privacy violation) · STRIDE I · CWE-359, CWE-212, CWE-312 · OWASP A06:2025 Insecure Design (A04:2021), A04:2025 Cryptographic Failures (A02:2021) · *flaw*
- **Tier:** P2 — privacy design needs data-flow view
- **Course:** L11 slide 34 risk treatment — **Risk Avoidance**: "Avoid the risk completely, e.g., by removing the associated functionality" (e-shop: don't store credit cards at all; users re-enter them, less usable); FunnyMoney R4 "Instead of R3: Customer ID and password must not be stored on the device". L01 IAS octave (privacy). OWASP RR impact factors Privacy violation (one individual 3 … millions 9) and Non-compliance (L11 slide 24). L08/L09: plaintext credit cards stored and full numbers shown to MARKETING; Lab 5.4: API returns more data than necessary incl. password hashes; App s.8: "The password should NEVER flow from server to client". L10: requirements from regulations (PCI-DSS, HIPAA). S06-24: help users understand the consequences of privacy choices (profile preview per audience).
- **Applies when:** the system processes personal or otherwise sensitive data.
- **Look for (design question → where it shows up):**
  - For each high-value data asset: is storing it necessary at all, or could the risk be avoided (tokenization by the payment provider instead of PANs, not storing credentials on devices, not keeping raw documents after verification)? Evidence: entity fields, DB migrations, storage of `card`, `cvv` (`[added]` must never be stored under PCI DSS), `iban`, `ssn`, `passport`, `health`, `location`, biometrics.
  - Retention and deletion by design: TTL/cleanup jobs, account deletion that really deletes, backups and search indexes included.
  - Data flowing to secondary systems by design: analytics events, error trackers (`sendDefaultPii: true`, request bodies attached), third-party SDKs, data warehouses, test environments with production data. Personal data sent to cloud LLMs: AI-15.
  - Data classification that misses sensitive data which is only encoded, not protected: JWT payloads, base64 cookies, URL parameters (ASVS 5.0 14.1.1) `[added]`.
  - Exposure by design: roles that see full sensitive data without need (full PAN to marketing), exports/reports with full PII, no masking concept.
  - Regulatory scope (PCI-DSS, GDPR, HIPAA) recognised in the design and reflected in requirements.
- **Pass criteria:** collection, storage, display and sharing are minimal for the purpose; risk avoidance was considered for the most valuable data; retention is defined and implemented; masking is the default.
- **Verify before reporting:** legal/business necessity (invoices must be kept); data classification from the recon assets. Ownership: concrete over-storage/over-display instances → **DATA-08**; entity-instead-of-DTO responses → **DATA-06**; sensitive data in logs → **DATA-11**; encryption at rest → **CRYPTO-17**; personal data in prompts to cloud LLMs → **AI-15**. DESIGN-17 files the design/treatment decision (e.g. card data stored although avoidable, no retention concept, PII shipped to third parties by design).
- **Secure pattern:** tokenization via the payment provider; response DTOs; masking helpers; scheduled deletion; pseudonymized analytics; `treatment: avoid` for dropped data.
- **Insufficient fixes / anti-patterns:** encrypting data that should not be stored at all; hiding columns only in the UI.
- **Rating hints:** use the OWASP privacy and non-compliance factors; stored card data without need → High (SQLi, DB compromise, malicious DBA — L09/Lab 9).
- **Fix constraints (for remediation tasks):** data-model changes need migrations and deletion procedures for existing data; keep legitimate workflows (support needs the last four digits); tests that removed fields no longer appear.

### DESIGN-18 — Abuse of sensitive business flows; security controls that create new vulnerabilities

- **Classification:** K4 Time and State / K3 Security Features · STRIDE D, E · CWE-799, CWE-837, CWE-645, CWE-400 · OWASP A06:2025 Insecure Design (A04:2021), API6:2023, API4:2023 · *flaw*
- **Tier:** P2 — anti-automation, ASVS L2 (2.4.1)
- **Course:** L09 principle: "Security functions must not create new vulnerabilities: throttling must not cause DoS (no sleeping, in-memory, ignore non-existing usernames, temporary blocks)". L04 P2 s.8: "Do not block accounts on failed logins (DoS) — rate-limit instead". Lab 1.3: per-username or per-IP throttling alone is bypassed (password spraying, Tor); fix includes CAPTCHA on account creation. L04 App s.18-22: insufficient attack protection — detect automated tools and requests a normal user never sends, respond (log out, block temporarily). Lab 2: DoS through unbounded input. L10: availability matters only where the business goal needs it (library: T5/T13 not vulnerabilities); FunnyMoney T18 (a malicious app deletes the key → customer locked out) → R15 re-initialization at any time (recovery). S06-10/11: contain and recover.
- **Applies when:** always; weight by the availability goal and the business value of automatable flows.
- **Look for (design question → where it shows up):**
  - Which business flows are valuable when automated? Account creation, voucher/gift-card redemption or guessing, OTP/SMS sending (cost — `[added]` SMS pumping), reservations/bookings (hoarding — library reservations), referrals, reviews/votes, price scraping, password reset e-mails — and is there anti-automation (rate limits per user/account/device, quotas, CAPTCHA, cost limits, anomaly detection)?
  - Can security controls be turned against legitimate users: permanent lockout after N failures, lockout keyed on attacker-chosen values, account recovery that an attacker can trigger to lock victims out, re-initialization impossible after tampering (FunnyMoney R15)?
  - Are expensive operations reachable without limits by design (unauthenticated password hashing, report/PDF/image generation, unbounded search/pagination, GraphQL without complexity limits)?
  - Denial of wallet: metered third-party use (LLM tokens, SMS, e-mail, serverless, paid APIs) reachable without per-user quotas, spending caps or billing alerts (API4:2023; ASVS 5.0 2.4.1, 15.2.2) `[added]`.
  - Recovery by design: users can re-enroll MFA/re-initialize devices securely; admins can revoke sessions/keys and unblock users.
- **Pass criteria:** automatable high-value flows have abuse controls proportional to their value; no security control enables denial of service against legitimate users; metered third-party spend is capped per user and globally `[added]`; recovery paths exist; availability measures match the business goal.
- **Verify before reporting:** availability requirements (state as assumption); gateway/infrastructure limits outside the repo. Ownership: login throttling and lockout implementation → **AUTHN-04**; input size bounds → **VAL-05**; upload limits → **FILE-14**; double spending/limit races → **RACE-05**; crashes on malformed input → **ERR-05**. DESIGN-18 files missing anti-automation for business flows and control designs that create DoS.
- **Secure pattern:** temporary throttling per username (course: e.g. 60 s after 3 failures; ignore unknown usernames) plus global/IP limits; quotas and cost caps on SMS/e-mail; CAPTCHA or proof-of-work on account creation; idempotent, bounded expensive operations; HTTP 429.
- **Insufficient fixes / anti-patterns:** permanent lockout; per-IP limits only (botnets, Tor); `sleep()` in request threads.
- **Rating hints:** course: DoS is often acceptable without an HA requirement and with uninterested attackers → Low/Info; financially exploitable automation (SMS cost, voucher guessing) or 24/7 commercial services → Medium/High.
- **Fix constraints (for remediation tasks):** derive limits from real usage; keep legitimate bulk operations working via authenticated higher limits; tests at the limit boundaries.

### DESIGN-19 — Security documentation required by ASVS 5.0 exists and matches the code `[added]`

- **Classification:** K3 Security Features · STRIDE all · CWE-1059, CWE-657 · OWASP A06:2025 Insecure Design (A04:2021) · OWASP ASVS 5.0 2.1.1–2.1.3, 5.1.1, 11.1.1–11.1.2, 13.1.1–13.1.4, 14.1.1–14.1.2, 15.1.1–15.1.5, 16.1.1 · *flaw*
- **Tier:** P3 — not exploitable by itself; it is what lets the L2 checks be verified
- **Course:** `[added]` as a check. Course anchors: requirements say *what* and are written down (L10 steps 1–2, the FunnyMoney format); "If you don't know what you want, it's hard to do it right" (L10). DESIGN-11 covers missing requirement areas, DESIGN-12 the DFD.
- **Applies when:** the project is a service that handles personal, financial or otherwise sensitive data (ASVS L2 scope). For small tools and libraries mark `na` with a reason.
- **Look for:**
  - No data classification, or one that misses sensitive fields found in entities and migrations, including data that is only encoded (JWT payloads, base64 cookies) (14.1.1, 14.1.2).
  - No communication inventory of outbound hosts and user-supplied destinations, so the FILE-08 allowlist cannot be traced to a decision (13.1.1).
  - No log inventory: events, destinations, retention, readers (16.1.1).
  - No file policy per upload feature: types, maximum size including unpacked size, handling of malicious files (5.1.1).
  - No documented limits for costly functions (timeouts, pools, retries, quotas; 2.1.3, 13.1.2, 13.1.3, 15.1.3), no secret-rotation schedule (13.1.4), no key and algorithm inventory (11.1.1, 11.1.2), no list of risky components and their isolation (15.1.4, 15.1.5).
  - Documentation that contradicts the code ("TLS everywhere" next to `sslmode=disable`; "logs kept 90 days" next to a 7-day rotation).
- **Language hints:** look in `docs/`, `SECURITY.md`, `ARCHITECTURE.md`, ADRs (`docs/adr/`, `doc/decisions/`), `README.md`, OpenAPI descriptions, `threat-model.*`, data-classification tables; compare with `*.env.example`, compose files, Helm values and logger configuration.
- **Pass criteria:** the documents exist in the repository (or are linked from it), cover the items above in proportion to the system, and match the code and configuration.
- **Verify before reporting:** documents may live in a wiki: if the repo links them, mark `not_verified`, not `fail`. Do not demand every artefact from a small service; report the ones whose absence leaves an L2 check unverifiable. A single missing control belongs to its module; DESIGN-19 files only missing or contradicting documentation. Whole requirement areas missing from the design → DESIGN-11.
- **Secure pattern:** a short `docs/security/` set next to the code: data classification table, communication and log inventory, limits table for costly functions, key and secret inventory with rotation, list of risky components; updated in the pull requests that change them.
- **Insufficient fixes / anti-patterns:** generic policy text copied from a template without project values; documents written once and never updated.
- **Rating hints:** info/low on its own. Medium when a contradiction misleads operators about a real control (documented TLS or retention that is not implemented); rate the control gap itself under its owning module.
- **Fix constraints (for remediation tasks):** documentation only. Derive the values from the actual code and configuration, and add a PR checklist item or CI check that keeps them in sync.

## Course lessons & pitfalls (quick reference)
- ~50% of problems are flaws; code review alone misses most of them. Use `defect_type: flaw` when the control is missing or inconsistent by design, `bug` when a designed control is implemented wrongly (L01/s24; Planet Poker = flaw).
- Generic principle statements score nothing — always name the component, asset and code location, and the principle's exact course name (Exam Q3).
- Least privilege (minimal rights → limit damage) ≠ separation of privileges (no single person can act **and** conceal → prevent the attack) (S06-17 notes).
- Defense in depth ≠ many measures: several measures against the **same** attack, plus detect/contain/recover (S06-9..11).
- Fail securely: initialize to deny, deny on errors, no attacker-negotiable downgrade, no insecure fallback modes (S06-12..14).
- Obscurity test: "If I were publishing the entire design and source code ... would it still be secure?" (S06-28); obscurity only on top of real security.
- Whitelisting over blacklisting; reject, don't repair; services are untrusted too (S06-29/30, loyalty-points XSS).
- Implement security-critical functions once, centrally; scattered access control raises the vulnerability probability "significantly" (S06-23).
- "Don't make security assumptions", "Don't forget insiders", "the attacker just needs ONE working attack point" (L10).
- STRIDE per element; document **all** threats including "not a vulnerability" with justification; identify all realistic threats per element (L10, FunnyMoney Notes).
- Only threats that serve the attack goal count, each with an effective requirement (Exam Q5).
- Requirements say *what*, controls say *how*: "(Reasonable corresponding security control: ...)" (L10).
- Prioritize by risk, not by ease; treatment = reduce/avoid/accept/transfer, never silent ignorance; black swans (Low × High = Medium) still need detection (L11).
- UI hiding is not access control; prices come from the DB, never from the client (L08, L09, Exam Q4b).
- "Implementing security features can be tricky" — check every path to a protected operation, incl. framework default endpoints (Lab 9).

## Boundaries
- Concrete implementation bugs are filed by their modules (VAL, INJ, XSS, AUTHN, AUTHZ, WEB, CRYPTO, DATA, FILE, MEM, RACE, ERR, CFG, MOB); each DESIGN check names the owner. DESIGN files the **design root cause** (missing mechanism or requirement, inconsistent strategy, wrong trust assumption, risk-treatment decision) and links related findings via `threat_ids`/notes — one root cause, one finding.
- Workflow step skipping, replay and races → **RACE-10**, **RACE-03..05** (DESIGN-14 covers the decision to let the client drive business values or flows).
- Accountability implementation (security event logging, log integrity, shared accounts in logs) → **ERR-11**, **ERR-13**; DESIGN-13 only assesses the R threats.
- Separation-of-privileges enforcement in existing approval workflows → **AUTHZ-17**; DESIGN-05 covers whether four-eyes is required and insider/concealment paths.
- Deployment least privilege (DB grants, container/process user, file permissions), management endpoints, dependencies, CI/CD gates → **CFG**.
- Crypto API usage (randomness APIs, modes, IVs, key storage implementation, certificate validation) → **CRYPTO**; DESIGN-15 covers scheme-level key/token/randomness design.
- Mobile storage, IPC, WebView and app hardening → **MOB**; DESIGN covers server-side trust in clients (DESIGN-09/14).
- Security documentation artefacts (data classification, communication and log inventories, limits) → **DESIGN-19**; DESIGN-11 covers whole requirement areas missing from the design.
- Risk-rating mechanics → `reference/risk-rating.md`; threat-model format → `reference/threat-modeling.md`.
