# Taxonomy: shared vocabulary and classification rules

Read by every agent (recon, auditors, verifiers, report). It fixes the words, the allowed field
values and the classification rules so that findings from different modules are consistent.

Source: ZHAW "Software and System Security 1" (SWS1, Rennhard / Gür). Course locations are cited as
`[L01/s24]` (lecture 01, slide 24) and use the ids in section 7. `[added]` marks content the course
does not teach. When the course and an `[added]` item conflict, the course wins.

Module ids used below: VAL input validation · INJ injection · XSS output encoding · AUTHN
authentication · SESS sessions & tokens · AUTHZ access control · WEB CSRF/CORS/headers · CRYPTO
cryptography/TLS · DATA secrets & data exposure · FILE files/uploads/SSRF · MEM memory safety ·
RACE concurrency/time & state · ERR error handling & logging · CFG configuration & supply chain ·
DESIGN principles & threats · MOB mobile · AI LLM integration, agents & MCP `[added]`.

---

## 1. Terminology

### 1.1 Course definitions [L01/s24–29]

| Term | Course definition | Use in this skill |
|---|---|---|
| Security bug (bug) | Security-relevant problem introduced during **implementation**, e.g. an implementation error in a password-check function. Can often be found by manual or automatic code inspection. | `defect_type: bug` |
| Security design flaw (flaw) | Security-relevant problem introduced during **design**, e.g. a poorly designed password-reset mechanism. Often "visible" in code but much harder to spot there; uncovered by threat modeling. | `defect_type: flaw` |
| Security defect | Umbrella term for bugs and flaws. | Every finding is a defect. |
| Vulnerability | "A defect (bug or flaw) that an attacker can exploit." Not every defect is exploitable: other safeguards may compensate, or the effort may be prohibitive. | Call a finding a vulnerability only with exploitability reasoning; otherwise report it as a hardening defect. |
| Threat | "A possible danger that might exploit a vulnerability." Intentional (attacker) or accidental (fire in the server room). | `recon.json` `threats[]` |
| Threat agent / threat action | The attacker / the attack. | `threat_agent` (see threat-modeling.md §3) |
| Exploit | "The actual attack that takes advantage of a vulnerability", e.g. malware or a sequence of commands. | Attack scenario / PoC in a finding |
| Asset | Anything (hardware, software, data, …) of value to an organization and therefore to an attacker. | `recon.json` `assets[]` |
| Risk | Criticality of a threat or vulnerability: **risk = probability × impact**. | Severity (see risk-rating.md) |
| Countermeasure | Action, device, process or technique that reduces a risk; typically removes a vulnerability or reduces the harm. | Recommendation / security control |

- Chain [L01/s29]: bugs and flaws are defects → an exploitable defect is a vulnerability →
  vulnerabilities lead to risks → countermeasures reduce risks.
- Bugs and flaws split about **50/50** in practice. Code review uncovers "up to about 50%" (the
  bugs); flaws are "virtually impossible to uncover by looking at code" and are found by threat
  modeling [L02/s16]. That is why this skill runs a threat model (recon + DESIGN) next to the
  code-level modules.
- A threat is not a vulnerability. A threat becomes a vulnerability only if the existing controls
  do not reduce its risk to an acceptable level [L10/s42].

### 1.2 Bug or flaw? (`defect_type` is mandatory on every finding)

Course rule [L01/s24 notes]: where was the problem introduced? In the **design** → flaw. In the
**implementation** → bug. The fix strategy differs: patch the code (bug) or revise the
requirement / control / architecture (flaw).

| Course example | Type |
|---|---|
| Design says "always check the length before writing into an array"; the developer forgets the check (`gets(buf)` into `char buf[1024]`) [L01/s25] | bug |
| The access control mechanism is *designed* so that it does not consistently check every access | flaw |
| The access control design is correct, but the implementation is buggy | bug |
| Input validation is missing entirely | flaw |
| Input validation was designed securely but implemented incorrectly, so attacks get through | bug |
| Planet Poker: a correct PRNG seeded with milliseconds since midnight [L01/s26] | flaw |
| Threat "non-legitimate access to the admin area" and no requirement/control says every access must be checked [L02/s11 notes] | flaw |

Decision procedure for source code `[added]`, derived from the examples above:
1. Is there a mechanism for this concern anywhere (central filter/middleware, validation layer,
   framework security config, documented requirement)? **No** → flaw (control absent by design).
2. Does a mechanism exist but is *designed* so that it cannot be secure? Examples: enforcement only
   on the client, security state in hidden fields or unverified tokens, predictable seeds, shared
   accounts, home-made crypto, admin functions in the public app with no isolation, protection
   that relies on secrecy of code. → flaw.
3. Is the mechanism sound, but one code location bypasses, misconfigures or misuses it? Examples:
   one route lacks the authorization rule, one query is concatenated while all others are
   parameterized, one call uses ECB. → bug.
4. Tie-break: would the fix change a requirement, control or architecture (flaw), or only make the
   code conform to a control that already exists (bug)?
- The same class can be either. Missing authorization on one endpoint is a bug when a central,
  deny-by-default mechanism exists; it is a flaw when authorization is ad hoc per handler "without
  following a clear strategy" [L02/s9]. Give the reason in one sentence in the finding.

---

## 2. Security goals

| Goal | Course definition [L01/s4–5] |
|---|---|
| Confidentiality | Protect sensitive data from unauthorized read access. |
| Integrity | Protect data and systems from unauthorized modification. |
| Availability | Information must be available when needed. |

- A system is "secure" when CIA is satisfied "to a reasonable degree". The **priority among C/I/A
  depends on the application**: e-shop C (cards), I (prices), A (24/7); SBB timetable I and A only;
  Evento (student system) C and I, A not important.
- **IAS Octave** (Cherdantseva & Hilton 2013, RMIAS), listed in the course: confidentiality,
  integrity, availability, **privacy, authenticity & trustworthiness, non-repudiation,
  accountability, auditability**. One-line meanings `[added]`:
  - privacy: individuals control how their personal data is collected, used and disclosed;
  - authenticity & trustworthiness: identities and the origin of data can be verified and trusted;
  - non-repudiation: an action and its originator can be proven later;
  - accountability: every action can be traced to the responsible entity;
  - auditability: actions can be reviewed afterwards from a reliable record.
- Use these exact goal names when a threat or finding names the violated goal. Recon infers 3–6
  security goals per system (threat-modeling.md §1).

---

## 3. The 7 (+1) Kingdoms of software security errors (McGraw) [L03/s5–19]

The course classifies errors with Gary McGraw's "7 (+1) Kingdoms", listed "in order of importance",
because it is "very general", not tied to one domain like OWASP. Online catalogue:
vulncat.fortify.com. Course exercise pattern: spot the error → name its kingdom → describe the
basic fix [L03/s3, s21].

**Allowed values for `kingdom`** (exact strings, nothing else):
```
K1 Input Validation and Representation
K2 API Abuse
K3 Security Features
K4 Time and State
K5 Error Handling
K6 Code Quality
K7 Encapsulation
K* Environment
```

| Kingdom | Course definition | Error types taught (examples) | Modules |
|---|---|---|---|
| K1 Input Validation and Representation | "Data received by an application or a system is not or not correctly checked before it is processed." Data comes from users or other systems. The same data "can be encoded (represented) in different ways", so encoded attacks may pass validation [L03/s8–9]. | buffer overflow; injection (command, SQL, XML); XSS; path traversal; encoding bypass of validation | VAL, INJ, XSS, FILE, MEM |
| K2 API Abuse | The programmer "does not use an API correctly" or "makes incorrect assumptions about the offered functionality" [L03/s10–11]. | dangerous functions that can't be used securely (`gets`); unchecked return values (→ null dereference); wrong security assumptions (reverse-DNS-based access control); `java.util.Random` for session IDs [L05/s27] | MEM, ERR, AUTHN, SESS |
| K3 Security Features | Wrong usage of security functions: cryptography, secure communication, authentication, access control. Don't invent your own; even proven libraries are easy to misconfigure [L03/s12]. | insecure randomness (incl. predictable seeds); incomplete access control; weak encryption, legacy algorithms in TLS (DES/RC4/MD5); short keys, reused IVs, wrong cipher modes [L07/s7]; weak / plaintext / hard-coded passwords (side remarks) | AUTHN, AUTHZ, SESS, CRYPTO, DATA |
| K4 Time and State | Problems when "multiple systems, processes or threads interact and share data"; tasks run (quasi) parallel and interact in unforeseen ways [L03/s13–14]. | deadlock; file access race condition (TOCTOU); reusing the session ID across authentication boundaries; timing side channel in a password check (Exercise 2); thread-unsafe shared state (session-ID race) [L05/s26–27] | RACE, SESS, AUTHN, CRYPTO |
| K5 Error Handling | Exceptions are "difficult to implement correctly"; a second control flow means errors "are often not handled correctly or not at all" [L03/s15]. | leakage of internal information in error messages; empty catch block; overly broad catch | ERR, CFG |
| K6 Code Quality | Poor code quality (unreadable code, carelessness) "increases the probability that security vulnerabilities creep in" [L03/s16–17]. | memory leak / exhaustion; unreleased resources; deprecated code; null dereference; uninitialized variable | MEM, ERR, CFG, RACE |
| K7 Encapsulation | "Strict boundaries between users, programs and data", e.g. one user of a web app cannot access another user's data [L03/s18]. | hidden form fields holding security state (session state belongs on the server); CSRF | AUTHZ, SESS, WEB, DATA |
| K* Environment | "All of the stuff that is outside of your own code but still critical to the security of the software you create": compilers, OS, runtimes, frameworks, libraries, other systems, network services such as DNS [L03/s19]. | insecure compiler optimization (removed zeroing of secrets); framework session IDs with insufficient length or randomness | CFG, MEM, SESS, WEB |

DESIGN and MOB are cross-cutting: they use the kingdom of the concrete error (e.g. a missing
access-control strategy → K3; credentials in SharedPreferences → K3; client-side root check → K7).

### 3.1 Classification conventions (keep reports consistent)

| Finding class | `kingdom` | Basis |
|---|---|---|
| SQL, OS command, XML injection | K1 | course |
| Other injection: NoSQL, LDAP, template, code eval, XXE, CRLF / response splitting, log forging | K1 | `[added]` |
| Path traversal | K1 | course |
| Unrestricted upload, SSRF, open redirect, unsafe deserialization | K1 | `[added]` |
| Buffer overflow / out-of-bounds read or write | K1 | [L03/s9, L05/s4] |
| Use of a function that cannot be used securely (`gets`) | K2 | [L05/s21] |
| Exhaustion caused by unlimited received data (no length limit) | K1 | Lab 2 (missing input validation) |
| Leaked memory or handles not tied to input size | K6 | [L03/s17] |
| Unchecked return value | K2 | course |
| Null dereference as its consequence | K6 | course |
| Missing or incorrect authorization, function level or object level (IDOR/BOLA) | K3 | incomplete access control |
| Security state or decisions on the client: hidden fields, unverified token claims, client-side price/role checks | K7 | [L03/s18] |
| Data leaking between users, excessive data exposure, mass assignment | K7 | `[added]` |
| CSRF | K7 | [L03/s18] |
| CORS misconfiguration | K7 | `[added]` |
| Session ID not renewed at login (fixation) | K4 | [L03/s14] |
| Race on shared state, TOCTOU | K4 | course |
| Check-then-act race in DB or business logic | K4 | `[added]` |
| Non-constant-time comparison of secrets | K4 | [L03/s22] |
| Weak PRNG for security values | K3 | Skill convention. L05/s27 files the `Random` session-ID case under K2; both are course-consistent. |
| Weak or legacy crypto, ECB, static IV, unauthenticated encryption, weak password hashing | K3 | course |
| Missing TLS, disabled certificate validation | K3 | course |
| Authentication weaknesses: no throttling, weak password policy, user enumeration, JWT `alg:none`, weak HMAC secret | K3 | course + `[added]` |
| Hard-coded secrets or credentials | K3 | `[added]` (7PK "Password Management") |
| Missing audit logging, sensitive data in logs | K3 | `[added]` |
| Verbose errors, stack traces, debug output to the user | K5 | Course; the original 7PK paper uses Encapsulation, follow the course. |
| Fail-open exception handling on a security path | K5 | [L06/s12] |
| Deprecated API use | K6 | [L03/s17] |
| Debug mode, default credentials, insecure framework defaults | K* | `[added]` |
| Missing security headers | K* | `[added]` |
| Vulnerable or outdated dependencies | K* | `[added]` |
| Compiler / OS hardening flags | K* | `[added]` |
| CI/CD and supply chain | K* | `[added]` |

---

## 4. The 10 fundamental security principles [L06]

The course teaches exactly ten. It says the list "is not an official list, and the order does not
reflect the relative importance". Exam goal: "assess whether a principle is met or violated" in
a given scenario. A finding names the violated principle by its **exact course name** in its
`description`, e.g. "Violates Fail Securely: …".

| # | Principle | Course definition | Course example | Typical violation in code `[added]` |
|---|---|---|---|---|
| 1 | Secure the Weakest Link | Overall security is determined by the weakest component, including people and processes. Not an average. Fix the highest risk first, not the easiest. | E-shop pentest: no password policy + unlimited login attempts (High) is the weakest link, ahead of access-control leak (Medium) and `Server` header (Low). | Legacy endpoint without auth; one module with a weak hash; support reset path |
| 2 | Defense in Depth | Manage risks with multiple diverse defensive strategies: more than one measure against the *same* attack. Also prevent / detect / contain / recover. | Locked server room + disk encryption. Online password guessing: quality rules + delay / log monitoring / lockout / forced reset. | Parameterized queries but a DB user with full rights; plaintext internal service traffic |
| 3 | Fail Securely | A failure must not compromise the security of the system (poor code, operations, configuration). | `isAdmin = true` initialized, exception swallowed → any error grants admin. Version downgrade (TLS 1.2 → SSL 3.0, POODLE). | `catch` that logs and continues on an auth path; verification error treated as valid; legacy protocol fallback |
| 4 | Principle of Least Privilege | A user or program gets the least privileges necessary for its task. | Postfix: only the small master daemon runs as root. Bad: web-app DB user with full rights, so SQLi exposes all tables. | DB account with DDL/`GRANT ALL`; process runs as root; broad token scopes |
| 5 | Separation of Privileges | No single user can carry out *and conceal* an action; four-eyes principle; separate approve / execute / monitor. | E-banking transfers ≥ 10'000 CHF approved by a manager; developers don't deploy to production; DBA ≠ OS root. | Initiator can approve own request; actor can delete own audit trail |
| 6 | Secure by Default | Deliver and install with secure default configuration. | 2FA on by default; TLS libraries enable only secure versions/suites; new users get minimal rights; no default passwords. | `admin/admin` seed account; debug on; `Cipher.getInstance("AES")` (ECB default) |
| 7 | Minimize Attack Surface | Attack surface = every point where an attacker can try an attack; build only necessary features, switch off unused ones. | Install only needed software; packet filter hides internal services. | Test/debug endpoints, exposed management endpoints, binding to `0.0.0.0` |
| 8 | Keep Security Simple | As simple as possible, only as complex as necessary; simple to use securely; never let users circumvent security. | Single `checkAccess()` / `checkPassword()` in an identifiable component; no 2FA opt-out; certificate warnings clicked through by ~50% of users. | Authorization re-implemented per handler; "trust all certificates" option |
| 9 | Avoid Security by Obscurity | Security must not mainly rely on secrecy of design or implementation. Test: "If I published the entire design and source code, would it still be secure?" | Hiding a key in a binary is "virtually impossible"; DVD CSS; mobile root detection. | Hard-coded keys; hidden URLs as the only protection; XOR/Base64 "encryption" |
| 10 | Don't Trust User Input and Services | Treat all data from users and third-party services as potentially harmful; validate before processing; allow-list; be strict and reject, don't repair. | A loyalty-points service returns a value with JavaScript, which the web app shows to the customer. | Deny-list filters; unvalidated 3rd-party responses; sanitize-and-continue |

- Least privilege limits **damage**. Separation of privileges prevents a **single person** from
  doing and hiding an attack. The two are often confused [L06/s17 notes].
- Other names map onto the course list; use the course name in reports. Complete mediation → #8
  plus "authorization must be checked with every single access" [L02/s9]. Open design → #9.
  Fail-safe defaults → #3 / #6. Economy of mechanism and psychological acceptability → #8.
  Separation of duties → #5.

---

## 5. STRIDE [L10/s31–33]

| Cat | Threat | Course definition | Course examples | Violated property `[added]` |
|---|---|---|---|---|
| S | Spoofing | "Attacker pretends to be somebody or something else (e.g., another user or another server)" | Using another user's identity; spoofed e-banking server for phishing | Authenticity |
| T | Tampering | "Attacker modifies data or code in a malicious way (at rest or in transit)" | Modifying a world-writeable file; modifying DNS replies | Integrity |
| R | Repudiation | Exists "if an attacker can deny having performed an action because there's no evidence to link the action to the attacker" | E-banking admin raises own balance and deletes log traces | Non-repudiation, accountability |
| I | Information disclosure | "Attacker gets access to information he's not authorized to read" | Plaintext password files; cards on unprotected links; SQL injection | Confidentiality (privacy) |
| D | Denial of service | "Attacker prevents legitimate users from accessing the system" | Crash by exception or buffer overflow; flooding | Availability |
| E | Elevation of privilege | "Attacker gets more privileges than he is entitled to" | Exploiting a program running as admin; circumventing poor access control | Authorization |

**STRIDE per element** [L10/s33]:

| DFD element type | S | T | R | I | D | E |
|---|---|---|---|---|---|---|
| External Entity | X | | X | | | |
| Process / Multiple Process | X | X | X | X | X | X |
| Data Store | | X | X* | X | X | |
| Data Flow | | X | | X | X | |

\* R on a data store only if it holds logging or audit data: by manipulating it, the attacker
covers his tracks. Trust boundaries are **not** analysed with STRIDE.

- S is not applied to data flows: a flow always originates from a spoofed entity or process.
- T/I/D/E are not applied to external entities: attacks on them are outside your control ("trust
  it or don't use it"). The course still accepts an occasional I on an external entity
  (FunnyMoney T23, the initialization letter: "one shouldn't be too strict here").
- Where an R threat belongs: data store (direct manipulation of logs), process (a flaw that allows
  log manipulation), external entity (no logging, no timestamps, shared accounts).

`stride` values on findings are letters `S T R I D E`. Common mappings `[added]`:
- SQLi or command injection: I (read), T (modify), E (OS command execution).
- XSS: I. The course places it on the web-app process: credential and session theft [L10/s55
  notes]. Add S for session hijacking.
- Broken access control: E (function level); I or T (object level).
- Credential guessing, session fixation, token forgery: S.
- CSRF: S (the attacker acts as the victim).
- Missing audit trail, shared accounts: R.
- Crash, unbounded resource use: D.
- TLS weaknesses on a flow: I, T.

---

## 6. OWASP categories for the `owasp` field `[added]`

The course refers to the OWASP Top Ten generically [L03/s5, L04 P1/s9] and teaches several API
issues by name in L09 and Labs 1/5: BOLA, mass assignment, excessive data exposure.
- Write each entry as `<id>-<name>`, e.g. `A03:2021-Injection` or
  `API1:2023-Broken Object Level Authorization`. The id prefix is what counts, so short names like
  `API1:2023-BOLA` are fine.
- A finding may list several entries.
- The skill keeps the 2021 / 2023 ids so that reports remain comparable; newer modules add the
  2025 id in front (§6.1).

| OWASP Top 10 2021 | OWASP API Security Top 10 2023 |
|---|---|
| A01:2021 Broken Access Control | API1:2023 Broken Object Level Authorization |
| A02:2021 Cryptographic Failures | API2:2023 Broken Authentication |
| A03:2021 Injection (incl. XSS) | API3:2023 Broken Object Property Level Authorization (mass assignment, excessive data exposure) |
| A04:2021 Insecure Design | API4:2023 Unrestricted Resource Consumption |
| A05:2021 Security Misconfiguration (incl. XXE) | API5:2023 Broken Function Level Authorization |
| A06:2021 Vulnerable and Outdated Components | API6:2023 Unrestricted Access to Sensitive Business Flows |
| A07:2021 Identification and Authentication Failures | API7:2023 Server Side Request Forgery |
| A08:2021 Software and Data Integrity Failures (incl. deserialization) | API8:2023 Security Misconfiguration |
| A09:2021 Security Logging and Monitoring Failures | API9:2023 Improper Inventory Management |
| A10:2021 Server-Side Request Forgery (SSRF) | API10:2023 Unsafe Consumption of APIs |

Add API ids only when the affected code is an API (REST, GraphQL, RPC). A04:2021 fits most
`defect_type: flaw` findings, alongside their specific category.

### 6.1 OWASP Top 10:2025 mapping `[added]`

The course uses the 2021 ids, so they stay. Checklists write the 2025 id first and the 2021 id in
brackets, e.g. `OWASP A05:2025 Injection (A03:2021)`; the `owasp` field may carry both entries.

| OWASP Top 10 2021 | OWASP Top 10 2025 |
|---|---|
| A01:2021 Broken Access Control | A01:2025 Broken Access Control |
| A02:2021 Cryptographic Failures | A04:2025 Cryptographic Failures |
| A03:2021 Injection (incl. XSS) | A05:2025 Injection |
| A04:2021 Insecure Design | A06:2025 Insecure Design |
| A05:2021 Security Misconfiguration (incl. XXE) | A02:2025 Security Misconfiguration |
| A06:2021 Vulnerable and Outdated Components | A03:2025 Software Supply Chain Failures (new scope: build systems, CI/CD, distribution, dependencies) |
| A07:2021 Identification and Authentication Failures | A07:2025 Authentication Failures |
| A08:2021 Software and Data Integrity Failures | A08:2025 Software or Data Integrity Failures |
| A09:2021 Security Logging and Monitoring Failures | A09:2025 Security Logging and Alerting Failures |
| A10:2021 Server-Side Request Forgery (SSRF) | merged into A01:2025 Broken Access Control |
| — | A10:2025 Mishandling of Exceptional Conditions (new: fail-open error handling, unchecked errors, resource states after failures) |

OWASP GenAI LLM Top 10 2026 (module AI; supersedes the 2025 edition, ids renumbered, see
`checklists/17-llm-and-agents.md`): LLM01 Prompt Injection · LLM02 Sensitive Information Disclosure ·
LLM03 Excessive Agency · LLM04 Supply Chain · LLM05 Data and Model Poisoning · LLM06 Unbounded
Consumption · LLM07 Misinformation · LLM08 Hidden Context Exposure · LLM09 Vector and Embedding
Weaknesses · LLM10 Improper Output Handling.

---

## 7. Course reference ids

Citation format: `L03` (lecture), `L03/s21` (slide), `L04 P2` (part), `Lab 2` / `Lab 2 Attack 7` /
`Lab 8 Ch. 6` (lab challenge), `Exam Q5`. Use these in `course_refs` of checklist modules and of
findings; a short topic may follow the id, e.g. `"L08 P1 prepared statements"`.

| Id | Topic |
|---|---|
| L00 | Overview: module goals (SDL, security requirements/controls, secure development, pentesting, threat modeling). |
| L01 | Introduction to software security: CIA + IAS octave, terminology (bug, flaw, vulnerability, threat, risk), incidents (Morris, Code Red, Heartland, WannaCry, Planet Poker). |
| L02 | Secure Development Lifecycle: security activities per phase (requirements, threat modeling, design/controls, secure coding, code review, pentest, operations, risk analysis). |
| L03 | Software security errors: 7+1 Kingdoms; find-the-error exercises (command injection, timing attack). |
| L04 P1 | Web app security testing 1/3: injection (SQLi, OS command, JSON/XML injection, XXE). |
| L04 P2 | Web app security testing 2/3: broken authentication and session management; XSS (reflected, stored, DOM). |
| L04 P3 | Web app security testing 3/3: broken access control (function and object level), CSRF, tools. |
| L04 Appendix | Optional: sensitive data exposure, misconfiguration, insufficient attack protection, known-vulnerable components, underprotected APIs, HTML injection, unvalidated redirects/forwards, HTTP response splitting, Burp. |
| L05 | Buffer overflows (stack, compiler/OS protections such as canaries and ASLR) and race conditions (thread-shared state, file TOCTOU). |
| L06 | Fundamental security principles (the 10 in §4). |
| L07 | Java security: JCA (MessageDigest, SecureRandom, keys, Cipher modes/IVs, Mac, RSA, signatures, hybrid encryption) and JSSE (TLS configuration, certificate validation). |
| L08 P1/P2 | Secure server-side rendered web apps, the two slide decks (Spring Boot Marketplace v01–v06): information leakage, XSS prevention, secure DB access (SQLi, JPA), authentication and access control, password storage, CSRF, session handling, input validation, encoding bypass. |
| L09 | Secure client-side rendered web apps and REST APIs (Marketplace v07): REST security, JWT authentication, CORS, CSRF/XSS in SPAs, DTOs, object-level access control. |
| L10 | Security requirements engineering and threat modeling: 5-step process, DFD, trust boundaries, threat agents, STRIDE, documentation, attack trees, abuse cases (University Library, FunnyMoney). |
| L11 | Security risk analysis: NIST 800-30, OWASP Risk Rating, 5-level matrix, mitigation options. |
| Lab 1 | Hacking-Lab part 1: encoded-cookie disclosure + path traversal, API mass assignment, password spraying. |
| Lab 2 | Public File Storage Service (Java TCP server with source): path traversal, command injection, DoS via missing input validation and unbounded reads, least privilege. |
| Lab 3 | Hacking-Lab part 2: SQL injection (login bypass, UNION, blind), XXE, SSRF via XXE. |
| Lab 4 | Hacking-Lab part 3: command injection, username enumeration, XSS (stored, DOM, SVG, filter bypass). |
| Lab 5 | Hacking-Lab part 4: IDOR, broken access control, JWT abuse, excessive data exposure, SSRF, backup-file disclosure. |
| Lab 6 | Buffer overflow attacks (C). |
| Lab 7 | Cryptography in Java (SLCrypt: hybrid encryption with integrity protection). |
| Lab 8 | Hacking-Lab part 5: wrong Content-Type → script execution, Node.js code injection, path traversal/LFI, CRLF header injection, upload web shell, JWT `alg:none` and weak HMAC secret, JSON CSRF, CORS misconfiguration. |
| Lab 9 | Developing secure web apps and REST APIs (Marketplace): ownership checks, Bean Validation, secure password change, login throttling, AES-GCM encryption of card numbers. |
| Exam | Sample exam: SDL activities, coding errors and Java security, design principles, web/web-service security, STRIDE + requirements, OWASP Risk Rating. |
