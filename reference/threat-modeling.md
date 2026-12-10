# Threat modeling from source code

For the **recon agent** (builds the threat model) and the **DESIGN auditor** (looks for design
flaws in it). Method: ZHAW SWS1 lecture 10 [L10], "based on the SQUARE methodology and Microsoft's
threat modeling process". Terms, STRIDE tables and kingdom/module ids: taxonomy.md. Risk rating:
risk-rating.md. `[added]` = not taught in the course; course content wins on conflict.

Why: threat modeling exists "to identify security design flaws", which are "virtually impossible
to uncover by looking at code" [L02/s16]. In this skill the threat model is also the map that sends
auditors to the right places. Recon *suspects*; auditors *confirm* with evidence.

| Course step [L10/s14] | Audit activity | Output in `recon.json` |
|---|---|---|
| 1 Identify business and security goals | Infer from README, docs, domain, data handled | `business_goal`, `security_goals` (or the top of `architecture`) |
| 2 Collect information | Functions, actors, data, assets, dependencies, existing controls | `entry_points[]`, `assets[]`, `architecture` |
| 3 Decompose the system | DFD with trust boundaries | `dfd_mermaid`, `trust_boundaries[]` |
| 4 Identify threats, risks, vulnerabilities | Threat agents + STRIDE per element + rough assessment | `threat_agents` (or in `architecture`), `threats[]` |
| 5 Mitigate the threats | Security requirement per threat | `threats[].security_requirement` |

Steps 2–5 are the threat-modeling activities. The course rates risk in step 4 only as "a very rough
estimate"; here that estimate is the `assessment`. Formal ratings are made per finding.

---

## 1. Steps 1–2: goals and information

### Step 1: business and security goals [L10/s15–17]
- **Business goal**: one sentence, at most a few. It is not a list of functional requirements.
- **3–6 security goals**, high level, driven by the business goal (and by policies or regulations
  such as PCI-DSS or HIPAA). Include only relevant goals: the University Library has no
  availability goal because it has no availability requirement.
- **"What", not "how"**: "send passwords only over protected network links" is too specific for a
  goal.
- The course gets goals from interviews. An audit can't, so label every goal `[assumption]` and
  name the evidence (README, domain, data model).
- Course example (University Library):
  - Business goal: "The system allows its users efficient access to online functions of the
    university library".
  - Goals: (1) "The integrity of the system and its data shall be maintained". (2) "The
    confidentiality of personal user data and credentials shall be guaranteed". (3) "Any system
    activity is logged and can be linked to the user that carried out the activity".
- FunnyMoney (mobile banking) goals: confidentiality of account information; "it must not be
  possible for an attacker to make payments from the bank account of a bank customer"; a lost or
  stolen device must not give easy access to the account.

### Step 2: collect information [L10/s18–22]

| Course question | Where to look in the repository `[added]` |
|---|---|
| What functions does the system provide? | Routes/controllers, RPC/GraphQL schemas, CLI commands, message consumers, scheduled jobs, mobile screens |
| Who uses it (users, administrators, other systems)? | Role enums, authorization annotations/policies, admin route prefixes, API clients, service accounts, webhooks |
| What data does it process? | Entities, migrations/schemas, DTOs, forms, request/response models |
| What are the most important assets? | Credentials and hashes, sessions/tokens, PII, payment data, keys and secrets, admin functions, logs/audit data, integrity of code and data |
| How does it work? | Dockerfiles, compose/k8s/IaC, framework config, module layout |
| What are the external dependencies? | 3rd-party APIs and SDKs, IdP/OAuth, payment provider, mail, cloud services, package manifests |
| What service level applies? | Replicas/HA config, rate limits, SLAs in docs |
| What security requirements or controls exist already? | Auth middleware and filters, validation layer, ORM/prepared statements, template auto-escaping, CSRF/CORS/header config, crypto, logging, SECURITY.md, docs |

- **Assets** ("the crown jewels"): "Don't just pick the assets at random, but pick the ones that
  are important with respect to defined business and security goals!" Record each asset with
  `name`, `sensitivity`, `location` (file or store) and the security goal it serves. Library
  example: both server systems (goal 1), personal user data (goal 2), user credentials (goal 2),
  administrator credentials (all goals), the logs (goal 3).
- **"Don't make security assumptions!"** [L10/s63 notes]: "You analyze what you see and not what
  you would like to see." "If a security requirement or control is not in the documentation and
  no one has told you about it in an interview, assume it's not there." Audit rules `[added]`:
  - A control that is not visible in code, config, IaC or docs is **absent**.
  - A control that may live outside the repository is recorded as `assumed: <control>`. Examples:
    WAF, firewall, OS hardening, TLS at a reverse proxy.
  - An assumed control alone never makes a threat "not a vulnerability".
  - A control that only "may impede" an attack, like a WAF in front of an SQLi, lowers likelihood
    at most to Medium [L11/s14 notes].

---

## 2. Step 3: decompose the system into a DFD [L10/s23–29]

| Element | Course meaning (symbol) | Mermaid | Evidence in code `[added]` |
|---|---|---|---|
| External Entity | "Any entity outside the system that interacts with the system": users, admins, 3rd-party services (rectangle) | `id[Name]` | Human roles (anonymous, customer, admin); clients outside scope; services called or calling (payment, IdP, mail, webhooks); app stores, CI/CD; physical inputs (camera, QR code, letters) |
| Process | "A task within the system; usually receives and processes data and forwards data" (circle) | `id((Name))` | After drill-down: auth component, controller/handler, service, repository, crypto/key handling, upload handler, worker |
| Multiple Process | "A collection of processes": whole web app, mail app, mobile app (double circle) | `id(((Name)))` | Deployable units at high level: web app, REST API, worker, mobile app, DB server, SSH daemon |
| Data Store | "Locations where data is stored": DB files, config files, **log files** (two parallel lines) | `id[(Name)]` | Tables/entities; upload and temp dirs; caches, session stores; queues at rest; **logs and audit tables**; config, secrets, key files, keystores; code/web resources on disk; client storage (cookies, localStorage, SharedPreferences, external storage, Logcat); backups |
| Data Flow | Interaction; arrow shows the direction; bidirectional allowed | `a -- label --> b` (or the pipe form in the example) | HTTP routes, RPC, SQL/NoSQL queries, MQ publish/consume, IPC (URL schemes, intents, sockets), outbound HTTP, file reads/writes, log writes, OS command execution |
| Trust Boundary | Between components "that should not automatically trust each other" (red dashed line) | `subgraph` zone with red dashed border | Network ingress; anonymous ↔ authenticated ↔ admin; app ↔ DB; app ↔ OS (exec, file APIs); app ↔ 3rd party; privilege-separated processes; app ↔ other apps on the device |

Rules:
- Start **high level**, with large components as multiple processes. Drill down only where it
  pays: login/authentication, payment, admin functions, key handling, file upload, password reset
  [L10/s29]. "Process vs multiple process doesn't matter too much"; STRIDE treats both the same.
- Drawing order [exercise s6]: (1) multiple processes and the flows between them, (2) the data
  stores each one uses, (3) external entities, (4) trust boundaries.
- The DFD **must contain all assets from step 2**. Always draw log stores and credential/key
  stores. The library notes say a real DFD also needs the SSH logs, the web-app and DB logs, and
  the SSH credential store.
- A multiple process can hide a key file. The drill-down of the login flow made the key file that
  encrypts credit cards visible, so its T/I threats were considered.
- Trust boundaries: mark security-critical areas; analyse elements "close to trust boundaries" with
  extra care.
  - A boundary implies **access control, input validation and protection against information
    leakage**.
  - Consider both directions: inbound, and the **return channel** (no high-trust data to
    low-trust users).
  - Data read back from the DB is not automatically trusted (stored XSS).
  - Write each boundary to `trust_boundaries[]` as `"<zone A> | <zone B>: <what crosses> (<evidence>)"`.
- Mermaid: `flowchart LR`; one `subgraph` per trust zone, styled red dashed. A flow that crosses a
  subgraph border crosses a trust boundary. Node labels, and edge labels for data flows, are the
  element names used in `threats[].element` (exact match). Keep labels free of `: | " ( )`.

```mermaid
flowchart LR
  subgraph INET["Internet - untrusted"]
    CUST[Customer]
    ADM[Admin]
  end
  subgraph APP["Web app server"]
    LOGIN((Login))
    SEARCH((Product search))
    UPL((Upload handler))
    ADMF((Admin functions))
    WEBROOT[(Upload dir in web root)]
    LOG[(Application log)]
  end
  subgraph DBZ["DB server"]
    DB[(Shop DB incl card data)]
  end
  PSP[Payment provider]
  CUST -->|HTTPS login request| LOGIN
  CUST -->|HTTPS search q| SEARCH
  CUST -->|HTTPS file upload| UPL
  ADM -->|HTTPS admin requests| ADMF
  LOGIN -->|SQL user lookup| DB
  SEARCH -->|SQL product query| DB
  ADMF -->|SQL delete or update orders| DB
  UPL -->|write file| WEBROOT
  LOGIN -->|log events| LOG
  ADMF -->|log events| LOG
  ADMF -->|HTTPS refund API| PSP
  style INET stroke:#d00,stroke-dasharray:6 4
  style APP stroke:#d00,stroke-dasharray:6 4
  style DBZ stroke:#d00,stroke-dasharray:6 4
```

---

## 3. Threat agents [L10/s34–41]

Decide **who attacks and what they want** before applying STRIDE. Base it on asset value: low value
draws script kiddies, high value draws organised cyber criminals. "A powerful expected attacker
means we require higher security standards."

| Agent (ENISA 2015) | `threat_agent` value | Motivation | Capability, typical attacks |
|---|---|---|---|
| Script kiddies | `script kiddie` | Thrill, fun, fame, (profit) | Very low to low. Free tools, automated probing for low-hanging fruit. |
| Online social hacker | `online social hacker` | (ENISA taxonomy only) | Soft skills: social engineering. |
| Employee ("insider threat") | `insider` | Revenge, sabotage, profit; also unintentional | Low to medium plus insider know-how. Abuses legitimate access; knows the protections. |
| Hacktivists | `hacktivist` | Embarrass organisations, raise awareness | Low to medium, organised groups. Manual probing, defacement, DDoS; reputation damage. |
| Cyber criminals | `cyber criminal` | Financial profit | Medium to high, professional. Phishing, custom malware, reverse engineering, fraud, ransomware, selling data or vulnerabilities, botnets. |
| Nation states / corporations (espionage) | `nation state` | Intelligence, competitive advantage | Very high. Buy exploits, plant or buy insiders, backdoors. |
| Infrastructure provider / developer / operator | `supply chain` `[added value]` | Varies | Delivers infrastructure, dependencies or operations. |

- Key difference: a nation state goes for its specific target "at all costs". A cyber criminal
  skips a well-protected target for a weaker one.
- The agents change the required measures. Sports-club site (script kiddies): a checklist of
  typical measures may suffice. Financial app (organised criminals): 2FA, monitoring, encrypted
  backups, regular manual pentests. Political party site (hacktivists): resist manual attacks by a
  reasonably skilled hacker.
- Course examples. **University Library**: script kiddies (deface, disturb); students after staff
  credentials ("script kiddies combined with employee"); librarians discrediting co-workers
  (insider); criminals using the servers as bots or content hosts. **FunnyMoney**: cyber criminals
  (payments, blackmail data, selling credentials and keys); thieves with the customer's phone.
- Output: `threat_agents`, 2–4 strings of the form `"<agent>: <attack goals>"`. Always include
  `insider` when the system has privileged roles. Each threat names the most capable *realistic*
  agent (worst case).

---

## 4. Step 4: STRIDE per element [L10/s42, s51; exercise s10–11]

1. Go through the DFD elements, starting where the attacker is most interested: entities to
   spoof, processes to manipulate, stores and flows to read. Prioritise elements **close to trust
   boundaries** and elements **holding assets**. Use only the applicable categories (taxonomy.md §5).
2. "Think like an attacker": what would I want, how could I get it? Keep threats **realistic** for
   the chosen agents. "Be creative and consider a wide range of attacks!"
3. **Apply each attack goal to all relevant elements.** "Collect credentials by modifying the web
   application" appears twice: tamper with code on disk (store) and manipulate it at runtime
   (process). Redundancy between elements is intended. "The attacker just needs ONE working attack
   point."
4. Do not stop at one threat per element and category: "identify all realistic threats".
5. Compare each threat with the **existing controls** (with `file:line`). If they are missing or
   insufficient, the threat is a (suspected) **vulnerability** and goes to the listed modules.
   Otherwise record "not a vulnerability" with the justification.

Code-level guiding questions `[added; refined from the course examples]`:

| Element · Cat | Questions | Modules |
|---|---|---|
| External Entity · S | Authentication on every non-public entry point? Password policy, throttling/lockout, user enumeration? Default or shared accounts? Reset/recovery flow? 2FA for admins? What happens if a parameter is omitted (the course's "omit the password parameter")? Service-to-service auth, webhook signatures, IdP token validation? | AUTHN, SESS |
| External Entity · R | Are security-relevant actions logged with the authenticated identity and a timestamp? Shared accounts (Library T2)? Are admin actions logged? | ERR, AUTHN |
| Process · S | Can the component be impersonated: server certificate checks, pinning, URL-scheme/intent hijacking, callback verification? | CRYPTO, MOB |
| Process · T | Injection into interpreters (SQL, OS command, template, deserialization), memory corruption? Can the app write its own code or web resources (Library R9/R10)? Dependency integrity? | INJ, MEM, FILE, CFG |
| Process · R | Can logging be bypassed or disabled? Are login failures and access denials logged? Can a compromised process act without trace (Library T11: logs on a second host)? | ERR |
| Process · I | SQLi and other injections, XSS (credential/session theft), IDOR, excessive data in responses, stack traces, debug endpoints, timing side channels? | INJ, XSS, AUTHZ, DATA, ERR |
| Process · D | Crash on malformed input (uncaught exceptions, Lab 2)? Unbounded reads, uploads, loops, regex? Rate limits? Deadlocks? | VAL, ERR, RACE, FILE |
| Process · E | Authorization checked on **every** request, server-side, deny by default (Library R14)? Function level and object level? Role or ownership taken from client data (hidden fields, unverified JWT claims, mass assignment)? Fail-open on exceptions? Runs as root? Direct OS access (Library R9)? | AUTHZ, SESS, WEB, CFG |
| Data Store · T | Can the app write where it should not (path traversal, upload into the web root, writable config)? Least privilege of file and DB accounts (Library R10/R13)? Integrity of client-side storage? | FILE, CFG, MOB |
| Data Store · R* | Logs/audit stores only: can the app, users or admins alter or delete entries? Append-only or a separate host? Log injection via CR/LF? | ERR |
| Data Store · I | Plaintext credentials or weak hashes? Hard-coded keys (FunnyMoney T5)? Sensitive data in logs (T10)? World-readable or external storage (T21)? Secrets in the repo? Card data unencrypted, or the key stored next to the data? | DATA, CRYPTO, MOB |
| Data Store · D | Unbounded writes: log flooding, disk filled by uploads, missing quotas? | FILE, ERR |
| Data Flow · T, I | TLS on every external **and internal** flow? Certificate validation never disabled? Pinning on mobile (FunnyMoney R11)? Secrets in URLs? Interceptable IPC (URL schemes, implicit intents; T14/T15)? Integrity and anti-replay of security messages (R13)? Forged cross-site requests (CSRF), CORS? | CRYPTO, WEB, MOB, SESS |
| Data Flow · D | Size limits, timeouts, rate limiting on the flow? | VAL, CFG |

The DESIGN auditor re-runs this table with the auditors' evidence, for flaws no module owns: no
central access-control strategy, client-side enforcement, no four-eyes, no audit trail.

---

## 5. Threat documentation [L10/s59–61; FunnyMoney solution]

Course columns (exercise template): `No. | Element | Cat | Description | Benefit for Attacker | Sec. Req.`.
The lecture adds `Risk` (the residual risk).
- **Description**: `"<attack goal>. By <how>."`
- **Benefit for Attacker**: what the attacker gains, with preconditions as "assuming …".
- **Sec. Req.**: the mitigating requirements; alternatives are allowed ("R3, (or R4 instead of R3)").
- Document **all** threats, including those judged not to be vulnerabilities. "Document what is
  necessary, but not more."

The audit adds `existing_controls`, `assessment` and `modules`. Worked example for a typical e-shop
(illustrative paths; agents cite real evidence):

| No. | Element | Cat | Description | Benefit for Attacker | Existing controls | Assessment → modules | Sec. Req. |
|---|---|---|---|---|---|---|---|
| T-01 | Customer | S | Spoof a customer to access his account. By guessing or spraying passwords against `POST /login`. | Access to personal data and order history; orders in the customer's name, assuming no 2FA. | bcrypt hashes (`UserService.java:42`); no password policy, no throttling found | vulnerability? → AUTHN | The system must enforce strong user passwords and limit failed login attempts. (Reasonable corresponding security control: minimum length + common-password check at registration; per-username throttling after 5 failures.) |
| T-02 | Product search | I | Read customer data and password hashes from the DB. By injecting SQL into the search parameter `q`, which is concatenated into the query. | Credentials (offline cracking), PII, card data. | None: string concatenation (`ProductRepository.java:57`) | vulnerability? → INJ, VAL | Database access must be implemented securely to prevent SQL injection attacks. Defense in depth: access the database with minimum necessary access rights. |
| T-03 | Product search | I | Steal other customers' session IDs. By sending them a link whose `q` parameter contains JavaScript that the result page reflects. | Session hijacking, acting as the victim. | Auto-escaping templates (`th:text` only; no raw-HTML output found); session cookie HttpOnly | Not a vulnerability: `q` is HTML-encoded on output; no raw-HTML sink | - (covered by existing control) |
| T-04 | Upload dir in web root | T | Execute commands on the server. By uploading `shell.jsp` with the file name `../ROOT/shell.jsp`. | Full control of the web app, its data and its DB credentials. | Extension allow-list (`UploadController.java:31`), but the client file name is used in the path | vulnerability? → FILE, VAL | Uploaded files must never be stored where they can be executed, and file names must be chosen by the server. (Reasonable corresponding security control: store outside the web root under a server-generated name; serve through a download handler.) |
| T-05 | Admin functions | E | Delete orders and change prices as a normal customer. By calling `/admin/*` endpoints directly; the UI only hides the links. | Sabotage, fraud (price manipulation). | Login required; no role check on `/admin/**` (`SecurityConfig.java:18`) | vulnerability? → AUTHZ | The web application must employ an authorization mechanism and authorization must be checked on every single request. |
| T-06 | Shop DB incl card data | I | Read stored credit card numbers. By exploiting any SQL injection or obtaining a DB dump or backup. | Card data for fraud or resale. | None: `card_number` stored in plaintext (`Order.java:23`) | vulnerability? → DATA, CRYPTO | Payment data must only be stored in encrypted form, with the key kept separate from the database. (Reasonable corresponding security control: AES-GCM with the key in the application's keystore.) Alternative: do not store card data (risk avoidance). |
| T-07 | Application log | R | Delete or alter log entries to hide malicious admin actions. By using the app account's write access to the log file or the admin's shell access. | Malicious actions without trace; blame co-workers. | Local file log only (`logback.xml:5`); admin actions not logged with user identity | vulnerability? → ERR | Security-relevant activities must be logged, linked to the user, and protected against modification by those whose actions they record. (Reasonable corresponding security control: append-only shipping to a separate log host.) |
| T-08 | HTTPS login request | I | Read credentials in transit. By sniffing or MITM on the customer's network. | Credentials. | HTTPS only, HTTP redirected (`application.properties:3`, `SecurityConfig.java:21`) | Not a vulnerability: TLS enforced, default certificate validation | - (existing: all communication over HTTPS) |

JSON shape of `recon.json` `threats[]`:

```json
{
  "id": "T-02",
  "element": "Product search",
  "element_type": "process",
  "stride": "I",
  "description": "Read customer data and password hashes from the DB. By injecting SQL into the search parameter q, which is concatenated into the query.",
  "benefit_for_attacker": "Credentials (offline cracking), PII, card data.",
  "threat_agent": "cyber criminal",
  "existing_controls": "none found: string concatenation in src/main/java/shop/ProductRepository.java:57",
  "assessment": "vulnerability? -> INJ-01: no parameterized query on this path",
  "modules": ["INJ", "VAL"],
  "security_requirement": "Database access must be implemented securely to prevent SQL injection attacks. (Reasonable corresponding security control: prepared statements / named parameters, no string concatenation.)"
}
```

Field rules:
- `id`: `T-01`, `T-02`, … in order. Stable within a run.
- `element`: an exact DFD node label.
- `element_type`: one of `external_entity`, `process`, `multiple_process`, `data_store`, `data_flow`.
- `stride`: one letter, applicable to the element type; R on a Data Store only for log/audit stores.
- `threat_agent`: one value from §3.
- `existing_controls`: a single string. Each control cites `file:line` or is prefixed `assumed:`.
  Write `none found` explicitly.
- `assessment`: one string in one of three forms:
  - `vulnerability? -> <MODULE or check id>: <reason>` when suspected;
  - `vulnerability: <reason>` only for design-level facts recon has already proven, e.g. a shared
    admin account;
  - `not a vulnerability: <justification>`.
- `modules`: module ids that must verify the threat; `[]` for "not a vulnerability".
- `security_requirement`: course format (§6). For non-vulnerabilities, name the existing
  requirement or control.
- Auditors link findings back with `threat_ids: ["T-02"]`. The report then shows the finding
  instead of the assessment.

---

## 6. Step 5: deriving security requirements [L10/s56–62]

- New requirements reduce the risk of threats identified as vulnerabilities "to acceptable levels".
- A requirement says **what**, technology-neutral: "specific enough so they can be clearly
  understood, but should not include the technical details how to implement". The **how** goes in
  parentheses: "(Reasonable corresponding security control: …)" [FunnyMoney solution]. In an audit,
  the control is concrete for the detected stack.
- Generalise where sensible: one requirement can mitigate several threats.
- **STRIDE leads to defense in depth**: for a severe threat, add a second requirement that works
  even if the first fails. Example: strong admin passwords, plus no root rights for admins.
- Requirements may also follow from regulations (PCI-DSS, HIPAA).

Course examples:
1. Library R6 (modified, mitigates T1 and T2): "All users must use personal accounts."
2. Library R9 (T6, T7): "The web application must not directly access the underlying operating
   system (files, operating system commands,...)."
3. Library R11 (T12): "Database access must be implemented securely to prevent SQL injection
   attacks." Control [L10/s62]: "Use the Jakarta Persistence API with JPQL (and no native SQL), use
   named parameters and don't use string concatenation when creating the queries."
4. Library R14 (T14): "The web application must employ an authorization mechanism and
   authorization must be checked on every single request." Control [L02/s14]: "Use the role-based
   access control mechanism included in Spring (Spring Security)."
5. FunnyMoney R3: "Store customer ID and password on the device only in encrypted form and use a
   secure unlocking mechanism before allowing the banking app access to them. (Reasonable
   corresponding security control: Store customer ID and password in encrypted form in
   SharedPreferences and store the encryption key in the Android Keystore. Require biometric
   authentication before allowing the banking app to access the key in the Keystore.)"
6. FunnyMoney R11: "Enforce that the app strictly verifies the authenticity of the banking server
   without giving the user the option to circumvent this. (Reasonable corresponding security
   control: Don't provide the user the option to accept non-trusted certificates and in addition,
   use certificate pinning in the banking app.)"

---

## 7. Attack trees and abuse cases (optional) [L10/s65–87]

- **Attack trees** (Schneier). The root is an attack goal; children are ways to reach it; only
  leaves are executed attacks. OR (the default) means any child; AND means all children. Evaluate
  bottom-up: Possible/Impossible, or cost (AND = sum, OR = cheapest).
  - Use them for cross-element **attack chains** that STRIDE per element splits up. Lab 8 example:
    path traversal → SQLite dump → offline password cracking.
  - Optional output: one indented-text tree per top goal ("obtain admin access", "steal payment
    data") in `architecture`.
  - STRIDE stays primary; attack trees are "less structured", so things are more easily forgotten.
- **Abuse cases** (misuse cases). A UML use-case diagram with inverted attacker actors, attack
  cases, `<<threaten>>` and `<<mitigate>>`.
  - They show which requirement mitigates which attack, and that **invisible** mitigations
    (hashing, input validation) "are more likely to be forgotten".
  - Use them only to explain findings to non-technical readers. CAPEC (attack-pattern catalogue)
    helps find attacks and countermeasures for either method.

---

## 8. Pitfalls the course emphasises

- **Don't forget insiders**: malicious employees, and accidents such as an admin plugging an
  infected laptop into the server room. Privileged roles always get an `insider` threat.
- **Logs are data stores.** Draw them, apply T/I/D, and R* for audit data. Never log sensitive data
  (FunnyMoney R10).
- **Multiple processes hide key files and credential stores.** Drill down into critical flows
  until every asset is a visible element.
- **Threats ≠ vulnerabilities.** A threat is a vulnerability only if the existing controls leave
  the risk too high. Don't report a STRIDE threat as a finding without evidence.
- **Document all threats**, including non-vulnerabilities with their justification. This is the
  "proof" that the analysis was taken seriously, and lets others verify it.
- **Don't make security assumptions**: what is not visible is absent (§1).
- Trust boundaries are not STRIDE-analysed; they only show where to look (taxonomy.md §5).
- Stay on the attack goal. The exam scores only threats that serve the stated attacker goal, each
  paired with an effective requirement [Exam Q5].
- Choose a reasonable level of detail; threat modeling is "a creative process", not a proof.
