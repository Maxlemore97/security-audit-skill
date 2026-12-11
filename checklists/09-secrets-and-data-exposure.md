---
id: DATA
title: Secrets and Sensitive Data Exposure
version: 1.1
applies_when: always
course_refs: L01 s.5; L03 K3 s.12/s.21, K6 s.16, K7 s.18; L04 P2 s.3, P3 s.39-40, s.43, App s.3-16; L06 S06-6, S06-20, S06-21, S06-27/28; L07 S07-46 notes; L08 Marketplace v01/v04/v05 + Summary 2; L09 s.11-12, s.17, s.22-24, s.56-59, s.64; L10 credit-card attack points + STRIDE I (slides 31-32); L11 slide 34 (risk avoidance); Lab 1 (1.1); Lab 3 (3.5); Lab 4 (4.3, 4.5); Lab 5 (5.1, 5.4, 5.6); Lab 7; Lab 8 Ch1-3, Ch7, Ch9; Lab 9 Task 3/4; Exam Q4c
standards: OWASP A01:2025 (A01:2021), A04:2025 (A02:2021), A06:2025 (A04:2021), A02:2025 (A05:2021), A09:2025 (A09:2021); OWASP API3:2023; OWASP ASVS 5.0 V13.3 Secret Management, V13.4, V14 Data Protection (4.0 V6.4, V8, V14.3); OWASP Top 10 Privacy Risks v2.0 P2, P6, P9, P10; CWE-212, CWE-459, CWE-798, CWE-259, CWE-321, CWE-312, CWE-200, CWE-213, CWE-359, CWE-532, CWE-598, CWE-615, CWE-530, CWE-922, CWE-524, CWE-540
---

# Secrets and Sensitive Data Exposure

## Mindset
Two questions drive this module. Which **secrets** (credentials, API keys, signing and encryption keys) does the code base hand to anyone who can read it? Which **sensitive data** (passwords and hashes, card numbers, PII, internal details) does the running application hand to clients, logs, caches or files that should not have it? The course is explicit on both:
- *"Hiding a secret such as a cryptographic key in a code binary is virtually impossible"* [L06 S06-27].
- A hard-coded JWT key is *"not a very smart idea, especially as changing the key requires changing the code"* [L09 s.24 notes].
- *"The password should NEVER flow from server to client"* [L04 App s.8].
- APIs must return only what is needed, so omit attributes with `@JsonIgnore` or use DTOs [L09 s.12; Lab 5.4].
- The best protection for data you do not need is **not to store it** ("don't store credit cards", risk avoidance [L11 slide 34]).
- The course also stresses **chaining**: a "minor" disclosure (an encoded internal path in a cookie, a vim backup file, a debug endpoint) is often the first step of a full compromise [Lab 1.1, Lab 5.6, Lab 3.5].

Triage with judgment. The course rated a DB password in `application.properties` a *false positive* ("the application must know this password") and a bundled keystore *borderline* [L04 P3 s.39]. Decide by whether a **real** secret is exposed to people or systems that should not have it.

## Hunting method
1. **Inventory secret-bearing files.** Inventory the tracked files (`git ls-files`) and the untracked files in the working tree: config (`*.properties`, `*.yml`, `*.yaml`, `*.json`, `*.toml`, `*.ini`, `*.xml`, `*.conf`), env files, CI/CD, container and IaC files, key material, dumps, fixtures, scripts, docs. See `reference/languages/<lang>.md` → "Secrets & configuration".
2. **Grep for secret patterns.** Use the regexes in DATA-01/02 across the tree (exclude `node_modules/`, `vendor/`, `.venv/`, build output). Repeat on **git history** (DATA-05) if `.git` exists. Run `gitleaks`/`trufflehog` only if already installed; do not install tools.
3. **Triage each hit.** Classify each hit as real, placeholder, test fixture, public-by-design (publishable key) or demo. Check where it is used and whether the file ships, is served or is public. **Redact values in evidence**: show the file, line, key name, the first 4 characters and the length only.
4. **Map outbound data.** For each response type (JSON APIs, rendered templates, files, exports), find which object is serialized and which fields reach the client, per role (DATA-06/07).
5. **Trace sensitive fields.** Follow `password*`, `secret`, `token`, `card*`, `cvv`, `iban`, `ssn`, `dob` and similar from the schema to storage, logs, URLs, client storage, caches and third parties (DATA-08–11, DATA-16).
6. **Inspect the repository and shipped artifacts.** Check build output, Docker build context and packaged resources for leftovers, source maps and data files (DATA-12, DATA-14). Whether files are reachable over HTTP from a web root is FILE-12.
7. Decide each check as pass, fail, partial, na or not_verified with evidence. Deployment-only facts (prod secret store, CDN cache rules) that are not in the repo are `not_verified`.

## Checks

### DATA-01 — Hard-coded credentials, API keys and tokens in source and configuration

- **Classification:** Kingdom K3 Security Features (password management) · STRIDE I, S · CWE-798, CWE-259, CWE-260 · OWASP A07:2025 (A07:2021) / A02:2025 (A05:2021) · typically a *bug*.
- **Tier:** P1 — hard-coded credentials: quick, frequently exploited
- **Course:**
  - Find-the-error exercise 2 keeps `private String correctPassword = "zhaw";` *"stored in plaintext within the code"*. It is acknowledged as an issue but set aside for that exercise [L03 s.21].
  - Fortify flagged "Password Management: Password in Configuration File" (`application.properties:6`, `:17`). Course triage: the DB password is a **false positive** ("cannot be avoided as the application must know this password") [L04 P3 s.39, s.43].
  - `final char[] PASSWORD = "password".toCharArray()`: *"not a good idea to hardcode a password"* [L07 S07-46 notes].
  - The Marketplace DB password `marketplace` is *"a poor choice, but is fine for demonstration purposes"* [L08 'Data Model (2)'].
  - Lab 8 Ch2: after RCE, `crypt.secret` sat in `/app/configs/index.js`. Keep secrets out of the app directory.
  - "Compromising the code repository" is one of the listed attack points on credit-card data [L10].
- **Applies when:** always.
- **Look for (grep regexes, case-insensitive where marked):**
  - Generic assignment: `(?i)(password|passwd|pwd|secret|api[_-]?key|apikey|access[_-]?key|auth[_-]?token|client[_-]?secret|private[_-]?key|jwt[_-]?secret|signing[_-]?key)\s*[:=]\s*["'][^"'\s]{6,}["']`.
  - AWS: `\b(AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b`; secret key `(?i)aws.{0,20}(secret|private).{0,20}["'][0-9a-zA-Z/+]{40}["']`.
  - GitHub `\bgh[pousr]_[A-Za-z0-9]{36,}\b`, `github_pat_[A-Za-z0-9_]{22,}`; Slack `xox[baprs]-[0-9A-Za-z-]{10,}`; Google `AIza[0-9A-Za-z_-]{35}`; Stripe secret `\b(sk|rk)_live_[0-9A-Za-z]{24,}`.
  - JWT literals: `eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}`.
  - Connection strings with credentials: `(?i)\b(mysql|mariadb|postgres(ql)?|mongodb(\+srv)?|redis|amqps?|mssql|sqlserver)://[^:/\s]+:[^@/\s]+@`; JDBC `(?i)jdbc:[^"'\s]*(password|pwd)=`; ADO.NET `(?i)(password|pwd)\s*=\s*[^;"']+;`; URLs with basic auth `https?://[^/\s:@]+:[^/\s:@]+@`.
  - Comments containing credentials (`// admin pw: ...`, `# TODO remove test password`).
- **Language hints:**
  - Java/Spring: `spring.datasource.password=`, `spring.mail.password=`, `@Value("${x:literal}")`, `DriverManager.getConnection(url, "user", "pw")`, `"...".toCharArray()` into `KeyStore.load`.
  - Python: `PASSWORD = "..."`, `psycopg2.connect(password="...")`, `boto3.client(..., aws_secret_access_key="...")`.
  - JS/TS: `password: '...'` in `knex`/`sequelize`/`mongoose.connect` config, `axios` headers `Authorization: 'Bearer ...'`.
  - PHP: `new PDO($dsn, 'root', '...')`, `mysqli_connect(..., '...')`.
  - C#: `appsettings*.json` `"ConnectionStrings"`, `web.config` `<connectionStrings>`.
  - Go: `sql.Open("postgres", "user=... password=...")`.
  - Ruby: `config/database.yml` `password:`.
- **Pass criteria:** no real credential literal in tracked source, config, scripts or docs. Config references environment variables or a secret store. Placeholders are obviously fake (`<db-password>`, `changeme-in-prod` with fail-fast, AWS's `AKIAIOSFODNN7EXAMPLE`).
- **Verify before reporting:**
  - Is it real? Look at entropy and format. Rule out vendor sample keys, `example`, `dummy`, `test`, `xxx`.
  - Test fixtures with fake secrets are na or pass with a note. Local-dev compose defaults (`postgres/postgres`) are info unless reused in prod config.
  - Is the file tracked (`git ls-files --error-unmatch <f>`), shipped (in jar, image or bundle) or public?
  - Course triage: a deployment-local config file that the operator must fill is acceptable. A committed production value is a finding.
- **Secure pattern:** environment variables or a secret manager (Vault, AWS/GCP/Azure secret stores, Kubernetes Secrets with encryption at rest), injected at deploy time and **fail fast** if missing; `.env.example` with placeholders `[added: concrete mechanisms]`. Course alternative for keys: a file with minimal permissions, or an HSM [L09 s.24 notes; L04 App s.10].
- **Insufficient fixes / anti-patterns:**
  - Base64 or XOR "encoding" of the literal.
  - Moving the literal to another tracked file.
  - Obfuscation (it "only raises the effort" [L06 S06-27]).
  - Deleting the line without rotating the secret (history keeps it, see DATA-05).
- **Rating hints:**
  - A production cloud or DB credential in a shared or public repo: likelihood high, impact high → critical.
  - An internal repo with a limited audience: medium likelihood.
  - Demo or local-only credentials: info or low (course triage).
- **Fix constraints (for remediation tasks):**
  - **Rotation or revocation is part of the fix.** Code changes alone do not invalidate the leaked value; tell the owner.
  - Keep property and env names stable, add the new env var to deployment docs and `.env.example`, and fail fast with a clear message.
  - Do not break local development (document the setup). Tests read the secret from env or a test config with fake values.

### DATA-02 — Private keys, keystores and token-signing secrets in code or repository

- **Classification:** Kingdom K3 Security Features · STRIDE S, T, I · CWE-321, CWE-798, CWE-522 · OWASP A04:2025 (A02:2021) · *bug*, or a *flaw* when key rotation is impossible by design.
- **Tier:** P1 — committed private keys, quick scan
- **Course:**
  - The JWT HMAC key is a constant: `new SecretKeySpec("marketplace_12345678901234567890".getBytes(), "HmacSHA256")`. *"Obviously very insecure"*; the alternative is the *"file system (with minimal file access permissions) or ... HSM"* [L09 s.24 notes]. HMAC tokens are unforgeable only *"assuming the HMAC key remains secret"* [L09 s.22–24].
  - Fortify "Key Management: Hardcoded Encryption Key" for `marketplace.p12` in the jar plus `server.ssl.key-store-password=marketplace` was rated **borderline** (self-contained jar by design) [L04 P3 s.39; L08; L09 s.11].
  - The Lab 9 AES key file `db-key` lies under `src/main/resources/keystore/`, so it ends up in the JAR and VCS [L09 extract, `[added]` observation].
  - Lab 7 ships `encryptKey.key`/`signKey.key` in resources ("acceptable for a lab, a finding in real code").
  - Lab 8 Ch7: a weak HMAC secret (`pyramid`) was cracked offline, after which forged tokens gave admin access.
  - Exam Q4c: the value of encrypting card data comes from keeping the key **separate** from the DB.
- **Applies when:** the project signs or verifies tokens, terminates TLS, encrypts data, or uses SSH or service-account keys.
- **Look for:**
  - Private key headers: `-----BEGIN ((RSA|DSA|EC|OPENSSH|PGP|ENCRYPTED) )?PRIVATE KEY( BLOCK)?-----`.
  - Key or keystore files tracked: `git ls-files | grep -Ei '\.(pem|key|p12|pfx|jks|keystore|bks|der|ppk|asc|gpg)$|(^|/)id_(rsa|dsa|ecdsa|ed25519)$|service[-_]account.*\.json$'`.
  - Signing and encryption secrets: `(?i)(jwt|token|signing|hmac|session|cookie)[_.-]?(secret|key)\s*[:=]`, `SECRET_KEY\s*=\s*["']`, `secret_key_base`, `APP_KEY=base64:`.
  - Keystore passwords: `(?i)(key|trust)[-_.]?store[-_.]?pass(word)?\s*[:=]`, `-Djavax\.net\.ssl\.(key|trust)StorePassword=`.
  - Byte or string literals used as keys: `new SecretKeySpec\("[^"]+"\.getBytes`, `static final byte\[\] (KEY|IV)`.
  - Key material under `src/main/resources`, `assets/`, `public/`.
- **Language hints:**
  - Java: `SecretKeySpec`, `Keys.hmacShaKeyFor("...".getBytes())` (JJWT), `KeyStore.load(in, "pw".toCharArray())`.
  - Node: `jwt.sign(payload, 'literal')`, `express-session({ secret: 'keyboard cat' })`, `cookie-parser('literal')`.
  - Python: Django `SECRET_KEY = 'django-insecure-...'`, Flask `app.secret_key = 'dev'` / `app.config['SECRET_KEY']`, `jwt.encode(..., 'secret')`.
  - Ruby: `config/master.key` tracked (the `credentials.yml.enc` file itself is fine), `secret_key_base` in `secrets.yml`.
  - PHP/Laravel: `APP_KEY`, `JWT_SECRET` in a tracked `.env`.
  - C#: `new SymmetricSecurityKey(Encoding.UTF8.GetBytes("..."))`, `appsettings.json` `"Jwt": { "Key": ... }`.
  - Go: `[]byte("secret")` passed to `jwt.SignedString`.
- **Pass criteria:** no private keys, keystores with real keys, or signing and encryption secrets are tracked or bundled. Keys are loaded at runtime from a protected file, store or HSM, and can be rotated without a code change.
- **Verify before reporting:**
  - Public material is fine: `-----BEGIN CERTIFICATE-----`, `PUBLIC KEY`, JWKS with public keys only.
  - Encrypted credential containers are fine (`credentials.yml.enc`, SOPS or sealed secrets) if their decryption key is not committed.
  - Test-only keys used exclusively in test sources are info.
  - Self-signed demo keystores are borderline per the course; still report them as low with the "replace in production" note.
- **Secure pattern:** key file outside the code tree, readable only by the service account (*"run with its own user id and make sure only this user ... can access the file"* [Lab 9 Task 3]), or a secret manager or HSM; strong random keys (≥256-bit for HS256 `[added]`) or asymmetric signing when several services verify tokens [L09 s.22–24].
- **Insufficient fixes / anti-patterns:** renaming the file, password-protecting a keystore whose password sits in the same repo, or keeping a dictionary-word secret [Lab 8 Ch7].
- **Rating hints:** a committed token-signing key lets anyone with repo access mint tokens for any user or role, so critical (high/high) when production keys are involved. A TLS private key enables impersonation or MITM: high. Demo keystore: low.
- **Fix constraints (for remediation tasks):**
  - Rotate the key. For a JWT key, all issued tokens become invalid and users must log in again, so announce it.
  - Keep the algorithm and claims unchanged.
  - Load from config with fail-fast; add a startup test that refuses empty or default keys.

### DATA-03 — Secret provisioning: no defaults, fallbacks, weak placeholders or loose key-file permissions

- **Classification:** Kingdom K3 · STRIDE S, I · CWE-1188, CWE-1392 (default credentials), CWE-276, CWE-521 · OWASP A02:2025 (A05:2021) / A07:2025 (A07:2021) · typically a *flaw* (insecure default).
- **Tier:** P1 — default or fallback secrets, very common
- **Course:**
  - Secure by Default: *"No default passwords"*; force a change at initial configuration [L06 S06-20].
  - Tomcat `tomcat-users.xml` `<user username="admin" password="password" .../>` [L04 App s.14].
  - The weak demo secrets `marketplace` (DB password and keystore password) [L08].
  - Key file stored *"with minimal permissions"*. With HSMs, root can still use the key [L04 App s.10; Lab 9 Task 3].
  - Command-line keystore passwords [L07 S07-46 notes].
- **Applies when:** the app reads secrets from config or env, seeds accounts, or reads key files.
- **Look for:**
  - Fallback literals: `os.getenv("JWT_SECRET", "secret")`, `process.env.SECRET || 'changeme'`, `ENV.fetch('X', 'dev')`, `@Value("${jwt.secret:mysecret}")`, `config('app.key', 'base64:...')`, `viper.SetDefault("secret", "...")`.
  - Production profiles (`application-prod.*`, `settings/production.py`) containing placeholder values.
  - Seed or migration scripts creating `admin/admin`, `admin/password` or similar without a forced change.
  - Short or dictionary secrets (`password`, `secret`, `marketplace`, `changeme`, under 32 random characters for HMAC keys `[added]`).
  - Identical secrets across environments.
  - Key files created with `0644`/`0777` (`chmod`, `os.chmod`, Dockerfile `COPY` without `--chown`/`chmod 600`).
  - Secrets passed as CLI arguments (`-Djavax.net.ssl.keyStorePassword=...`, visible in process lists `[added]`).
  - `[added]` Long-lived static secrets with no expiry or rotation path (ASVS 5.0 13.3.4), and one shared static key for backend access where individual or short-lived credentials are possible (13.2.1: workload identity, IAM roles, OIDC federation in CI).
  - `[added]` Over-broad access to secrets (13.3.2): every service reads the whole vault path or the whole `.env`; env-var secrets inherited by child processes (`subprocess`/`exec` with the full `os.environ`) or written into crash dumps and error reports.
- **Language hints:** `getenv(..., default)`, `||` defaults in JS, `:-` in shell (`${DB_PASS:-root}`), Spring `${...:default}`, Laravel `env('X','default')`, .NET `Configuration["Jwt:Key"] ?? "..."`.
- **Pass criteria:** required secrets have no in-code default (the app fails fast when they are missing). No default admin credentials. Key files are readable only by the service account. Secrets are not on command lines. `[added]` Secrets can expire and be rotated, each component reads only the secrets it needs, and child processes get a filtered environment.
- **Verify before reporting:** a default that is only used in tests or a `dev` profile that cannot be activated in production is info. Check how the profile is selected.
- **Secure pattern:** `required` config (`Objects.requireNonNull`, Pydantic `SecretStr` without default, `envalid`, `IOptions` validation) plus a startup check for minimum length and entropy `[added]`.
- **Insufficient fixes / anti-patterns:** "it will be overridden in prod" with nothing enforcing it; documenting the default password in the README.
- **Rating hints:** a default signing secret used in production is critical. Default admin credentials are high (trivial login). A loose key-file mode on a single-tenant host is low or medium.
- **Fix constraints (for remediation tasks):** removing a default changes startup behaviour, so update deployment manifests or CI to provide the value. Tests: startup fails without the secret and succeeds with it.

### DATA-04 — Committed .env, CI/CD, container and infrastructure files containing secrets

- **Classification:** Kingdom K3 / K* Environment · STRIDE I · CWE-798, CWE-538, CWE-312 · OWASP A02:2025 (A05:2021) · *bug* (configuration).
- **Tier:** P1 — committed .env/CI secrets, quick scan
- **Course:** "Compromising the code repository" is an attack point on card data [L10]. The obscurity rule says only keys may be secret, and they must not be in shipped artifacts [L06 S06-27/28]. Lab 8 Ch2 recommends secret injection instead of files in the app directory. The concrete file types below are `[added]`.
- **Applies when:** the repo contains env files, CI pipelines, Dockerfiles, compose files, Kubernetes, Helm or Terraform.
- **Look for:**
  - Tracked env files: `git ls-files | grep -E '(^|/)\.env($|\.)' | grep -vE '\.(example|sample|template|dist)$'`, and `.gitignore` lacking `.env`.
  - CI: literal secrets in `.github/workflows/*.yml` instead of `${{ secrets.X }}`; `.gitlab-ci.yml` `variables:` with passwords; `Jenkinsfile` literals; `echo $SECRET` or `set -x` printing secrets into logs.
  - Containers: Dockerfile `ENV PASSWORD=...` / `ARG TOKEN=...` (both persist in image metadata and history); `COPY . .` without a `.dockerignore` covering `.env`, `.git`, keys; compose files with production credentials.
  - Kubernetes: `kind: Secret` manifests with `data:` or `stringData:` committed (base64 is not encryption); Helm `values*.yaml` with secrets.
  - Terraform: `*.tfstate`, `*.tfvars` with credentials.
  - Tool credential files: `.npmrc` (`_authToken`), `.pypirc`, `.netrc`, `.git-credentials`, `.aws/credentials`, `kubeconfig`, `.docker/config.json`.
  - IDE files: `.idea/dataSources.xml`, `.vscode/settings.json` with connection strings.
- **Language hints:** language-independent; inspect the files above directly.
- **Pass criteria:** no real secrets in tracked env, CI, container or IaC files. CI uses the platform secret store. Docker builds use secret mounts (`RUN --mount=type=secret`) `[added]`. Ignore files cover env files and key files.
- **Verify before reporting:** `.env` files with only non-secret settings, or sample values, are fine. Encrypted secrets (SOPS, sealed-secrets, git-crypt) are fine if their key is not in the repo.
- **Secure pattern:** `.env.example` with placeholders; secrets from CI or CD secret stores or a cluster secret manager; `.gitignore` and `.dockerignore` entries for `.env*` and `*.pem`.
- **Insufficient fixes / anti-patterns:** adding `.env` to `.gitignore` after it was committed (still tracked and in history); base64 in Kubernetes manifests.
- **Rating hints:** as DATA-01, and higher when CI secrets grant deployment or cloud access (supply-chain impact).
- **Fix constraints (for remediation tasks):** `git rm --cached` the file (keep the local copy), add an ignore rule, rotate the secrets, and switch the pipeline to secret references. Do not change pipeline semantics.

### DATA-05 — Secrets or real personal data in VCS history, dumps and test fixtures

- **Classification:** Kingdom K3 / K7 · STRIDE I · CWE-540, CWE-359, CWE-312 · OWASP A04:2025 (A02:2021) / A02:2025 (A05:2021) · *bug*.
- **Tier:** P1 — history and fixtures via secret scanner
- **Course:** "Backup media" and "compromising the code repository" are listed attack points on stored card data [L10]. Lab 8 Ch3: a downloadable SQLite `database.db` led to an offline hash crack. History scanning is `[added]` practice.
- **Applies when:** a `.git` directory (or other VCS metadata) exists, or the repo contains data files.
- **Look for:**
  - History: `git log -p --all -G '(?i)(password|secret|api[_-]?key|token|BEGIN .*PRIVATE KEY)' -- . ':!*.lock'`.
  - Deleted sensitive files: `git log --all --diff-filter=D --name-only --pretty=format: | sort -u | grep -Ei '\.(env|pem|key|p12|jks|sql|db|sqlite3?|dump|bak)$'`.
  - Commit messages like "remove password" or "oops".
  - Data files: `*.sql` dumps with real user rows (e-mails, names, password hashes, card numbers), `*.csv`/`*.xlsx` exports, `*.sqlite`, `*.db`, Postman or HAR captures with tokens (`*.har` contains cookies and headers), fixtures copied from production.
- **Language hints:** fixture locations: `src/test/resources`, `tests/fixtures`, `spec/fixtures`, `db/seeds.rb`, `database/seeders`, `fixtures/*.json`, `__mocks__`.
- **Pass criteria:** no live secret in reachable history (or it is documented as rotated). No real personal or production data in the repo. Fixtures use synthetic data.
- **Verify before reporting:**
  - Who can read the repo or history (public, org-wide, mirrors)?
  - Was the secret rotated? Usually you cannot know, so recommend rotation.
  - Course demo seeds (e.g. bcrypt hashes of lab users in `Marketplace.sql`) are demo data: info.
- **Secure pattern:** rotate first. Optionally rewrite history (`git filter-repo`) as a coordinated owner decision `[added]`. Use synthetic fixture generators and secret-scanning pre-commit hooks `[added]`.
- **Insufficient fixes / anti-patterns:** deleting the file in a new commit; making the repo private after a public exposure.
- **Rating hints:** like DATA-01. Real PII dumps carry privacy and regulatory impact (high).
- **Fix constraints (for remediation tasks):** never rewrite history or force-push as part of an automated fix. Recommend it, together with rotation. Replace real fixtures with synthetic ones that keep the same schema so tests still pass.

### DATA-06 — Excessive data exposure in API and view responses (entities instead of DTOs)

- **Classification:** Kingdom K7 Encapsulation · STRIDE I · CWE-213, CWE-200, CWE-359 · OWASP API3:2023 (BOPLA, formerly API3:2019 Excessive Data Exposure), A01:2025 (A01:2021) · *bug*, or a *flaw* when entities are the API contract.
- **Tier:** P1 — entity-instead-of-DTO, ASVS L1, API3
- **Course:**
  - *"To omit attributes of the entity, they can be annotated with @JsonIgnore"*. The owner `username` is hidden from the public product search [L09 s.12].
  - The course uses purpose-specific DTOs: `Checkout`, `Credentials`, `JWTRole`, Lab 9 `AdminProduct` (owner shown only to product managers).
  - Lab 5.4 SCHOGGI: the user API returned password hashes (unsalted, single round, cracked with John). Fix: *"return minimal DTOs (never password/hash)"*.
  - *"The password should NEVER flow from server to client"* [L04 App s.8].
  - Lab 8 Ch9: the profile with `credit_card` was readable cross-origin.
  - `Purchase` was reused as a DTO, returning full card numbers to MARKETING. Masking would be better [L09 extract `[added]`].
- **Applies when:** the app serializes objects to JSON, XML or GraphQL, or renders model objects into views.
- **Look for:**
  - Handlers returning ORM entities or rows (`return repo.findAll()`, `res.json(user)`, `render json: @user`, `return User::all()`).
  - Serializers with `fields='__all__'` or `exclude`.
  - `SELECT *` mapped straight to responses.
  - Lazy or eager relations auto-serialized (`order.customer.passwordHash`).
  - Fields such as `password`, `passwordHash`, `salt`, `resetToken`, `mfaSecret`, `apiKey`, `creditCardNumber`, `cvv`, `iban`, `ssn`, `dob`, `internalNotes`, `isAdmin`, other users' e-mails in lists.
  - "Frontend hides it" patterns (API returns everything, UI filters).
  - GraphQL types exposing sensitive fields.
  - Auto-exported repositories (Spring Data REST) `[added]`.
- **Language hints:**
  - Spring/Jackson: `@JsonIgnore`, `@JsonProperty(access = WRITE_ONLY)` for password input, `@JsonView`, record DTOs; `spring-boot-starter-data-rest` exports all repositories.
  - DRF: `extra_kwargs={'password': {'write_only': True}}`, explicit `fields=[...]`.
  - FastAPI: `response_model=UserOut` (without it, the full ORM object or dict is returned).
  - Mongoose: `password: { type: String, select: false }`, `toJSON` transform.
  - Sequelize: `attributes: { exclude: ['password'] }` / `defaultScope`.
  - Prisma: `select`/`omit`.
  - Rails: serializers or `as_json(only: [...])`.
  - Laravel: `$hidden = ['password', 'remember_token']`, API Resources.
  - ASP.NET: DTO projection `.Select(u => new UserDto{...})`, `[JsonIgnore]`.
  - Go: struct tag `json:"-"` on secret fields, separate response structs.
- **Pass criteria:** every endpoint returns an explicit allow-list of fields appropriate to the caller's role. Credentials, hashes, secrets and CVV are never serialized. Highly sensitive values are masked unless the role needs the full value.
- **Verify before reporting:**
  - Confirm the field is actually serialized: global mixins, `select:false`, `$hidden`, `toJSON` overrides, `response_model`. Trace one real response path.
  - Fields that are public by design are fine.
  - An admin role may legitimately see more. Check it is restricted to that role (AUTHZ).
- **Secure pattern:** response DTO per use case (course: `AdminProduct`, `JWTRole`); server-side masking (`**** **** **** 4444`) `[added]`; write-only password fields.
- **Insufficient fixes / anti-patterns:**
  - Filtering in the client.
  - `@JsonIgnore` on a field that must still be bound on input. It blocks both directions; use `WRITE_ONLY` or separate DTOs `[added]`.
  - Relying on HTTPS (protects transport, not over-exposure).
- **Rating hints:** password hashes or card data to all users is high/high, so critical. Internal fields of low value are low. Likelihood high, since only reading the response is needed.
- **Fix constraints (for remediation tasks):**
  - **List every field removed from each response** and grep the frontend, mobile apps and other consumers for usages before removing.
  - Keep the names and types of the remaining fields.
  - Add contract tests asserting the absence of `password`/`passwordHash`/`cvv`, and that the needed fields are still present.

### DATA-07 — Sensitive values in rendered HTML, hidden fields and HTML or JS comments

- **Classification:** Kingdom K7 Encapsulation · STRIDE I · CWE-615, CWE-200, CWE-549 · OWASP A01:2025 (A01:2021) / A02:2025 (A05:2021) · *bug*.
- **Tier:** P2 — hidden fields and comments, moderate impact
- **Course:**
  - A change-password form with the **old password pre-filled** indicates plaintext storage, and *"the password should NEVER flow from server to client"* [L04 App s.8].
  - Hidden fields *"can easily be read and manipulated"* [L03 s.18].
  - Fortify: *"Debug traces can sometimes appear in non-obvious places (for example, embedded in comments in the HTML for an error page)"* [L04 P3 s.40].
- **Applies when:** the app renders HTML server-side or ships static HTML or JS.
- **Look for:**
  - Password inputs with values (`type="password"` plus `value=`/`th:value=`/`value="{{`).
  - Hidden inputs carrying secrets, tokens other than CSRF, PII of other users, or internal IDs that are not needed.
  - Inline `<script>` assigning keys or config (`var apiKey = "..."`, `window.__CONFIG__ = {...secret...}`).
  - HTML comments (`<!-- ... -->`) with credentials, internal hosts, admin paths, TODOs about bypasses, stack traces or SQL.
  - Commented-out forms for admin functions.
  - Server-side state dumped for hydration (`__NEXT_DATA__`, `window.__INITIAL_STATE__`) containing more than the page needs.
- **Language hints:**
  - HTML `<!-- -->` reaches the client. Server-side comments do not: JSP `<%-- --%>`, Thymeleaf `<!--/* */-->`, Razor `@* *@`, Blade `{{-- --}}`, Jinja/Twig `{# #}`, ERB `<%# %>`, Handlebars `{{!-- --}}` `[added]`.
  - Grep: `(?is)<!--.*?(pass|pwd|secret|token|key|todo|fixme|admin|internal|jdbc|select |stack).*?-->`.
- **Pass criteria:** rendered pages contain no secrets, passwords (never pre-filled), unnecessary PII or internal diagnostics. Developer comments use server-side comment syntax.
- **Verify before reporting:** is the template reachable, and does the value reach the output? Consider the condition and the profile. CSRF tokens in hidden fields are intended.
- **Secure pattern:** never send passwords to the client (change-password asks for the current password instead [Lab 9 Task 1.3]); keep state server-side; use server-side comments; give hydration payloads an explicit allow-list.
- **Insufficient fixes / anti-patterns:** `type="hidden"` or CSS hiding; minification (comments may survive, and the value is still in the DOM).
- **Rating hints:** secrets or passwords in pages are high. Internal hostnames or paths in comments are low, and higher when they enable a chain (DATA-13).
- **Fix constraints (for remediation tasks):** keep form field names that the server expects. Removing a pre-filled field may require a UX change (ask for re-entry). Test that the rendered HTML no longer contains the value.

### DATA-08 — Data minimization: don't store, display or forward what you don't need

- **Classification:** Kingdom K3 / design · STRIDE I · CWE-359, CWE-312, CWE-212 · OWASP A06:2025 (A04:2021) / A04:2025 (A02:2021) · typically a *flaw*.
- **Tier:** P2 — minimisation needs data-flow tracing
- **Course:**
  - Risk Avoidance: *"E-shop: don't store credit cards at all (users re-enter them each time, so less usable)"* [L11 slide 34].
  - Marketplace's open issue: *"The credit cards are stored in the database in plaintext"* [L08 Summary 2]. Full numbers are also shown to MARKETING and SALES in `admin.html` [L08 extract].
  - Storing cards raises motive and business impact [L11 slide 37 notes].
  - Heartland: 134 million cards with CVV stolen [L01 s.9–17].
  - Lab 5.1: the IDOR exposed card number **and CVV**.
  - CIA priorities per app (Evento addresses harvested) [L01 s.5].
- **Applies when:** the app processes payment data, government IDs, health data, credentials, or other PII.
- **Look for:**
  - Schema columns `card_number|cc_number|pan|cvv|cvc|cvv2|expiry|ssn|ahv|passport|iban|dob|health|diagnosis`, and raw ID-document uploads.
  - Columns written but never read for a business purpose.
  - Full request payloads persisted (`raw_body`, audit tables storing full JSON incl. card data).
  - PII sent to analytics or telemetry (`gtag`, `segment.track`, `Sentry` with `sendDefaultPii`) `[added]`.
  - `[added]` PII sent to other third-party processors without need (ASVS 5.0 14.2.3): AI/LLM APIs (raw personal data in prompts, embeddings or fine-tuning sets), RUM and session replay (FullStory, Hotjar, LogRocket without input masking), marketing pixels. Pseudonymise or redact before data leaves the trust boundary. Prompt payloads to model providers are AI-15 when the AI module applies.
  - Caches (Redis) holding PII without TTL.
  - Full values displayed where the last 4 digits suffice.
  - No deletion or retention logic `[added]`. Judge deletion completeness, retention rules and export under DATA-17.
- **Language hints:** inspect migrations (`db/migrate`, `migrations/`, Flyway `V*.sql`, Liquibase), entities and models, analytics SDK calls.
- **Pass criteria:**
  - Each stored sensitive field has a purpose.
  - CVV is never stored after authorization (PCI DSS `[added]`).
  - Card data is tokenized by a payment provider, or at least encrypted at rest (CRYPTO) and masked in UI or API (first six or last four digits at most `[added]`).
  - PII is not sent to third parties without need.
- **Verify before reporting:** the business need (subscriptions may need a PSP token, not the PAN); whether encryption or tokenization happens in a layer you have not inspected (converter, DB, PSP SDK).
- **Secure pattern:** preferred is not to collect or store (risk avoidance) or to use a PSP token; acceptable is application-layer authenticated encryption with the key outside the DB (Lab 9 AES-GCM, Exam Q4c) plus masking and role restriction.
- **Insufficient fixes / anti-patterns:** DB-level encryption alone (*"does not protect against SQL injection"* [L04 App s.9]); hiding columns in the UI while the API returns them.
- **Rating hints:** stored PANs or CVV give high impact (financial, regulatory). Likelihood depends on other weaknesses (SQLi, IDOR, backups); rate as an impact amplifier, high when combined with any read vulnerability.
- **Fix constraints (for remediation tasks):** dropping stored data or changing UX is a **product decision**, so recommend it and do not remove columns silently. Masking in API responses can break clients, so list the affected fields and consumers. Data migration (encrypting existing rows) needs a one-time script (course: `Marketplace_UpdateEncryptedCreditCards.sql`).

### DATA-09 — Sensitive data in client-side storage

- **Classification:** Kingdom K7 Encapsulation · STRIDE I · CWE-922, CWE-539, CWE-312 · OWASP A06:2025 (A04:2021) / A07:2025 (A07:2021) · *bug* or *flaw*.
- **Tier:** P2 — browser storage L2 (logout clearing L1)
- **Course:**
  - *"To store authentication tokens, session storage should be used for security reasons"*. Web storage is readable by XSS. *"Overall, storing the authentication token in session storage is the best option"*, so XSS must be prevented [L09 s.56–59].
  - Session storage also defeats link-triggered XSS opened in a new tab [L09 s.64 notes].
  - Lab 4.3/4.5: the token in `localStorage` (key `token`) was exfiltrated via stored or DOM XSS. Lab 8 Ch1: same, via the wrong content type.
  - Session cookies get no expiry date. Persistent auth cookies *"should never be used for services where money is involved"* [L08 v05].
- **Applies when:** browser frontends, SPAs, mobile or desktop clients persist data locally.
- **Look for:**
  - `localStorage.setItem(` with `token|jwt|access|refresh|auth|session|password|card|ssn` keys.
  - `redux-persist` or `pinia-plugin-persistedstate` persisting the auth or user slice.
  - IndexedDB or Cache API storing API responses with PII.
  - `document.cookie = ` with sensitive values.
  - Cookies carrying plaintext roles, e-mails or "remember me" credentials (`base64(user:pass)`).
  - Logout that does not remove stored tokens or data (`removeItem`/`clear`).
  - `[added]` Session expiry (timeout, server-side revocation) that leaves client storage untouched: ASVS 5.0 14.3.1 (L1) wants it cleared when the session ends, not only on explicit logout. No `Clear-Site-Data: "cache", "storage"` on logout or session termination.
  - Mobile: Android `SharedPreferences` without EncryptedSharedPreferences/Keystore, iOS `UserDefaults` instead of Keychain, React Native `AsyncStorage` for tokens `[added]`. If a MOB module is active, report mobile token storage there.
  - XSS-14 rates JS-readable tokens only as *XSS blast radius*. Record the storage choice here once and reference it from XSS findings.
- **Language hints:**
  - JS/TS: `localStorage`, `sessionStorage`, `indexedDB`, `caches.open`, `js-cookie` `Cookies.set(..., { expires })`.
  - Angular: course pattern `sessionStorage.setItem('accesstoken', ...)`.
  - Kotlin/Java Android: `getSharedPreferences`. Swift: `UserDefaults.standard.set`.
- **Pass criteria:** auth tokens live in sessionStorage (course choice) or HttpOnly cookies with CSRF protection (WEB), and never in localStorage without a documented trade-off. No passwords, card data or unnecessary PII in client storage. Logout and session expiry clear stored data (`Clear-Site-Data` or explicit cleanup) `[added]`. Mobile secrets go into the platform keystore.
- **Verify before reporting:** non-sensitive UI state (theme, language) is fine. A role kept client-side for UI only is fine if the server enforces it (AUTHZ-04/08). Check for a documented convenience trade-off (course: localStorage "in some cases").
- **Secure pattern:** sessionStorage for tokens, short token lifetimes, XSS prevention (WEB), clear on logout (`removeAccessTokenRole()`).
- **Insufficient fixes / anti-patterns:** moving the token to a JS variable ("not better" [L09 s.56–59]); encrypting it with a key that ships in the same bundle (DATA-14).
- **Rating hints:** localStorage tokens combined with any XSS give high impact. Without known XSS, rate likelihood medium (it amplifies future XSS). Passwords or card data in client storage: high.
- **Fix constraints (for remediation tasks):** switching storage changes UX (no cross-tab or persistent login), so state that. Update every read site (interceptors, guards). Test login, refresh, new-tab behaviour and logout.

### DATA-10 — Secrets and sensitive data in URLs

- **Classification:** Kingdom K7 / K3 · STRIDE I · CWE-598, CWE-532 · OWASP A06:2025 (A04:2021) / A07:2025 (A07:2021) · *bug*.
- **Tier:** P1 — secrets in URLs, ASVS L1
- **Course:**
  - *"GET should never be used for login requests as this includes the credentials in URL parameters — shoulder surfing, servers often log requested URLs, send URL to others"* [L08 v04].
  - Session IDs exposed *"in URL/logs"* [L04 P2 s.3].
  - JWTs are URL-safe and *"can be included in GET parameters"* [L09 s.22–24], so check that they are not `[added: risk]`.
- **Applies when:** the app builds links or redirects or accepts parameters carrying credentials, tokens or PII.
- **Look for:**
  - `<form method="get">` (or no method) containing `type="password"` or card fields.
  - Handlers reading `password|token|access_token|api_key|apikey|secret|session|ssn|card|iban` from the query string.
  - Redirects or links built with secrets (`"?token=" + jwt`, `redirect(url + '?session=' + ...)`).
  - Outbound API calls with keys in the query (`?key=`, `?api_key=`). Sometimes the vendor mandates this: info.
  - `https://user:pass@host` URLs.
  - Tokens in fragments for SPA routing `[added]`.
  - Missing `Referrer-Policy` on pages whose URLs carry tokens `[added]`.
- **Language hints:**
  - Java: `request.getParameter("password")` in `doGet`/`@GetMapping`.
  - Python: `request.args.get('token')`.
  - JS: `req.query.token`, `new URLSearchParams(location.search).get('token')`.
  - PHP: `$_GET['password']`.
  - C#: `[FromQuery] string apiKey`.
  - Go: `r.URL.Query().Get("token")`.
- **Pass criteria:** credentials, long-lived tokens and sensitive PII travel only in POST bodies or headers. One-time, short-lived tokens in URLs (password-reset links, *"valid only once and only for a short time"* [L04 P2 s.10]) are acceptable.
- **Verify before reporting:** single-use and expiry semantics of URL tokens; whether the parameter is really sensitive.
- **Secure pattern:** POST for login and sensitive forms [L08]; an `Authorization` header for API tokens [L09]; `Referrer-Policy: no-referrer` for token-bearing pages `[added]`.
- **Insufficient fixes / anti-patterns:** HTTPS as justification (URLs still land in logs, history and Referer); Base64-encoding the value.
- **Rating hints:** passwords or long-lived tokens in URLs: medium likelihood (logs, history, Referer, shared links) and high impact, so high. PII in URLs: medium.
- **Fix constraints (for remediation tasks):** switching GET to POST affects links and bookmarks. Keep a compatibility path only if it does not accept the secret via GET. Test that the endpoint rejects query-string credentials.

### DATA-11 — Secrets and sensitive data in logs and diagnostic output

- **Classification:** Kingdom K7 Encapsulation · STRIDE I · CWE-532, CWE-312, CWE-215 · OWASP A09:2025 (A09:2021) · *bug*.
- **Tier:** P1 — secrets in logs, by tier definition
- **Course:** session IDs in URLs end up in logs [L04 P2 s.3]; *"servers often log requested URLs"* [L08 v04]; detect online guessing by logging failed logins [L06 S06-10] (log events, not passwords). Lab 7's SLDecrypt prints the secret key and IV, which is demo code and a finding in production [L07 extract `[added]`]. Most concrete patterns below are `[added]`.
- **Applies when:** always (any logging).
- **Look for:**
  - Log calls including variables named `password|passwd|pwd|secret|token|authorization|cookie|apiKey|creditCard|cardNumber|cvv|iban|ssn`.
  - Whole request or response objects, headers or bodies logged (`logger.debug(request)`, `console.log(req.headers)`, `log.Printf("%+v", r)`, `print(request.POST)`).
  - Entity `toString()` including secrets (Lombok `@Data`/`@ToString` on `User`; use `@ToString.Exclude`).
  - SQL bind-value logging enabled.
  - HTTP client wire logging with `Authorization`.
  - Failed-login logs containing the attempted password.
  - Exception messages containing values (ERR handles what reaches the client; here, what reaches logs).
  - Key or IV hex dumps.
  - `[added]` Telemetry and tracing: OpenTelemetry attributes such as `db.statement` with bound values, `http.url`/`url.full` with tokens in the query, captured request or response headers (`Authorization`, `Cookie`).
  - `[added]` Error trackers (Sentry, Bugsnag, Rollbar) sending request bodies, cookies and breadcrumbs without a `beforeSend`/scrubbing hook; browser telemetry and RUM capturing URL userinfo (`https://user:pass@`) or form inputs.
  - `[added]` Raw session IDs or tokens logged for correlation; hash or truncate them instead (ASVS 5.0 16.2.5).
- **Language hints:**
  - Spring: `logging.level.org.hibernate.orm.jdbc.bind=TRACE` (Hibernate 6) / `org.hibernate.type.descriptor.sql.BasicBinder=TRACE` (5), `spring.mvc.log-request-details=true`, `CommonsRequestLoggingFilter.setIncludePayload(true)/setIncludeHeaders(true)`.
  - Node: `morgan` custom body tokens, `axios` interceptors logging config.
  - Python: `logging.debug(f"... {password}")`, `requests` debug `http.client.HTTPConnection.debuglevel=1`.
  - .NET: `EnableSensitiveDataLogging()` (EF Core), `HttpLogging` with `RequestBody`.
  - Go: `httputil.DumpRequest` logged.
  - Generic grep: `(?i)(log|logger|console|print|printf|puts|debug|info|warn|error)\w*\(.*(password|passwd|secret|token|authorization|card|cvv|ssn|api[_-]?key)`.
- **Pass criteria:** logs never contain credentials, tokens, keys or full payment data. PII in logs is minimized or masked. Debug-level payload logging is off in production configs.
- **Verify before reporting:** the variable may already be masked or hashed. The log level may never be enabled in prod; then report as low with the config reference. Log statements in tests are fine.
- **Secure pattern:** structured logging with redaction filters (Logback masking, `pino` `redact`, `structlog` processors) `[added]`; log identifiers instead of secrets.
- **Insufficient fixes / anti-patterns:** "logs are internal" (log aggregation broadens access, and separation of privileges applies: admins should not read secrets [L06 S06-17..19]).
- **Rating hints:** tokens or passwords in production logs: medium likelihood (insider, log leak) and high impact, so high. Debug-only: low.
- **Fix constraints (for remediation tasks):** keep the log events and fields used by monitoring and alerting (e.g. failed-login counts). Mask the values only. Test that a log capture during login contains no password.

### DATA-12 — Leftover backup, swap, dump and debug files in the repository and shipped artifacts

- **Classification:** Kingdom K6 Code Quality (*"forgetting to remove old code"*) / K7 / K* Environment · STRIDE I · CWE-530, CWE-538, CWE-540 · OWASP A02:2025 (A05:2021) · *bug* (repository and build hygiene).
- **Tier:** P1 — leftover dumps and .git, ASVS L1
- **Course:**
  - Lab 5.6 Historia Animalum: the "Made with vim" footer led to vim backup files exposing the PHP source (found with `gobuster --discover-backup`). Combined with a deprecated `parse_str` and a typo, that meant full compromise.
  - Lab 8 Ch3: `database.db` and PHP sources were downloadable, which led to offline hash cracking.
  - Remove sample apps and unnecessary features [L04 App s.13–16]. Old code [L03 s.16]. Minimize attack surface [L06 S06-21].
  - "Backup media" and "compromising the code repository" are listed attack points [L10].
- **Applies when:** always. This check covers leftovers **committed to the repository or copied into build artifacts** (JAR/WAR, container image, npm/PyPI package, mobile bundle, static export).
- **Scope split:** whether such files are **reachable over HTTP** from a web root (plus directory listings) is **FILE-12**. Report web-reachable cases there and reference DATA-12. Use DATA-12 for what the repository or artifacts carry.
- **Look for:**
  - Tracked leftovers: `git ls-files | grep -Ei '(~$|(^|/)\.[^/]*\.sw[po]$|\.(bak|backup|old|orig|rej|tmp|save|copy)$|(^|/)#.*#$|\.DS_Store$|Thumbs\.db$)'`.
  - Tracked data, dumps and archives: `git ls-files | grep -Ei '\.(sql|dump|sqlite3?|db|mdb|bak|log|har|zip|tar(\.gz)?|7z)$'` (cross-check DATA-05 for real personal data).
  - Debug and test scripts committed next to production code: `phpinfo.php`, `info.php`, `test.php`, `debug.*`, `adminer.php`, `scratch.*`.
  - Build contexts that sweep everything in: Docker `COPY . .` / `ADD . .` without a `.dockerignore` excluding `.git`, `.env*`, `*.sql`, `*~`, `*.swp`. JAR/WAR resources globs picking up `*.bak`/`*.orig`. npm packages without a `files` allow-list or `.npmignore`. Python `MANIFEST.in` `graft .`.
  - Ignore files missing editor and backup patterns (`*~`, `*.swp`, `*.bak`, `.DS_Store`).
- **Language hints:**
  - Maven/Gradle: `src/main/resources/**` and `src/main/webapp/**` are packaged as is.
  - Node: `package.json` `"files"`, `npm pack --dry-run`.
  - Python: `MANIFEST.in`, `package_data`.
  - Docker: `.dockerignore`.
  - PHP and plain web servers ship the docroot directly (FILE-12 for reachability).
- **Pass criteria:** the repository and artifacts contain no editor backups, swap files, dumps, debug scripts or stray archives. Ignore files (`.gitignore`, `.dockerignore`, package allow-lists) keep them out.
- **Verify before reporting:** is the file actually packaged (inspect the build config) and does it contain anything sensitive (source, data, secrets)? Fixtures under `test/` that never ship are info.
- **Secure pattern:** artifacts built by CI from a clean checkout; allow-list packaging (`files`, explicit `COPY` paths); ignore rules for editor and backup patterns; a CI check failing on `*~`, `*.swp`, `*.bak` in artifacts `[added]`.
- **Insufficient fixes / anti-patterns:** renaming a DB or backup file but keeping it in the artifact [Lab 8 Ch3]; relying on "nobody knows the name" (gobuster wordlists find it).
- **Rating hints:** source or DB copies in a shipped artifact or public repo: high (offline cracking, white-box attack chains). Harmless OS metadata (`.DS_Store`): low.
- **Fix constraints (for remediation tasks):** remove leftovers with `git rm`. Never delete files the build or app needs; check references first. Tighten ignore and packaging rules. Verify the artifact still contains every required asset (build and run the tests).

### DATA-13 — Internal implementation details exposed to clients enabling chained attacks

- **Classification:** Kingdom K7 Encapsulation · STRIDE I · CWE-200, CWE-497, CWE-209 (only the non-error part) · OWASP A02:2025 (A05:2021) / A01:2025 (A01:2021) · *bug*.
- **Tier:** P2 — chaining details, lower direct impact
- **Course:**
  - Lab 1.1 Simple Encoder: a cookie with a *"very non-typical name"* carried a Base64-encoded file path. Its disclosure plus path traversal gave the flag. *"One exposes sensitive internal information to the browser and the other allows a path traversal attack"*.
  - Lab 5.3: the REST API *"discloses info about an API method"* (retailer discount), which customers then abused.
  - `Server: Apache httpd 2.4.46` version disclosure rated **low** [L06 S06-6].
  - Chaining lesson: *"several individually «minor» issues combine into a full compromise"* [Lab 5.6].
- **Applies when:** always for client-facing apps and APIs.
- **Look for:**
  - Values sent to the client (cookies, hidden fields, JS state, JWT payloads, response bodies or headers) that encode server-side file paths, internal hostnames or IPs, internal service URLs, DB table or column names, class names, or SQL fragments. Encodings include Base64, URL encoding, hex, JWT. A JWT payload is only Base64 and readable [L09 s.22, `[added]` consequence].
  - Public OpenAPI or Swagger, GraphQL schemas or HATEOAS links describing privileged or internal operations.
  - Version banners: `X-Powered-By` (Express default on: `app.disable('x-powered-by')`), `Server`, `X-AspNet-Version`, PHP `expose_php=On`, framework versions in footers or `<meta name="generator">`.
  - `robots.txt` listing hidden admin paths.
- **Language hints:** Express `x-powered-by`; ASP.NET `<httpRuntime enableVersionHeader="false"/>` and Kestrel `AddServerHeader = false`; PHP `expose_php`; Spring `server.server-header`; nginx `server_tokens off`.
- **Pass criteria:** clients receive only opaque identifiers and data they need. No internal paths, hosts or schema details. Privileged API documentation is not public. Version banners are suppressed.
- **Verify before reporting:** the detail must be genuinely internal, not a public identifier. Rate alone as low or info; raise it if you can name the next link in the chain (e.g. the disclosed path is used by a file handler, or the disclosed method lacks an authorization check).
- **Secure pattern:** server-side mapping from opaque IDs to internal resources (keep the path in the session [L04 App s.47 for redirects, same idea]); separate internal and admin API docs.
- **Insufficient fixes / anti-patterns:** "encoding" the internal value (Base64 is not secrecy [Lab 1.1]); obscurity as the protection for the disclosed function (AUTHZ-02).
- **Rating hints:** low alone (course: version header low). Medium or high when the finding is an essential step of a demonstrated chain.
- **Fix constraints (for remediation tasks):** replacing a client-carried path with an opaque ID changes the protocol, so keep backward compatibility only by mapping old values server-side with validation. Test that responses no longer contain internal paths or versions.

### DATA-14 — Secrets in client-side code, mobile apps and source maps

- **Classification:** Kingdom K3 / Avoid Security by Obscurity · STRIDE I, S · CWE-798, CWE-540, CWE-656 · OWASP A02:2025 (A05:2021) / A07:2025 (A07:2021) · *bug*, or a *flaw* if the design needs a secret on the client.
- **Tier:** P1 — secrets in bundles and source maps
- **Course:** *"Hiding a secret such as a cryptographic key in a code binary is virtually impossible (e.g., search for randomness)"*. Obfuscation only raises the effort. *"virtually any security mechanism integrated in software components that are installed on the device of users ... can be defeated"*. Test: *"If I were publishing the entire design and source code of my software, would it still be secure?"* [L06 S06-27/28].
- **Applies when:** the project has a browser frontend, mobile app, desktop client, or ships JS bundles.
- **Look for:**
  - Secret keys in frontend env vars that are inlined at build time: `NEXT_PUBLIC_*`, `VITE_*`, `REACT_APP_*`, `NUXT_PUBLIC_*`, `EXPO_PUBLIC_*`, Angular `environment*.ts`, with values such as `sk_live_`, AWS keys, DB URLs, admin tokens, or third-party *secret* (not publishable) keys.
  - Client-side "encryption" with an embedded key.
  - Mobile: `strings.xml`, `BuildConfig` fields, `Info.plist`, embedded service-account JSON.
  - Source maps deployed to production (`*.map` in `dist/`, webpack `devtool: 'source-map'`, CRA `GENERATE_SOURCEMAP` not false, Vue `productionSourceMap: true`, Vite `build.sourcemap: true`). These expose original source and comments.
  - Security checks (license, role, price) implemented only in client code.
- **Language hints:** grep the frontend source and, if present, the built bundles (`dist/`, `build/`, `.next/static/`) with the DATA-01 regexes.
- **Pass criteria:** client artifacts contain only keys designed to be public (publishable or browser keys restricted by origin or referrer). Secrets live server-side behind an authorized proxy endpoint. Production source maps are not publicly served (or are uploaded privately to the error tracker).
- **Verify before reporting:** keys that are public by design: Stripe `pk_`, Google Maps browser keys with referrer restriction, Firebase web config, Sentry DSN, reCAPTCHA site key. These pass with a note to restrict them by origin.
  - Model-provider API keys in client code: reported under AI-04 when the AI module applies.
- **Secure pattern:** a backend-for-frontend or proxy holding the secret; short-lived scoped tokens issued per user; `hidden-source-map` uploaded to the error tracker `[added]`.
- **Insufficient fixes / anti-patterns:** obfuscation or minification, splitting the key into parts, or Base64 encoding (course: obscurity only on top of real security).
- **Rating hints:** a server-grade secret in a public bundle: likelihood high (anyone can download it) and impact as the key's scope, so often critical. Source maps alone: low or medium.
- **Fix constraints (for remediation tasks):** move the call server-side and keep the client API surface (same function names, data shape). Rotate the exposed key. Test that the built bundle does not contain the key (grep in CI).

### DATA-15 — Diagnostic, configuration and dump endpoints disclosing secrets

- **Classification:** Kingdom K7 Encapsulation / K* Environment · STRIDE I · CWE-215, CWE-497, CWE-200 · OWASP A02:2025 (A05:2021) · *bug* (configuration).
- **Tier:** P1 — actuator/env endpoints, frequently exploited
- **Course:** Lab 3.5: the internal `/debug` endpoint (`127.0.0.1:8888`), reached via XXE-SSRF, leaked the **MySQL password and JWT signing key**. Lesson: *"don't expose secrets via internal endpoints"*. Lab 8 Ch2: the secret was read from the app config after RCE, so keep secrets out of the app directory. Mostly `[added]` concrete endpoints.
- **Applies when:** the app has diagnostic, health, config, metrics or debug features, or framework consoles.
- **Scope split:** this check judges the **content**, i.e. whether secrets or PII are put into diagnostic output. Missing authorization on such interfaces of the public listener is AUTHZ-14. Internal-only or loopback endpoints trusting network position (SSRF amplifiers, Lab 3.5) are FILE-10. Report once under the root cause:
  - an unauthenticated public `/actuator/env` → AUTHZ-14;
  - a properly restricted endpoint that still prints raw secrets → DATA-15.
- **Look for:**
  - Endpoints or features that print configuration, environment or memory:
    - Spring Actuator `/env`, `/configprops`, `/heapdump`, `/threaddump`, `/jolokia`, `/logfile`; `management.endpoint.env.show-values=ALWAYS`; `management.endpoint.health.show-details=always`.
    - PHP `phpinfo()` (shows env vars).
    - Go `expvar` `/debug/vars` (publishes `cmdline` incl. secret flags).
    - Laravel Telescope and Ignition.
    - Django debug page (`DEBUG=True` shows settings; masking is name-based only).
    - Rails `/rails/info/properties`.
    - Custom `/config`, `/debug`, `/status` returning settings objects.
  - Health checks that echo connection strings.
  - Metrics labels containing secrets or PII.
- **Language hints:** Spring `management.*`; Go `import _ "expvar"` / `net/http/pprof`; PHP `phpinfo`; Node custom `app.get('/debug', (q, r) => r.json(process.env))`.
- **Pass criteria:** no reachable endpoint returns secrets or environment values. Diagnostic endpoints are disabled in production, or authorized (AUTHZ-14), and their output is sanitized. Heap dumps are not exposed.
- **Verify before reporting:** production profile settings; built-in sanitization (newer Spring Boot versions mask `env` values by default, unless overridden) `[added]`; whether the endpoint is bound only internally. Still report it as defense in depth if secrets are returned (SSRF reached it in Lab 3.5).
- **Secure pattern:** expose only `health` without details; keep secrets in a secret manager rather than plain env where feasible; sanitize custom diagnostics.
- **Insufficient fixes / anti-patterns:** binding to localhost as the only control (SSRF); renaming the path.
- **Rating hints:** a returned DB password or signing key is high impact. Likelihood depends on reachability (public: high; internal-only: medium via SSRF).
- **Fix constraints (for remediation tasks):** keep the health or probe endpoints used by orchestration. Remove secret-bearing output only. Test that the endpoint response contains no secret values.

### DATA-16 — Caching and cross-user reuse of sensitive responses [added]

- **Classification:** Kingdom K* Environment / K7 Encapsulation ("data leaking between users") · STRIDE I · CWE-524, CWE-525, CWE-200 · OWASP A06:2025 (A04:2021) / A02:2025 (A05:2021) · *bug*.
- **Tier:** P2 — caching needs header and proxy knowledge
- **Course:** cache headers are **not covered** by the course (L09 explicitly omits Cache-Control). This check extends the encapsulation goal *"one user ... cannot access the data of another"* [L03 s.18] to caches.
- **Applies when:** authenticated or sensitive responses exist, or the app uses HTTP caching, CDN or reverse-proxy caching, app-level caches, service workers or static generation.
- **Look for:**
  - Authenticated or sensitive responses without `Cache-Control: no-store` (or `private, no-cache`).
  - `Cache-Control: public`/long `max-age` on per-user endpoints (`/api/me`, `/account`, invoices).
  - Missing `Vary: Cookie, Authorization` where shared caches sit in front.
  - App caches keyed without the user (`@Cacheable("profile")` keyed only by request path, `cache.get("/api/me")`).
  - Static generation or ISR of per-user pages.
  - Service workers caching `/api/*`.
  - Proxy configs ignoring `Set-Cookie`/`Cache-Control` (`proxy_ignore_headers`).
  - Mutable singletons or static fields holding per-request user data (servlet instance fields).
  - `[added]` Web Cache Deception (ASVS 5.0 14.2.5): CDN or proxy rules that cache by file extension or path (`location ~* \.(css|js|png)$` with `proxy_cache`, "cache everything under `/static`") in front of catch-all or lenient routes, so `/account/profile.css` returns the private page and gets cached. Look for path-suffix-tolerant routing (Spring `useSuffixPatternMatch`, trailing-path wildcards, Rails format suffixes).
- **Language hints:**
  - Spring Security emits no-cache headers by default; look for `headers(h -> h.cacheControl(c -> c.disable()))`. Also `@Cacheable` key expressions.
  - Django: `@cache_page` without `vary_on_cookie`; `never_cache`.
  - Rails: `expires_in ..., public: true`.
  - ASP.NET: `[ResponseCache(Location = ResponseCacheLocation.Any)]` on authorized actions.
  - Express: `res.set('Cache-Control','public, ...')`.
  - Next.js: `export const revalidate` / `getStaticProps` on user pages.
  - nginx: `proxy_cache` rules.
- **Pass criteria:** sensitive and per-user responses are marked `no-store`/`private`. Shared caches never key per-user content without the user. Service workers exclude authenticated API data. Cache rules honour origin `Cache-Control` and do not cache by extension alone; dynamic routes reject unexpected path suffixes `[added]`.
- **Verify before reporting:** framework defaults (Spring Security adds the headers); whether a CDN or proxy is configured in the repo (otherwise not_verified for that layer).
- **Secure pattern:** `Cache-Control: no-store` for authenticated or sensitive responses; cache keys include the principal; public caching only for public assets.
- **Insufficient fixes / anti-patterns:** `Pragma: no-cache` alone; relying on HTTPS.
- **Rating hints:** a shared cache serving one user's data to others is high/high. Browser-only caching on shared machines: low or medium.
- **Fix constraints (for remediation tasks):** do not disable caching for public assets (performance). Test that two users fetching the same URL get their own data and that the headers are present.

### DATA-17 — Retention, deletion completeness and data-subject export [added]

- **Classification:** Kingdom K3 / design · STRIDE I, R · CWE-212, CWE-459, CWE-359 · OWASP A06:2025 (A04:2021) · typically a *flaw* (no deletion concept), a *bug* when a deletion path misses stores.
- **Tier:** P2 — legal duty wherever personal data exists; needs data-flow tracing (ASVS rates it L3)
- **Course:** not taught directly `[added]`. Extends the course's risk-avoidance lesson ("don't store credit cards at all", L11 slide 34) to data that was stored: what is no longer needed must actually go. Sources: ASVS 5.0 14.2.7 (L3), 14.1.2 (L2); OWASP Top 10 Privacy Risks P6 (insufficient deletion), P9 (no user access or modification); GDPR Art. 5(1)(e), 15, 17, 20.
- **Applies when:** the system stores personal data, or derived data about persons (profiles, aggregates, embeddings, exports).
- **Look for:**
  - Soft delete only (`deleted_at`, `is_active=false`, `status='deleted'`) with the PII still in the row and no later purge.
  - Deletion that skips child tables (no `ON DELETE CASCADE` and no explicit delete), object storage, search indices, caches, queues, or derived data (profiles, aggregates, embeddings, generated exports).
  - Time-limited data (raw uploads, ID documents, temporary exports, PII-bearing logs) with no TTL or cleanup job, or a job that is never scheduled or swallows its errors (→ ERR-07).
  - No delete propagation to processors that hold copies (analytics, CRM, e-mail, AI providers).
  - Export that misses data categories present in the model, is delivered through public or non-expiring links, or is generated synchronously without bounds (→ DESIGN-18). Missing authorization on export is AUTHZ.
  - Unbounded log or backup retention in committed config (Docker log driver without rotation, dump scripts without pruning, bucket lifecycle rules absent).
- **Language hints:** SQL migrations (`ON DELETE`, `deleted_at`), ORM soft-delete plugins (Django `django-safedelete`, Rails `paranoia`/`discard`, Laravel `SoftDeletes`, Hibernate `@SQLDelete`/`@SoftDelete`) · schedulers (`cron`, Celery beat, Spring `@Scheduled`, k8s `CronJob`) · Redis `EXPIRE`/`SET … EX` · S3 lifecycle rules in Terraform/CloudFormation · vector stores (`delete(ids=…)`, `delete_collection`) for embeddings.
- **Pass criteria:** every personal-data store has an implemented deletion path and a retention rule. Deletion covers derived copies and processors (or a documented propagation step). Export is complete for the data model, authorized and delivered through short-lived links.
- **Verify before reporting:**
  - A soft delete followed by a scheduled hard delete or anonymisation passes; check that the job is registered and runs in production config.
  - Legal hold or bookkeeping retention (invoices) may require keeping data; that is a documented exception, not a finding.
  - Backups that expire on a fixed rotation are acceptable even if they still hold deleted data for that window.
  - The decision *what* to retain is DESIGN-17; record here only what the code does or misses.
- **Secure pattern:** one deletion service per subject that enumerates all stores (tables, files, indices, caches, embeddings, processors) and is tested against the data model; TTLs or scheduled purges per data class; export assembled from the same store list, delivered through an authenticated, expiring link; deletion and export events logged without the data itself.
- **Insufficient fixes / anti-patterns:**
  - `is_active=false` called "deleted".
  - Deleting the user row while uploads, embeddings or search documents stay.
  - "We delete on request by hand".
  - Export by e-mailing a permanent public URL.
- **Rating hints:** usually **Medium** (privacy and regulatory impact, likelihood depends on a breach or a data-subject request). **High** for special categories (health, biometrics, data about third parties) or when deleted data stays reachable through the application itself.
- **Fix constraints (for remediation tasks):**
  - Deleting data is irreversible: changing retention or purge rules is an owner decision. Recommend; do not add destructive migrations or jobs without approval.
  - Keep referential integrity (anonymise rows that other records need) and existing export formats.
  - Regression: after deleting a test subject, no store (DB tables, files, index, cache, vector store) returns its data; export contains every category of a fully populated test subject; export links expire.

### DATA-18 — Metadata in user-supplied files removed before storage or sharing [added]

- **Classification:** Kingdom K7 Encapsulation · STRIDE I · CWE-212, CWE-200 · OWASP A06:2025 (A04:2021) · typically a *bug*.
- **Tier:** P3 — ASVS L3; privacy impact, rarely exploited
- **Course:** Lab 5.5 shows metadata as a carrier: the EXIF *Image Description* of a fetched image held the flag and passwords. Stripping metadata as a control is `[added]`. Sources: ASVS 5.0 14.2.8 (L3); OWASP File Upload Cheat Sheet (strip on re-encode).
- **Applies when:** users upload images, documents or media that other users, the public or third parties can later download or view.
- **Look for:**
  - Original image bytes stored and served unchanged, keeping EXIF GPS position, device serial numbers and owner names.
  - Re-encoding that keeps metadata on purpose: Pillow `save(..., exif=img.info["exif"])`, sharp `.withMetadata()`/`.keepExif()`, ImageMagick without `-strip`.
  - PDF or Office files republished with author, revision history, comments, tracked changes or hidden sheets.
  - Stripped thumbnails while the original stays downloadable.
- **Language hints:** Python Pillow (re-save without `exif=`), `piexif.remove` · Node sharp (metadata dropped unless `.withMetadata()`), `exiftool-vendored` · Java metadata-extractor (read only), Apache Commons Imaging `ExifRewriter.removeExifMetadata` · CLI `exiftool -all=`, `mat2`, ImageMagick `-strip` · PDF `qpdf`/`pikepdf` metadata removal.
- **Pass criteria:** files that other parties can access are stripped of metadata, or the user's consent to keep it is recorded. Originals with metadata are not exposed.
- **Verify before reporting:** files only ever visible to their uploader are info. Metadata required by the feature (photo-archive dates, copyright fields) may stay if documented; location and device identifiers still go.
- **Secure pattern:** re-encode images server-side without metadata (also limits polyglots, FILE-05), store and serve only the re-encoded version; run documents through a sanitiser before publishing.
- **Insufficient fixes / anti-patterns:** client-side stripping only; stripping thumbnails but serving originals; removing EXIF but keeping XMP or IPTC.
- **Rating hints:** **Low** in general; **Medium** for platforms where location exposure endangers people (dating, community, reporting of incidents).
- **Fix constraints (for remediation tasks):** keep orientation (apply the EXIF rotation before stripping) and colour profile; existing stored originals need a one-time migration or must stop being served. Regression: a JPEG with GPS EXIF uploaded and downloaded again has no GPS tags and the same orientation.

## Course lessons & pitfalls (quick reference)
- Course triage for hard-coded secrets in config: the DB password in `application.properties` is a *false positive* (the app must know it), and a keystore bundled in the jar is *borderline* [L04 P3 s.39, s.43]. `[added]` Keep real values out of VCS anyway: inject them at deploy time.
- A JWT key in code is *"obviously very insecure"*, and changing it means changing the code. Store keys in a file with minimal permissions or in an HSM [L09 s.24 notes; Lab 9 Task 3].
- *"Hiding a secret ... in a code binary is virtually impossible"*. Obfuscation only adds effort, and the publish-the-source test must still pass [L06 S06-27/28].
- *"The password should NEVER flow from server to client"*. A pre-filled old password reveals plaintext storage [L04 App s.8].
- Use DTOs or `@JsonIgnore` to omit entity attributes. Lab 5.4 leaked unsalted hashes through a user API that were then cracked with John [L09 s.12; Lab 5.4].
- Risk avoidance: the best-protected card number is the one you do not store [L11 slide 34]. Plaintext cards were Marketplace's named open issue [L08 Summary 2].
- DB-level encryption does not stop SQLi. Encrypt in the application and keep the key outside the DB (CRYPTO) [L04 App s.9–10; Exam Q4c].
- Put tokens in sessionStorage rather than localStorage. Any XSS can read web storage, so XSS must be prevented [L09 s.56–59; Lab 4.3/4.5].
- Credentials never go in GET URLs: they end up in logs, history and shared links [L08 v04; L04 P2 s.3].
- Leftover vim backups exposed the PHP source [Lab 5.6]. A `database.db` in the web root led to offline hash cracking [Lab 8 Ch3].
- Disclosures chain: an encoded path in a cookie plus traversal [Lab 1.1], and a debug endpoint reached via SSRF that leaked the DB password and JWT key [Lab 3.5].
- Keep secrets out of the application directory, so that an RCE or LFI does not hand them over [Lab 8 Ch2].
- Attack points on card data include the code repository and backup media, not just the DB [L10].
- A version header on its own is rated *low* [L06 S06-6]. Rate by the weakest link, not by the number of findings.

## Boundaries
- **In scope:** hard-coded or committed secrets (code, config, env, CI, containers, IaC, history, fixtures); secret provisioning and defaults; excessive data exposure in responses and pages; data minimization and masking; sensitive data in client storage, URLs, logs and caches; leftover files in the repository and artifacts; client-side secrets and source maps; internal-detail disclosure; secret content in diagnostics.
- **AUTHZ:**
  - Whether the *caller may access the object or function* is AUTHZ-01/02. DATA-06 judges only *which fields* an authorized response reveals.
  - Write-side field control (mass assignment) is AUTHZ-07.
  - Missing authorization on admin, debug or management interfaces of the public listener is AUTHZ-14. DATA-15 judges only *what secrets* diagnostic output contains.
- **FILE:**
  - Files and directory listings reachable over HTTP from a web root are FILE-12. DATA-12 covers what the repository and artifacts carry.
  - Internal-only endpoints trusting network position are FILE-10.
  - Key files with loose permissions created at runtime are FILE-11. DATA-03 covers provisioning of secret files.
- **XSS:** XSS prevention is XSS. XSS-14 covers the blast radius of JS-readable tokens; DATA-09 covers the storage choice and other sensitive data persisted client-side.
- **CRYPTO:** encryption at rest, algorithm, mode, IV and key-strength choices. **AUTHN** owns password hashing for login credentials. DATA covers where keys and secrets are *stored or exposed*, and whether sensitive data should be stored at all.
- **AUTHN/SESS:** token validation, session ID handling, cookie flags (HttpOnly, Secure, SameSite), login throttling, and the weakness of a JWT secret as an authentication matter (DATA-02/03 cover its exposure and defaults).
- **WEB:** CORS and CSRF. If WEB owns a general security-header baseline, it covers that; DATA-16 covers only caching of sensitive or per-user responses and cross-user cache leaks. A CORS misconfiguration that leaks profile data belongs to WEB.
- **ERR:** error messages, stack traces and verbose error configuration returned to clients. DATA-11 covers secrets written to *logs*, and DATA-07 covers comments and static content in pages.
- **CFG:** vulnerable components and server-wide hardening, e.g. version banners set at the server level. DATA-13 records banners only as part of an information chain.
- **MOB:** mobile platform storage (Keychain/Keystore) and app hardening.
- **DESIGN:** DESIGN-17 owns the data-classification and retention *decision*; DATA-17 checks that deletion, retention and export are *implemented* in code. DATA-18 covers metadata in user files; the upload pipeline itself is FILE.
- **AI:** when the AI module applies, personal data in prompts and LLM telemetry is AI-15 and model-provider keys in clients are AI-04; DATA-08/11/14 reference them.
- **Report once:** when two checks fit, record the finding under the check that owns the root cause and reference the other check id.
