---
id: RACE
title: Concurrency, Time and State
version: 1.1
partition: no            # cross-cutting: one auditor over the whole repo, also in partitioned runs
applies_when: always
course_refs: L03 K4 (L03/s13-14, s21-22); L05/s25-31; L04 P2 (response-time enumeration); L03/s18 (server-side state); L06/s12 (Fail Securely); L10 FunnyMoney R13 (non-reusable confirmations); Lab 2 (single-threaded server DoS); Exam Q4e, Q5
standards: CWE-362; CWE-613; CWE-294; CWE-367; CWE-366; CWE-833; CWE-208; CWE-384; CWE-377; CWE-841; CWE-837; OWASP A06:2025 Insecure Design (A04:2021); OWASP ASVS 5.0 V2.3, V15.4 (4.0 V1.11.3, V11.1.1, V11.1.6); OWASP API6:2023
---

# Concurrency, Time and State

## Mindset
The course files these errors under Time and State. Problems arise when "multiple systems,
processes or threads interact and share data". Developers picture sequential execution, but
computers process tasks "(quasi) parallel" [L03/s13]. A race condition exists "when the actual
timing and interleaving of multiple threads or processes can have an influence on the correct
behavior of a program". Races hide in "highly controlled testing environments", occur rarely and
are hard to reproduce [L05/s25]. A green test suite is therefore weak evidence: reason about the
interleavings instead.

The course teaches two canonical shapes:
- **shared mutable state:** the `SessionIDGenerator` that can hand two users the same session ID [L05/s26-27];
- **a check separated from the use it protects:** TOCTOU, i.e. check a file by name, then open the name again [L05/s28-29].

Its fixes generalize:
- make check and use one operation on the same object ("use the file handle", [L05/s31]);
- keep per-request data out of shared state;
- let the authority enforce the rule (the OS, and by extension the database).

Time also matters as a side channel: a comparison whose duration depends on how many characters
are correct leaks the secret [L03/s21-22].

## Hunting method
Auditors work read-only: do not run the application, load tests or race detectors. The tools
named below belong in the regression tests of the remediation.
1. **Establish the concurrency model of every component.**
   - Multithreaded servers, where every handler runs concurrently: servlet containers, Spring, ASP.NET, Go `net/http`, Puma/threaded Rack, Tomcat-style pools.
   - Multiple processes or replicas: gunicorn/uwsgi workers, PHP-FPM, Node cluster/pm2, Kubernetes replicas. In-process locks do not protect across these.
   - Async event loops (Node, asyncio), which interleave at every `await`.
   - Background jobs, queues and cron.
   - setuid helpers and privileged daemons, which race against other users' processes.
   Use `reference/languages/<lang>.md#concurrency`.
2. **Enumerate shared state.**
   - Static and class fields, singleton beans/controllers/services (Spring beans are singletons by default), module-level variables (Node/Python/Ruby), globals and `static` locals (C/C++/Go).
   - In-memory caches and maps, `ThreadLocal`s, object pools.
   - Files in shared directories, database rows, Redis keys, external resources.
3. **Enumerate invariants that matter for security or money:** balances, stock, quotas, limits, single-use tokens, coupons, vouchers, invitations, votes, rate-limit and lockout counters, unique identities (username, e-mail), workflow and status state machines (order, payment, approval, MFA), session identity.
4. **For each invariant, find the code that checks it and the code that changes the state.** Decide whether check and change are atomic across all threads, processes and instances. Atomic means one of:
   - one conditional SQL statement;
   - a transaction with a row lock or adequate isolation;
   - a unique/CHECK constraint;
   - a compare-and-set;
   - a mutex covering both operations in a single-instance deployment.
   Read the schema and migrations for constraints.
5. **Grep the time-specific patterns:**
   - TOCTOU on files: check by name, then use by name; temp-file creation.
   - Secret comparisons with `==`/`equals`/`strcmp`/`memcmp`/`Arrays.equals`.
   - Login, privilege-change and logout handlers (session renewal).
   - Multi-step flows (server-side state, single use, binding).
   - Expiry and time-window checks (tokens, OTPs, links, replay and rate windows) and their clock source (RACE-15).
6. **Check locking discipline:** acquisition order, release in `finally`/`defer`/RAII, blocking calls under locks, timeouts. Also single-threaded servers and loops where one slow or crashing request stops everyone.
7. Decide every check (pass / fail / partial / na / not_verified) with file:line evidence. For each finding, write the interleaving that breaks the invariant ("request A reads …, request B reads …, A writes …, B writes …"), the deployment assumption (threads, workers, replicas) and the attacker's control over timing. An attacker can usually send many parallel requests.

## Checks

### RACE-01 — Shared mutable state in concurrently executed code

- **Classification:** Kingdom K4 Time and State [L05/s27] · STRIDE S, I, T · CWE-362, CWE-366, CWE-567, CWE-488 · OWASP ASVS 5.0 V15.4.1 (4.0 V1.11.3) · typically a *bug*. It is a *flaw* when the architecture keeps per-user state in singletons by design.
- **Tier:** P2 — shared mutable state needs concurrency reasoning
- **Course:**
  - `SessionIDGenerator` [L05/s26-27] has `private static String newSessionID;`, written by `createSessionID()` and read by `getSessionID()`.
  - The interleaving A.create → B.create → B.get → A.get gives two users the **same** session ID, so one user may reach the other's (possibly authenticated) session.
  - Fix taught: do not keep the value in shared state; one method creates **and returns** the ID, so "nothing is shared between threads".
  - The second defect in the same code is `java.util.Random` instead of `SecureRandom` (K2/K3). It belongs to CRYPTO; record only the shared-state half here.
  - The example is Java, which shows that races are not specific to C.
- **Applies when:** any code runs concurrently: threads, worker pools, async tasks, signal handlers.
- **Look for:**
  - Mutable instance fields in objects the framework shares between requests: servlets, singleton controllers/services/components, singleton JAX-RS resources, DI singletons, middleware instances.
  - Mutable `static`/class/module-level/global variables written during request handling, especially ones holding the user, tenant, roles, session ID, token, authorization decision, "current order" or a temporary result.
  - "Two-call" APIs where one call stores a result in a field and another reads it (`create…()` + `get…()`, `setUser()` + `process()`), the course pattern.
  - Lazy initialization of security objects without synchronization (`if (instance == null) instance = new …`); double-checked locking without `volatile` `[added]`.
  - Compound operations on shared collections (`if (!map.containsKey(k)) map.put(k, v)`, iterate-while-modifying) even when the collection type is thread-safe.
  - C/C++: non-reentrant libc functions in threads (`strtok`, `localtime`, `gmtime`, `ctime`, `asctime`, `gethostbyname`, `rand`), `static` buffers returned from functions, unsynchronized globals.
- **Language hints:** Java servlet/Spring fields, non-final `static`; fix with locals, `@RequestScope`, immutable objects, `AtomicReference`, `ConcurrentHashMap.computeIfAbsent`, `synchronized` · Node module-scope `let` set in middleware and read after an `await` (→ RACE-11); use `AsyncLocalStorage` · Python Flask/Django module globals, class attributes on views; use `flask.g`/request objects; the GIL does not make sequences of operations atomic · Go package-level variables in handlers; `sync.Mutex`, `sync/atomic`, `go test -race` in tests · C# static fields, `services.AddSingleton` with mutable fields; `lock`, `Interlocked`, `ConcurrentDictionary`, scoped services · Ruby class variables `@@x` and class-level instance variables in Rails/Puma; `Mutex#synchronize`, `Concurrent::Map` · C/C++ `pthread_mutex_*`, `std::mutex`, `std::atomic`, `strtok_r`, `localtime_r`.
- **Pass criteria:** no per-request or per-user data lives in shared mutable state. Shared state that must exist is immutable, or every read and write to it goes through the same lock, atomic or concurrent structure. Compound operations are atomic. Security values are returned directly from the function that creates them.
- **Verify before reporting:**
  - Is the object really shared? Prototype/request scope, Rails controllers and Django `View.as_view()` create a new instance per request.
  - Is the field effectively final after initialization (constants, injected dependencies)?
  - Does the deployment really run code concurrently? A single-threaded CLI does not.
- **Secure pattern:** the course pattern, with no shared field:
  ```java
  private static final SecureRandom RNG = new SecureRandom();   // thread-safe
  public static String createSessionID() {
      byte[] b = new byte[16];
      RNG.nextBytes(b);
      return Util.toHexString(b);   // returned, not stored in a shared field
  }
  ```
- **Insufficient fixes / anti-patterns:**
  - `volatile` alone for compound actions.
  - Synchronizing only the writer.
  - Making each method of a two-call API `synchronized`: the interleaving across the two calls remains.
  - Arguing that "it rarely happens" [L05/s25]; attackers raise the probability by sending many parallel requests.
- **Rating hints:**
  - Identity, session, authorization or personal data mixed between users: impact high (account takeover, disclosure); likelihood medium-high under load → high.
  - Counters or statistics only → low/info.
- **Fix constraints (for remediation tasks):**
  - Keep the public API compatible: add the single-call API and deprecate the two-call API.
  - Do not put global locks on hot paths; prefer locals and immutability.
  - Regression test: N threads × M iterations, asserting unique values and isolation between users; run under TSan or `-race` where available.

### RACE-02 — Thread-unsafe library objects shared across threads `[added]`

- **Classification:** Kingdom K4 Time and State · STRIDE T, I, D · CWE-362, CWE-662, CWE-488 · typically a *bug*
- **Tier:** P2 — thread-unsafe objects need library knowledge
- **Course:** `[added]`. This applies the course's shared-resource rule [L05/s25-27] to library objects; the course does not name specific classes.
- **Applies when:** objects whose documentation says they are not thread-safe are stored in static, singleton or module scope and used during request handling.
- **Look for:**
  - Crypto engines stored in shared fields and reused per request: cipher, MAC, digest, signature and key-agreement objects. Results are corrupted MACs/ciphertexts, and data may mix between users.
  - Date and number formatters, XML parsers and transformers, regex matchers, serializers with mutable configuration.
  - DB connections, statements, sessions or ORM contexts shared across threads.
  - HTTP client objects whose default headers, cookies or credentials are changed per user: one user's token is sent with another user's request.
  - Plain hash maps and lists mutated concurrently. In Go this is a fatal "concurrent map writes" crash.
- **Language hints:** Java `static Cipher|Mac|MessageDigest|Signature`, `SimpleDateFormat`/`DecimalFormat`, `DocumentBuilder`, `Transformer`, `HashMap`/`ArrayList` mutated from requests, shared JDBC `Connection`; safe: `DateTimeFormatter`, `ConcurrentHashMap`, `SecureRandom` · Python shared `requests.Session` with per-user headers/auth, shared DB cursors, reused `hashlib`/`hmac` objects · Node a single `crypto.createHmac`/`createCipheriv` object reused, a shared axios instance whose `defaults.headers` are set per user · Go maps, `bytes.Buffer`, `hash.Hash` shared without a mutex (`http.Client` is safe) · C# shared `HashAlgorithm`/`HMAC`, `Dictionary`, EF Core `DbContext` (not thread-safe; use scoped), `HttpClient.DefaultRequestHeaders` changed per request · C/C++ OpenSSL `EVP_*_CTX`/`SSL *` shared without locks, `std::map`/`std::vector` mutated concurrently.
- **Pass criteria:** such objects are created per use or per request, pooled, or kept in per-thread storage that is cleaned up, or every access is synchronized. Thread-safe alternatives are used where they exist.
- **Verify before reporting:** read the documentation of the specific class (many factories and clients are thread-safe, e.g. `SecureRandom`, `DateTimeFormatter`, Go `http.Client`, .NET `HttpClient.SendAsync`). Confirm that the object is really used concurrently.
- **Secure pattern:** `Mac mac = Mac.getInstance("HmacSHA256"); mac.init(key); return mac.doFinal(data);` per call. `ThreadLocal.withInitial(…)` for expensive objects. Per-request DB sessions (scoped DI). Per-request headers passed as call arguments, not mutated on a shared client.
- **Insufficient fixes / anti-patterns:** synchronizing only some call sites; `ThreadLocal` without removal in pooled threads (RACE-12).
- **Rating hints:** credentials, headers or DB sessions mixing between users → high. Corrupted MACs or signatures → integrity/availability, medium. Crash of the process (Go map) → DoS, medium.
- **Fix constraints (for remediation tasks):** watch the cost of creating objects (pool or `ThreadLocal` where needed); outputs must stay byte-identical. Concurrent stress test that compares the results with single-threaded results.

### RACE-03 — Lost update: non-atomic read-modify-write on balances, stock and counters `[added]`

- **Classification:** Kingdom K4 Time and State · STRIDE T, R · CWE-362, CWE-366, CWE-667 · OWASP A06:2025 Insecure Design (A04:2021) · OWASP ASVS 5.0 V15.4, V2.3 (4.0 V1.11.3, V11.1.6) · typically a *bug*
- **Tier:** P2 — lost updates on money, ASVS L2
- **Course:** `[added]`. The course gives the general race definition [L05/s25] and the in-memory shared-state form [L05/s26-27]. It does not teach lost updates or check-then-act in databases. Mention this provenance in findings.
- **Applies when:** the application updates numeric or state values that matter for security, money or limits.
- **Look for:**
  - Read → compute in the application → write back: `acc = repo.find(id); acc.balance -= amount; repo.save(acc);`, `SELECT qty …` followed by `UPDATE … SET qty = :computed`, ORM `obj.counter += 1; obj.save()`, in-memory `count++`, `map.put(k, map.get(k) + 1)`.
  - No transaction, or a transaction at READ COMMITTED (the default in PostgreSQL, Oracle and SQL Server) without a row lock: two transactions read the same old value.
  - Validation in one transaction or request and the change in another (balance checked in the controller, debited in a service that opens a new transaction).
  - Cache counters as `GET` then `SET` (Redis) instead of `INCRBY`/`DECRBY`/Lua/`WATCH`.
  - Multi-instance deployments that rely on in-process locks (`synchronized`, `lock`, `Mutex`) for state kept in the database.
- **Language hints:** SQL `UPDATE accounts SET balance = balance - :amt WHERE id = :id AND balance >= :amt` plus an affected-row check · Java JPA `@Version` (optimistic, retry on `OptimisticLockException`), `@Lock(LockModeType.PESSIMISTIC_WRITE)`, `SELECT … FOR UPDATE`, `@Transactional(isolation = SERIALIZABLE)` with retry, `AtomicLong`/`LongAdder` in memory · Python Django `F('balance') - amt` with `.update()`, `select_for_update()` inside `transaction.atomic()`; SQLAlchemy `with_for_update()`; `x += 1` is not atomic across threads despite the GIL, and workers do not share memory anyway · Node: `await get()` … `await set()` interleaves; use one atomic statement, MongoDB `$inc` with a filter, or transactions · Go `sync/atomic`, `sync.Mutex`, DB as above · C# `Interlocked.Add`, EF Core `[ConcurrencyCheck]`/`[Timestamp]` row version · Ruby ActiveRecord `with_lock`, `lock!`, `update_counters`, `increment!` (not atomic) vs `update_all("x = x + 1")`.
- **Pass criteria:** every update of a security- or money-relevant value is atomic together with its precondition: a single conditional statement with an affected-row check, a row lock in the same transaction, an optimistic version check with retry, or an atomic primitive. This holds across all application instances.
- **Verify before reporting:**
  - A truly single-instance, single-threaded execution model.
  - Database constraints or triggers that already enforce the invariant (`CHECK (balance >= 0)`).
  - Whether a lost update matters for security or money; a view counter → info.
- **Secure pattern:** conditional atomic update plus affected-row check (preferred), or `SELECT … FOR UPDATE` in the same transaction, or an optimistic `@Version` with bounded retry.
- **Insufficient fixes / anti-patterns:**
  - In-process locks with several instances.
  - `@Transactional`/`atomic()` alone at READ COMMITTED without a lock or condition.
  - Checking twice, adding sleeps or random delays.
  - Disabling the submit button: attackers do not use the official client [L05/s14 notes].
- **Rating hints:** financial or stock invariants broken by parallel requests → impact high; likelihood high, because tools send concurrent requests trivially → critical/high. Statistics or cosmetic counters → info/low.
- **Fix constraints (for remediation tasks):**
  - Keep transaction boundaries and the API responses.
  - Handle lock timeouts and deadlocks with bounded retry; keep lock duration short.
  - Regression test: fire N concurrent requests at a test instance and database, and assert the invariant (final balance = initial − sum of successful debits, never negative).

### RACE-04 — Check-then-act on database state without constraint, lock or transaction `[added]`

- **Classification:** Kingdom K4 Time and State · STRIDE T, S, E · CWE-367, CWE-362 · OWASP A06:2025 Insecure Design (A04:2021) · OWASP ASVS 5.0 V2.3, V15.4.2 (4.0 V11.1.6) · typically a *bug*. It is a *flaw* if the data model has no uniqueness or consistency enforcement by design.
- **Tier:** P2 — check-then-act needs schema and flow
- **Course:** `[added]`, the database analogue of TOCTOU. A check comes before the use, and "at the time of use, the program assumes the check still applies" [L05/s28]. The course fix "don't do your own checks, let the authority enforce them" (the OS, [L05/s31]) maps to letting the database enforce uniqueness and consistency.
- **Applies when:** the application checks for existence, uniqueness or availability and then creates or modifies state.
- **Look for:**
  - Existence check, then insert, without a unique index: `if (!repo.existsByEmail(e)) repo.save(new User(e))`, `findBy… == null → create`. Result: duplicate accounts or e-mails, which can confuse identities and take over a password reset.
  - Availability check, then reserve: `if (seat.isFree()) seat.book(user)`, `if (stock > 0) createOrder()`.
  - Ownership or status checked in one statement and the row modified in another, while the row can change in between.
  - "Get or create" helpers and upserts implemented in application code.
  - Migrations or schema without UNIQUE/CHECK/FOREIGN KEY constraints for invariants that the code checks by hand.
- **Language hints:** Java Spring Data `existsBy…` + `save` → unique constraint and catch `DataIntegrityViolationException` · Django `get_or_create` is race-safe only with a unique constraint; catch `IntegrityError` · Rails `validates :email, uniqueness: true` is **not** race-safe without `add_index …, unique: true`; `create_or_find_by` · Node Prisma/Sequelize `findFirst` then `create` → unique index plus `upsert`/catch · Go `INSERT … ON CONFLICT DO NOTHING` + `RowsAffected` · C# EF `AnyAsync` then `Add` → unique index plus catch `DbUpdateException` · SQL `INSERT … ON CONFLICT`, `MERGE` (check the DBMS's concurrency semantics), `INSERT … WHERE NOT EXISTS` (not safe alone at READ COMMITTED).
- **Pass criteria:** every such invariant is enforced by the database (unique index, CHECK, FK, exclusion constraint) or by one atomic statement or locked transaction. The application handles the constraint violation gracefully.
- **Verify before reporting:** read the schema and migrations for constraints before reporting; many ORMs declare them in annotations (`@Column(unique = true)`, `unique=True`). SERIALIZABLE isolation with retry may be sufficient.
- **Secure pattern:** unique constraint + insert + catch the violation; `INSERT … ON CONFLICT DO NOTHING RETURNING id`; `SELECT … FOR UPDATE` on a parent row that serializes the competing operations.
- **Insufficient fixes / anti-patterns:** validators at framework or form level only; in-process locks with several instances; re-checking after the insert without rolling back.
- **Rating hints:** duplicate identities (e-mail/username) enabling account confusion or takeover → high. Double booking or overselling → medium (business impact). Harmless duplicates → low.
- **Fix constraints (for remediation tasks):**
  - Adding a unique constraint requires a migration that cleans up existing duplicates; plan and test it.
  - The violation message must not leak more than before (user enumeration → AUTHN).
  - Regression test with parallel inserts of the same key, asserting exactly one success.

### RACE-05 — Limits and single-use items under concurrent requests (double spending) `[added]`

- **Classification:** Kingdom K4 Time and State · STRIDE T, R, E · CWE-362, CWE-367, CWE-837, CWE-799 · OWASP A06:2025 Insecure Design (A04:2021), API6:2023 · OWASP ASVS 5.0 V2.3.2, V2.3.4 (4.0 V1.11.3) · a *bug*, or a *flaw* when no single-use or limit enforcement exists by design
- **Tier:** P2 — double spending; frequently exploited, needs tracing
- **Course:** `[added]`. The course has no race lab, and no double-order race was found in the course labs. Related course requirements:
  - Exam Q5: one vote per authenticated device; replay protection with nonces or sequence numbers.
  - L10 FunnyMoney R13: confirmation messages "must not be reusable".
  - L04 P2: login slow-down after failures, a counter that must itself be race-free.
- **Applies when:** the application has consumable or limited items or actions.
- **Look for:**
  - Consume flows written as check → act → mark: `if (!coupon.used) { applyDiscount(); coupon.used = true; save(); }`. This covers coupons, vouchers, gift cards, promo codes, referral bonuses, free trials, invitation codes, one-time passwords and MFA codes, password-reset and e-mail-verification tokens, magic links and API nonces.
  - Per-user or per-account limits implemented as read-check-increment: withdrawal and transfer limits, daily quotas, votes/likes/ratings, number of free items, storage quotas, rate-limit and lockout counters.
  - Payment flows where the wallet debit and order creation are not one transaction; refunds or cancellations that can run twice; webhook and callback handlers without idempotency (providers retry).
  - State-changing POST/PUT endpoints with financial effect that lack idempotency keys (double-click, client retries).
  - Automatic retries of non-idempotent calls (HTTP client retry middleware, SDK retries, queue redelivery) without an idempotency key duplicate the side effect. Bounding the retries themselves is ERR-15 `[added]`.
- **Language hints:** SQL atomic consume `UPDATE coupons SET used_at = now(), used_by = :u WHERE code = :c AND used_at IS NULL`, proceeding only if exactly 1 row is affected · Redis `SET key val NX EX ttl`, `INCR` + compare in Lua · Java `@Transactional` + `PESSIMISTIC_WRITE` or `@Version` · Django `select_for_update()`, `QuerySet.update()` returns the row count · Rails `with_lock`, `update_all` returns the row count · Node one statement, no `await` between check and mark · Go/C# conditional update + `RowsAffected`; `Interlocked.CompareExchange` for in-memory flags.
- **Pass criteria:**
  - Every single-use or limited action is consumed atomically ("consume first, then act") across all instances, using a conditional update with an affected-row check, a unique constraint on (item, user) or a row lock.
  - Side effects run only after a successful consume, or inside the same transaction.
  - Payment-like operations carry idempotency keys.
- **Verify before reporting:** is single use or the limit a real business rule? Does the consume already happen in the same transaction with correct locking? Do external payment providers already deduplicate?
- **Secure pattern:** atomic consume with an affected-row check; an idempotency-key table with a unique constraint; the limit check and the increment in one conditional statement (`UPDATE quota SET used = used + 1 WHERE user = ? AND used < max`).
- **Insufficient fixes / anti-patterns:**
  - Client-side button disabling or JS checks [L05/s14 notes].
  - Rate limiting as the only control: a burst of parallel requests fits inside one window.
  - Checking the `used` flag twice.
  - Marking the item used *after* the action.
- **Rating hints:** direct financial loss, a limit bypass or OTP/MFA-code reuse via parallel requests → impact high × likelihood high (trivial to send concurrent requests) → critical/high. Reuse of low-value perks → medium.
- **Fix constraints (for remediation tasks):** single requests must behave as before; the losing request gets a deterministic error. Regression test: N parallel requests with the same item (thread pool, `Promise.all`, `asyncio.gather`), asserting exactly one success and consistent state.

### RACE-06 — File TOCTOU: check by name, then use by name

- **Classification:** Kingdom K4 Time and State [L03/s14; L05/s28] · STRIDE E, T, I · CWE-367, CWE-59, CWE-363 · OWASP ASVS 5.0 V2.3, V15.4.2 (4.0 V11.1.6) · typically a *bug*
- **Tier:** P3 — file TOCTOU mostly privileged/native, ASVS L3
- **Course:**
  - The setuid program [L05/s29] runs `if (!access(file, W_OK)) { … fd = fopen(file, "w+"); … }`.
  - `access()` checks the **real** uid, while `fopen` runs with the **effective** uid (root). Between check and use the attacker re-points a symbolic link to a protected file (e.g. `/etc/shadow`) [L05/s30], and the program writes to it.
  - Fixes taught [L05/s31]:
    - reference the file by name only once, for the initial open, and do everything else (including the permission check) on the returned handle: "as long as the file handle is used, it is not possible for an attacker to exchange the underlying file";
    - do not implement your own permission checks; let the OS enforce them by not running setuid root;
    - if you must run privileged, "think especially hard about security".
  - L03/s14: "The time window between checking a file property and using the file may be exploited by an attacker to increase his file access privileges."
- **Applies when:** code checks a file property and later operates on the file by path. This matters most in privileged processes or directories that others can write.
- **Look for:**
  - The same path in a check and a later use: `access()`/`stat()`/`lstat()`/`realpath()`/`exists()` → `open()`/`fopen()`/`chmod()`/`chown()`/`unlink()`/`rename()`/`exec*()`/`mkdir()`.
  - `access()` used for an authorization decision at all.
  - setuid/setgid programs or root daemons acting on paths that users supply or control.
  - Path validation (canonicalize, check the prefix) followed by opening the *original* string, or opening later, in a directory the attacker can write to (upload directories, `/tmp`, shared volumes). A symlink swap defeats the earlier check.
  - `chown`/`chmod` by path after creating a file (use `fchown`/`fchmod`). Recursive delete, copy or archive extraction that follows symlinks.
- **Language hints:**
  - C: replace `access()`→`open()` with `open(path, O_RDWR | O_NOFOLLOW | O_CLOEXEC)` followed by `fstat(fd, …)`. Also `openat()` relative to a trusted directory fd, `faccessat(…, AT_EACCESS)`, and temporarily switching the effective uid to the real uid around the open so the kernel checks the real user's rights `[added]`.
  - Java: `File.exists()/canWrite()` → `new FileOutputStream(f)`. Use `Files.newByteChannel(p, CREATE_NEW, WRITE, LinkOption.NOFOLLOW_LINKS)` and `Files.readAttributes(p, …, NOFOLLOW_LINKS)`.
  - Python: `os.path.exists`/`os.access` → `open`. Use `os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW)`, `os.fstat(fd)`, and try/except (EAFP).
  - Node: `fs.existsSync`/`fs.access` → `fs.writeFile`. The Node documentation itself advises opening directly and handling the error; `fs.open(p, 'wx')`.
  - Go: `os.Stat` → `os.OpenFile`. Use `os.OpenFile(p, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)`, `f.Stat()`, `os.Root` (Go ≥ 1.24) `[added]`.
  - C#: `File.Exists` → `File.Open`. Use `FileMode.CreateNew` and work on the `FileStream`/`SafeFileHandle`.
  - Ruby: `File.exist?` → `File.open`. Use `File::CREAT|File::EXCL|File::NOFOLLOW`.
- **Pass criteria:** security decisions are made on an opened handle, or the OS enforces access with the caller's own privileges. Files are created with exclusive-create flags. No symlinks are followed in directories the attacker can write to.
- **Verify before reporting:** can the attacker change what the path resolves to between check and use? Is the directory writable by the attacker, and is the program more privileged than the attacker? If neither, a check-then-open is only a robustness issue (the file vanished → error): low/info.
- **Secure pattern:** reverse the course example: first `open()` once (with `O_NOFOLLOW`), then check owner and type with `fstat()` on the descriptor and use only the descriptor. Better still, run without setuid so the kernel's own permission check applies [L05/s31].
- **Insufficient fixes / anti-patterns:**
  - Checking twice: the window remains.
  - `lstat()` before `open()` without `O_NOFOLLOW`.
  - Canonicalizing and validating a path, then reopening it by name later.
  - Retrying or sleeping.
- **Rating hints:** a setuid or root process acting on paths in attacker-writable locations → impact high (privilege escalation, e.g. writing `/etc/shadow` in the course example) × likelihood medium (the attacker must win the window, which can be repeated) → high. An unprivileged application with no attacker-writable directories → low.
- **Fix constraints (for remediation tasks):** keep error messages and exit codes. `O_NOFOLLOW` may break legitimate symlink use, so document it or resolve links in trusted directories only. Regression test: put a symlink where the target should be and assert the operation is refused.

### RACE-07 — Insecure temporary files and predictable file creation in shared directories `[added]`

- **Classification:** Kingdom K4 Time and State (`[added]` mapping: original 7PK "Insecure Temporary File") · STRIDE T, I, E · CWE-377, CWE-378, CWE-379, CWE-59 · typically a *bug*
- **Tier:** P3 — temp files rarely exploitable in containers
- **Course:** `[added]`. The course material does not cover temp-file races. The mechanism is the TOCTOU of [L05/s28-31]: a name is chosen or checked first and opened later.
- **Applies when:** code creates temporary, lock, PID or cache files, especially in `/tmp`, `/var/tmp` or other shared directories.
- **Look for:**
  - Name generation followed by a separate creation: `tmpnam`, `tempnam`, `mktemp` (the C function), Python `tempfile.mktemp`, PHP `tempnam()` followed by `fopen`, names built by hand (`"/tmp/app_" + pid/time/user`).
  - Files created in shared directories without exclusive create and no-follow; predictable lock and PID files.
  - Insecure permissions: `umask(0)`, mode `0666`/`0777`, or `chmod` after writing (a window).
  - Temporary files with secrets that are never deleted, or deleted by name later.
- **Language hints:** C `mkstemp`, `mkdtemp`, `tmpfile`, `open(p, O_CREAT|O_EXCL|O_NOFOLLOW, 0600)` · Python `tempfile.NamedTemporaryFile`, `mkstemp`, `TemporaryDirectory` · Java `Files.createTempFile`/`createTempDirectory` (owner-only on POSIX); avoid `File.createTempFile` + `deleteOnExit` for secrets · Node `fs.mkdtemp(path.join(os.tmpdir(), 'app-'))` + `fs.open(p, 'wx', 0o600)` · Go `os.CreateTemp`, `os.MkdirTemp` · C# `Path.GetTempFileName()` (shared directory; prefer a per-application directory with restricted ACLs) · Ruby `Tempfile`, `Dir.mktmpdir` · Shell `mktemp` (the command is safe) vs `$$`-based names.
- **Pass criteria:** temporary files are created atomically, with unpredictable names, exclusive create and owner-only permissions, preferably inside a private directory. They are removed after use.
- **Verify before reporting:** is the directory really shared with other users? A single-user container makes this lower. How sensitive is the content, and how privileged is the process?
- **Secure pattern:** `int fd = mkstemp(template);` then work on `fd`. In higher-level languages, use the secure temp-file API that returns an open handle.
- **Insufficient fixes / anti-patterns:** a random name plus an `exists()` check, then create (TOCTOU); fixing only the `umask`; relying on `/tmp` sticky-bit semantics alone.
- **Rating hints:** privileged process with predictable names in a shared `/tmp` → high (arbitrary file overwrite via symlink). Sensitive data in world-readable temp files → medium. Single-user container → low.
- **Fix constraints (for remediation tasks):** callers that need a path can get the path of a securely created file in a private directory. Clean up on error paths. Regression test: the file mode is `0600`, and creation fails when a symlink is planted at the path.

### RACE-08 — Timing side channel in secret comparison

- **Classification:** Kingdom K4 Time and State — timing issue [L03/s21-22] · STRIDE I, S · CWE-208, CWE-385 · OWASP A07:2025 Authentication Failures (A07:2021; authentication secrets) / A04:2025 Cryptographic Failures (A02:2021; MAC verification) · typically a *bug*
- **Tier:** P3 — timing side channel, by tier definition
- **Course:**
  - Find-the-Security-Error Exercise 2 [L03/s21]: `checkPassword()` first returns `false` if the lengths differ, then returns at the **first** wrong character.
  - "The duration of the password check depends on the number of correct characters" [L03/s22]. This allows incremental left-to-right recovery, "much faster than a brute force attack".
  - "Exploiting this in reality may be difficult (esp. over the Internet), but exploiting it locally or within a LAN is often possible."
  - Fix taught: "always checking all characters of the submitted passwords, which should eliminate substantial timing differences".
  - The course notes that the plaintext password in the code is a separate issue.
  - L04 P2: login behaves differently for existing and non-existing users, "not only content, but also response time" (username enumeration).
- **Applies when:** code compares secrets or authenticates users.
- **Look for:**
  - Comparisons of secrets with early-exit primitives: `==`, `equals`, `strcmp`/`strncmp`, `memcmp`, `Arrays.equals`, `compareTo`, `bytes ==`, `SequenceEqual`, or hand-written loops with `return false` inside.
  - Secrets to watch: passwords (plaintext storage is also a finding for AUTHN), API keys, bearer tokens, HMAC/MAC/signature values (webhook signatures, cookie signatures, custom JWT checks), CSRF tokens, reset codes, OTPs, license keys.
  - Early return on length mismatch for variable-length secrets; it leaks the length.
  - Login flows that return early when the user does not exist and skip the password-hash computation (timing user enumeration), or that branch into code paths of very different cost.
  - Secret lookups `WHERE token = ?`. This is usually acceptable `[added]`; prefer looking up by an identifier and comparing a hash in constant time (split tokens).
- **Language hints:** Java `MessageDigest.isEqual(a, b)` (constant-time in modern JDKs) instead of `Arrays.equals`/`String.equals` `[added]` · Python `hmac.compare_digest`/`secrets.compare_digest` instead of `==` · Node `crypto.timingSafeEqual(a, b)` (equal lengths required, so compare fixed-length digests) instead of `===` · Go `crypto/subtle.ConstantTimeCompare`, `hmac.Equal` instead of `==`/`bytes.Equal` · C# `CryptographicOperations.FixedTimeEquals` instead of `SequenceEqual`/`==` · Ruby `ActiveSupport::SecurityUtils.secure_compare`, `Rack::Utils.secure_compare` · PHP `hash_equals`, `password_verify` · C `CRYPTO_memcmp` (OpenSSL), `sodium_memcmp`, `timingsafe_bcmp` instead of `memcmp`/`strcmp`.
- **Pass criteria:**
  - Every secret comparison uses a constant-time primitive on fixed-length values (digests, MACs).
  - Passwords are checked with the password-hashing library's verify function (bcrypt/scrypt/Argon2/PBKDF2 verify).
  - For unknown users, the login path does comparable work, e.g. hashes a dummy password.
- **Verify before reporting:**
  - Is the value really secret? Comparing public identifiers is fine.
  - Comparing slow salted password hashes with `==` leaks little (low) `[added]`.
  - Network jitter lowers the likelihood but does not remove it [L03/s22].
- **Secure pattern:** the course's "always check all characters", implemented with a library primitive. For tokens and MACs:
  ```java
  byte[] expected = hmacSha256(key, message);      // fixed length
  return MessageDigest.isEqual(expected, received);
  ```
- **Insufficient fixes / anti-patterns:**
  - Random sleeps or delays (averaged out over many measurements) `[added]`.
  - A hand-written "compare all characters" loop that still returns early on length for variable-length secrets, or that the compiler/JIT can short-circuit.
  - Keeping plaintext passwords and fixing only the comparison.
- **Rating hints:** likelihood low over the Internet, medium in a LAN or co-located setting [L03/s22]. Impact by secret: admin password, API key or MAC key → high. Typical result: medium.
- **Fix constraints (for remediation tasks):**
  - Compare the same encoding and normalization as before (bytes vs. strings, case).
  - `timingSafeEqual`-style APIs need equal lengths: hash both sides or check the length of fixed-size values first.
  - Unit tests for equal, unequal and different-length inputs.

### RACE-09 — Session ID not renewed across authentication boundaries

- **Classification:** Kingdom K4 Time and State [L03/s14] · STRIDE S, E · CWE-384 · OWASP A07:2025 Authentication Failures (A07:2021) · OWASP ASVS 5.0 V7.2.4 (4.0 V3.2.1) · typically a *bug*. It is a *flaw* if the session management is home-made without renewal by design.
- **Tier:** P1 — session fixation, quick framework check
- **Course:**
  - "Using the same session ID across authentication boundaries may allow an attacker to hijack authenticated sessions" [L03/s14].
  - Exam Q4e: a session ID issued before authentication, with an extremely long lifetime, is a fixation and exposure risk.
  - SESS owns session management in depth. This check makes sure the Time-and-State aspect is never skipped.
- **Applies when:** the application keeps sessions (server-side sessions or session cookies/tokens) and has login, step-up/MFA, privilege-change or logout transitions.
- **Look for:**
  - Login, MFA completion, role or privilege change and logout handlers that keep the existing session ID: no `changeSessionId()`/`invalidate()` + new session, no `regenerate`, or a "logged in" flag set inside the same session.
  - Framework protection switched off: Spring Security `sessionFixation().none()`; custom session handling that bypasses the framework's login function.
  - Session IDs accepted from URL parameters, or set by the client (pre-auth IDs reused after login).
  - Logout that does not invalidate the server-side session.
- **Language hints:** Java `request.changeSessionId()`, or `session.invalidate()` then `request.getSession(true)`; Spring Security default `changeSessionId` · PHP `session_regenerate_id(true)` · Express `req.session.regenerate(cb)` · Django `login()` rotates the key (`cycle_key`), so check custom login code · Rails `reset_session` before setting `session[:user_id]` · ASP.NET Core cookie authentication issues a new cookie on `SignInAsync`; a separate `ISession` ID is not rotated automatically · Flask: rotate the session contents or use Flask-Login with `session_protection = "strong"` `[added]`.
- **Pass criteria:** a new session ID is issued at every authentication and privilege boundary and the old one is invalidated. Logout invalidates the session on the server.
- **Verify before reporting:** check the framework defaults (Spring Security and Django rotate by default). Stateless tokens (JWT) issued at login have no fixed ID; check SESS for token issues. **Avoid duplicates:** if SESS reports the same root cause, record the evidence here, set the check status, and reference the SESS finding instead of filing a second finding.
- **Secure pattern:** the framework's rotation mechanism, called at login and on privilege change. Carry needed attributes (e.g. the cart) over into the new session explicitly.
- **Insufficient fixes / anti-patterns:** changing only an "authenticated" flag; creating a new ID without invalidating the old session; rotating at login but not at MFA completion or role change.
- **Rating hints:** session fixation → account takeover once the attacker can plant an ID (needs a second vector such as an XSS, a URL-ID or a subdomain cookie) → typically medium/high.
- **Fix constraints (for remediation tasks):** migrate the session attributes needed after login; regenerate the CSRF token. Regression test: the session cookie value differs before and after login, and the old ID is rejected.

### RACE-10 — Multi-step workflow state can be skipped, reordered or replayed `[added]`

- **Classification:** Kingdom K4 Time and State (state), or Kingdom K7 Encapsulation when the state is kept on the client [L03/s18] · STRIDE T, R, E · CWE-841, CWE-294, CWE-372, CWE-642 · OWASP A06:2025 Insecure Design (A04:2021), API6:2023 · OWASP ASVS 5.0 V2.3.1 (4.0 V11.1.1) · typically a *flaw*
- **Tier:** P2 — workflow bypass needs flow modelling (ASVS L1)
- **Course:** `[added]` as a check. Course anchors:
  - "Session state information should only be maintained on the server" [L03/s18 notes; K7 hidden fields].
  - L10 FunnyMoney R13: confirmation messages "must only be valid for the current login or payment confirmation process, i.e., they must not be reusable", implemented with a per-message 128-bit random value.
  - Lab 7: the lack of replay protection is a weakness; include a timestamp or nonce.
  - Exam Q5: replay protection with nonces or sequence numbers.
  - L04 P3: CSRF also works on multi-step actions (initiate + confirm).
  - Exam Q4b: price parameter tampering.
- **Applies when:** the application has multi-step processes: checkout or payment, registration or verification, password reset, MFA/step-up, approvals, wizards, order and status lifecycles.
- **Look for:**
  - Step endpoints that do not check on the server that the earlier steps were completed for this user, session and transaction. Examples: `POST /checkout/confirm` callable without `/checkout/pay`; `/reset/new-password` callable without a verified token; post-login pages reachable before the MFA step completes.
  - Step state stored on the client and trusted: hidden fields (`step=3`, `paid=true`, `verified=1`), cookies, URL parameters, JWT claims that are not bound to server-side state.
  - Confirmation or approval tokens, OTPs and signed messages that are not bound to the specific transaction and session, not single-use or have no expiry, so they can be replayed or used for another transaction.
  - State transitions that are not validated (`order.setStatus(request.status)`, cancel after shipping, refund twice) or not atomic (RACE-03/05).
  - Values validated in step 1 but resubmitted by the client in step 2 and trusted there (price, amount, recipient, quantity). This is a check-then-use across requests.
  - Authorization checked when a form or page is rendered but not when the action is submitted. Permissions cached in the session and not re-checked after revocation `[added]`.
- **Language hints:** Java Spring Web Flow, `@SessionAttributes`, state enums with guarded transition methods · Django server-side `request.session`, `django-formtools` wizard with session storage, `django-fsm` · Rails `session[]` (cookie store is client-side but signed: authentic, not single-use), AASM/state_machines with guards · Node `express-session` with a server store vs. step claims in JWTs · ASP.NET `TempData` (cookie-based by default) `[added]` · generic: server-side workflow table keyed by (session, transaction id); nonces stored and consumed atomically.
- **Pass criteria:**
  - Each workflow instance has a server-side state machine. Every step validates the current state and moves to the next one atomically.
  - Security-relevant values from earlier steps come from server state, not from the client.
  - Confirmation tokens are random, bound to transaction and session, single-use and short-lived.
- **Verify before reporting:** does skipping or repeating the step have security impact (payment, verification, MFA) or is the step informational? Does the final step re-validate everything on its own? If so, skipping earlier steps is harmless.
- **Secure pattern:** `UPDATE orders SET state = 'CONFIRMED' WHERE id = ? AND owner = ? AND state = 'PAID'` with a check that 1 row changed. Per-transaction nonces, stored server-side and consumed once (FunnyMoney R13).
- **Insufficient fixes / anti-patterns:**
  - Hiding links or buttons for later steps.
  - Unguessable step URLs (security by obscurity [L06]).
  - Signed but reusable tokens.
  - Client-side step tracking.
- **Rating hints:** bypassing payment, verification or MFA, or replaying a financial confirmation → high. Skipping a harmless step → low/info.
- **Fix constraints (for remediation tasks):** keep URLs and API contracts, and allow legitimate back navigation and retries (idempotent responses for exact repeats). Regression tests: call each step out of order and twice; both must be rejected without side effects.

### RACE-11 — Async interleaving: single-threaded does not mean race-free `[added]`

- **Classification:** Kingdom K4 Time and State · STRIDE T, I · CWE-362, CWE-367 · typically a *bug*
- **Tier:** P2 — async interleavings need await analysis
- **Course:** `[added]`. The course's statement that tasks run "(quasi) parallel" [L03/s13] also covers event-loop concurrency: requests interleave at every `await`, callback or promise boundary.
- **Applies when:** Node.js, Python asyncio/Trio, async C#/Kotlin/Rust, or callback-based code serves concurrent requests. Also background jobs and queue workers.
- **Look for:**
  - Check and act separated by an `await` in one handler: `const u = await db.findUser(x); if (!u) await db.insert(x);`, or `if (!cache[k]) cache[k] = await load(k);` (duplicate work, cache poisoning between users).
  - Module-level or closure variables holding request context (current user, tenant, locale, auth result) that are set before an `await` and read after it. Another request's code runs in between.
  - Background jobs or cron overlapping with each other (a job runs every minute but takes longer) or with requests on the same entity, without a job lock.
  - At-least-once delivery (queues, webhook retries) without idempotent handlers → duplicated side effects.
- **Language hints:** Node `AsyncLocalStorage` for request context, never module variables; atomic DB statements; `async-mutex` works only inside one process · Python asyncio `asyncio.Lock` (per process), `contextvars`; Celery `acks_late` + idempotent tasks + DB/Redis locks · C# `AsyncLocal<T>`, `SemaphoreSlim` · Kotlin coroutines `Mutex` · Rust tokio `Mutex` across `.await`.
- **Pass criteria:** no request-specific data sits in shared variables across awaits. Invariants are enforced atomically in the datastore. Jobs and message handlers are idempotent or locked.
- **Verify before reporting:** in JavaScript, code between two awaits runs atomically within one process; check whether an `await` actually lies between check and act. Check whether several processes run (cluster, replicas).
- **Secure pattern:** move the invariant into one atomic datastore operation (RACE-03/04/05); carry context through `AsyncLocalStorage`/`contextvars`; give jobs a distributed lock or an idempotency key.
- **Insufficient fixes / anti-patterns:** an in-process mutex while several processes or pods run; adding `setTimeout`/sleeps.
- **Rating hints:** cross-user leakage through shared context → high. Duplicated financial side effects → high. Duplicated harmless work → low.
- **Fix constraints (for remediation tasks):** keep latency acceptable (no global locks). Regression test with `Promise.all`/`asyncio.gather` of concurrent requests for two different users, asserting isolation and invariants.

### RACE-12 — State leaking between requests or users via thread reuse, pooling or caching `[added]`

- **Classification:** Kingdom K7 Encapsulation (`[added]` mapping: original 7PK "Data Leaking Between Users"; course K7 goal [L03/s18]) · STRIDE I, S · CWE-488, CWE-524, CWE-226 · OWASP A01:2025 Broken Access Control (A01:2021) · typically a *bug*
- **Tier:** P2 — cross-user leakage via pooling or caching
- **Course:** `[added]`. It protects the course's K7 goal "make sure that one user of a web application cannot access the data of another current user" [L03/s18]. Lab 6 §5 (Heartbleed) shows how reused memory leaks earlier requests' data.
- **Applies when:** the application uses thread pools with per-thread storage, object or buffer pools, or caches that may hold per-user data.
- **Look for:**
  - `ThreadLocal`, thread-static or `threading.local` values set per request (user, tenant, security context, DB connection, locale) and not cleared in `finally`. Pooled threads hand them to the next request.
  - Pooled objects and buffers that are not reset before reuse (object pools, `sync.Pool`, Netty `ByteBuf`, reused response builders). The previous user's data ends up in the next response.
  - Application caches keyed without the principal: `@Cacheable(key = "#id")` on per-user data, memoized permission checks, GraphQL/DataLoader caches shared across requests.
  - HTTP caching of authenticated responses: no `Cache-Control: private, no-store`, reverse-proxy or CDN caching rules that ignore `Authorization`/`Cookie`, missing `Vary`.
- **Language hints:** Java `ThreadLocal.remove()` in `finally`, Spring `SecurityContextHolder` (cleared by the framework; check custom filters), `MDC.clear()`, `@Cacheable` keys · C# `[ThreadStatic]`, `AsyncLocal<T>`, `IMemoryCache` keys · Go reset objects from `sync.Pool` · Python `threading.local` in thread pools; Flask `g` is per request (fine) · Node module-level LRU caches keyed by resource only · HTTP `Cache-Control`, `Vary`, CDN configuration.
- **Pass criteria:** per-request context is cleared deterministically. Pooled objects are reset. Caches of user-specific data are keyed by principal (and tenant) and responses are marked private.
- **Verify before reporting:** does the framework manage and clear the context itself? Does the cache hold only public data?
- **Secure pattern:** `try { ctx.set(user); chain.doFilter(…); } finally { ctx.remove(); }`; cache keys that include the principal; `Cache-Control: no-store` on authenticated responses that contain personal data.
- **Insufficient fixes / anti-patterns:** clearing only on the success path; relying on cache TTLs to limit exposure.
- **Rating hints:** another user's identity or personal data exposed → high. Mixed log context only → low.
- **Fix constraints (for remediation tasks):** keep cache hit rates reasonable (per-user keys only where the data is per-user). Regression test: two users make sequential requests on a single-thread pool or with a warm cache, and no data crosses over.

### RACE-13 — Deadlocks, lock misuse and concurrency-induced denial of service

- **Classification:** Kingdom K4 Time and State — deadlock [L03/s14] · STRIDE D · CWE-833, CWE-667, CWE-764, CWE-400 · typically a *bug*
- **Tier:** P3 — deadlocks and lock misuse, ASVS L3
- **Course:**
  - "Poor usage of locking mechanisms can lead to deadlock (and therefore availability problems)" [L03/s14].
  - Races are "most of the time … robustness problems (availability)" [L05/s25].
  - Lab 2: one malformed request kills the single-threaded server, a full DoS.
  - Java `Thread.stop/suspend/resume` are deprecated because they make secure multithreading "virtually impossible" [L03/s17 notes].
- **Applies when:** code uses locks, monitors, semaphores, DB row locks, or serves requests from a single thread or loop.
- **Look for:**
  - Nested locks acquired in inconsistent order on different paths (A→B vs B→A): `synchronized` inside `synchronized`, several `Lock.lock()` calls, DB rows locked in request order (a transfer A→B against a transfer B→A).
  - Locks not released on exceptions or early returns: `lock()` without `try { } finally { unlock(); }`, a C `pthread_mutex_lock` followed by `return` without unlock, `mu.Lock()` without `defer mu.Unlock()`.
  - Blocking I/O, remote calls, user-controlled waits or `await` while holding a lock; `wait()`/`join()` without a timeout.
  - Single-threaded accept loops or event loops doing blocking or CPU-heavy work per request (sync file or crypto APIs, catastrophic regexes); an uncaught exception that ends the whole server [Lab 2].
  - Unbounded thread, goroutine or task creation per request; unbounded queues; pool exhaustion caused by long transactions that hold locks.
  - Starvation: one pool or queue shared by cheap and expensive work, or by all tenants, without fairness, priorities or per-tenant/per-endpoint limits, so one user's slow requests block everyone (ASVS 5.0 15.4.4) `[added]`.
  - `synchronized` on publicly reachable objects or interned strings (`synchronized ("lock")`, `synchronized (this)` in a library class) `[added]`; deprecated `Thread.stop/suspend/resume`.
- **Language hints:** Java `ReentrantLock` + `try/finally`, `tryLock(timeout)`, bounded `ThreadPoolExecutor` · Go `defer mu.Unlock()`, `context.WithTimeout`, `go vet` (copylocks) · C# `lock` (never on `this`/`typeof`/strings), `SemaphoreSlim.WaitAsync(timeout)`, sync-over-async deadlocks with `.Result`/`.Wait()` `[added]` · Python `with lock:`, `asyncio.wait_for` · Node: no `*Sync` APIs in handlers; worker threads for CPU work · C `pthread_mutex_timedlock`, consistent order, RAII in C++ (`std::scoped_lock` for several mutexes) · SQL: lock rows in a deterministic order (`ORDER BY id FOR UPDATE`), lock timeouts.
- **Pass criteria:** locks are taken in a global order and released in `finally`/`defer`/RAII, and not held across blocking calls. Waits have timeouts. Concurrency is bounded. Pools are fair or partitioned (bulkheads) so no caller can starve the others `[added]`. A failing or slow request cannot stop the service.
- **Verify before reporting:** are the paths reachable concurrently, and can the attacker trigger the slow or blocking path or the lock-order inversion (for example by choosing the order of accounts in a transfer)?
- **Secure pattern:** order locks by resource id; `std::scoped_lock(a, b)`; `try/finally`; timeouts; bounded executors; per-request error isolation.
- **Insufficient fixes / anti-patterns:** restarting the service as the "fix"; catching and ignoring `InterruptedException` `[added]`; one global lock (removes the deadlock, creates a DoS bottleneck).
- **Rating hints:** a remotely triggerable deadlock or hang of the whole service → availability; impact medium/high depending on how important availability is for the application [L01/s5]. A rare internal deadlock → low.
- **Fix constraints (for remediation tasks):** keep the atomicity guarantees when splitting or reordering locks. Stress test with timeouts and a thread-dump check, plus the opposite-order transfer test.

### RACE-14 — Signal handlers and process-level races (C/C++, POSIX) `[added]`

- **Classification:** Kingdom K4 Time and State (`[added]` mapping: original 7PK "Signal Handling Race Conditions") · STRIDE T, D, E · CWE-364, CWE-479, CWE-828, CWE-403 · typically a *bug*
- **Tier:** P3 — signal races, rare, POSIX only
- **Course:** `[added]`, not covered. It falls under the course's race definition [L05/s25].
- **Applies when:** C/C++/Obj-C code installs signal handlers, forks, or spawns child processes, especially in setuid or long-running daemons.
- **Look for:**
  - Signal handlers that call functions that are not async-signal-safe (`malloc`, `free`, `printf`, `syslog`, `exit`, locking functions) or that modify shared state other than a `volatile sig_atomic_t` flag.
  - One handler registered for several signals, so it can re-enter itself.
  - `fork()` in a multithreaded program followed by calls that are not async-signal-safe in the child.
  - File descriptors inherited by exec'd children (`O_CLOEXEC`/`FD_CLOEXEC` missing), leaking privileged files or sockets.
  - Security decisions based on PIDs (`kill(pid)` after a check; PID reuse).
- **Language hints:** C: set a `volatile sig_atomic_t` flag and handle it in the main loop; `sigaction` with a proper `sa_mask`; `signalfd`/self-pipe; `O_CLOEXEC`, `posix_spawn` · C++ same, plus `std::atomic<bool>` (lock-free) · Rust `signal-hook` · Go `os/signal` channels (safe by design) · Python `signal` handlers run in the main thread (usually `na`).
- **Pass criteria:** handlers only set atomic flags or call async-signal-safe functions. Descriptors are opened close-on-exec. No security decision depends on a PID staying valid.
- **Verify before reporting:** can the attacker send the signal (same user, a setuid program the attacker starts, `SIGPIPE`/`SIGALRM` triggered over the network)?
- **Secure pattern:** flag-only handlers plus a main-loop check; `O_CLOEXEC` everywhere; `pidfd`-based process handling `[added]`.
- **Insufficient fixes / anti-patterns:** blocking signals only on some paths; "the handler is tiny" when it still calls `free`/`syslog`.
- **Rating hints:** setuid or root program whose handler can re-enter cleanup code (double free) → high. Ordinary daemon → low/medium (crash).
- **Fix constraints (for remediation tasks):** keep the shutdown and reload semantics. Test by sending signals repeatedly during long-running operations.

### RACE-15 — Time handling in security decisions: clock source, time zones and skew `[added]`

- **Classification:** Kingdom K4 Time and State · STRIDE S, T, E · CWE-613, CWE-324, CWE-294, CWE-682 · OWASP A07:2025 Authentication Failures (A07:2021), A06:2025 Insecure Design (A04:2021) · typically a *bug*
- **Tier:** P3 — expiry and window logic errors; thin standards backing, needs time-semantics review
- **Course:** `[added]`. It builds on the course's replay protection with timestamps or nonces (Lab 7, Exam Q5) and on confirmations that are valid only for the current process (FunnyMoney R13): a timestamp protects only if it is compared correctly. Mention this provenance in findings.
- **Applies when:** the code decides validity by time: token, OTP, link, session or certificate expiry, replay windows, rate-limit or lockout windows, time-based access rules.
- **Look for:**
  - Expiry compared with naive or local datetimes, or naive and aware values mixed: Python `datetime.now()`/`utcnow()` (naive) against an aware `expires_at`; Java `LocalDateTime.now()` for expiry; JS `new Date("2026-01-01T10:00")` parsed as local time; SQL `now()` against `TIMESTAMP WITHOUT TIME ZONE` columns.
  - Client-supplied timestamps trusted for freshness or ordering (`X-Timestamp`, `issued_at` in the body) without a server-side bound and a nonce.
  - Large or unbounded clock-skew leeway in token validation (`leeway=3600`, `clockTolerance`, `ClockSkew = TimeSpan.FromHours(…)`), or expiry not checked at all (`verify_exp: False`, `ignoreExpiration: true`).
  - Wall clock used for durations and rate windows (`System.currentTimeMillis()`, `time.time()`, `Date.now()`), so NTP steps or DST shift the window. Seconds and milliseconds mixed up (`Date.now()` compared with JWT `exp` in seconds).
  - Expiry stored but not enforced on the server (shown only in the UI), or compared in the wrong direction or unit.
- **Language hints:** Python `datetime.now(timezone.utc)`, `time.monotonic()` for durations, PyJWT `leeway` · Java `Instant.now()`, an injected `Clock`, `System.nanoTime()` for durations, jjwt `clockSkewSeconds` · Node `Date.now()` is ms while JWT `exp` is s; `jsonwebtoken` `clockTolerance`, `ignoreExpiration` · Go `time.Now()` carries a monotonic reading, use `time.Since` · C# `DateTimeOffset.UtcNow`, `TokenValidationParameters.ClockSkew` (default 5 min) · SQL `timestamptz`.
- **Pass criteria:** expiry and windows are computed on the server from a trusted clock in UTC with zone-aware types. Durations use a monotonic clock. Units are consistent. Skew leeway is small (seconds to a few minutes). Client timestamps are bounded and combined with nonces.
- **Verify before reporting:** does the error extend validity or open a replay window (security impact), or is it cosmetic? Does the server run in UTC anyway (containers often do), which makes naive datetimes consistent? Does the token library already check `exp`?
- **Secure pattern:** store `expires_at = now_utc() + ttl` as `timestamptz` and check `now_utc() < expires_at` on the server; replay protection with a nonce plus a timestamp within ±N minutes; leeway ≤ 60 s.
- **Insufficient fixes / anti-patterns:** expiry enforced only in the client; widening the leeway to "fix" clock problems; converting with a fixed offset that ignores DST.
- **Rating hints:** reset links, OTPs or sessions that stay valid hours longer than intended, or replayable signed requests → medium/high depending on the protected action. An off-by-one-hour error on low-value items → low.
- **Fix constraints (for remediation tasks):** existing stored timestamps may need a migration to zone-aware types; keep the tolerated skew for legitimate clients. Tests with a frozen clock (freezegun, `Clock.fixed`, fake timers) at expiry − 1 s, at expiry, at expiry + 1 s and across a DST change.

## Course lessons & pitfalls (quick reference)
- Race condition: "the actual timing and interleaving of multiple threads or processes" influences correctness [L05/s25]. Most races are availability problems, but they can be much worse (two users sharing one session ID [L05/s27]).
- Races are easily missed in controlled tests and hard to reproduce [L05/s25]. Reason about interleavings; a passing test proves little.
- `SessionIDGenerator` has two bugs in two kingdoms: `Random` instead of `SecureRandom` (API Abuse) and a shared static field (Time and State). The fix creates **and returns** the ID in one method with no shared state [L05/s26-27].
- TOCTOU: `access()` checks the real uid, `fopen()` uses the effective uid, and a symlink swap fills the gap [L05/s29-30]. Name the file once, then use the handle; let the OS enforce permissions instead of running setuid root; if you must be privileged, "think especially hard" [L05/s31].
- Checking twice never closes a race window. Only making check and use atomic does (one statement, one handle, one lock) `[added]`.
- Timing: an early-exit comparison allows left-to-right recovery, often feasible locally or in a LAN [L03/s21-22]. Compare all characters (in practice, a constant-time library function); a length check still leaks the length `[added]`.
- Response time is also an oracle for user enumeration [L04 P2].
- Issue a new session ID at every authentication boundary [L03/s14]. Session state belongs on the server [L03/s18].
- Poor locking causes deadlock and therefore an availability problem [L03/s14]. In a single-threaded server, one crash is a full DoS [Lab 2].
- Attackers do not use the official client [L05/s14 notes]. Disabled buttons and client checks do not stop parallel or replayed requests.
- Confirmations must be bound to the current process and not be reusable (nonce per message, FunnyMoney R13). Use replay protection with nonces or sequence numbers [Exam Q5].
- The course does not teach database or business-logic check-then-act races, temp-file races or async interleaving. They are `[added]` here, built on the same TOCTOU reasoning.
- In-process locks (`synchronized`, `lock`, `Mutex`) do not protect state shared across processes, workers or replicas `[added]`.

## Boundaries
- **In scope:** correctness of interleavings and of state over time, in any language: shared state, atomicity of check-and-act in memory, files and databases, business-logic races, TOCTOU, temp files, timing side channels in secret comparisons, workflow state and replay, session renewal at authentication boundaries, deadlock and concurrency DoS.
- **Not here:**
  - Insecure randomness (`Random`, `Math.random`, `rand`) → CRYPTO. RACE-01 covers only the shared-state half of the course example.
  - Session cookie attributes, lifetime, token handling and JWT → SESS. RACE-09 is the Time-and-State pointer check; deduplicate with SESS.
  - Missing authorization on a step or object → AUTHZ. RACE-10 covers order, state, binding and replay of steps.
  - Brute-force throttling and lockout policy, and username enumeration via messages → AUTHN. RACE-05 covers only the atomicity of the counters; RACE-08 covers timing differences.
  - Path traversal and canonicalization → FILE. RACE-06/07 cover only the time window and symlink and temp-file handling.
  - CSRF → WEB.
  - Memory corruption caused by data races in native code (use-after-free, double free) → report once, here or under MEM-08, with a cross-reference.
  - Unbounded input causing resource exhaustion → VAL/MEM. RACE-13 covers locks, blocking and unbounded concurrency.
  - Timeouts and retry policy of outbound calls → ERR-15. Partial state left by an exception (rollback, compensation) → ERR-16; RACE-03/05 cover partial state caused by concurrency.
  - Token and session lifetime policy → SESS. RACE-15 covers how expiry and time windows are computed and compared.
- **Evidence:** auditors do not run load or race tests against the target. A finding is supported by the code path, the deployment's concurrency model and a concrete interleaving. Concurrent-request tests belong in the remediation's regression tests.
