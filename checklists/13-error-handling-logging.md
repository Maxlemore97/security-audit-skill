---
id: ERR
title: Error Handling, Logging & Monitoring
version: 1.1
partition: no            # cross-cutting: one auditor over the whole repo, also in partitioned runs
applies_when: always
course_refs: L03 K5 Error Handling (s15 + notes), K2 unchecked return values (s10), K6 null dereference / unreleased resources (s17); L04 P1 s.44 (no DB error details), P2 s.8 (generic login failure), P3 s.40/s.43 (Fortify/LLM error-config findings), App s.13-16 (verbose errors), App s.18-22 (insufficient attack protection); L06 Fail Securely (S06-12..14), DiD detect (S06-10/11), Separation of Privileges/logs (S06-18); L08 information leakage (error.html, 4 verbose properties, dev vs prod); L09 slides 11, 31, 34 (status codes, GlobalExceptionHandler); L10 STRIDE R / R* (slides 31-33), Library T2/T11, SSH R (slides 95-96), FunnyMoney R10; L11 NIST repudiation example (slides 17-18), OWASP RR intrusion detection (slides 23, 36); Lab 2 attack 2 + urlDecode; Lab 3.3; Lab 7; Lab 9; Exam Q1a, Q1b, Q3, Q6
standards: OWASP A10:2025 Mishandling of Exceptional Conditions; OWASP A02:2025 Security Misconfiguration (A05:2021); OWASP A09:2025 Security Logging and Alerting Failures (A09:2021); OWASP ASVS 5.0 V16 Security Logging and Error Handling (4.0 V7); OWASP API4:2023, API10:2023; CWE-209; CWE-497; CWE-215; CWE-636; CWE-248; CWE-390; CWE-396; CWE-252; CWE-476; CWE-204; CWE-778; CWE-532; CWE-117; CWE-460; CWE-755; CWE-1088; CWE-400; CWE-770
---

# Error Handling, Logging & Monitoring

## Mindset
The course treats Error Handling as Kingdom 5. Exceptions add "a second control flow", and "errors
are often not handled correctly or not at all" (L03/s15). An auditor sees four faces of the problem:

1. **Leakage.** Error messages show internal state or failed SQL to the attacker (L08: a 500 page
   revealed the whole `INSERT` statement).
2. **Robustness.** Ignored or unhandled errors crash the program. In Lab 2 an empty line killed the
   server.
3. **Fail securely.** "A failure must not compromise the security of the system." The `isAdmin = true`
   example in S06-12 shows how easily this breaks.
4. **Accountability.** Repudiation exists when "there's no evidence to link the action to the
   attacker" (L10). Logs are the evidence. They are also targets (R*) and can leak secrets themselves
   (Lab 7 prints the key).

The rule taught throughout is: generic message to the client, detail in the server-side log.
Standard error pages are only the second line of defence, so fix the code that throws (L08). Logging
without review is worth almost nothing: in the OWASP RR intrusion-detection factor, "logged without
review" scores 8 and "not logged" scores 9.

## Hunting method
1. **Read the error configuration per profile/environment.** This covers framework error properties,
   debug flags, env files, global error handlers and error templates, including the course's
   `_error.html` dev rename. See `reference/languages/<lang>.md` § "Error handling & logging".
2. **Enumerate exception handling.** List every `catch`/`except`/`rescue`/`recover`/`if err != nil`/
   `.catch(`. Grep for empty, broad and narrow catches. For each handler in security-relevant code
   (authn, authz, token/signature/MAC verification, payment, file and parsing code), write down the
   state after the handler: deny, abort, propagate, or continue. Also list outbound clients (HTTP, DB,
   cache, SMTP, SDKs) with their timeout and retry settings (ERR-15), and the transaction boundaries
   around multi-step writes (ERR-16).
3. **Trace what reaches the client on error paths.** This includes exception messages, stack traces,
   SQL, paths, versions, and existence/ownership hints. Compare the variants for oracles.
4. **Find raw-input parsing.** Look at index arithmetic, type conversions, decoders and protocol
   readers. Check that every exception type thrown there is handled, and check the process model
   (single-thread server, worker, goroutine) to judge whether a crash means DoS.
5. **Inventory logging.** Cover the logger setup, appenders, levels per profile and log destinations.
   Enumerate the security events and check each is logged with who/what/when/where/outcome. Grep the
   log statements for secrets and for untrusted data written without neutralization.
6. **Check log storage and detection.** Look at permissions, location, rotation, shipping to a
   separate host, and alerting hooks.
7. **Decide per check.** Logging and monitoring gaps are usually *design flaws*. Operational parts
   that live outside the repo (SIEM, log host) are `not_verified`, not `pass`.

## Checks

### ERR-01 — Fail-open behaviour in error and exception paths of security decisions

- **Classification:** Kingdom K5 Error Handling (violates the Fail Securely principle) · STRIDE E, S, T · CWE-636, CWE-280, CWE-390, CWE-478, CWE-484 · OWASP A10:2025 Mishandling of Exceptional Conditions, A06:2025 Insecure Design (A04:2021) / A07:2025 Authentication Failures (A07:2021) · a *bug*, or a *flaw* when the fallback is designed in.
- **Tier:** P1 — fail-open in security decisions, A10 core
- **Course:**
  - L06 S06-12 (verbatim example): `boolean isAdmin = true; try { isAdmin = doAdminLogin(); } catch (Exception ex) { log.write(ex.toString()); }`. Any error during login grants admin access. Fix: initialize to deny and grant only on explicit success.
  - S06-13: a spare firewall set to "let through everything".
  - S06-14: version downgrade and the card-imprinter fallback.
  - Lab 7 (reviewer observation): `HybridDecryption` records an invalid MAC/signature state but **still decrypts**, and `SLDecrypt` writes the plaintext.
  - Exam Q3: "if the authz check or a backend service errors, **deny**".
- **Applies when:** the code makes authentication, authorization, signature/MAC/token verification, payment, rate-limiting or input-validation decisions that can throw or fail.
  - Fail-open inside **authorization** decisions is AUTHZ-15. Report it there and reference ERR-01.
  - ERR-01 owns the other security decisions (authentication, token/signature/MAC/integrity verification, rate limiting, crypto/protocol fallbacks) and generic exception-path defaults.
- **Look for:**
  - Security flags initialized to *allow* (`isAdmin = true`, `authorized = 1`, `valid = True`) before a `try`.
  - `catch`/`except`/`rescue` blocks in auth, authz or verify code that only log or `pass` and then continue to the protected action, or that `return true`/`next()`.
  - Verification results computed but not enforced (status stored, processing continues).
  - Fallbacks when a dependency fails: auth server unreachable → allow; rate limiter or cache error → no limit; feature-flag service down → security feature off; `NoSuchAlgorithmException` → weaker algorithm (S06-14 downgrade); TLS error → retry with `verify=False` [added].
  - Error-path defaults that grant (a default role on exception, `getOrDefault(user, ADMIN)`).
  - `switch`/`match` on security-relevant values (role, token type, algorithm, status) without a denying `default`, or with fall-through between cases (CWE-478, CWE-484; A10:2025). Policy engines and role mappings by design → DESIGN-03 `[added]`.
  - Libraries whose error return values are truthy:
    - PHP `openssl_verify()` returns `-1` on error, and `if (openssl_verify(...))` treats it as valid [added];
    - Go `jwt.Parse` returns a token together with an `err` that is ignored, and `token.Valid` is never checked [added].
- **Language hints:**
  - Java: `boolean \w+ = true;` before `try`; `catch (Exception|Throwable|GeneralSecurityException|SignatureException|JwtException e)` near `verify(`, `checkAccess`, `isAdmin`, `login`; `return true;` inside a catch.
  - Node: `try { jwt.verify(t, k) } catch (e) { console.log(e) } next();`; `.catch(() => true)`; Express middleware calling `next()` on error instead of `next(err)` or responding 401.
  - Python: `except Exception: pass` around `verify(...)`; `except: return True`; `decorator` returning the wrapped view on exception.
  - PHP: `if (openssl_verify(...))`, `@` error suppression on checks, `catch (\Throwable $e) {}` around auth.
  - Go: `claims, _ := parse(tok)`, `if err != nil { log.Println(err) }` with no `return`.
  - C#: `catch { return true; }` in an `AuthorizationHandler`; `context.Succeed(...)` in a catch.
  - Ruby: `rescue => e; true`, `rescue StandardError; nil` before `unless forbidden?`.
- **Pass criteria:**
  - Every security decision defaults to deny (`false`/`null`/`DENY`) and grants only after explicit success.
  - Exceptions on these paths deny, abort or propagate to a handler that denies.
  - No fallback weakens security when a dependency fails, unless it is documented, risk-accepted and alerting.
  - Integrity failures stop processing before any output (Lab 7).
- **Verify before reporting:**
  - Does the catch leave the security context *unset*, so the request is still unauthenticated? The L09 JWT filter does this: "if anything fails, nothing is changed in the SecurityContext → treated as non-authenticated". That is fail-closed and correct.
  - Is the guarded action really reachable after the catch?
  - Can the attacker trigger the exception (malformed token, oversized input, unreachable dependency)? S06-14 notes the fallback is often attacker-triggerable.
- **Secure pattern:**
  ```java
  boolean isAdmin = false;
  try { isAdmin = doAdminLogin(); }
  catch (LoginException ex) { log.warn("admin login failed", ex); isAdmin = false; }   // deny on error
  ```
  For verification: `if (!macValid) throw new SecurityException("integrity check failed");` comes *before* decrypting or writing output.
- **Insufficient fixes / anti-patterns:**
  - "Keep things running at all costs" fallbacks (S06-13).
  - Logging the error and continuing.
  - Re-checking later in the UI only.
- **Rating hints:**
  - An attacker-triggerable fail-open on authn/authz = Critical/High (privilege escalation without credentials).
  - A fail-open that needs a rare infrastructure outage = Medium (lower likelihood, same impact).
  - A silent fail-closed (e.g. Lab 9 key loading swallows `IOException`, so encryption fails at runtime) is not a fail-open. Rate it under ERR-07.
- **Fix constraints (for remediation tasks):**
  - Legitimate users must still get in when everything works. Transient-failure behaviour may need a clear error (503) instead of allow.
  - Regression tests: force the exception (mock the dependency to throw), then expect deny/401/403/503 and no protected side effect.

### ERR-02 — Error details disclosed to clients (stack traces, exception messages, SQL, paths, versions)

- **Classification:** Kingdom K5 Error Handling (leakage of internal information) · STRIDE I · CWE-209, CWE-497, CWE-211 · OWASP A10:2025 Mishandling of Exceptional Conditions, A02:2025 Security Misconfiguration (A05:2021) · typically a *bug*.
- **Tier:** P1 — stack traces to clients, quick, common
- **Course:**
  - L03/s15: error messages "contain detailed internal information (system state, failed database queries, …)" that help attackers with subsequent attacks.
  - L08 (Marketplace v02): first name > 50 chars → HTTP 500 showing `DataIntegrityViolationException … SQL [INSERT INTO Purchase (...) VALUES (...)]` plus a stack trace. "Such an exception should never be leaked to the browser". Fix: catch `DataAccessException` in the repository and return a generic "Something went wrong, please try again later."
  - L04 P1 s.44: "Avoid disclosing detailed database error information".
  - L04 App s.15: verbose SQL errors confirm SQLi and reveal paths (`D:\INETPUB\...\GetRowsProc.asp, line 16`).
  - L04 P3 s.40 Fortify: "Debug traces can sometimes appear in non-obvious places (e.g. HTML comments)".
- **Applies when:** the application returns responses to untrusted clients (HTTP, RPC, CLI over the network, GraphQL, websockets).
- **Look for:**
  - Exception objects, messages, `toString()` or stack traces written into responses, templates, JSON bodies, headers or HTML comments.
  - SQL text, driver messages, file paths, hostnames, internal IPs, library versions or class names in error output.
  - Catch blocks that `return e.getMessage()` / `"" + e` (course crypto demos) or re-throw with request data concatenated into the message.
  - Validation messages echoing attacker strings (reflected content). L09 echoes `InvalidParameterException` text, which is fine only when constant or an `int`.
  - GraphQL/gRPC errors carrying internal details (`extensions.exception.stacktrace`, `status.Error(codes.Internal, err.Error())`) [added].
- **Language hints:**
  - Java: `e.printStackTrace(response.getWriter())`, `out.println(e)`, `@ExceptionHandler` returning `ex.getMessage()`/`ex.toString()`, `ResponseEntity.status(500).body(e.getMessage())`, JSP `<%= exception %>`, Thymeleaf error templates rendering `${trace}`/`${exception}`. Note: `e.printStackTrace()` without arguments goes to stderr, which is a log-hygiene issue, not a client leak, unless stderr reaches the response.
  - Node: `res.status(500).send(err)`, `res.json({error: err.message, stack: err.stack})`, `next(err)` reaching a dev error handler.
  - Python: `return str(e), 500`, `traceback.format_exc()` in a response, `jsonify(error=repr(e))`, Django/DRF `exception_handler` returning `str(exc)`.
  - PHP: `echo $e->getMessage()`, `die(mysqli_error($conn))`, `or die(mysql_error())`, `var_dump($e)`.
  - Go: `http.Error(w, err.Error(), 500)`, `c.JSON(500, gin.H{"error": err.Error()})`, `fmt.Fprintf(w, "%v", err)`.
  - C#: `return BadRequest(ex.ToString())`, `ProblemDetails.Detail = ex.Message`, `Response.Write(ex.StackTrace)`.
  - Ruby: `render plain: e.message`, `render json: { error: e.backtrace }`.
- **Pass criteria:**
  - Responses to clients contain only generic, user-meaningful messages (constants or validated user-facing text) and correct status codes.
  - Details (exception, stack, SQL, correlation data) are logged server-side, optionally with a correlation ID returned to the client [added].
- **Verify before reporting:**
  - Is the message a curated constant, e.g. a Bean Validation message (L09 `MethodArgumentNotValidException` → concatenated validation messages is acceptable)?
  - Is the endpoint admin-only or local-only? Leakage is still a finding, but with lower likelihood.
  - Does a later global handler replace the message before it reaches the client?
- **Secure pattern:** catch at the data-access/service boundary (L08: `catch (DataAccessException e) { return 0; }` → controller shows "Something went wrong, please try again later."), log the exception, and return a generic error through the central handler (ERR-06).
- **Insufficient fixes / anti-patterns:**
  - Relying only on the standard error page. It is "a second line of defense", and the root cause must be fixed (L08).
  - Hiding details only in the UI while the API response (seen in the proxy) still contains them. Lab 3.3 shows the API leaked what the UI masked.
- **Rating hints:**
  - Usually Low/Medium on its own (aids discovery; OWASP RR raises Ease of discovery).
  - High when it leaks secrets (credentials in connection errors), full SQL that makes a concurrent SQLi trivial, or session/token data.
  - Exam Q1b: fix injection before pure leakage or DoS.
- **Fix constraints (for remediation tasks):**
  - Keep status codes and JSON error shape (`{"error": "..."}`) that the clients parse.
  - Keep user-facing validation messages.
  - Regression tests: trigger a DB constraint violation and a malformed request, then assert the body contains no `Exception`, `at `, `SQL`, path or version strings and that the log does contain the detail.

### ERR-03 — Debug and development error settings active in production

- **Classification:** Kingdom K5 Error Handling / K* Environment (framework misconfiguration) · STRIDE I (E where debug consoles allow code execution) · CWE-215, CWE-209, CWE-489, CWE-1188 · OWASP A10:2025 Mishandling of Exceptional Conditions, A02:2025 Security Misconfiguration (A05:2021) · typically a *bug* (configuration).
- **Tier:** P1 — debug mode in production, frequently exploited
- **Course:**
  - L08: the vulnerable configuration was `spring.web.error.whitelabel.enabled=false`, `include-exception=true`, `include-message=always`, `include-stacktrace=always`. Best practice: during development rename `error.html` to `_error.html` and add these four lines, and "**Don't forget to remove the four lines and to rename the error templates … in production!**" The course's own v03–v06 and v07/Lab 9 code still ships this dev state (code observation), so check the production profile.
  - L09 slide 11: "make sense during development, but should be removed in production".
  - L04 P3 s.40/s.43: Fortify "System Information Leak: External" on `application.properties` (`server.error.include-stacktrace=always`); fix `=never`.
  - L04 App s.16: "suppress detailed error messages – only a standard error page, no matter what happened".
- **Applies when:** always. Every framework has a debug or verbose-error switch. Shares scope with CFG-01, which takes the configuration-toggle view. Report once and cross-reference. ERR-03 additionally owns dev-mode error templates and handlers wired in code (the `_error.html` rename, ungated developer pages).
- **Look for:**
  - Verbose error properties in the default or prod profile.
  - Debug flags on, or environment defaults that fall back to development when a variable is unset.
  - Renamed or missing error templates (`_error.html`, no `error.html`/`error/500.html` while whitelabel is disabled).
  - Interactive debuggers reachable from the network (Werkzeug debugger = code execution; Laravel Ignition with `APP_DEBUG=true`, CVE-2021-3129) [added].
  - Dev middleware registered unconditionally.
  - Containers or compose files for production that set development env values.
- **Language hints:**
  - Java: `spring.web.error.include-stacktrace|include-message|include-exception|include-binding-errors` (Spring Boot 4) and `server.error.include-*` (Boot 2/3) set to `always`, `on_param`/`on-param` or `true`; `whitelabel.enabled=false` without own templates; `debug=true`; Tomcat `showReport`/`showServerInfo` in the ErrorReportValve [added].
  - Node: Express default handler prints stacks unless `NODE_ENV=production`; `errorhandler()` middleware; `app.set('env', 'development')`.
  - Python: Django `DEBUG = True` (or `DEBUG = os.environ.get('DEBUG', True)`); Flask `app.run(debug=True)`, `FLASK_DEBUG=1`; FastAPI `FastAPI(debug=True)`; `PROPAGATE_EXCEPTIONS`.
  - PHP: `display_errors=On`, `ini_set('display_errors', '1')`, `error_reporting(E_ALL)` with display on, Laravel `APP_DEBUG=true`, Symfony `APP_ENV=dev`, Xdebug in prod images.
  - Go: no framework default. Look for `debug` flags that switch error rendering, and Gin handlers returning `err.Error()` in debug mode.
  - C#: `app.UseDeveloperExceptionPage()` not gated by `env.IsDevelopment()`, `ASPNETCORE_ENVIRONMENT=Development` in prod config, `<customErrors mode="Off"/>`, `<compilation debug="true"/>`, `IncludeExceptionDetails`.
  - Ruby: `config.consider_all_requests_local = true` in `production.rb`, `web-console`/`better_errors` outside the development group.
- **Pass criteria:**
  - The production configuration (the default when no profile is set) disables all verbose error output and debuggers.
  - Generic error pages exist under the framework's expected names.
  - Dev settings live only in explicitly dev-only profiles or files that are not deployed.
- **Verify before reporting:**
  - Which profile or env is active in production (Dockerfile `ENV`, k8s manifests, `application-prod.properties`, `.env.production`)? If it cannot be determined, report `partial`/`not_verified` and name the dev-only file.
  - `on_param` still leaks when the client adds `?trace=true` (or the version's equivalent).
- **Secure pattern:** remove the four lines in prod (defaults: whitelabel on, `include-exception=false`, `include-message=never`, `include-stacktrace=never`). Ship `templates/error.html` + `error/404.html`/`500.html` ("Something went wrong, please try again later."). Gate dev middleware behind an explicit dev-only check that defaults to off.
- **Insufficient fixes / anti-patterns:**
  - Disabling whitelabel without your own error page (falls back to the app-server page with version info, L08 Tomcat "HTTP Status 404" page).
  - Defaulting to debug when the env variable is missing.
  - Relying on developers "remembering" to switch.
- **Rating hints:**
  - Interactive debugger or console exposed = Critical (RCE).
  - Stack traces and SQL on every error = Medium (systematic leak, automated discovery).
  - Dev profile present but provably unused in production = Info/Low (hardening; remind of the L08 checklist).
- **Fix constraints (for remediation tasks):**
  - Keep the developer experience: move verbose settings to a dev profile instead of deleting them.
  - Regression tests: start with the prod profile, request a non-existing URL and an erroring endpoint, then assert a generic page with no stack, version or SQL text.

### ERR-04 — Sensitive data in logs and debug output

- **Classification:** Kingdom K5 Error Handling / K3 Security Features (privacy violation) · STRIDE I · CWE-532, CWE-312, CWE-215 · OWASP A09:2025 Security Logging and Alerting Failures (A09:2021) · typically a *bug*. It is a *flaw* if the logging design captures full requests.
- **Tier:** P1 — secrets in logs (shared with DATA-11)
- **Course:**
  - Lab 7: `SLDecrypt` prints the secret key and IV (`"Key: " + Helpers.asHex(...)`), which is information disclosure outside the lab.
  - L10 FunnyMoney requirement R10: "Sensitive data must not be logged on the device (credentials, payment data, account information, …)". Threat T10: requests logged to Logcat, so "logging this for diagnostics makes no sense, because developers would see sensitive data".
  - L08: never send credentials via GET, because "servers often log requested URLs".
  - L04 P2 s.3: session IDs in URLs end up in logs.
- **Applies when:** always.
  - Shares scope with DATA-11, which takes the data-exposure view. Report each leaked value once and cross-reference the other id.
  - ERR-04 additionally owns the logging *configuration* causes: request-detail and bind-parameter logging, debug levels in prod, missing redaction filters.
  - The pure verbosity toggles are also CFG-02, so cross-reference.
- **Look for:**
  - Log, print or debug statements containing passwords, password hashes, session IDs, JWTs/bearer tokens, API keys, private/secret keys (`getEncoded()`, hex/base64 dumps), card numbers/CVV, personal data, reset tokens or OTPs.
  - Whole-request logging: bodies, headers including `Authorization`/`Cookie`, query strings carrying tokens.
  - Exception messages that embed secrets (connection strings with passwords).
  - ORM/SQL logging with bound parameter values.
  - Client-side logs (`console.log`, Android `Log.d`, `NSLog`) of tokens or responses.
  - Debug levels for HTTP/security packages in prod config.
- **Language hints:**
  - Java: `log.info/debug("…{}", password|token|request)`, `System.out.println(key)`, `spring.mvc.log-request-details=true`, `CommonsRequestLoggingFilter.setIncludePayload/IncludeHeaders(true)`, `logging.level.org.springframework.security=DEBUG|TRACE`, Hibernate bind logging (`org.hibernate.orm.jdbc.bind=TRACE` / `org.hibernate.type.descriptor.sql=TRACE`).
  - Node: `console.log(req.body)`, `console.log(req.headers)`, morgan logging `:url` with tokens in the query, axios interceptors logging `config.headers`, missing pino `redact`.
  - Python: `logging.debug(f"login {user} {password}")`, `print(request.json)`, `http.client.HTTPConnection.debuglevel = 1`.
  - PHP: `error_log(print_r($_POST, true))`, Monolog context with `$request->all()`.
  - Go: `log.Printf("%+v", req)`, `httputil.DumpRequest(r, true)` logged.
  - C#: `_logger.LogInformation("{@Request}", request)` (Serilog destructuring), `app.UseHttpLogging()` with `HttpLoggingFields.All`/`RequestBody`.
  - Ruby: Rails `filter_parameters` missing `:password, :token, :secret, :card`; `Rails.logger.info(params.inspect)`.
- **Pass criteria:**
  - No secrets or sensitive personal/payment data in any log or debug output, in any environment that handles real data.
  - Framework filters/redaction (`filter_parameters`, pino `redact`, Logback masking, Serilog destructuring policies) cover credentials and tokens.
  - Request-detail and bind-parameter logging is off in prod.
- **Verify before reporting:**
  - Is the logged variable really sensitive (e.g. `passwordPolicy` vs `password`)?
  - Is the statement dev-only (behind a dev profile)? It is still Low if it could leak with real data.
  - Is the value masked (`****1234`)?
- **Secure pattern:** log identifiers, not secrets (`user=alice result=FAILED reason=BAD_CREDENTIALS`), plus central redaction and parameter filtering. Keys and tokens are never logged. Use a fingerprint or prefix only if needed for correlation [added].
- **Insufficient fixes / anti-patterns:**
  - Encrypting the logs with a hard-coded key (FunnyMoney T5/T10 combination).
  - Restricting log access while continuing to log secrets.
  - Dev-only `println` left in code paths that run in prod (Lab 7).
- **Rating hints:**
  - Keys, passwords or tokens in logs that many people or systems can read = High (impersonation, decryption). Payment/PII = High plus non-compliance and privacy factors (OWASP RR).
  - Limited exposure (local dev log) = Low.
- **Fix constraints (for remediation tasks):**
  - Keep enough context for debugging (user ID, request ID, error class).
  - Don't remove security-event logging (ERR-11) while scrubbing.
  - Regression tests: run a login and a payment, then grep the captured logs for the test password, token and card number. None may be present.

### ERR-05 — Unhandled exceptions on malformed input crash the service (DoS)

- **Classification:** Kingdom K5 Error Handling (robustness) / K6 Code Quality (null dereference) · STRIDE D · CWE-248, CWE-755, CWE-476, CWE-20, CWE-369 · OWASP A10:2025 Mishandling of Exceptional Conditions, A06:2025 Insecure Design (A04:2021) · typically a *bug*.
- **Tier:** P2 — crash on malformed input, availability
- **Course:**
  - Lab 2 attack 2: an empty request `"\n"` makes `readLine()` return `""`, `indexOf(' ')` returns `-1`, and `substring(0, -1)` throws `StringIndexOutOfBoundsException`. `processRequest` catches only `IOException`, so the single-threaded server dies.
  - Fix: validate the input shape first with a whitelist regex (`^(GET|PUT|SYSTEM) [\x21-\x7E][\x20-\x7E]*$`) and respond `NOK`. "Just catch the exception" is rejected in favour of validating first.
  - Lab 2 extract (added caveat): `URLDecoder.decode` throws `IllegalArgumentException` on a malformed `%`, but `urlDecode` only catches `UnsupportedEncodingException`.
  - Lab 9 (added): the JWT filter catches only `MalformedJwtException | SignatureException | ExpiredJwtException`, so `UnsupportedJwtException`/`IllegalArgumentException` escape.
  - L03/s17: null dereference → termination (availability).
  - Lab 2 final verification: a thrown tester exception means the fix is incomplete.
- **Applies when:** the code parses untrusted input (protocol readers, custom parsers, decoders, type conversions, indexing) or runs long-lived processes (servers, workers, consumers).
  - A missing input-shape check as the root cause is VAL-12.
  - ERR-05 owns the exception-handling causes: catch narrower than what is thrown, no per-request/connection boundary handler, crash propagation from async code, threads or goroutines, and resources not released on error.
  - Report one crash once and cross-reference.
- **Look for:**
  - Index or substring arithmetic and conversions on raw input without a prior shape check: `substring`, `split(...)[n]`, `charAt`, `parseInt`, `Integer.valueOf`, `JSON.parse`, type assertions.
  - Catch clauses **narrower** than what the body throws: only `IOException` around parsing that throws `RuntimeException`s; only some JWT exceptions.
  - Single-threaded accept loops or worker loops without a per-iteration catch.
  - Async handlers without error propagation: Express 4 `async` routes without try/catch or a wrapper (a rejection crashes Node ≥ 15); `async void` in C#; goroutines without `recover` (a panic kills the whole process; `net/http` recovers only the handler goroutine).
  - Stream or EventEmitter `'error'` events without listeners (Node).
  - Null results dereferenced (`map.get(k).x`, `findById(id).get()`, `getParameter(...).length()`).
  - Resources not released on exception paths (K6 unreleased resources): streams, DB connections, file handles exhausted after repeated errors.
  - Division or modulo by untrusted values: Java `ArithmeticException`, Python `ZeroDivisionError`, Go integer-divide panic, C# `DivideByZeroException` (CWE-369; A10:2025) `[added]`.
- **Language hints:**
  - Java: `catch (IOException e)` around `substring/indexOf/Integer.parseInt/URLDecoder.decode`; `Thread` without `UncaughtExceptionHandler`; `new FileInputStream` without try-with-resources.
  - Node: `app.get('/x', async (req, res) => { … await … })` without try/catch in Express 4; `JSON.parse(body)` outside try; `stream.pipe()` without `on('error')`; `process.on('uncaughtException', () => {})` that keeps running in a corrupted state.
  - Python: custom `socketserver`/asyncio loops without `try/except` per connection; `asyncio.create_task` exceptions never retrieved.
  - PHP: a fatal error kills only the request (low impact), except in long-running workers (Swoole/ReactPHP/queues).
  - Go: `x.(T)` without `, ok`; index out of range; nil map write; `go func(){…}()` without `defer recover()`.
  - C#: `int.Parse(input)`; `async void` handlers; unobserved task exceptions in background services (`BackgroundService` stops the host since .NET 6).
  - Ruby: `Thread.new` with `abort_on_exception = true`; `Integer(params[:x])` in a worker loop.
- **Pass criteria:**
  - Input shape is validated before parsing.
  - Every exception type the parsing can throw is handled per request or connection and turned into an error response.
  - Long-lived loops and background tasks survive individual failures.
  - Resources are released in `finally`/`with`/`defer`/try-with-resources.
- **Verify before reporting:**
  - Do web frameworks turn per-request exceptions into a 500 while the process survives? Then impact is Low (noise or leakage → ERR-02/06), not DoS. Report DoS only when the process, thread pool or worker actually dies or locks up.
  - Can the input really reach the parser unauthenticated?
- **Secure pattern:** validate first (Lab 2 `validateFirstLineOfRequest`), then catch the specific runtime exceptions at the connection/request boundary → `NOK`/400, with a last-resort handler per connection that logs and keeps the server alive.
- **Insufficient fixes / anti-patterns:**
  - Catching only the exception seen in the test (Lab 2: other inputs throw others).
  - A global `catch (Throwable)` that hides `OutOfMemoryError` and continues.
  - Restarting via a supervisor as the "fix" (the attacker repeats the request).
- **Rating hints:**
  - Unauthenticated single request kills the service = High (availability; Lab 2).
  - Requires authentication or only kills one worker of many = Medium/Low.
  - Exam Q1b: prioritize confidentiality/integrity issues (SQLi) over crash-only DoS.
- **Fix constraints (for remediation tasks):**
  - Valid requests must behave exactly as before. Use error responses consistent with the protocol (`NOK`, 400).
  - Regression tests: empty line, missing separator, malformed `%`, wrong JSON types, unsupported token type. The server answers with an error and keeps serving the next valid request.

### ERR-06 — Central error handling and correct HTTP status semantics without detail leakage

- **Classification:** Kingdom K5 Error Handling · STRIDE I, D · CWE-755, CWE-209, CWE-544 · OWASP A10:2025 Mishandling of Exceptional Conditions, A02:2025 Security Misconfiguration (A05:2021) · a *flaw* if there is no central handling, a *bug* for wrong mappings.
- **Tier:** P2 — central handler and status mapping, ASVS L2
- **Course:**
  - L08: `templates/error.html` (and `error/404.html`, `error/500.html`) renders for all errors: `<h1>Error</h1><p>Something went wrong, please try again later.</p>`. A second line of defence.
  - L09 slide 31: **401** = protected resource without a valid token; **403** = authenticated but wrong role; **400** = bad data (wrong credentials, failed validation); **500** = everything else (generic). The default "any exception → 403 without body" is "not a security problem" but unclean.
  - L09 slide 34: `@RestControllerAdvice GlobalExceptionHandler` with specific 400 handlers, `MethodArgumentTypeMismatchException` → generic "Invalid data received." (does not echo input), and a **catch-all `@ExceptionHandler(Exception.class)` → 500 "Something went wrong, please try again later."**. `CustomAuthenticationEntryPoint` → 401 `{"error":"Authentication required."}`, `CustomAccessDeniedHandler` → 403 `{"error":"Access denied."}`.
  - Lab 9: `AccessDeniedException` thrown in a controller must be mapped in the advice, otherwise the catch-all turns it into a 500.
- **Applies when:** the application serves HTTP or a comparable request/response protocol.
- **Look for:**
  - No global/catch-all handler, so the framework's default or app-server page is shown.
  - Handlers mapping security failures to the wrong status: an authorization failure as 500 or 200 with an error body; authentication vs authorization confused (401 vs 403); validation as 500.
  - Error responses with inconsistent shapes per endpoint (some leak, some don't).
  - Missing `AuthenticationEntryPoint`/`AccessDeniedHandler` (or equivalents) for APIs.
  - Error handlers registered in the wrong order or position (Express error middleware before the routes; Flask handler only for `HTTPException`).
  - Errors signalled with 2xx so that clients and monitoring miss them [added].
- **Language hints:**
  - Java: `@RestControllerAdvice`/`@ControllerAdvice` + `@ExceptionHandler(Exception.class)`, `ResponseEntityExceptionHandler`, `.exceptionHandling(e -> e.authenticationEntryPoint(...).accessDeniedHandler(...))`, `templates/error.html`, `ErrorController`.
  - Node: final `app.use((err, req, res, next) => res.status(code).json({error: "..."}))` registered after all routes; Express 5 or an async wrapper for promise errors.
  - Python: Flask `@app.errorhandler(Exception)` / `errorhandler(404/500)`; Django `handler404/handler500` + `500.html`; DRF `EXCEPTION_HANDLER`; FastAPI `@app.exception_handler(Exception)`.
  - PHP: `set_exception_handler`, `set_error_handler`, framework `Handler::render` (Laravel), Symfony `ErrorController`.
  - Go: recovery middleware (`defer func(){ if r := recover(); r != nil { http.Error(w, "internal error", 500) } }()`), central `writeError(w, status, msg)`.
  - C#: `app.UseExceptionHandler("/error")`, `UseStatusCodePages`, `IExceptionHandler` (.NET 8), ProblemDetails without `Detail = ex.Message`.
  - Ruby: `rescue_from StandardError`, `config.exceptions_app`, `public/500.html`.
- **Pass criteria:**
  - One central mechanism produces all error responses.
  - Known errors map to 400/401/403/404 with short, non-sensitive messages. Everything else gets a generic 500.
  - Authentication and authorization failures are distinguishable (401 vs 403) where the API contract needs it.
  - No path bypasses the handler (filters, async code, background-thread callbacks).
- **Verify before reporting:**
  - Does the framework default already provide a generic page (e.g. Spring whitelabel with defaults)? Then report missing custom handling only as Low, unless leakage occurs.
  - Check filter-level errors (security filters run before controllers) separately from controller errors.
- **Secure pattern:** as taught in L09. Specific handlers for expected exceptions + a catch-all with a constant message + log with stack server-side. Constant messages; echo validated values only (e.g. `int` IDs).
- **Insufficient fixes / anti-patterns:**
  - Per-controller try/catch with ad-hoc messages (inconsistent; Keep Security Simple, S06-23: implement once, centrally).
  - A catch-all that returns `e.getMessage()`.
- **Rating hints:** usually Low/Medium. Raise it if missing central handling causes the leaks in ERR-02 or the crashes in ERR-05 (report the root cause here and reference it).
- **Fix constraints (for remediation tasks):**
  - Keep existing status codes and body shapes that clients rely on (e.g. SPA checks `status === 401` to redirect to login).
  - Change only non-compliant mappings, and document contract changes.
  - Regression tests per class: unauthenticated → 401, wrong role → 403, invalid body → 400, unknown route → 404, forced exception → 500 generic.

### ERR-07 — Empty catch blocks and silently swallowed errors

- **Classification:** Kingdom K5 Error Handling (empty catch block) · STRIDE D, T (inconsistent state), E (if the security step is silently skipped) · CWE-1069, CWE-390 · OWASP A10:2025 Mishandling of Exceptional Conditions, A09:2025 Security Logging and Alerting Failures (A09:2021) · typically a *bug*.
- **Tier:** P2 — swallowed errors need impact tracing
- **Course:**
  - L03/s15: "Ignoring exceptions may result in unexpected program behavior (similar to ignoring return values → program may crash / availability problems)".
  - L08 v06 `URLConverter`: `try { return URLDecoder.decode(data, "UTF-8"); } catch (UnsupportedEncodingException e) {}` → returns `""`.
  - Lab 9 (reviewer note): the static initializer loading the AES key swallows `IOException` ("Do nothing"), so `keySpec` is null and encryption fails later at runtime. That is fail-closed, but silent at startup.
- **Applies when:** always.
- **Look for:**
  - Empty handlers or handlers with only a comment.
  - Handlers that only `print`, which in practice is invisible in production.
  - Errors converted to default values that change meaning (`return ""`, `return 0`, `return null`, `return []`) on security-relevant paths: key loading, signature checks, audit writes, permission changes, sanitizers returning the raw input on error.
  - Suppression operators.
- **Language hints:**
  - Java: regex `catch\s*\([^)]*\)\s*\{\s*(//[^\n]*)?\s*\}`.
  - Python: `except[^:]*:\s*(pass|\.\.\.)`, `contextlib.suppress(Exception)`.
  - JS/TS: `catch\s*(\(\w*\))?\s*\{\s*\}`, `.catch(() => {})`, `.catch(noop)`.
  - PHP: the `@` operator, `catch (\Exception $e) {}`.
  - Go: `_ = err`, `if err != nil {}`, ignored `err` from `Close()` on written files.
  - C#: `catch { }`, `catch (Exception) { }`.
  - Ruby: `rescue nil`, `rescue => e; end`.
  - VB: `On Error Resume Next`.
- **Pass criteria:**
  - Every handler either recovers meaningfully (documented why it is safe), or logs and propagates / returns an explicit failure that callers check.
  - No security-relevant step can fail silently.
- **Verify before reporting:**
  - Some empty catches are legitimate and documented: an `InterruptedException` re-interrupt pattern, a best-effort `close()` after a successful read, an optional feature probe. Report them only if security or availability depends on them.
  - Look at the caller: does it treat the default value as failure?
- **Secure pattern:** `catch (IOException e) { log.error("key load failed", e); throw new IllegalStateException("crypto unavailable", e); }`. Fail fast at startup for missing keys or config instead of failing later.
- **Insufficient fixes / anti-patterns:**
  - Adding `e.printStackTrace()` (goes to stderr, not to monitoring).
  - Logging inside the catch and then continuing as if successful on a security path (that is ERR-01).
- **Rating hints:**
  - Usually Low/Medium (robustness, hidden failures).
  - High if the swallowed error skips a security control (sanitizer returns the raw input, a missed audit write) — then classify under ERR-01 or ERR-11 as well.
- **Fix constraints (for remediation tasks):**
  - Changing swallow → throw can alter control flow, so check callers and add handling there.
  - Regression tests: force the exception and assert it is logged and the operation reports failure.

### ERR-08 — Overly broad catch hides distinct failures

- **Classification:** Kingdom K5 Error Handling (overly broad catch) · STRIDE D, E (when a security exception is "handled" like a benign one) · CWE-396, CWE-397 · OWASP A10:2025 Mishandling of Exceptional Conditions, A06:2025 Insecure Design (A04:2021) · typically a *bug*.
- **Tier:** P2 — broad catch hiding security exceptions
- **Course:**
  - L03/s15 notes: catching the base class (Java `Exception`) means that when the try block is later extended, newly thrown exceptions "are already «handled» by the existing catch block" and "might not get the attention they should get". They may need very different treatment.
  - S06-12: the fail-open example uses `catch (Exception ex)`.
- **Applies when:** always.
- **Look for:**
  - `catch (Exception|Throwable|RuntimeException)`, bare `except:`/`except Exception`, `catch (...)`, `rescue => e` (all `StandardError`) or `rescue Exception` **inside business or security logic** where different exceptions need different outcomes (e.g. `SignatureException` vs `IOException`, `AccessDeniedException` vs DB error).
  - Catching `NullPointerException` to hide bugs [added]. Catching `Error`/`Throwable` (incl. `OutOfMemoryError`, `StackOverflowError`) and continuing.
  - `throws Exception` declarations that prevent callers from distinguishing failures [added].
- **Language hints:**
  - Java: regex `catch\s*\(\s*(final\s+)?(Exception|Throwable|RuntimeException|Error)\b`.
  - Python: `except\s*:`, `except\s+(Base)?Exception\b`.
  - C#: `catch\s*(\(Exception\b[^)]*\))?\s*\{`.
  - C++: `catch\s*\(\.\.\.\)`.
  - Ruby: `rescue\s*(=>|$)`, `rescue Exception`.
  - JS has untyped catch, so look for missing `instanceof` discrimination where different handling is needed.
  - Go: `recover()` that swallows every panic inside library code.
- **Pass criteria:**
  - Inside business or security logic, handlers catch specific types and handle each appropriately.
  - Broad catches exist only at boundaries (request/connection/job), where they log and return a generic error, as L09's catch-all `@ExceptionHandler(Exception.class)` does.
- **Verify before reporting:**
  - Is the broad catch the *top-level* boundary handler? That is the recommended pattern (L09), not a finding.
  - Does the broad catch re-throw or deny? Then the risk is mostly maintainability (Info/Low).
- **Secure pattern:** `catch (SignatureException | ExpiredJwtException e) { return unauthenticated(); } catch (IOException e) { throw new ServiceUnavailable(e); }` plus a boundary catch-all → generic 500.
- **Insufficient fixes / anti-patterns:** replacing `Exception` with a long multi-catch that still handles everything the same way.
- **Rating hints:** Low by itself. Medium/High when it produces fail-open (ERR-01) or hides security exceptions. Then report under ERR-01 and reference this check.
- **Fix constraints (for remediation tasks):** preserve current responses for expected exceptions. New uncaught exceptions must reach the central handler (ERR-06), not crash the process (ERR-05). Regression tests per exception type.

### ERR-09 — Unchecked return values and unhandled null results (non-C code)

- **Classification:** Kingdom K2 API Abuse (unchecked return values, L03/s10) / K6 Code Quality (null dereference, L03/s17) · STRIDE D, T, E · CWE-252, CWE-253, CWE-476, CWE-690 · OWASP A10:2025 Mishandling of Exceptional Conditions, A06:2025 Insecure Design (A04:2021) · typically a *bug*.
- **Tier:** P2 — unchecked returns in managed code
- **Course:**
  - L03/s10: "Ignoring the return value of a function means that unexpected situations will be overlooked during runtime". The typical root cause of a null dereference → crash (L03/s17 notes).
  - Lab 7 (reviewer note): `FileHeader.decode` ignores `read()` returning `-1` (→ `new byte[-1]`) and ignores partial reads.
  - L08: `@Pattern` returns true for `null`, so `@NotNull` is needed. Custom validators must handle `null`.
- **Applies when:** always for managed languages. For C/C++ memory APIs, see MEM.
- **Look for:** **only security-relevant cases**, i.e. where the ignored failure changes a security decision, integrity or availability:
  - Permission and file-state calls ignored: Java `setReadOnly()`, `setWritable/Readable/Executable()`, `delete()` (temp files with secrets), `mkdirs()`, `renameTo()`, `createNewFile()` (used as a lock).
  - Partial-read counts ignored: `InputStream.read(buf)`, Go `r.Read`, Python `sock.recv`.
  - Verification functions whose result is not used. `MessageDigest.isEqual(...)` called but the result is ignored [added].
  - Subprocess exit codes ignored (Python `subprocess.run` without `check=True`, `Process.waitFor()`).
  - Go `err` ignored (`x, _ := f()`, `_ = f.Close()` on writes, `defer f.Close()` on writable files).
  - Node callbacks ignoring `err`, floating promises (missing `await`) [added].
  - PHP `false` vs `0` confusion: `strpos(...) == 0` in containment checks [added].
  - C# `int.TryParse` result ignored, so 0 is used.
  - Null results dereferenced in request handling: `Map.get(...)`, `Optional.get()`, `findById(...)` without a check, `getParameter(...)` used directly.
- **Language hints:**
  - Java: SpotBugs `RV_RETURN_VALUE_IGNORED*`, `NP_*` detectors; Error Prone `CheckReturnValue`.
  - Go: `errcheck`, `staticcheck SA*`, `ineffassign`.
  - JS/TS: `@typescript-eslint/no-floating-promises`.
  - Python: `ruff`/`pylint` (e.g. `subprocess-run-check`).
  - C#: CA1806 (do not ignore method results).
  - PHP: Psalm/PHPStan strict comparison rules.
  - Ruby: RuboCop `Lint/` cops.
- **Pass criteria:** security-relevant return values and errors are checked and lead to explicit failure handling (fail securely, ERR-01). Nullable results from lookups are checked before use, and missing objects map to 404/400 (L08: deleted-in-meantime IDs → null check → ignored safely).
- **Verify before reporting:**
  - Language semantics: Java NIO `Files.delete` throws instead of returning `false`.
  - Is the ignored result irrelevant? Not every ignored `delete()` matters.
  - Only report null dereferences that an attacker can trigger, or that crash a long-lived process (K6 null dereference only when security-relevant).
- **Secure pattern:**
  ```java
  if (!keyFile.setReadable(false, false) || !keyFile.setReadable(true, true)) throw new IOException("cannot restrict key file");
  ```
  Use `readNBytes`/`readFully` for exact reads. Use `subprocess.run(..., check=True)`. Use `if err != nil { return err }`.
- **Insufficient fixes / anti-patterns:** wrapping in `try/catch` and ignoring (ERR-07). Using a default value that grants access.
- **Rating hints:**
  - Usually Low/Medium.
  - High when the ignored result is a verification or permission step (signature result not used; `strpos == 0` containment bypass → FILE-03).
  - Attacker-triggered null dereference that kills a single-process server = see ERR-05.
- **Fix constraints (for remediation tasks):** decide what the failure should do (abort, retry, 4xx/5xx) without changing success behaviour. Regression tests that simulate the failure (mock returns `false`/`-1`/`null`).

### ERR-10 — Error responses act as oracles (distinguishable failures)

- **Classification:** Kingdom K5 Error Handling (leakage via error behaviour) · STRIDE I · CWE-204, CWE-203, CWE-209 · OWASP A06:2025 Insecure Design (A04:2021) / A07:2025 Authentication Failures (A07:2021) · typically a *bug*.
- **Tier:** P2 — error oracles need response comparison
- **Course:**
  - Lab 3.3 (blind SQLi): the API returns `Invalid user or password` when a row was found and `Error during login` when none was found. The UI showed the same text for both, but the **API response differed**, which gave a boolean oracle. Fix: generic, identical error responses.
  - L04 P2 s.8 / Lab 4.2: generic login failure "login not successful, please try again" with no differences in content, status, length or timing.
  - L04 P3 s.40 (Fortify): "an «Access Denied» message can reveal that a file or user exists".
  - L09 (added pitfall): 400 "does not exist" vs 403 "not your object" allows ID enumeration.
  - Lab 8 Ch3: the "not found" branch returned a directory listing.
- **Applies when:** the application returns different errors for failure causes the attacker should not be able to distinguish (existence of users, objects or files; validity stage of a token or ciphertext; query truth values).
- **Look for:**
  - Distinct messages, status codes, response lengths, headers or redirect targets for "unknown user" vs "wrong password", "not found" vs "forbidden" (on objects the caller may not know about), "file missing" vs "permission denied", "bad padding" vs "bad MAC" [added].
  - Error text depending on the result of an injectable query.
  - Early returns that skip expensive work (password hash, MAC check), which creates timing oracles.
  - Different error *paths*: one branch throws a 500 (exception) and the other returns a 401.
- **Language hints:**
  - Java: `UsernameNotFoundException` messages surfaced to clients (Spring hides them by default via `hideUserNotFoundExceptions=true`), different `BadPaddingException` vs `AEADBadTagException` handling.
  - Node: `if (!user) return res.status(404)…; if (!ok) return res.status(401)…`.
  - Python: Django `authenticate` returns `None` uniformly (good); custom views often split the cases.
  - PHP: `mysqli_num_rows(...) == 0 ? "no such user" : "wrong password"`.
  - Go: `errors.Is(err, sql.ErrNoRows)` mapped to a distinct response.
  - C#: `SignInResult.IsNotAllowed/IsLockedOut` messages.
  - Ruby: Devise `paranoid = false` (the default) reveals account existence in password-reset/unlock flows [added].
- **Pass criteria:**
  - Failure causes that must stay secret produce identical status, body and (approximately) timing.
  - Object access by unknown or unauthorized IDs returns the same response (often 404 for both).
  - Crypto failures return one uniform error.
- **Verify before reporting:**
  - Is the information actually secret? Public usernames (forums) or IDs the caller already knows lower the impact.
  - Is the difference intended by the spec? Lab 9 required the existence-then-ownership order. Report it as Low with a note.
  - Is it compensated by rate limiting (AUTH module)?
- **Secure pattern:** one generic failure response per operation. Perform the same work on all paths (e.g. hash a dummy password when the user does not exist) [added]. Map "not yours" to 404 where existence is sensitive.
- **Insufficient fixes / anti-patterns:**
  - Unifying the UI text while the API still differs (Lab 3.3).
  - Same message but different status or length (Lab 4.2: status/length/timing outliers in Intruder).
- **Rating hints:**
  - Oracle that enables data extraction (blind SQLi, padding oracle) = rated with the underlying vulnerability (High/Critical).
  - Username or object enumeration = Medium/Low depending on what it enables (online guessing, IDOR targeting).
- **Fix constraints (for remediation tasks):**
  - Clients and UX may rely on specific messages, so coordinate (e.g. keep a 404 for "your own object was deleted" if needed).
  - Regression tests: compare responses for an existing vs non-existing user or object. Status, body and length must be identical.

### ERR-11 — Security event logging for accountability and non-repudiation

- **Classification:** Kingdom K5 Error Handling (logging) / K3 Security Features · STRIDE R · CWE-778, CWE-223, CWE-779 · OWASP A09:2025 Security Logging and Alerting Failures (A09:2021) · typically a *flaw* (missing requirement or control).
- **Tier:** P2 — security event logging, ASVS L2
- **Course:**
  - L10 STRIDE R (slides 31–33): repudiation "exists if an attacker can deny having performed an action because there's no evidence to link the action to the attacker". Example: an e-banking admin raises his own balance and deletes the log traces.
  - Entity-level repudiation means "fundamental logging problems (no logging at all, no timestamps, shared accounts)".
  - L10 Library: security goal «Any system activity is logged and can be linked to the user that carried out the activity». T2: librarians share one account, so actions can't be attributed (**vulnerability**).
  - L11 slides 17–18: accountants change salary data and deny it, with **no logging or auditing** of changes → risk Medium.
  - L06 S06-10/11: detect by monitoring logs for failed logins.
  - L04 App s.21: log "impossible" requests.
  - IAS Octave (L01): accountability, non-repudiation, auditability.
- **Applies when:** the application has users, privileged functions, or changes valuable data. That is almost always.
- **Look for:** whether these events are logged at all, and with which fields:
  - authentication success **and** failure (including throttling/blocked events), logout, token issuance and refresh;
  - access-control failures (401/403), CSRF failures, input-validation failures that the legitimate UI cannot produce;
  - admin actions (user/role management, deletes; Marketplace `deletepurchase`), changes to critical business data (salary, price, payout, limits), password, 2FA and recovery changes;
  - crypto/integrity failures (invalid MAC/signature/JWT) and data exports.

  Required fields: **who** (authenticated principal from the session/token, never a client-supplied name), **what** (event type, object ID, old/new value where appropriate, excluding secrets), **when** (timestamp with time zone), **where** (source IP via a trusted proxy chain, endpoint, request/correlation ID), **outcome**.
  - Shared or generic accounts. Background jobs acting without an identity.
  - Audit records written outside the transaction (the change succeeds, the audit write fails silently → ERR-07).
  - `System.out.println`/`print` used instead of a logger.
  - Timestamps without a time zone: they must be UTC or carry an explicit offset (ASVS 5.0 16.2.2) `[added]`.
  - Failures of security controls themselves not logged: backend TLS handshake errors, decryption or MAC failures, key-loading errors (16.3.4) `[added]`.
  - At higher assurance (ASVS L3): every authorization decision and every read of sensitive data, not only failures (16.3.2) `[added]`.
  - Inconsistent event names. A shared vocabulary such as the OWASP Logging Vocabulary (`authn_login_fail`, `authz_fail`, `crypt_decrypt_fail`, `sensitive_read`) makes alerting possible. Projects hosting MCP servers or tool-calling LLMs also log its MCP events (`prompt_injection`, `tool_poisoning`, `resource_exhaustion`) `[added]`.
- **Language hints:**
  - Java: SLF4J/Logback/Log4j2; Spring Security `AuthenticationSuccessEvent`/`AbstractAuthenticationFailureEvent` listeners (`@EventListener`), `AuthorizationDeniedEvent` (Spring Security 6) [added]; Lab 9 `CustomAuthFailureHandler`/`CustomAuthSuccessHandler` as hook points; Hibernate Envers / Spring Data auditing for data changes.
  - Node: winston/pino/bunyan; Passport `verify` callbacks; audit middleware after authz.
  - Python: `logging`; Django `user_logged_in`/`user_login_failed` signals, `django-auditlog`/`django-simple-history`.
  - PHP: Monolog; Laravel events `Illuminate\Auth\Events\Login|Failed|Logout`; Symfony security events.
  - Go: `log/slog`, zap, zerolog in auth middleware.
  - C#: `ILogger<T>`, Serilog; Identity `SignInManager` results; EF Core `SaveChanges` interceptors for audit.
  - Ruby: `Rails.logger`; Devise/Warden hooks `after_authentication`, `before_failure`; `paper_trail`/`audited` gems.
- **Pass criteria:**
  - The security events listed above are logged with who/what/when/where/outcome.
  - Identities are individual and server-derived. Timestamps are reliable and in UTC or with an offset.
  - Logs are structured enough to search.
  - High-risk changes leave an audit trail that the actor cannot alter (see ERR-13).
- **Verify before reporting:**
  - Does the framework or infrastructure already log the event (access logs, gateway, IdP logs)? Note the source. Access logs alone usually lack the principal and business context, which makes this `partial`.
  - Is logging configured but disabled by level in prod?
- **Secure pattern:** a central audit logger (`audit.info("event=LOGIN_FAILED user={} ip={} reqId={}", …)`) called from framework event hooks and service methods for critical changes. Keep a separate audit appender or log stream. Optionally add active notification for critical changes (ERR-14).
- **Insufficient fixes / anti-patterns:**
  - Logging only errors, not security successes.
  - Logging the client-supplied username after an auth failure without marking it untrusted (and without sanitizing, ERR-12).
  - A shared admin account (L10 T2).
  - Logging into the same table the actor can edit (ERR-13).
- **Rating hints:**
  - Usually Medium (L11 tax example: likelihood Medium because missing detection makes the attack likely, impact Medium).
  - Higher for financial or regulated systems (non-compliance factor).
  - OWASP RR "loss of accountability: completely anonymous (9)" when actions are unattributable.
- **Fix constraints (for remediation tasks):**
  - Avoid logging secrets (ERR-04). Watch log volume and performance (async appenders).
  - Keep existing log formats that parsers or alerts consume, or version them.
  - Regression tests: perform login success/failure, a 403, and an admin change, then assert one structured log line each with the user, event, timestamp and outcome.

### ERR-12 — Log integrity: forged entries, log-viewer and lookup injection (write-site injection → INJ-15)

- **Classification:** Kingdom K1 Input Validation and Representation (7PK "Log Forging" [added]) · STRIDE R, T (forged entries), I/E (log viewers, lookups) · CWE-117, CWE-93, CWE-74 · OWASP A09:2025 Security Logging and Alerting Failures (A09:2021) · typically a *bug*.
- **Tier:** P2 — log injection, ASVS L2
- **Course:**
  - L10: repudiation through a process means "flaws in the process that allow log manipulation (input validation allows writing arbitrary files, including logs)".
  - Lab 8 Ch4 and L04 App s.49–57: the same CR/LF mechanism in HTTP headers. Fix: "make sure that the attacker cannot insert CR and LF characters".
  - The specific log-forging and lookup cases are [added].
- **Applies when:** untrusted data (usernames, headers such as `User-Agent`/`X-Forwarded-For`, URLs, parameters, exception messages containing input) is written to logs or audit trails.
- **Look for:**
  - Untrusted strings logged in line-based text formats without neutralizing `\r`, `\n` and other control characters. An attacker can fake entries such as `user=admin login SUCCESS`.
  - Logs rendered in HTML admin or log viewers without encoding (stored XSS against admins).
  - Logging libraries that evaluate lookups in messages. Log4j 2 `${jndi:…}` (Log4Shell, `log4j-core` < 2.17.1) [added].
  - ANSI escape sequences in terminal-viewed logs [added].
  - Log files includable by an LFI (log poisoning → RCE; see FILE-06).
- **Language hints:**
  - Java: `log.info("Login failed for " + username)`. Safer: parameterized logging plus Logback `%replace(%msg){'[\r\n]','_'}`, Log4j2 `%encode{%msg}{CRLF}`, or a JSON encoder (logstash-logback-encoder). Check the `log4j-core` version in `pom.xml`/`build.gradle`.
  - Node: `logger.info('user ' + req.body.user)`. pino/winston JSON output escapes newlines.
  - Python: `logging.info("user %s", user)` (no CRLF neutralization by default), `python-json-logger`/structlog JSON.
  - PHP: `error_log("login " . $_POST['u'])`, Monolog `LineFormatter` (`allowInlineLineBreaks` false by default — check it).
  - Go: `log.Printf("user %s", u)`; `slog.NewJSONHandler` escapes.
  - C#: Serilog/NLog structured templates (`{User}`) with JSON sinks.
  - Ruby: `Rails.logger.info("user #{params[:u]}")`; Lograge JSON.
- **Pass criteria:**
  - Untrusted values are logged as structured fields (JSON) or with CR/LF and control characters encoded or replaced.
  - Log viewers encode output.
  - No logging library evaluates lookups on user data (patched versions, lookups disabled).
- **Verify before reporting:**
  - Does the appender or encoder already escape (JSON layouts)?
  - Is the value validated to a safe charset earlier (e.g. a username allowlist from VAL)?
  - Is the logging dependency version actually affected?
- **Secure pattern:** JSON structured logging with fields (`log.info("login_failed", kv("user", username))`) + an encoder that escapes. For text logs: `value.replaceAll("[\\r\\n\\p{Cntrl}]", "_")` before logging.
- **Insufficient fixes / anti-patterns:** removing only `\n` (forgets `\r`, Unicode line separators `\u2028`/`\u0085` in some viewers [added]). Sanitizing in some log statements but not in the auth path.
- **Rating hints:**
  - Forged entries in audit logs = Medium (undermines accountability, R).
  - Log viewer XSS against admins = High.
  - Log4Shell-class lookup injection = Critical (RCE).
- **Fix constraints (for remediation tasks):** keep log parsers or SIEM rules working (if switching to JSON, update the parsers). Regression tests: log a username containing `%0d%0a` and `${jndi:ldap://x}`, then assert a single escaped entry and no lookup.

### ERR-13 — Log integrity, protection, separation and capacity

- **Classification:** Kingdom K5 Error Handling / K3 Security Features · STRIDE R, T, I, D (for the log data store, R*) · CWE-779, CWE-532, CWE-732, CWE-400 · OWASP A09:2025 Security Logging and Alerting Failures (A09:2021) · typically a *flaw* (design/deployment).
- **Tier:** P2 — log protection, mostly configuration, ASVS L2
- **Course:**
  - L10 STRIDE-per-element (slide 33): "If the data store contains logging or audit data, repudiation is a potential threat because by manipulating the data, the attacker could cover his tracks". D on data stores: "exhausting a log file by triggering many entries".
  - L10 Library T11: "local logs **and** DB query logs on a separate host", so the attacker must compromise two systems (not a vulnerability).
  - SSH R (slides 95–96): an admin changes the process so logins aren't logged. New requirement: "regular file integrity checks … or don't give the administrators root access".
  - L06 S06-18: separation of privileges, e.g. a DBA must not be OS root, and only the `mysql` user may write the logs. Review question: "Can the actor who performs an action also modify or delete its audit log?"
  - L10 Library R10: the web app gets "write access to the logs" only (least privilege).
- **Applies when:** the application writes logs or audit trails (practically always). Rate deeper when an audit trail is a security requirement.
- **Look for:**
  - Audit data stored where the audited actors (app admins, the app DB user) can update or delete it: the same schema with `UPDATE/DELETE` grants; admin UI endpoints to clear or edit logs.
  - Log files inside the web root or static dirs (served to the Internet), world-readable or world-writable log files.
  - Logs only on the local host, not shipped to a separate collector (syslog/SIEM).
  - No rotation or size cap (unbounded file appenders, debug level in prod) → disk exhaustion. No retention policy.
  - The logging failure path: what happens when the log disk is full or the collector is unreachable? Silent drop (accountability gap) vs crash (DoS). Neither is acceptable: dropped events must at least be counted or alerted `[added]`.
  - Undocumented log destinations, e.g. a log SaaS or error tracker that receives log lines nobody listed (ASVS 5.0 16.2.3) `[added]`.
  - Free-text formats the collector cannot parse reliably instead of a structured format (16.2.4) `[added]`.
- **Language hints:**
  - Java: Logback `FileAppender` without `RollingFileAppender` + `SizeAndTimeBasedRollingPolicy`/`totalSizeCap`; Spring Boot `logging.file.name` without `logging.logback.rollingpolicy.max-file-size/total-size-cap`; Log4j2 `RollingFileAppender`, `SyslogAppender`.
  - Node: pino transports, `rotating-file-stream`, winston `maxsize/maxFiles`.
  - Python: `RotatingFileHandler(maxBytes, backupCount)`, `SysLogHandler`.
  - PHP: Monolog `RotatingFileHandler`, `SyslogHandler`; log files under `public/`.
  - Go: lumberjack; `log.SetOutput(file)` without rotation.
  - C#: Serilog `rollingInterval`/`fileSizeLimitBytes`/`retainedFileCountLimit`.
  - Ruby: `Logger.new(path, shift_age, shift_size)`.
  - Infra: Docker `logging: driver json-file` without `max-size`, logrotate configs, DB `GRANT` scripts covering audit tables.
- **Pass criteria:**
  - Logs are written by a dedicated identity with append-only/write access.
  - They are not readable over the web.
  - They are rotated with size caps.
  - Every destination is documented, the format is structured, and a logging failure neither crashes the application nor drops events silently `[added]`.
  - Security and audit logs are forwarded to a separate host or service the application admins cannot alter.
  - Audit tables are protected from modification by the actors being audited (separation of privileges).
- **Verify before reporting:** the log-shipping and SIEM setup is usually outside the repo, so mark `not_verified` and state what the code does locally. Check container stdout logging, where the platform collects logs (shipping exists, but confirm retention and access).
- **Secure pattern:** app → stdout/syslog → central collector on a separate host (L10 T11). Audit table writable only via an `INSERT`-only DB user or an append-only store, with integrity checks (hash chaining or WORM storage [added]). Rotation + caps.
- **Insufficient fixes / anti-patterns:**
  - Root-only log files on the same host where admins have root (L06: root can do anything).
  - Encrypting logs with a key stored in the app (FunnyMoney T5).
- **Rating hints:**
  - Usually Medium for systems with accountability requirements (financial, admin-heavy). Low otherwise.
  - Logs served over the web = High (combine with ERR-04).
- **Fix constraints (for remediation tasks):** keep log formats and paths that ops tooling expects, or coordinate the change. Regression tests: the log file is not reachable via HTTP; rotation triggers at the configured size; the app DB user cannot `DELETE` from the audit table.

### ERR-14 — Monitoring, alerting and attack detection/response

- **Classification:** Kingdom K5 Error Handling / K* Environment (security operations) · STRIDE R (detection), plus all categories indirectly · CWE-778, CWE-223 · OWASP A09:2025 Security Logging and Alerting Failures (A09:2021) · a *flaw* (missing detect/respond controls).
- **Tier:** P2 — alerting is the A09:2025 focus; often not_verified
- **Course:**
  - L11 OWASP RR "Intrusion detection" factor (slide 23): active detection in the application (1), logged and reviewed (3), logged without review (8), not logged (9).
  - Slide 36: "automatically e-mailing the head of HR whenever a salary is modified" drops intrusion detection 9 → 1 and likelihood 5.14 → 2.57.
  - L04 App s.18–22 (Insufficient Attack Protection): detect and respond. Impossible requests (a missing POST parameter, characters the UI prevents) → log out, block the account for e.g. 1 h, block the IP. Ambiguous events (moderator URL without the role) → 10 times in 1 h → block. RASP (OWASP AppSensor) vs WAF.
  - L06 S06-10/11: Prevent/Detect/Contain/Recover. Detect failed-login floods via IDS; contain by locking accounts or IPs.
  - L02/s18: monitor in order to detect compromise.
  - Exam Q1a: "inspect web-app logs daily for failed logins" = Security Monitoring/Operations. Exam Q6: a monitoring system alerting on abnormal traffic lowers the intrusion-detection value.
- **Applies when:** the application is deployed as a service. For libraries and CLIs, mark `na`.
- **Look for:**
  - Detection points in code: failed-login counters (Lab 9 throttling) that also *signal*, repeated 403/CSRF/validation failures per user or IP, impossible-input detection.
  - Metrics or alerts emitted for them (counters such as `login_failed_total`, security event streams, webhook/mail alerts).
  - Alerts on critical business changes (salary/payout/role changes).
  - Automated responses (temporary block, session invalidation, step-up auth) that do not create permanent-lockout DoS (L04 P2 s.8: don't block accounts permanently; AUTH module).
  - Documentation or config of log review / SIEM rules in the repo (`alerts.yml`, Prometheus rules, Sentry/Datadog monitors).
  - Alert rules tied to use cases, with a playbook or runbook for the response (A09:2025: "great logging with no alerting is of minimal value") `[added]`.
  - Honeytokens: canary accounts, API keys or records whose use raises an alert (A09:2025) `[added]`.
  - An alert when monitoring or logging is switched off (`sys_monitor_disabled`), and repeated errors summarised instead of flooding the channel `[added]`.
- **Language hints:**
  - Java: Micrometer counters in auth handlers, Spring Boot Actuator `AuditEventRepository` [added], OWASP AppSensor.
  - Node: `prom-client` counters, Sentry `captureMessage` on security events.
  - Python: `prometheus_client`, Django signals → alerting.
  - PHP: Monolog handlers to Slack/mail at `CRITICAL`.
  - Go: Prometheus `promauto.NewCounter`.
  - C#: Application Insights `TrackEvent`, `EventCounters`.
  - Ruby: `ActiveSupport::Notifications` + alerting.
- **Pass criteria:**
  - Security-relevant events feed a monitored channel with alert thresholds (at least failed-login bursts and critical data or privilege changes).
  - Someone or something reviews them: active in-app detection, or logged + reviewed.
  - Response actions are temporary and abuse-resistant.
  - Each alert rule has a documented response (owner or playbook) `[added]`.
- **Verify before reporting:** most of this lives outside the code (SIEM, on-call). If the repo shows events being emitted but not where they go, mark `partial`/`not_verified` and list the emitted events. Do not mark `fail` solely because the ops tooling is not in the repo. Do flag missing *emission* of events in code.
- **Secure pattern:** emit structured security events (ERR-11) → central collector → alert rules (N failed logins per user/IP per minute; any role change; salary/payout modification → notify the owner, as in L11 slide 36) + in-app response for impossible input (L04 App s.21).
- **Insufficient fixes / anti-patterns:**
  - Logging without review ("logged without review" = 8, nearly as bad as not logged).
  - Permanent account lockout as a "response" (DoS).
  - Relying only on a WAF (L01: reactive devices are defence in depth only).
- **Rating hints:**
  - Usually reported as a design flaw with Medium risk. Use it as a **likelihood modifier** for other findings (OWASP RR intrusion-detection factor).
  - High for systems where insider abuse is the main threat (L11 tax example).
- **Fix constraints (for remediation tasks):**
  - Avoid alert floods (thresholds) and avoid logging secrets in alerts (ERR-04).
  - Automated blocking must not lock out legitimate users permanently.
  - Regression tests: simulate N failed logins and a role change, then assert the metric or alert event is emitted.

### ERR-15 — Outbound dependency calls bounded: timeouts, retries, circuit breaking, safe degradation `[added]`

- **Classification:** Kingdom K5 Error Handling (robustness) / K6 Code Quality (unreleased resources) · STRIDE D · CWE-1088, CWE-400, CWE-770 · OWASP A10:2025 Mishandling of Exceptional Conditions, API4:2023, API10:2023 · OWASP ASVS 5.0 16.5.2, 13.1.2, 13.1.3 · typically a *bug*, or a *flaw* when no failure mode is designed for a critical dependency.
- **Tier:** P2 — common availability flaw that needs knowledge of client-library defaults
- **Course:** `[added]`. It extends Lab 2 (one stuck or crashing request stops a single-threaded server) and Fail Securely (S06-12..14: a failing dependency must not compromise security) to outbound calls. Mention this provenance in findings.
- **Applies when:** the code calls other services: HTTP APIs, databases, caches, message brokers, SMTP, cloud SDKs, model or LLM endpoints.
  - A fallback on timeout that skips a security control is ERR-01 (or DESIGN-03 when designed in). Unbounded *inbound* input is VAL/FILE-14/MEM-11.
- **Look for:**
  - Clients without timeouts: Python `requests.*` without `timeout=` (waits forever); Go `http.Client{}` or `http.Get` (timeout 0); Node `fetch` without `AbortSignal.timeout`, axios with the default `timeout: 0`; Java `HttpClient` without `connectTimeout` and a request `timeout`, `RestTemplate` without a configured request factory; DB, Redis or SMTP clients without connect, socket or statement timeouts.
  - Retry loops without a maximum, back-off or jitter; retries of non-idempotent calls (double charge → RACE-05); retries in several layers that multiply the load.
  - Unbounded connection or thread pools, or undefined behaviour on pool exhaustion; one slow dependency can occupy all workers (no bulkhead, no circuit breaker).
  - Responses read without a size cap: `res.text()`, `response.read()`, `io.ReadAll(resp.Body)`, `response.content` from third-party or user-chosen endpoints.
  - No defined degraded mode: what does the caller do on timeout or 5xx?
- **Language hints:** Python `requests.get(u, timeout=(3, 10))`, `httpx.Timeout`, `tenacity` `stop_after_attempt` + `wait_exponential_jitter` · Java `HttpClient.newBuilder().connectTimeout(…)`, `HttpRequest.Builder.timeout`, Resilience4j `CircuitBreaker`/`Bulkhead`/`TimeLimiter`, HikariCP `connectionTimeout` · Node `fetch(u, { signal: AbortSignal.timeout(5000) })`, axios `timeout`, `p-retry` `retries` · Go `http.Client{Timeout: …}`, `context.WithTimeout`, `io.LimitReader` · C# `HttpClient.Timeout`, Polly / `AddStandardResilienceHandler` · Ruby `Net::HTTP` `open_timeout`/`read_timeout`, Faraday `timeout`.
- **Pass criteria:**
  - Every outbound call has connect and read timeouts shorter than the caller's own deadline.
  - Retries are bounded, back off with jitter and apply only to idempotent operations (or carry an idempotency key).
  - Pools and response sizes are capped.
  - The failure mode of each critical dependency is defined: it fails closed for security decisions and returns a clear error (503) instead of hanging.
- **Verify before reporting:** a shared client factory or framework may set defaults (read the factory, not only the call site). A gateway or service mesh may enforce timeouts outside the repo; then mark `partial` and state the assumption. Batch jobs with no user waiting rate lower.
- **Secure pattern:** one configured client per dependency with explicit timeouts, a bounded pool, a circuit breaker and a retry policy for idempotent calls only; streaming with a byte cap (`io.LimitReader`); a documented fallback that degrades functionality, not security.
- **Insufficient fixes / anti-patterns:** a connect timeout only (the read can still hang); infinite retries "for resilience"; catching the timeout and retrying in a tight loop; a bigger thread pool instead of bounded calls ("only moves the limit", Lab 2).
- **Rating hints:** an attacker can make the application call a slow or huge endpoint (user-supplied URL, webhook target, expensive LLM request) and exhaust workers → medium/high (availability, cost). An internal dependency without timeouts → low/medium (needs an outage).
- **Fix constraints (for remediation tasks):** derive timeouts from observed latencies so that legitimate slow calls still succeed; keep idempotency semantics. Tests with a stub that never answers, answers slowly or returns a huge body, asserting a bounded error response and free workers.

### ERR-16 — Exception paths leave consistent state: rollback, compensation, cleanup `[added]`

- **Classification:** Kingdom K5 Error Handling / K6 Code Quality (unreleased resources [L03/s17]) · STRIDE T, D · CWE-460, CWE-755, CWE-459, CWE-404 · OWASP A10:2025 Mishandling of Exceptional Conditions · OWASP ASVS 5.0 2.3.3, 16.5.3 · typically a *bug*, or a *flaw* when multi-step changes have no transaction concept.
- **Tier:** P2 — ASVS L2 with integrity impact; needs framework transaction semantics
- **Course:** Fail Securely (S06-12..14) and the partial failure "debit without credit" (DESIGN-03); unreleased resources as K6 [L03/s17]. The framework-specific rollback traps are `[added]`.
- **Applies when:** the code performs multi-step writes, holds locks or temporary resources, or triggers external side effects together with database changes.
  - Partial state caused by concurrent requests → RACE-03/05. Designed fallbacks → DESIGN-03. Leaks after repeated errors without a consistency problem → ERR-05 / MEM-11.
- **Look for:**
  - Multi-step writes outside one transaction: debit and credit, order and stock, user and role rows.
  - Status flags set first and not reset on exception (`processing = true`, `locked_until`, `status = 'PENDING'`), leaving stuck records that block the user or the job (DoS).
  - Framework traps: Spring `@Transactional` commits on checked exceptions unless `rollbackFor` is set, and self-invocation bypasses the proxy; a `catch` that swallows the error inside a transactional method, so the commit proceeds; `try/except` inside Django `transaction.atomic()` without a nested atomic block; a SQLAlchemy session not rolled back after an error; Sequelize, Prisma or TypeORM calls not passed the transaction; Go `tx.Rollback()` missing on error paths.
  - External side effects (payment capture, e-mail, file write, third-party API) performed before the commit, without compensation, outbox or idempotency key.
  - Locks, semaphores, temp files or partially written files not released or removed in `finally`/`with`/`defer`/RAII.
- **Language hints:** Java `@Transactional(rollbackFor = Exception.class)`, `TransactionTemplate` · Python Django `with transaction.atomic():`, `transaction.on_commit(...)`, SQLAlchemy `with Session.begin():` · Node Prisma `$transaction(async (tx) => …)`, Sequelize `sequelize.transaction(async (t) => …)` with `{ transaction: t }` on every call · Go `defer tx.Rollback()` right after `Begin`, then `tx.Commit()` · C# `await using var tx = await db.Database.BeginTransactionAsync()` · Ruby `ActiveRecord::Base.transaction`, `after_commit` · files: write to a temp name, then atomic `rename`.
- **Pass criteria:**
  - Money- or security-relevant operations are atomic or explicitly compensated, and any exception causes rollback.
  - Cleanup is guaranteed in `finally`/`with`/`defer`/RAII.
  - External side effects run after the commit (outbox, `on_commit`) or are idempotent.
  - Partial state never counts as success.
- **Verify before reporting:** is the whole call chain inside a transaction opened higher up (service layer, `ATOMIC_REQUESTS`, middleware)? Does a constraint or a reconciliation job repair the partial state? Can an attacker trigger the exception between the steps (an invalid second item, an oversized field)?
- **Secure pattern:** one transaction per business operation with rollback on every exception; state flags set inside the same transaction; a transactional outbox for external effects; `try { … } finally { release(); }`.
- **Insufficient fixes / anti-patterns:** catching and logging inside the transaction and continuing; manual "undo" code that can itself fail without retry; relying on the client to retry the whole flow.
- **Rating hints:** attacker-triggerable partial state with financial or authorization effect (credit without debit, role granted without audit record) → high. Stuck records that block one user → low/medium. Leftover temp files → low.
- **Fix constraints (for remediation tasks):** keep the API contract and the transaction boundaries callers rely on. Tests that make the second step throw (mock or invalid data) and assert that no partial row, flag or side effect remains.

## Course lessons & pitfalls (quick reference)
- **Generic message to the client, details in the server log.** "Only a standard error page, no matter what happened" (L04 App s.16). Error pages are the second line of defence; also fix the code that throws, e.g. catch `DataAccessException` (L08).
- **Dev-mode error settings must not ship.** That means the four `…error.include-*`/`whitelabel` lines and the `_error.html` rename. The course's own Marketplace v03–v07 still carries them, so always check the prod profile (L08, L09 slide 11).
- **Fail securely.** `boolean isAdmin = true` plus a swallowed exception grants admin on any error (S06-12). Initialize to deny and grant only on explicit success. On an authz or backend error, deny (Exam Q3).
- **Validate first instead of "just catching".** Lab 2's empty line crashed the server because only `IOException` was caught. Validate the input shape with an anchored whitelist regex, then handle the remaining runtime exceptions per connection. `URLDecoder` can throw `IllegalArgumentException`.
- **Status semantics (L09 s31/34):** 401 = no or invalid authentication, 403 = authenticated but not allowed, 400 = bad data, 500 = generic catch-all with a constant message. Echo only constant or validated values.
- **Empty catch** hides failures and leads to unexpected behaviour or crashes. **Overly broad catch** silently "handles" future exceptions (L03/s15). A broad catch-all *at the boundary* that returns a generic 500 is the recommended design (L09).
- **Unchecked return values** lead to null dereferences and crashes (L03/s10, s17). Remember `@Pattern` is true for `null` (L08).
- **Distinguishable errors are oracles.** Lab 3.3's API differed even though the UI didn't, which enabled blind SQLi. Use generic login failures (L04 P2 s.8).
- **Repudiation needs evidence:** who/what/when, individual accounts. A shared librarian account is a vulnerability (L10 T2). Logs on a separate host mean the attacker must compromise two systems (L10 T11).
- **Logs are a data store with R\*.** Whoever acts must not be able to delete their own traces (S06-18). Log flooding exhausts storage (L10).
- **Never log secrets.** Lab 7's decryptor prints the key and IV; FunnyMoney R10 says no credentials or payment data in logs.
- **Detection only counts if someone looks.** OWASP RR intrusion detection: logged without review (8) ≈ not logged (9). Active alerting, e.g. e-mailing HR on salary changes (1), cuts the likelihood in half (L11 slide 36).
- **Prioritize by risk.** Fix SQLi (confidentiality/integrity) before a crash-only DoS (Exam Q1b). "Inspect logs daily for failed logins" is Security Monitoring (Exam Q1a).

## Boundaries
- **AUTHN:** login-specific username enumeration, throttling and account lockout. ERR-10 covers the general error-oracle mechanism and ERR-14 the detection side.
- **AUTHZ:** fail-open in authorization decisions is AUTHZ-15. ERR-01 covers the other security decisions and exception-path defaults.
- **VAL:**
  - Input validation rules, allowlists and length bounds belong to VAL.
  - A crash caused by a missing shape check is VAL-12. ERR-05 covers the exception-handling and robustness side of malformed input.
  - The *logging* of validation failures for attack detection is ERR-11/ERR-14.
- **DATA:**
  - Secrets and sensitive values in logs are shared with DATA-11 (report once and cross-reference).
  - Hard-coded secrets are DATA-01..05. Internal details in non-error responses are DATA-13.
  - ERR-02/03 own error messages, stack traces and verbose error configuration.
- **MEM:** memory-safety errors, including unchecked `malloc`/`read` returns in C/C++.
- **RACE:** deadlocks, lock release and TOCTOU.
- **INJ:** SQL, XXE and other injection flaws themselves. ERR covers only their error-message leakage and oracles. HTTP response-header CRLF injection is INJ. ERR-12 covers CR/LF and lookups injected into *logs*; if INJ also lists log injection, report once and cross-reference.
- **FILE:** directory listings and file-existence leaks from file-serving code (FILE-12). ERR covers the error-handling side.
- **XSS:** input reflected unencoded into an error page is XSS.
- **WEB/CFG:**
  - Server version banners, security headers and vulnerable logging-library versions (CFG-12; except the Log4Shell lookup behaviour noted in ERR-12).
  - Debug and verbose-error toggles are shared with CFG-01, and verbose-logging toggles with CFG-02 (report once).
  - Deadlocks and concurrency DoS are RACE-13.
- **ERR-15 / ERR-16:** outbound dependency calls (timeouts, retries, pools, response size) are ERR-15; unbounded handling of *inbound* input is VAL/FILE-14/MEM-11. Rollback and cleanup after exceptions is ERR-16; partial state caused by concurrent requests is RACE-03/05, designed fallbacks and degraded modes are DESIGN-03. A timeout fallback that skips a security control is ERR-01.
