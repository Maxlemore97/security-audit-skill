---
id: VAL
title: Input Validation & Canonicalization
version: 1.1
applies_when: always (every program that receives data across a trust boundary: users, clients, files, other systems, the database)
course_refs: L01 s20-22, s24 notes; L03 K1 s8, K7 s18; L04 P1 s7-8, s44, s52, s59, P3 s45, App s18-22, s62; L06 s29-30; L08 Marketplace v05 (Bean Validation), v06 (encoding attack); L09 s7, s13-19, s25, s34, Lab 9 Task 2.1; L10 s27; L11 s14; Lab 1.1; Lab 2 attacks 2-8; Lab 8 Ch2, Ch6; Exam Q1a, Q3, Q4b, Q4g
standards: OWASP A05:2025 Injection (A03:2021), A06:2025 Insecure Design (A04:2021), A10:2025 Mishandling of Exceptional Conditions; OWASP API Security Top 10 2023 API4, API6, API10; OWASP ASVS 5.0 V1 (Encoding and Sanitization), V2 (Validation and Business Logic), V4 (API and Web Service), V15.3; CWE-20, CWE-180, CWE-184, CWE-400, CWE-472, CWE-602, CWE-770, CWE-799, CWE-1284, CWE-1333
---

# Input Validation & Canonicalization

## Mindset
Input Validation and Representation is kingdom #1 of McGraw's 7+1 kingdoms: data received from users
**or from other systems** "is not or not correctly checked before it is processed" (L03 s8). The course
rule is: validate **all** received data **on the server**, **before** it is processed, against
**allowlist** rules (type, length, charset, format, range) and **reject** what does not match instead of
repairing it (L06 s29-30; L08 v05). Client-side checks are usability only, because attackers talk to the
server through a proxy or a raw socket (L04 P1 s44 notes; Lab 2). The same data can be represented in
different encodings, so validation must run on the decoded, canonical form the sink will actually see
(L03 s8; Lab 2 attack 7; L08 v06). Validation is necessary but is never the primary defense against
injection or XSS: prepared statements and output encoding must "work even if input validation is done
incorrectly" (L08 v06). A completely missing validation mechanism is a **design flaw**; a designed
mechanism that is implemented wrongly is a **bug** (L01 s24 notes).

## Hunting method
1. **Input inventory.** Enumerate every entry point and source: HTTP routes (all methods; path, query,
   form, JSON/XML/multipart body, headers, cookies), GraphQL/RPC/WebSocket handlers, raw sockets
   (`readLine` loops), CLI args, env vars, uploaded or imported files (CSV/XML/Excel), message queues,
   webhooks, responses of third-party APIs and microservices, file/container metadata, and data read
   back from DB/cache (see `reference/languages/*.md` section "Sources (untrusted input)").
2. **Identify the validation mechanism(s)** (section "Input validation" of the language profile):
   Bean Validation, pydantic/marshmallow/DRF serializers, joi/zod/class-validator/express-validator,
   DataAnnotations/FluentValidation, Rails/Laravel validators, go-playground/validator, or hand-written
   checks. Note whether there is one consistent, central mechanism (absence = design flaw).
3. **Trace source to sink** for each input: is a server-side validator applied before first use; is it
   an allowlist; is it actually executed (wiring, result checked); does it run after all decoding and
   before any further transformation; are upper bounds set?
4. **Grep for anti-patterns:** denylist `replace`/`contains` filters, unanchored regexes, decode calls
   after validation, unbounded reads/accumulation loops, client-controlled `price`/`role`/`userId`
   fields, `@Pattern` without `@NotNull`, DTOs without constraints, manual `split`/`substring` parsing.
5. **Enumerate alternative paths** to each sensitive sink (framework default endpoints, REST vs web
   controllers, v1/v2 APIs, import/batch jobs, message consumers) and verify each enforces the same rules.
6. **Check business sanity** for money, quantity, quota and workflow inputs; tools do not find these.
7. **Decide per check** pass / fail / partial / na / not_verified with `file:line` evidence; classify
   each failure as bug or flaw; hand sink-specific consequences (SQLi, XSS, traversal) to the owning module.

Note: API and library names in "Language hints" are auditor aids, not course content, unless the
**Course** bullet cites them.

## Checks

### VAL-01 — Server-side validation of all untrusted input

- **Classification:** Kingdom K1 Input Validation and Representation · STRIDE T, I, D, E · CWE-20, CWE-602 · OWASP A05:2025 Injection (A03:2021), A06:2025 Insecure Design (A04:2021) · *flaw* if no validation mechanism exists or it is client-side only; *bug* if a designed validator misses inputs
- **Tier:** P1 — missing server-side validation; ASVS 2.2.2 L1
- **Course:** L03 s8 (K1 definition; example rule "username 8-16 letters and digits, otherwise the registration request is not processed"); L04 P1 s7-8 (any request type carrying user-chosen data is attack surface, incl. JSON, path segments, cookies, headers; also SPA and mobile backends); L04 P1 s44 notes ("one should never rely on client-side validation … attackers can easily bypass these client-side checks (e.g., by using a local proxy) … Always validate the submitted data when they arrive at the server"); L04 App s62 (Burp circumvents JavaScript filtering); L06 s29 (validate before processing); L09 s7 (REST API must offer the same security level incl. input validation as the SSR app); L10 s27 (a trust boundary implies input validation); Lab 2 (raw TCP protocol: the attacker never uses your client); Exam Q1a (strict input validation of all user data is a security requirement).
- **Applies when:** always.
- **Look for:**
  - Handlers whose parameters, path variables, body fields, headers or cookies reach logic or sinks without any server-side type/length/format check.
  - Validation only in the client: HTML `maxlength`, `pattern`, `required`, `type="number"`, `min`/`max`; front-end form validators (Angular `Validators.*`, React/Vue form rules); mobile-app checks; no server counterpart.
  - Request DTOs/schemas/models without any constraints; raw `Map`/`dict`/`any`/`JsonNode` bodies passed onward.
  - Non-HTTP sources processed unchecked: socket protocol lines, CLI args, env vars, queue payloads, CSV/XML imports, webhooks.
  - Inconsistent coverage: some controllers validate, others (often newer, admin, or API controllers) do not.
- **Language hints:**
  - Java/Kotlin: `@RequestParam`/`@PathVariable`/`@RequestBody`/`@ModelAttribute` without constraints; `request.getParameter(`, `getHeader(`, `getCookies(`; JAX-RS `@QueryParam`/`@FormParam`; socket `BufferedReader.readLine()`.
  - JS/TS (Node): `req.query`, `req.params`, `req.body`, `req.headers`, `req.cookies` used without joi/zod/yup/ajv/express-validator or NestJS `ValidationPipe` + class-validator.
  - Python: Flask `request.args/form/json/headers`; Django `request.GET/POST` without `forms.Form`/DRF `Serializer.is_valid()`; FastAPI params typed as plain `str`/`dict` without pydantic constraints (`Field(max_length=…)`).
  - PHP: `$_GET`, `$_POST`, `$_REQUEST`, `$_COOKIE`, `$_SERVER['HTTP_*']`, `php://input` without `filter_input`/`filter_var`, Laravel `$request->validate()`/FormRequest, Symfony Validator.
  - Go: `r.URL.Query().Get`, `r.FormValue`, `mux.Vars`, `json.NewDecoder(r.Body).Decode` without go-playground/validator or manual checks; gin `ShouldBind` without `binding:` tags.
  - C#: ASP.NET Core model binding without DataAnnotations/FluentValidation; `Request.Query[...]`, `Request.Form[...]`; missing `[ApiController]` (no automatic 400).
  - Ruby: Rails `params[:x]` without model validations or type checks; Sinatra `params`.
  - C: `argv`, `getenv`, `recv`/`read`/`fgets` data used without length/format checks (memory aspects → MEM).
- **Pass criteria:** every source in the inventory reaches business logic or a sink only through a server-side validator (preferably one central, framework-provided mechanism) enforcing type, length and format; client-side checks, if present, are duplicated on the server.
- **Verify before reporting:** the value is attacker-controlled (not a server constant, not set by trusted infrastructure that strips client values); the handler is reachable (route registered, not dead or test-only code); no upstream global validator (middleware, gateway schema, typed binding) already covers it. Strong typing counts as validation for that field (L08 v05: non-int IDs → HTTP 400). Missing validation of a field that only reaches safe sinks (bound SQL parameter, auto-escaped template) is a hardening/partial finding, not an injection.
- **Secure pattern:** one central allowlist mechanism at the boundary, e.g. Bean Validation annotations on DTOs + `@Valid`, pydantic models, zod schemas in middleware; reject with a generic 400 or the re-rendered form; client-side validation only for usability.
- **Insufficient fixes / anti-patterns:** client-side (JS/HTML/mobile) validation as the only control (L04 P1 s44 notes); WAF/IPS as the fix (reactive, "signs of poor software security practice", L01 s20-22; a WAF only "may impede", L11 s14 notes); validating the UI route only while API or socket routes stay open (→ VAL-11).
- **Rating hints:** likelihood High for public endpoints (a proxy bypasses any client check). Impact is that of the reachable sink: the concrete injection/XSS/traversal finding carries the main rating in its own module; missing validation in front of safe sinks only → Low/Info. Raise for availability-critical services (crash/DoS) and money-relevant fields.
- **Fix constraints (for remediation tasks):** new server-side rules must accept every legitimate value the UI and documented API accept today (derive rules from specs, DB column sizes, UI constraints, fixtures and production-like data; e.g. apostrophes in names such as O'Brian). Return the error format the client already handles. Regression test: one valid request per endpoint still succeeds; per field, one too-long, wrong-charset and wrong-type value is rejected with 4xx and has no side effects (check DB).

### VAL-02 — Allowlist rules; reject, don't repair

- **Classification:** Kingdom K1 · STRIDE T, E · CWE-184 (Incomplete List of Disallowed Inputs), CWE-20 · OWASP A05:2025 Injection (A03:2021) · typically a *bug*; *flaw* if the design prescribes denylisting or sanitize-and-continue
- **Tier:** P2 — allowlist judgement per sink and field
- **Course:** L06 s29-30 (whitelisting is "more natural" and "more secure, because with blacklisting it is easy to forget something"; "be strict and don't try to fix it": reject, because removing or escaping characters has hard-to-foresee side effects); L08 v05 notes ("For security reasons, always use whitelisting"; regexes are the natural tool); L04 P1 s52 (file names: "letters, maybe numbers, one single dot, at most (e.g.) 25 characters"), s59 (allowed characters + maximum length); L04 P1 s49 notes (WebGoat's "help"→"html" replacement is a partial transformation, injection still worked); Lab 2 attacks 6/8 (allowlists `^[a-zA-Z0-9_+=$%?.,:]{1,100}$`, `^USAGE [*.]$`); Lab 4.7 (`<script>` denylist bypassed with `onerror`); Lab 8 Ch6 (case-sensitive denylist of `none` bypassed with `None`).
- **Applies when:** any validation or filtering logic exists.
- **Look for:**
  - Denylist filters that remove "bad" substrings and continue: `replace`/`replaceAll`/`str_replace`/`preg_replace`/`re.sub`/`strip_tags`/`.replace(/<script>/gi, '')` on `<script>`, `../`, `'`, `;`, `--`, `union`, `select`.
  - Detection-only checks as the sole control: `contains("..")`, `indexOf("<") >= 0`, `in BAD_CHARS`, keyword lists.
  - Case-sensitive or single-pass denylists (`equals("none")`; removing `../` once turns `....//` into `../`) [added].
  - "Repair" logic that escapes, truncates or normalizes invalid input and proceeds (`substring(0, 50)`, silent cleanup) instead of rejecting.
  - Validators that log a failure but still process the request.
- **Language hints:**
  - Java/Kotlin: `replace(All)?("<script>"`, `.contains("..")`, `StringUtils.remove`; good: `@Pattern(regexp = "^…$")`, `@Size`.
  - JS/TS (Node): `.replace(/…/g, '')` on input, `validator.blacklist()`, `escape()` used as validation; good: zod `.regex()`/`.max()`, `validator.isAlphanumeric`.
  - Python: `re.sub(`, `.replace(`, `bleach.clean` used as validation for non-HTML sinks; good: `re.fullmatch`, pydantic `constr(pattern=…)`.
  - PHP: `str_replace`, `preg_replace`, `strip_tags`, `addslashes`, `htmlspecialchars` used as input validation; good: `filter_var(…, FILTER_VALIDATE_*)`, `preg_match('/^…$/D', …)`.
  - Go: `strings.Replace(All)`, `strings.Contains`; good: `regexp.MustCompile("^…$").MatchString` with length check.
  - C#: `.Replace(`, `.Contains(`; good: `[RegularExpression("^…$")]`, `[StringLength]`.
  - Ruby: `gsub`, `delete`, `include?`; good: `validates :x, format: { with: /\A…\z/ }, length: { maximum: … }`.
- **Pass criteria:** every rule describes what is allowed (charset, length, format, range, enum) and invalid data is rejected and not processed; no security decision depends on removing or spotting forbidden substrings.
- **Verify before reporting:** separate validation from sink-specific sanitizing (an HTML sanitizer before rendering rich text is a legitimate XSS defense → XSS module). A denylist backed by a correct sink defense (prepared statement, auto-escaping) is a hardening finding; check the sink before rating. State the concrete bypass (encoding, case, nesting, alternative metacharacter such as `|` or `&&` instead of `;`).
- **Secure pattern:** anchored allowlist per field with explicit length: `^[a-zA-Z']{2,32}$` (names, L08 v05), `^[a-zA-Z0-9_+=$%?.,:]{1,100}$` (file names, Lab 2), `^USAGE [*.]$` (commands, Lab 2); enum values from a fixed set; on mismatch reject with an error.
- **Insufficient fixes / anti-patterns:** denylists ("easy to forget something": event handlers, `%2F`, `None`, `|`); strip-and-continue (nested payloads, side effects); ad-hoc string transformations (L04 P1 s49 notes); escaping presented as "validation".
- **Rating hints:** likelihood High when a bypass is evident (`;`-only denylist in front of a shell, `<script>`-only filter in front of HTML); impact is that of the reached sink. No dangerous sink → Low.
- **Fix constraints (for remediation tasks):** derive the allowlist from legitimate data (allow `'` for O'Neill; allow international letters with deliberate `\p{L}` if the product supports them); make sure existing stored data still passes when re-validated on edit; replace stripping by rejection only after checking that no client relies on silent cleanup. Regression test: legitimate edge values pass (apostrophes, maximum length); every formerly stripped payload is now rejected with 4xx.

### VAL-03 — Decode/canonicalize before validating

- **Classification:** Kingdom K1 (Representation) · STRIDE T, E · CWE-180 (Validate Before Canonicalize), CWE-174 (Double Decoding), CWE-172 · OWASP A05:2025 Injection (A03:2021) · typically a *bug*
- **Tier:** P2 — needs ordering and data-flow tracing; L2
- **Course:** L03 s8 ("the same data can be encoded (represented) in different ways"; an attacker encodes attack data so that only legitimate characters are used); Lab 2 attack 7 (`..%2F..%2Fetc%2Fpasswd` passes `validateFilename` because `%` is allowed, then `urlDecode` inside `serveFile` revives `/`; fix: decode once centrally in `processRequest`, then validate, remove the downstream decodes; "simply don't support URL encoding" rejected because encoding is a required feature); L08 v06 (relaxed `@Pattern ^[a-zA-Z'%0-9]{2,50}$` + JPA `AttributeConverter` calling `URLDecoder.decode` + `th:utext` → stored XSS in the admin page; three preconditions; best practices: don't decode, otherwise decode first and validate afterwards, and rely on sink defenses); Lab 1.1 (Base64-encoded cookie decoded into a file path); L04 P2 s43 (`unescape()` re-enables `<`, `>`, `"`).
- **Applies when:** the code decodes, unescapes, normalizes or converts input anywhere (URL, Base64, HTML entities, Unicode normalization, charset conversion, case folding, path resolution, persistence converters).
- **Look for:**
  - Decode/normalize calls located after the validator or deeper in the call chain (service, repository, persistence converter, template helper).
  - Decoding scattered over several downstream methods instead of once at the boundary (Lab 2: `urlDecode` in `serveFile`, `storeFile`, `executeSystemCommand`).
  - Double decoding: the framework already decodes parameters and the code decodes again (`URLDecoder.decode(request.getParameter(…))`).
  - Allowlists that admit encoding metacharacters (`%`, `&`, `#`, `\`, `+`) for fields that are later decoded or rendered raw (Exam Q4g: `%` in the allowed set is a red flag).
  - Validation on a different representation than the sink uses: path string checked before `getCanonicalPath`/`realpath`; case-sensitive check before a case-insensitive sink; ASCII check before Unicode normalization (NFKC) [added].
- **Language hints:**
  - Java/Kotlin: `URLDecoder.decode(`, `Base64.getDecoder().decode(`, `StringEscapeUtils.unescape*`, `Normalizer.normalize(`, `implements AttributeConverter` / `@Convert(converter = …)`, `getCanonicalPath()` after the check.
  - JS/TS (Node): `decodeURIComponent(`, `decodeURI(`, `unescape(`, `querystring.unescape`, `Buffer.from(x, 'base64')`, `atob(`, `.normalize('NFKC')`.
  - Python: `urllib.parse.unquote(`/`unquote_plus(`, `base64.b64decode(`, `html.unescape(`, `unicodedata.normalize(`, `os.path.realpath(` after the check.
  - PHP: `urldecode(`, `rawurldecode(`, `base64_decode(`, `html_entity_decode(`, `Normalizer::normalize(`; `$_GET` is already decoded (double-decode risk).
  - Go: `url.QueryUnescape(`, `url.PathUnescape(`, `base64.StdEncoding.DecodeString(`, `html.UnescapeString(`, `filepath.Clean` after the check.
  - C#: `HttpUtility.UrlDecode(`, `WebUtility.UrlDecode(`, `Uri.UnescapeDataString(`, `Convert.FromBase64String(`, `HtmlDecode(`, `.Normalize(`.
  - Ruby: `CGI.unescape(`, `URI.decode_www_form_component(`, `Base64.decode64(`, `CGI.unescapeHTML(`, `unicode_normalize`.
- **Pass criteria:** input is decoded/canonicalized exactly once, at the boundary, before validation, and no transformation that can reintroduce metacharacters happens between validator and sink (or the application does not decode at all); sink-specific defenses are in place regardless.
- **Verify before reporting:** trace the exact order validator → transformations → sink for the same variable; check whether the framework already decodes once (Servlet `getParameter`, Express `req.query`); show that the decoded form can contain a character the allowlist meant to forbid and that it reaches a sensitive sink (path, HTML, SQL, shell). If the sink is independently safe (bound parameter, `th:text`), downgrade to hardening.
- **Secure pattern:** (1) do not decode inside the application if not required; (2) if required, decode once centrally (Lab 2: `String argument = urlDecode(line.substring(indexSpace + 1));` in `processRequest`), validate the decoded value, never transform it again before the sink; (3) keep sink defenses (prepared statements, output encoding) so the system stays safe if validation is wrong (L08 v06).
- **Insufficient fixes / anti-patterns:** blocking `/` or `<` on the raw/encoded string; removing the decode in one method but not in the others; dropping a required encoding feature (breaks behavior); adding another decode "to be safe" (double decoding).
- **Rating hints:** Lab 2 and L08 v06 show High to Critical outcomes (an otherwise correct allowlist becomes a traversal or a stored XSS against privileged users). Likelihood Medium when several conditions must coincide (encodable charset + decode + raw sink), High once all are present ("such attacks have happened", L08 v06).
- **Fix constraints (for remediation tasks):** keep accepting encoded input where clients rely on it (Lab 2: URL encoding is mandatory); move the decode before validation instead of deleting it; keep the stored data format (decoded vs encoded) or migrate it explicitly. Regression test: `..%2F..%2Fetc%2Fpasswd` and `%3Cscript%3E`-style inputs are rejected; legitimate encoded values (e.g. `my%20file.txt`) still work.

### VAL-04 — Validation wired and enforced

- **Classification:** Kingdom K1 · STRIDE T · CWE-1173 (Improper Use of Validation Framework), CWE-20 · OWASP A06:2025 Insecure Design (A04:2021) · typically a *bug*
- **Tier:** P2 — framework-specific wiring knowledge needed
- **Course:** L08 v05 (`@Valid` on the parameter "enforces checking the Bean Validation annotation"; `BindingResult` + `hasErrors()` must be checked before processing; `@Pattern` returns true for `null` → `@NotNull` required; custom `ConstraintValidator` must handle `null` because the annotation may be reused in a REST API; "always a good idea to block requests that do not contain all required parameter values"); L09 s18-19 (class-level `@Validated` is required for constraints on `@PathVariable`/`@RequestParam`); L09 s34 (`MethodArgumentNotValidException`, `ConstraintViolationException` → 400 via `@RestControllerAdvice`).
- **Applies when:** a declarative validation framework or schema library is used.
- **Look for:**
  - Constraints declared but never triggered: DTO with `@Size`/`@Pattern` while the controller parameter lacks `@Valid`/`@Validated`; method-parameter constraints without class-level `@Validated`; nested objects/lists without `@Valid` on the field [added]; validation dependency missing so annotations are inert [added].
  - Validation result obtained but not checked (`BindingResult.hasErrors()`, `ModelState.IsValid`, `is_valid()`, `validationResult(req)`, `safeParse().success`) before saving or processing.
  - Format constraints without presence constraints (`@Pattern`/`@Email`/`@Size` without `@NotNull`/`@NotBlank`; JSON schema without `required`; optional schema fields that are mandatory in the logic).
  - Custom validators that throw on `null`/edge cases (NPE → 500) or default to `true`.
  - Validated object ignored afterwards (raw request data used instead of the validated/cleaned data).
- **Language hints:**
  - Java/Kotlin: `@RequestBody`/`@ModelAttribute` without `@Valid`; `BindingResult` parameter never queried; `@Pattern` without `@NotNull`; `@PathVariable @Min` without class `@Validated`; Kotlin data classes need `@field:Size` use-site targets, otherwise annotations land on constructor params and are ignored [added]; `spring-boot-starter-validation` absent.
  - JS/TS (Node): NestJS `ValidationPipe` not registered (or `whitelist`/`forbidNonWhitelisted` off); express-validator chains without `validationResult(req)` check; zod `safeParse` result unchecked; ajv schema compiled but never called.
  - Python: DRF `serializer.is_valid()` result ignored or `serializer.initial_data` used; Django `form.is_valid()` ignored or `form.data` used instead of `form.cleaned_data`; pydantic fields `Optional` with defaults although required.
  - PHP: Laravel `Validator::make(...)` without `->fails()`; `$request->all()` used instead of `$request->validated()`; Symfony `$validator->validate()` violations not counted.
  - Go: `validate.Struct(x)` error ignored (`_ =`); gin `ShouldBind` error unchecked; `validate:` tags without a validator call.
  - C#: `ModelState.IsValid` unchecked without `[ApiController]`; FluentValidation validators not registered; non-nullable value types without `[Required]` silently default to 0.
  - Ruby: `save(validate: false)`, `update_column(s)`, `update_attribute`, `insert_all` (skip validations); `valid?` result ignored.
- **Pass criteria:** every declared rule is executed on every request that binds the object; failures stop processing with 4xx; required fields are enforced; custom validators are null-safe; downstream code uses the validated object.
- **Verify before reporting:** look for global activation (global `ValidationPipe`, `[ApiController]` auto-400, `@Validated` on a base class, middleware) and confirm framework semantics before claiming rules are inert; DTOs used only for responses and test code are out of scope.
- **Secure pattern:** as taught: `savePurchase(@ModelAttribute @Valid Purchase purchase, BindingResult bindingResult, …) { if (bindingResult.hasErrors()) { return "public/checkout"; } … }`; `@NotNull @Pattern(regexp = "^[a-zA-Z']{2,32}$")`; REST: `@RequestBody @Valid Checkout` + global exception handler mapping to 400; class-level `@Validated` for parameter constraints.
- **Insufficient fixes / anti-patterns:** annotations without activation; catching validation exceptions and continuing; relying on DB constraints (errors arrive late and may leak details: L08 v02 example, >50 chars → `DataIntegrityViolationException` showing the SQL).
- **Rating hints:** inherits the impact of the rules it disables; often Medium because it silently disables all rules of an endpoint; likelihood High (needs only a proxy).
- **Fix constraints (for remediation tasks):** activating validation can reject requests accepted today: run existing tests and fixtures, confirm clients send all now-required fields, map errors to the format clients expect (form re-render with `th:errors` vs JSON 400). Regression test: missing required field → 4xx; invalid field → 4xx and no side effects; valid request unchanged.

### VAL-05 — Length, size and count bounds (DoS)

- **Classification:** Kingdom K1 (and K6 Code Quality: memory exhaustion) · STRIDE D · CWE-400, CWE-770, CWE-789, CWE-1284 · OWASP A06:2025 Insecure Design (A04:2021) (API4:2023 Unrestricted Resource Consumption [added]) · typically a *bug*
- **Tier:** P2 — availability impact; ASVS L2, CWE-770
- **Course:** Lab 2 attacks 3-5 (5 GB first line read with `readLine()` → `OutOfMemoryError`; overlong PUT body line; 100 M lines appended to an unbounded `StringBuilder`; fix: `readLineMaxChar(reader, 1000)` for every client read plus a 1000-line cap; raising the heap with `-Xmx10G` is a poor fix that only moves the limit; "there are multiple ways to the same goal; you must close all of them"); L03 s17 (memory leak/exhaustion, "filling a StringBuffer in Java until all memory assigned to the JVM is used up"); L04 P1 s52 (maximum length is part of every allowlist); L08 v05 (`@Size(max = 50)` on the search string); L09 s25 (`@Size(min = 3, max = 12)` username, `@Size(min = 4, max = 20)` password).
- **Applies when:** always; especially custom network protocols, uploads, bulk/collection inputs, search and pagination.
- **Look for:**
  - Reads without a maximum: `readLine()` on sockets/streams, read-until-delimiter, `readAllBytes()`, full copies of request bodies, `req.on('data')` accumulation, `io.ReadAll(r.Body)`, `file_get_contents('php://input')`.
  - Accumulate-until-sentinel loops without line/size caps (`while (!line.equals("-----DONE-----")) sb.append(line)`).
  - Strings, arrays, maps in request DTOs without maximum length/items (`List<Integer> productIDs` without `@Size(max = …)`); unbounded `limit`/`pageSize`; unbounded batch endpoints; deep JSON nesting.
  - Server/framework limits disabled or huge (`spring.servlet.multipart.max-file-size=-1`, `express.json({limit: '1gb'})`, nginx `client_max_body_size 0`, `MaxRequestBodySize = null`).
  - Input-controlled allocation sizes or iteration counts (`new byte[len]` from a header field, `range(n)`, `repeat(n)`, `str_repeat`); decompression without size/ratio limits (zip bombs) [added].
  - GraphQL without query depth, complexity/cost, alias and batch limits and without a persisted-query allowlist (ASVS 5.0 4.3.1, API4:2023); JSON parsers without a maximum nesting depth; `pageSize`/`limit`/`first` arguments without a server-side maximum [added].
- **Language hints:**
  - Java/Kotlin: `BufferedReader.readLine()`, `InputStream.readAllBytes()`, `IOUtils.toByteArray`, `new byte[Integer.parseInt(…)]`; good: bounded reader, `@Size(max = …)`, `server.tomcat.max-http-form-post-size`, `spring.servlet.multipart.max-*`, Jackson `StreamReadConstraints` [added].
  - JS/TS (Node): `express.json()`/body-parser `limit`, multer/busboy `limits`, `body += chunk` without cap, `Buffer.alloc(userLen)`, `new Array(n)`.
  - Python: `request.get_data()`, `request.stream.read()` without size, Flask `MAX_CONTENT_LENGTH` unset, Django `DATA_UPLOAD_MAX_MEMORY_SIZE = None`, `sock.recv` loops, `zipfile` extraction without size checks.
  - PHP: `file_get_contents('php://input')`, very large `post_max_size`/`upload_max_filesize`/`max_input_vars`, `str_repeat($s, $_GET['n'])`.
  - Go: `io.ReadAll(r.Body)` without `http.MaxBytesReader`, `bufio.Scanner` with enlarged buffer, `make([]byte, n)` from input.
  - C#: `ReadToEndAsync()` on the body, `[DisableRequestSizeLimit]`, `MaxRequestBodySize = null`; good: `[RequestSizeLimit]`.
  - Ruby: `request.body.read` without limit; missing Rack/Puma body limits.
  - GraphQL: Apollo Server without `graphql-depth-limit`/`graphql-query-complexity` validation rules or with `allowBatchedHttpRequests: true`; graphql-java without `MaxQueryDepthInstrumentation`/`MaxQueryComplexityInstrumentation`; Graphene/Strawberry without `QueryDepthLimiter`; Hot Chocolate without `AddMaxExecutionDepthRule`/cost analysis; graphql-ruby without `max_depth`/`max_complexity` [added].
  - C: `malloc(len)` with a length field from the packet; unbounded `gets`/`scanf("%s")` (→ MEM).
- **Pass criteria:** every input has an explicit upper bound (length, size, count, depth, page size) enforced before or while reading; socket/stream reads are bounded per line and in total; limits exist both at server/framework level and per field; GraphQL endpoints limit depth, cost, aliases and batch size or accept only persisted queries [added]. Rate, quota and timeout limits on expensive operations → VAL-15.
- **Verify before reporting:** check server and proxy defaults that already cap sizes (Express JSON default 100 kB, Tomcat POST size, nginx); confirm untrusted clients can reach the endpoint; do not report `readLine()` on trusted local configuration files.
- **Secure pattern:** bounded readers (Lab 2 `readLineMaxChar(fromClient, 1000)` throwing `IOException("Line too long")` + `if (++lineCount > MAX_LINES)` → NOK); `@Size(max = 50)`; `http.MaxBytesReader`; framework body limits; pagination with a maximum page size; reject (NOK/413/400) when exceeded.
- **Insufficient fixes / anti-patterns:** more memory or longer timeouts (`-Xmx`, Lab 2 attack 3); fixing only one read path (Lab 2 attack 4); reading everything into memory first and truncating afterwards.
- **Rating hints:** availability impact; the course prioritizes confidentiality/integrity breaches over pure DoS (Exam Q1b). High if one unauthenticated request crashes a single-threaded or critical service (Lab 2); Medium if it degrades a scaled service; Low behind authentication with server-level limits in place.
- **Fix constraints (for remediation tasks):** choose limits above the largest legitimate value (requirements, DB column sizes, existing data and file sizes); return the protocol's normal error (NOK, 413, 400). Regression test: input exactly at the limit succeeds; limit + 1 is rejected without a memory spike; the service still responds afterwards.

### VAL-06 — Client-controlled security state

- **Classification:** Kingdom K7 Encapsulation (hidden fields) / K1 · STRIDE T, E · CWE-472 (External Control of Assumed-Immutable Web Parameter), CWE-642, CWE-602, CWE-807 · OWASP A06:2025 Insecure Design (A04:2021), A01:2025 Broken Access Control (A01:2021) · typically a *flaw* (the design trusts the client)
- **Tier:** P1 — client-set price/role; high impact, grep-able
- **Course:** L03 s18 + notes (authorization level guest/registered/administrator kept in a hidden field; the attacker sets it to administrator in every request; "session state information should only be maintained on the server"); L08 v05 code (`purchase.setTotalPrice(cart.getTotalPrice())` computed server-side; the v01 INSERT injection showed the impact of an attacker-controlled total, -1000); L09 s17 (prices are taken from the DB, never from the client); Exam Q4b (`price=1399.95` and `customer_id` in `POST /shop/doPurchase` → parameter tampering and IDOR); Lab 5.3 (discount method callable by customers); L06 (security decisions made client-side: price calculation, role checks).
- **Applies when:** requests carry values the server should already know or compute: identity, role, price, total, discount, status, workflow step, ownership, feature flags.
- **Look for:**
  - Hidden form fields, cookies, query params, JSON fields or headers named `role`, `isAdmin`, `admin`, `level`, `auth`, `userId`, `customer_id`, `owner`, `price`, `amount`, `total`, `discount`, `status`, `approved`, `step`, `verified` that the server reads and trusts.
  - Totals/prices computed in client JS and persisted as sent.
  - Server → client → server round trips of state (`<input type="hidden" name="price">`, Base64/JSON state cookies, ViewState-like blobs) without integrity protection or server-side re-derivation.
  - Identity taken from a parameter although the session/token already identifies the user (`?user=alice`).
  - Client-supplied headers trusted for decisions: `X-Forwarded-For` (rate limits, IP allowlists), `X-User`, `X-Role`, `Referer` [added].
- **Language hints:**
  - Java/Kotlin: `request.getParameter("price"|"role"|"userId")`, `@RequestParam BigDecimal price`, `@CookieValue("role")`, Thymeleaf `type="hidden"` fields bound to entity setters.
  - JS/TS (Node): `req.body.price`, `req.body.total`, `req.cookies.role`, `req.headers['x-user-id']`; front-end `items.reduce(…)` totals posted to the API.
  - Python: `request.form['price']`, `request.json['role']`, `request.COOKIES['is_admin']`, `request.headers.get('X-Forwarded-For')` in decisions.
  - PHP: `$_POST['price']`, `$_COOKIE['role']`, `$_SERVER['HTTP_X_FORWARDED_FOR']`.
  - Go: `r.FormValue("price")`, `r.Header.Get("X-Role")`, unsigned cookies via `r.Cookie("role")`.
  - C#: `[FromForm] decimal Price`, `Request.Cookies["role"]`, WebForms ViewState with `EnableViewStateMac=false`.
  - Ruby: `params[:price]`, unsigned `cookies[:role]`, `request.headers['X-User']`.
- **Pass criteria:** all security- and money-relevant state is derived server-side (session, DB, server computation); if it must travel through the client, it is integrity-protected (server-verified signature/MAC) and re-checked; client-sent copies are ignored.
- **Verify before reporting:** the server actually uses the client value (not overwritten later, as `setTotalPrice` in Marketplace); the value is not signed/verified (JWT/signed cookie verification → SESS); identity fields that are later authorized belong to AUTHZ (IDOR); hidden fields used only for UI convenience with server re-derivation are fine.
- **Secure pattern:** compute totals from DB product IDs (`productService.findById(productID).getPrice()`, L09 s17); take identity and role from the authenticated session/principal; keep workflow state in the server session; sign and verify state that must be stored client-side.
- **Insufficient fixes / anti-patterns:** hiding or obfuscating the field (hidden/disabled inputs, Base64); client-side JS checks; format validation of the client price (a well-formed number is still the attacker's number).
- **Rating hints:** High when it enables buying at arbitrary prices, privilege escalation (role/admin flag) or acting as another user; likelihood High (trivial with a proxy). Medium for less critical state (skipping a UI step without business effect).
- **Fix constraints (for remediation tasks):** stay backward-compatible: ignore the client field rather than rejecting the request, unless the field can only come from an attacker; keep displayed and charged prices consistent (rounding, currency, discounts). Regression test: manipulated price/role/userId → stored value equals the server-computed/session value; normal checkout total unchanged.

### VAL-07 — Type, range and format checks

- **Classification:** Kingdom K1 · STRIDE T, D · CWE-1287 (Improper Validation of Specified Type of Input), CWE-1284, CWE-20 · OWASP A05:2025 Injection (A03:2021) · typically a *bug*
- **Tier:** P2 — type/range context needed per field
- **Course:** L06 s29 ("check length and format (e.g. numeric value between 0 and 1'000'000)"); L08 v05 (`@Min`, `@Max`, `@Past`, `@Future`; custom `@CreditCardCheck` = format regex `^\d{4}[ ]?\d{4}[ ]?\d{4}[ ]?\d{4}$` + Luhn; `int` IDs bound by type → HTTP 400); L09 s18-19 (`@Min(1) @Max(999999) int id`; JSON with wrong types rejected before the controller); Lab 9 (`@PositiveOrZero @Digits(integer = 6, fraction = 2) BigDecimal price`); Lab 8 Ch2 (`from` should be a date and `range` a positive integer, but both were handled as raw strings → code injection); L08 v02 (`findById(int id)` concatenation is not exploitable thanks to the type).
- **Applies when:** input represents numbers, dates, IDs, enums, booleans, e-mail addresses, URLs, card numbers or other structured values.
- **Look for:**
  - Typed values handled as raw strings all the way to a sink (string ID concatenated; date string passed to eval/shell/SQL).
  - Numeric parsing without range checks (negative, zero, huge, NaN/Infinity, precision) used as index, size, amount or loop bound.
  - Lenient parsing: JS `parseInt("10abc")` → 10, `Number("")` → 0; PHP loose comparison (`"0e123" == "0"`), `in_array` without strict flag; Ruby `"abc".to_i` → 0; wrong JSON types accepted (array/object where a scalar is expected; `?qty[]=1` via extended query parsing) [added].
  - Enum-like inputs (sort direction, type, mode, action) not checked against a fixed set.
  - Dates without plausibility checks or with lenient formats.
- **Language hints:**
  - Java/Kotlin: `Integer.parseInt`/`Long.parseLong` with unhandled `NumberFormatException`; `@Min/@Max/@Positive/@Digits/@Past/@Future`; `Enum.valueOf` (throws → handle); `BigDecimal` for money.
  - JS/TS (Node): `parseInt`, `parseFloat`, `Number()`, unary `+`, missing `typeof`/`Number.isInteger` checks; zod `z.number().int().min(1)`.
  - Python: `int()`/`float()` (accepts `nan`, `inf`), `Decimal`; pydantic `conint(ge=1)`, `condecimal`; `datetime.strptime`.
  - PHP: `intval`, `(int)` casts, `is_numeric` (accepts `1e5`, leading spaces), `==` vs `===`; good: `filter_var($x, FILTER_VALIDATE_INT, ['options' => ['min_range' => 1]])`.
  - Go: `strconv.Atoi`/`ParseInt` error ignored; `validate:"min=1,max=999999"`.
  - C#: `int.Parse` vs `TryParse`, `[Range]`, `decimal`, `Enum.IsDefined`.
  - Ruby: `to_i`/`to_f` (silent 0); good: `Integer(x)`, `validates :qty, numericality: { only_integer: true, greater_than: 0 }`.
  - C: `atoi` (no error detection) → `strtol` with end-pointer/`errno` checks; sign/width conversions (→ MEM).
- **Pass criteria:** each structured input is parsed by a strict parser into its type, range-checked and format-checked (checksum where applicable) before use; parse failures are rejected cleanly.
- **Verify before reporting:** strongly typed bindings (Spring `int` path variable, typed DTO fields) already reject non-numeric values, so only range matters; check whether the value is security-relevant (index, amount, size, ID, loop bound) before rating.
- **Secure pattern:** typed DTO fields plus range constraints (`@Min(1) @Max(999999)`), `BigDecimal` with `@Digits` for money, enums from a fixed set, dates via a strict formatter with plausibility checks; reject otherwise.
- **Insufficient fixes / anti-patterns:** unanchored `isNumeric` regexes; casting instead of validating (`(int)$x`); catching the parse exception and silently defaulting to 0.
- **Rating hints:** usually Low-Medium on its own; High when the untyped value reaches an interpreter (Lab 8 Ch2 → RCE, rated in INJ) or money logic (→ VAL-09).
- **Fix constraints (for remediation tasks):** keep formats real clients send (leading zeros, spaces in card numbers, locale decimal separators if supported); keep error behavior. Regression test: boundary values (min, max, min-1, max+1, non-numeric, wrong JSON type) behave as specified.

### VAL-08 — Regex correctness (anchors, ReDoS)

- **Classification:** Kingdom K1 · STRIDE T, D · CWE-777 (Regular Expression without Anchors), CWE-625 (Permissive Regular Expression), CWE-1333 (ReDoS) · OWASP A05:2025 Injection (A03:2021) · typically a *bug*
- **Tier:** P2 — anchor bypasses common; ReDoS is L3
- **Course:** Lab 2 attack 2 (`^(GET|PUT|SYSTEM) [\x21-\x7E][\x20-\x7E]*$`: `^…$` anchors the whole line, explicit printable-ASCII classes); L08 v05 (`^[a-zA-Z']{2,32}$`; regexes are "a natural and very well-suited choice" for whitelisting rules); Exam Q4g (interpret `^[.,% a-zA-Z0-9]{50,500}$`: 50-500 characters of only these classes; no `<`, `>`, quotes → stored XSS not possible as written; caveats: multiline mode, `%` with later decoding); L09 (regexes anchored `^…$`). ReDoS and engine-specific anchor semantics are [added].
- **Applies when:** regular expressions validate or parse untrusted input.
- **Look for:**
  - Validation regexes without full anchoring, or substring-match APIs: Java `Matcher.find()`, Python `re.search`/`re.match` (start only), JS `regex.test` without `^…$`, PHP `preg_match` without `^…$`, Ruby `=~` with `^`/`$`.
  - `$` that also matches before a trailing newline (Python, PHP without `D`, .NET, Ruby/Perl line anchors → use `\z`/`\Z`/`D`/`fullmatch`) and MULTILINE flags making `^`/`$` per line [added].
  - Overly broad classes: `.`, `.*`, `\w`/`\d` (Unicode-aware in Python 3/.NET), `\s` (includes CR/LF), `[A-z]` (also matches `[`, `\`, `]`, `^`, `_` and the backtick), ungrouped alternations like `^a|b$` [added].
  - Catastrophic backtracking on unbounded input: nested quantifiers `(a+)+`, `(\w+\s?)*`, overlapping alternations, `(.*a){n}` [added]; regexes compiled from user input (→ INJ-17).
  - The same field validated by different regexes in different layers (UI vs API).
- **Language hints:**
  - Java/Kotlin: `String.matches()`/`Matcher.matches()` and Bean Validation `@Pattern` match the whole value (good) vs `Matcher.find()`; `Pattern.MULTILINE`; Kotlin `Regex.matches` (good) vs `containsMatchIn`.
  - JS/TS (Node): `/…/.test(x)` needs `^…$`; `m` flag; `u` flag for Unicode; ReDoS-prone validators in old library versions [added].
  - Python: `re.fullmatch` (good) vs `re.match`/`re.search`; `$` accepts a trailing `\n` → `\Z` or `fullmatch`; `re.ASCII` restricts `\w`/`\d`.
  - PHP: `preg_match('/^…$/D', …)`; without `D` the `$` accepts a trailing newline; `/m` flag.
  - Go: RE2 engine (no catastrophic backtracking) but `MatchString` is unanchored → `^…$` required.
  - C#: `Regex.IsMatch` unanchored; `$` accepts trailing `\n` → `\z`; `RegexOptions.NonBacktracking` or a `matchTimeout`.
  - Ruby: `^`/`$` are line anchors → use `\A…\z` (Rails `format:` raises on `^`/`$` unless `multiline: true`) [added].
- **Pass criteria:** validation regexes match the whole input (engine-correct string anchors or a full-match API), use explicit character classes and bounded quantifiers, and cannot backtrack catastrophically on the input lengths they receive.
- **Verify before reporting:** check API semantics (Java `matches()`/`@Pattern` are whole-string); for ReDoS confirm attacker-controlled, sufficiently long input reaches a backtracking engine (Go/RE2 and Rust are linear); for anchor issues name an accepted malicious string (e.g. `valid\n<payload>`).
- **Secure pattern:** full-match API + explicit classes + explicit length: `^[a-zA-Z0-9_+=$%?.,:]{1,100}$` (Lab 2); Python `re.fullmatch(r"[A-Za-z']{2,32}", s)`; Ruby `/\A[a-z']{2,32}\z/i`; check length before running the regex to bound backtracking.
- **Insufficient fixes / anti-patterns:** adding only `^` or only `$`; "fixing" ReDoS with timeouts only while keeping the pattern on a hot path; `contains`-style regexes as validators.
- **Rating hints:** anchor bugs inherit the impact of the protected sink (Medium-High); ReDoS is availability (Medium when one request blocks a single-threaded runtime such as Node for seconds, Low otherwise).
- **Fix constraints (for remediation tasks):** anchoring can reject inputs that pass today thanks to a harmless prefix/suffix (trailing whitespace or newline from a textarea): decide explicitly (trim, then validate). Regression test: valid inputs still match; `valid\nINJECT` and `INJECT valid` are rejected; worst-case input for the regex completes within a few milliseconds.

### VAL-09 — Business-rule sanity of input values

- **Classification:** Kingdom K1 (semantic validation) · STRIDE T · CWE-1284 (Improper Validation of Specified Quantity in Input), CWE-840 (Business Logic Errors), CWE-20 · OWASP A06:2025 Insecure Design (A04:2021) · *flaw* when the rule is missing in the design, *bug* when implemented incorrectly
- **Tier:** P2 — business-logic understanding required
- **Course:** L04 P3 s45 notes (tools do not find logic vulnerabilities such as **negative product quantities in the shopping cart** → manual testing/review); L08 v02 (negative total price -1000 "may allow the attacker to receive money via a credit card chargeback"); L09 s17 (purchase accepted only with at least one valid product ID; prices from the DB); Lab 9 (`@PositiveOrZero`, max 2 decimals for prices); Exam Q4b (price tampering); Exam Q3 (strictly validate all trade orders/parameters server-side); L06 s29 (numeric range 0..1'000'000).
- **Applies when:** input influences money, stock, quotas, points, ratings, time windows, workflow transitions or other values with business meaning.
- **Look for:**
  - Quantities/amounts without sign, zero and upper checks (negative quantity → credit/refund, zero-priced items, fractional quantities, huge values → overflow of totals).
  - Money arithmetic with floating point or overflow-prone integers; totals from unchecked factors (`price * qty`) [added].
  - Missing cross-field checks: start ≤ end, discount ≤ price, source account ≠ target account, currency matches account, duplicate IDs in a list (same coupon twice) [added].
  - Per-user limits/quotas enforced only in the UI.
  - Workflow inputs that skip or reorder steps (note here; design-level rating in DESIGN).
- **Language hints:**
  - Java/Kotlin: `Integer.parseInt(qty)` without `@Positive`/`@Min(1)`; `double` for money; good: `Math.addExact`/`multiplyExact`, `BigDecimal`.
  - JS/TS (Node): `Number(req.body.qty)` without `> 0`; floating-point money; `Number.isSafeInteger`.
  - Python: `int(request.form['qty'])` without bounds; `float` vs `Decimal`.
  - PHP: `(int)$_POST['qty']` without range; `bcmath` for money.
  - Go: `strconv.Atoi` without range; silent integer wrap-around.
  - C#: unchecked `int` overflow (use `checked`), `decimal` for money.
  - Ruby: `params[:qty].to_i` (negative accepted); `BigDecimal`.
- **Pass criteria:** every business-relevant input is checked server-side against domain rules (positive quantity, bounded amount, consistent fields, allowed transitions); money uses exact arithmetic; limits are enforced on the server.
- **Verify before reporting:** confirm the end-to-end effect (does a negative quantity reduce the total, or is it clamped later; does the payment provider reject it?); check persisted data, not only the UI ("verify the actual effect in the backend", L08 v02).
- **Secure pattern:** DTO constraints (`@Min(1) @Max(99) int quantity`; `@PositiveOrZero @Digits(integer = 6, fraction = 2) BigDecimal price`) plus service-level domain checks before state changes; totals recomputed on the server.
- **Insufficient fixes / anti-patterns:** UI `min="1"`; format-only checks (`isNumeric`); clamping in one code path while another path (API, import) accepts raw values.
- **Rating hints:** direct financial loss or integrity violation → High (Critical for payment/trading systems, cf. Exam Q3 bank); likelihood High (proxy only); scanners rarely detect it (L04 P3 s45), so absence of tool findings is no evidence.
- **Fix constraints (for remediation tasks):** confirm no legitimate negative values exist (refunds/credits may use separate endpoints); keep rounding rules identical. Regression tests: negative, zero, max + 1 quantity and inconsistent field combinations are rejected; normal orders unchanged.

### VAL-10 — Data from other systems treated as untrusted

- **Classification:** Kingdom K1 · STRIDE T, S · CWE-20, CWE-345 (Insufficient Verification of Data Authenticity) · OWASP A06:2025 Insecure Design (A04:2021), A08:2025 Software or Data Integrity Failures (A08:2021) · typically a *flaw*
- **Tier:** P2 — trust boundaries to other systems (API10)
- **Course:** L03 s8 (data "from users or from other systems"); L04 P1 s11 (injection: data "from a user or another system"); L06 s29 (loyalty-points example: the external service can inject JavaScript; "the service may be malicious or compromised"); L08 v02 (sanitize all data from external components: DB, files, CSV imports, admin tools, third parties; malicious DBA); L10 s27 (the web app should not blindly trust data from the DB); Lab 7 (algorithm name and IV read from an untrusted file header); Exam Q3 (validate responses from external market-data/exchange services).
- **Applies when:** the application consumes third-party or internal APIs, microservices, webhooks, queues, imported files, DB content written by other components, or file/container metadata.
- **Look for:**
  - HTTP-client responses used without schema/range checks (`fetch(…).json()`, `requests.get().json()`, `RestTemplate.getForObject`, `HttpClient`), especially values that flow into HTML, SQL, files or amounts.
  - Import jobs (CSV/XML/JSON/Excel) writing to the DB without the validation the UI path applies.
  - Webhook handlers without authenticity verification (signature/HMAC) and without payload validation [added].
  - Binary/file formats whose header fields (lengths, algorithm names, offsets, counts) are trusted: `Cipher.getInstance(header.getAlgorithm())`, `new byte[header.length]`.
  - DB/cache values reused in dynamic SQL/commands/templates under "it was validated on the way in" (→ INJ-04 for second-order SQL).
  - Third-party API consumption (API10:2023) [added]: HTTP clients that follow redirects from third parties blindly (ASVS 5.0 15.3.2), responses read without size or time caps (`requests.get(url)` without `timeout=` and with `.content` on unbounded bodies, `fetch` without `AbortSignal.timeout`, `RestTemplate` with default infinite timeouts), and integration data written to the DB unvalidated.
- **Language hints:**
  - Java/Kotlin: `RestTemplate`, `WebClient`, `HttpClient.send`, `ObjectMapper.readValue` into a DTO never passed to `Validator.validate`; `@KafkaListener`/JMS listeners.
  - JS/TS (Node): axios/fetch responses spread into models; `JSON.parse` of queue messages.
  - Python: `requests`/`httpx` `.json()`, `csv.DictReader` imports, Celery task arguments.
  - PHP: `file_get_contents($url)`, Guzzle `->getBody()`, `fgetcsv`.
  - Go: `http.Get` + `json.Unmarshal` without validation; `binary.Read` of length fields.
  - C#: `HttpClient.GetFromJsonAsync<T>` without validation; `BinaryReader.ReadInt32()` used as a length.
  - Ruby: `Net::HTTP`, Faraday, `JSON.parse`, `CSV.foreach` imports.
- **Pass criteria:** data crossing any trust boundary into the application (not only from end users) is allowlist-validated before processing; authenticity is verified where the channel can be spoofed; output to sinks still uses sink-specific defenses; calls to third parties have timeouts, response-size caps and no blind redirect following [added].
- **Verify before reporting:** identify who controls the other system (same team/trust zone vs third party vs user-writable storage); data written only by this application after validation is lower risk — say so; output encoding is still required (XSS module).
- **Secure pattern:** the same DTO/schema validation for import and integration paths as for UI paths; verified webhook signatures; a policy for metadata (allowed algorithm list, maximum lengths) instead of letting the header decide.
- **Insufficient fixes / anti-patterns:** "it's our own service/DB, so it is trusted"; validating at UI entry while imports and integrations bypass it.
- **Rating hints:** likelihood follows how easily the other system can be compromised or spoofed (third-party Internet service: Medium; internal admin tool: Medium-Low; user-writable storage: High); impact per sink.
- **Fix constraints (for remediation tasks):** rules must accept everything the partner legitimately sends (check samples, contract, spec); reject or quarantine invalid records rather than failing a whole batch if partial import is the current behavior. Regression test with a recorded valid partner payload and a malformed one.

### VAL-11 — No alternate path bypasses validation

- **Classification:** Kingdom K1 / K3 Security Features (inconsistent enforcement) · STRIDE T, E · CWE-424 (Improper Protection of Alternate Path), CWE-288, CWE-20 · OWASP A06:2025 Insecure Design (A04:2021) · typically a *bug*; *flaw* if validation is designed per endpoint instead of at a shared layer
- **Tier:** P2 — needs route and service-call mapping
- **Course:** L09 Lab 9 Task 2.1 (login validation in wrapper `POST /public/login-check` bypassed by posting directly to Spring Security's `/public/login`, which is always permitted because of `.loginPage("/public/login")`; fix: a filter that rejects direct client POSTs with 403 while internal forwards still work; "implementing security features can be tricky … importance of understanding the underlying framework"); Lab 2 attacks 3→4 (one `readLine()` fixed, the others not); L09 s7 (REST API needs the same security level as the SSR app; shared `Marketplace-common`); L04 App s27-31 (APIs are often less protected; "don't assume the attacker won't find out how the API works").
- **Applies when:** the same operation is reachable via several routes (web + REST, API versions, mobile API, GraphQL, batch/import, admin tools, framework default endpoints, message consumers).
- **Look for:**
  - Validation in a controller/wrapper while the underlying service is also called from other controllers or jobs without it.
  - Wrapper endpoints that `forward:`/`redirect:` to framework endpoints (`/login`, `loginProcessingUrl`) that stay directly reachable.
  - Old API versions, debug/test endpoints, GraphQL resolvers or RPC handlers that bypass DTO validation.
  - Partial fixes: only one of several similar reads or sinks protected (Lab 2 pattern).
  - Validation tied to method or content type (only the HTML form validated; the same handler accepts JSON/PUT unvalidated) [added].
- **Language hints:**
  - Java/Kotlin: `return "forward:/…"`, `.formLogin(…).loginPage(…)`/`loginProcessingUrl`, several `@RequestMapping`s calling the same service, `@KafkaListener`, `@Scheduled` imports.
  - JS/TS (Node): the same handler mounted under different routers/middleware stacks (`/api` vs `/v2`); GraphQL resolvers calling services directly.
  - Python: DRF viewsets vs form views; Flask blueprints without the shared validator; management commands.
  - PHP: legacy `*.php` scripts reachable next to the framework router; Laravel routes without the FormRequest.
  - Go: handlers registered on several muxes; gRPC plus HTTP gateway.
  - C#: minimal APIs next to controllers; alternative actions without the validated model.
  - Ruby: Rails API namespace vs HTML controllers; rake tasks.
- **Pass criteria:** validation is enforced at a layer every path passes (shared DTO, service/domain layer, global middleware), or every route to the sink applies equivalent validation; framework default endpoints that would bypass a wrapper are blocked for clients.
- **Verify before reporting:** enumerate the real routes (router config and framework defaults) and name one reachable path without validation; check for a global filter that covers it.
- **Secure pattern:** validation on the shared DTO/service boundary; when wrapping framework endpoints, block direct client access (course: `BlockLoginPostRequestFilter` returns 403 for `POST /public/login` with `DispatcherType.REQUEST`, added before `UsernamePasswordAuthenticationFilter`).
- **Insufficient fixes / anti-patterns:** validating the UI route only; relying on nobody knowing the endpoint (security by obscurity, L04 P3 s5 notes).
- **Rating hints:** same impact as missing validation on that path; likelihood High once the alternate route is discoverable (framework defaults are well known).
- **Fix constraints (for remediation tasks):** keep legitimate internal forwards working (block only client requests); do not break clients of the alternate path — apply the same rules there instead of removing it unless it is dead. Regression test: invalid input via every route is rejected; valid flows via every route still work.

### VAL-12 — Malformed input cannot crash parsing

- **Classification:** Kingdom K1 / K5 Error Handling · STRIDE D · CWE-248 (Uncaught Exception), CWE-129, CWE-476, CWE-20 · OWASP A10:2025 Mishandling of Exceptional Conditions [added], A06:2025 Insecure Design (A04:2021) · typically a *bug*
- **Tier:** P2 — crash/DoS robustness; A10:2025
- **Course:** Lab 2 attack 2 (empty line → `indexOf(' ')` = -1 → `substring(0, -1)` → `StringIndexOutOfBoundsException`; only `IOException` is caught → the single-threaded server dies; fix: `validateFirstLineOfRequest` with an anchored regex before parsing; just catching the exception is not the intended fix); Lab 2 PFS-9 [added] (`URLDecoder.decode` throws `IllegalArgumentException` on malformed `%`); L08 v05 (custom validators must handle `null`); L09 s34 (malformed JSON → generic 400 via the exception handler); L03 s10, s17 (unchecked return values and null dereference → availability problems).
- **Applies when:** code parses protocol lines, headers, tokens, paths, CSV or custom formats, or splits/indexes input manually.
- **Look for:**
  - Parsing arithmetic on unvalidated input: `indexOf`/`split`/`substring`/`charAt`/`[i]`, `split(":")[1]` without a length check.
  - Conversion calls whose exceptions are not handled per request (`parseInt`, `decode`, `valueOf`, `JSON.parse`), especially in single-threaded servers/event loops or custom socket servers.
  - Catch blocks narrower than what the body throws (`catch (IOException)` around code throwing `RuntimeException`s).
  - Missing parameters dereferenced (`request.getParameter("x").length()`, `req.query.x.toLowerCase()`).
- **Language hints:**
  - Java/Kotlin: `substring(`, `split(…)[n]`, `charAt(`, `Integer.parseInt`, `URLDecoder.decode` (`IllegalArgumentException`), Kotlin `!!`.
  - JS/TS (Node): `JSON.parse` without try/catch in async handlers (unhandled rejection may crash the process), `.split(' ')[1].trim()`, `decodeURIComponent` (`URIError`).
  - Python: `s.split()[1]`, `int()` → `ValueError`, `json.loads`, `base64.b64decode` → `binascii.Error`.
  - PHP: `explode(…)[1]` undefined index; `json_decode` returning `null` unchecked.
  - Go: index out of range panics in goroutines without `recover` terminate the process; `strings.SplitN` length unchecked.
  - C#: `Split()[1]` → `IndexOutOfRangeException`, `int.Parse`.
  - Ruby: `split[1].strip` on `nil` → `NoMethodError`.
  - C: `strtok` + index arithmetic, unchecked `sscanf` return value (→ MEM).
- **Pass criteria:** input shape (presence, number of parts, format) is validated before index arithmetic or conversion; parse errors are handled per request and mapped to a clean rejection; one malformed request cannot terminate the process or a shared worker.
- **Verify before reporting:** check for request isolation (servlet containers catch per request; Node event loops and custom socket servers often do not); report crash/DoS only when the exception escapes to a shared loop or main thread; otherwise Low (a 500 response; leakage of details → ERR).
- **Secure pattern:** validate the whole line/token with an anchored allowlist first (Lab 2 `^(GET|PUT|SYSTEM) [\x21-\x7E][\x20-\x7E]*$`), then parse; use `TryParse`-style APIs; a central exception handler with a generic error; null-safe validators.
- **Insufficient fixes / anti-patterns:** broad `catch (Exception)` that swallows and continues in an inconsistent state; adding threads/restarts instead of validating.
- **Rating hints:** High if a single unauthenticated request kills the service (Lab 2); Low if confined to one request's 500 response.
- **Fix constraints (for remediation tasks):** keep the protocol's error response (e.g. `NOK`) and successful parsing of all currently valid messages. Regression tests with empty, delimiter-less, overlong and malformed-encoding inputs → clean rejection and server still running (Lab 2 "Server still running" check).

### VAL-13 — Control chars, NUL, Unicode and case handling

- **Classification:** Kingdom K1 (Representation) · STRIDE T, S · CWE-158 (Improper Neutralization of Null Byte), CWE-176 (Improper Handling of Unicode Encoding), CWE-178 (Improper Handling of Case Sensitivity), CWE-20 · OWASP A05:2025 Injection (A03:2021) · typically a *bug*
- **Tier:** P3 — Unicode/NUL edge cases, advanced
- **Course:** Lab 2 attack 2 (classes `[\x21-\x7E]`/`[\x20-\x7E]` deliberately exclude control characters); L04 App s57 and Lab 8 Ch4 (CR/LF must not reach response headers — injection side in INJ-13); Lab 8 Ch6 (case-sensitive check of `none` bypassed with `None`/`NONE`); L03 s8 (different representations of the same data). NUL-byte truncation, Unicode normalization and homoglyphs are [added].
- **Applies when:** free text or identifiers are accepted (names, usernames, file names, header values, IDs, tokens).
- **Look for:**
  - Allowlists with broad classes that admit control characters (`.`, `\s`, `[^<>]`), or no charset restriction at all on single-line fields (usernames, header values, file names, logged fields).
  - NUL bytes (`%00`) passed to C-backed APIs (file paths, native libraries) that truncate after the check [added].
  - Case-sensitive comparisons for values a later consumer treats case-insensitively (usernames `Admin`/`admin`, macOS/Windows file systems, header names, algorithm names) [added].
  - Uniqueness/identity checks on non-normalized Unicode (full-width or compatibility characters, NFC vs NFKC), locale-dependent lowercasing (Turkish dotted I) [added].
  - Bidi overrides and zero-width characters in names shown to other users (spoofing) [added].
- **Language hints:**
  - Java/Kotlin: `equals` vs `equalsIgnoreCase`, `toLowerCase()` without `Locale.ROOT`, `Normalizer.normalize(s, Form.NFKC)`, `\p{Cntrl}`.
  - JS/TS (Node): `.toLowerCase()`, `.normalize('NFKC')`, `localeCompare`; `\s` matches `\u2028` (line separator).
  - Python: `str.casefold()`, `unicodedata.normalize`; `\s`/`\w` are Unicode-aware unless `re.ASCII`.
  - PHP: `strtolower` vs `mb_strtolower`, `strcasecmp`, `Normalizer`; NUL bytes in path functions of old PHP versions [added].
  - Go: `strings.EqualFold`, `golang.org/x/text/unicode/norm`.
  - C#: `string.Equals(a, b, StringComparison.OrdinalIgnoreCase)`, `ToLowerInvariant`, `Normalize()`.
  - Ruby: `downcase`, `casecmp?`, `unicode_normalize`.
  - C: `strlen`/`strcmp` stop at NUL while length-prefixed data continues.
- **Pass criteria:** single-line fields exclude control characters (CR, LF, NUL, TAB where not needed); identifiers are normalized (case, Unicode form) once, before validation, uniqueness checks and storage; comparisons use the same case rules as the consuming system.
- **Verify before reporting:** name the place where the character matters (header, log line, file path, username uniqueness, display); if the sink neutralizes it (framework rejects CR/LF in headers), downgrade.
- **Secure pattern:** explicit per-field classes (`^[\x21-\x7E]{1,100}$` for tokens; `^\p{L}[\p{L}' -]{1,31}$` for international names); NFKC + case folding at the boundary for identifiers.
- **Insufficient fixes / anti-patterns:** case-sensitive denylists; normalizing after the uniqueness check; silently stripping control characters (→ VAL-02).
- **Rating hints:** mostly Low-Medium; High when it enables account confusion (look-alike usernames resolving to the same account) or header/log injection (rated in INJ).
- **Fix constraints (for remediation tasks):** normalization can change existing identifiers — check existing data for collisions before enforcing normalized uniqueness; keep legitimate international names. Regression test: registering `Admin` or full-width `ａｄｍｉｎ` when `admin` exists is rejected; `%00` and `%0d%0a` in single-line fields are rejected.

### VAL-14 — Accepted content types and parser features

- **Classification:** Kingdom K1 / K* Environment (framework configuration) · STRIDE T · CWE-20, CWE-436 (Interpretation Conflict), CWE-235 (Improper Handling of Extra Parameters) · OWASP A02:2025 Security Misconfiguration (A05:2021) · typically a configuration *bug*
- **Tier:** P3 — parser differentials and HPP, advanced
- **Course:** L04 P1 s56 notes ("sometimes the backend is implemented/configured to accept both JSON and XML data, even if the client-side only sends JSON data" → XXE surface); L04 P1 s59 (prefer less complex formats such as JSON); L09 (`consumes = MediaType.APPLICATION_JSON_VALUE` / `produces = …` restrict content types; JSON that cannot be bound is rejected before the controller); Lab 8 Ch8 (API ignores `Content-Type`; `text/plain` is accepted, which turns a JSON call into a CSRF-able simple request); Lab 2 attack 7 (supporting encoding schemes is dangerous and a frequent source of overlooked bypasses).
- **Applies when:** endpoints accept request bodies or parse structured formats.
- **Look for:**
  - Handlers without a declared accepted media type while the framework auto-negotiates XML/YAML/form/JSON (Jackson XML module on the classpath, XML input formatters, catch-all body parsers).
  - Bodies parsed regardless of `Content-Type` (`JSON.parse(rawBody)` for `text/plain`, `get_json(force=True)`).
  - Optional parser features enabled without need: YAML full loaders, polymorphic typing, XML DTDs (→ INJ-07/INJ-08), nested-object query parsing (`qs` `extended: true`, PHP `a[b][c]=`), lenient JSON (comments, NaN), duplicate keys [added].
  - Different components interpreting the same input differently (proxy vs app handling duplicate parameters — HTTP parameter pollution) [added].
  - Merged parameter sources that let a query parameter override a body or cookie value (or the reverse): PHP `$_REQUEST`, Flask `request.values`, ASP.NET `Request["x"]`, Rails `params` (path + query + body), Express `req.param()` (ASVS 5.0 15.3.7) [added].
  - JSON parser differentials between services (gateway vs backend, signer vs verifier): duplicate keys (first vs last wins), big numbers and float precision, comments or trailing commas accepted by one side, Unicode escapes and invalid surrogates (ASVS 5.0 1.5.3) [added].
- **Language hints:**
  - Java/Kotlin: `@PostMapping` without `consumes =`; `jackson-dataformat-xml` dependency (adds XML to every endpoint) [added]; `@RequestBody String` parsed manually.
  - JS/TS (Node): `express.urlencoded({ extended: true })`, `bodyParser.text({ type: '*/*' })`, `express.json({ type: '*/*' })`.
  - Python: DRF `parser_classes` incl. `XMLParser`/`YAMLParser`; Flask `request.get_json(force=True)`.
  - PHP: `json_decode(file_get_contents('php://input'))` regardless of header; `simplexml_load_string` on any body.
  - Go: `json.Unmarshal(body)` without checking `Content-Type`; good: `decoder.DisallowUnknownFields()`.
  - C#: good: `[Consumes("application/json")]`; risky: `AddXmlSerializerFormatters()` without need.
  - Ruby: XML parameter parsing in old Rails; `params` merging JSON/XML/form transparently.
- **Pass criteria:** each endpoint accepts only the media types it needs (others → 415), uses one well-configured parser, rejects unknown or duplicate security-relevant fields, and has unneeded parser features disabled; each value is read from one declared source (query, body or cookie), and components that pass the same document to each other parse it the same way [added].
- **Verify before reporting:** check global content-negotiation configuration; show that an alternative format reaches a parser with extra attack surface (entities, polymorphic types) or changes CSRF properties; otherwise Low.
- **Secure pattern:** `consumes = MediaType.APPLICATION_JSON_VALUE` / `[Consumes]`; strict JSON parsing for security-relevant DTOs (`DisallowUnknownFields`, `FAIL_ON_UNKNOWN_PROPERTIES`); prefer JSON over XML (L04 P1 s59).
- **Insufficient fixes / anti-patterns:** "the client only sends JSON, so XML cannot happen"; validating content after a permissive parser already resolved entities or types.
- **Rating hints:** Low by itself; raise to the rating of the attack it enables (XXE, deserialization, CSRF via simple request).
- **Fix constraints (for remediation tasks):** inventory the content types of all legitimate clients (mobile apps, integrations, legacy form posts) before restricting. Regression test: every documented client request still succeeds; an XML or `text/plain` body to a JSON endpoint is rejected with 415.

### VAL-15 — Rate, quota, cost and time limits on expensive operations [added]

- **Classification:** Kingdom K1 / K* Environment (resource control) · STRIDE D · CWE-770 (Allocation of Resources Without Limits or Throttling), CWE-799 (Improper Control of Interaction Frequency), CWE-400 · OWASP A06:2025 Insecure Design (A04:2021); API4:2023 Unrestricted Resource Consumption, API6:2023 Unrestricted Access to Sensitive Business Flows; ASVS 5.0 2.4.1, 15.2.2 · typically a *flaw* (no limit designed); *bug* when a limiter exists but is not mounted or keyed wrongly
- **Tier:** P2 — you need to know which operations are costly; ASVS L2, CWE-770 is #25 of the CWE Top 25 2025
- **Course:** [added] — not taught as a check. Course basis: Lab 2 attacks 3-5 (bound everything, close every path; more memory is no fix); Exam Q1b (availability ranks below confidentiality/integrity, so rate accordingly).
- **Applies when:** the application exposes operations that cost money or significant CPU, memory, I/O or third-party quota per request: SMS/voice/e-mail sending, LLM/model API calls, geocoding, KYC or payment lookups, PDF/image/video rendering, exports, archive building, full-text or regex search, unauthenticated password hashing, job enqueueing or fan-out.
- **Look for:**
  - Calls to paid or slow third parties (SMS/voice, e-mail, LLM/model APIs, geocoding, KYC) with no per-principal limiter, quota or budget in the call path.
  - Heavy per-request work without limit or timeout: PDF/image/video rendering, exports, archive building, unauthenticated hashing, large regex or search queries.
  - Limiter middleware that exists but is not mounted on these routes, is keyed on a spoofable `X-Forwarded-For`, or keeps its counters per process behind several replicas (in-memory store).
  - Outbound calls without timeouts or with unbounded retries.
  - Enqueue or fan-out endpoints without per-user quotas (batch size, number of recipients, jobs per minute); LLM calls without `max_tokens` or a per-user token budget.
- **Language hints:**
  - Java/Kotlin: Bucket4j/Resilience4j `RateLimiter` absent on costly controllers; `RestTemplate`/`HttpClient` without connect/read timeouts (defaults are infinite); `@Async` fan-out without a bounded executor.
  - JS/TS (Node): `express-rate-limit`/`rate-limiter-flexible` with the default memory store behind several instances, or `app.set('trust proxy', true)` with keys from `X-Forwarded-For`; `fetch` without `AbortSignal.timeout`; `axios` without `timeout`.
  - Python: `requests.*`/`httpx` without `timeout=`; `slowapi`/`django-ratelimit`/Flask-Limiter missing on costly views or using `memory://` storage in multi-worker deployments; Celery `.delay()` from request data without quotas.
  - PHP: Laravel `throttle` middleware absent on costly routes; Guzzle without `timeout`/`connect_timeout`; `curl` without `CURLOPT_TIMEOUT`.
  - Go: `http.Client{}` without `Timeout`; `golang.org/x/time/rate` limiter missing or global instead of per principal; unbounded goroutine fan-out per request.
  - C#: `AddRateLimiter`/`[EnableRateLimiting]` missing on costly endpoints; `HttpClient` with `Timeout = Infinite`; Polly retries without a cap.
  - Ruby: `rack-attack` rules absent for costly paths or keyed on `req.ip` behind an untrusted proxy chain; `Net::HTTP` without `read_timeout`; Sidekiq jobs enqueued per request without limits.
- **Pass criteria:** every expensive or billable operation has a per-principal limit and a global limit (or budget) plus a timeout, enforced before the cost is incurred; limiter state is shared across instances; the limiter key cannot be chosen by the client; outbound calls have timeouts and bounded retries.
- **Verify before reporting:** limits may live in an API gateway, reverse proxy or provider console outside the repository → not_verified with the assumption stated, not fail; confirm the operation is reachable by untrusted or low-privileged principals and really costly (a cheap cached lookup is not). Ownership: login and credential throttling → AUTHN-04; input size bounds → VAL-05; upload limits → FILE-14; limit races → RACE-05; business-flow abuse at design level → DESIGN-18.
- **Secure pattern:** a shared-store limiter (Redis) keyed on the authenticated principal (and the real client IP from a trusted proxy hop for anonymous calls), with per-operation quotas and a global budget; explicit timeouts and capped retries with backoff on every outbound call; asynchronous jobs with per-user queue limits; `max_tokens` and per-user token budgets for model calls.
- **Insufficient fixes / anti-patterns:** client-side throttling or disabled buttons; CAPTCHA only on the UI while the API stays open; per-process in-memory counters behind a load balancer; limits keyed on `X-Forwarded-For`; scaling up instead of limiting (cf. `-Xmx`, Lab 2 attack 3).
- **Rating hints:** Medium by default (availability or cost); High when an anonymous caller can cause direct financial loss (SMS pumping, paid model or API quota exhaustion) or take down a shared service; Low when only authenticated, trusted users reach it and a gateway limit is documented.
- **Fix constraints (for remediation tasks):** set limits above the observed legitimate peak (check logs, batch jobs, integration partners); return 429 with `Retry-After` in the format clients already handle; exempt internal service accounts explicitly, not by IP. Regression test: N+1 calls within the window yield 429 and no further side effect (no SMS sent, no job queued); normal usage stays below the limit.

## Course lessons & pitfalls (quick reference)
- **Allowlist, not denylist; reject, don't repair.** "With blacklisting it's easy to forget something"; removing/escaping characters has unforeseeable side effects (L06 s29-30; L08 v05; Lab 4.7 `onerror`; Lab 8 Ch6 `None`).
- **Only server-side validation counts.** Client-side checks are bypassed with a local proxy (L04 P1 s44 notes; App s62); attackers talk raw protocol (Lab 2).
- **Decode first, then validate — or better, don't decode at all.** `%2F` passed the filename allowlist and was decoded later (Lab 2 attack 7); `%3Cscript%3E` passed `@Pattern` and was URL-decoded by a JPA converter → stored XSS (L08 v06).
- **Validation is not the primary injection/XSS defense.** Names legitimately contain `'` (O'Neill, O'Brian), so prepared statements and output encoding must hold even if validation is wrong (L04 P1 s44; L08 v05/v06).
- **Bean Validation pitfalls (exam-relevant):** `@Pattern` is true for `null` → add `@NotNull`; `@Valid` + `BindingResult.hasErrors()` before processing; class-level `@Validated` for parameter constraints; null-safe custom validators (L08 v05; L09 s18-19).
- **Bound everything and close every path.** Max line length, max line count, body size; `-Xmx` is not a fix; fixing one `readLine()` is not enough (Lab 2 attacks 3-5).
- **Validate the shape before parsing.** An empty line crashed the single-threaded server via `substring(0, -1)` (Lab 2 attack 2).
- **Security state stays on the server.** No authorization level in hidden fields; prices from the DB; identity from the session (L03 s18; L09 s17; Exam Q4b).
- **Business-logic values need manual review.** Negative quantities and client-sent prices are missed by scanners and SAST (L04 P3 s45 notes; L08 v02 negative total).
- **Don't trust services either.** An external loyalty-points service can inject JavaScript; validate partner responses and file metadata (L06 s29; Lab 7; Exam Q3).
- **A control must cover every path to the sink.** The login-validation wrapper was bypassed via the framework's own `/public/login` (Lab 9 Task 2.1).
- **Reading an allowlist regex (Exam Q4g):** `^[.,% a-zA-Z0-9]{50,500}$` permits only those characters, 50-500 of them; no `<`, `>` or quotes → no classic stored XSS as written, but `%` is a red flag if anything decodes later.
- **WAF/IPS are reactive defense in depth, never the fix** (L01 s20-22; L11 s14 notes: a WAF only "may impede").
- **Bug vs flaw:** missing validation mechanism = design flaw; designed but implemented wrongly = bug (L01 s24 notes).

## Boundaries
- **INJ** owns the safety of interpreter sinks (prepared statements, shell avoidance, XML parser config, CR/LF in headers, log injection, deserialization). VAL rates the validation gap; when the gap reaches an exploitable interpreter, report the injection in INJ and reference the VAL check.
- **XSS** owns output encoding/sanitization, template auto-escaping and DOM XSS (fragment payloads never reach server-side validators); XSS-09 covers "validation as the only XSS defense".
- **FILE** owns path traversal (canonical path vs base directory), encoded traversal (FILE-02), file inclusion, upload type/size/count limits (FILE-05, FILE-14) and SSRF URL validation; VAL-03 and VAL-05 cover the generic decode-before-validate ordering and input bounds for non-file inputs.
- **AUTHZ** owns mass assignment/over-posting (AUTHZ-07), identity taken from a trusted source (AUTHZ-08), trust in spoofable headers for access decisions (AUTHZ-13) and IDOR; VAL-06 covers trusting client-sent state values (price, total, discount, status) themselves.
- **WEB** owns redirect/forward target allowlists, CORS and CSRF, incl. JSON CSRF via accepted `text/plain` (WEB-04, cross-referenced from VAL-14); XSS-11 owns wrong response Content-Types.
- **SESS / AUTHN** own token/cookie integrity (JWT verification, signed cookies) and login throttling.
- **ERR** owns error messages for validation failures, exception isolation (ERR-05: report the missing shape check before parsing under VAL-12, the missing handling/isolation under ERR-05) and logging/monitoring of validation failures for attack detection (L04 App s18-22).
- **MEM** owns C/C++ bounds checks, integer overflow and format strings.
- **RACE** owns TOCTOU between a check and the use of a file or state, and concurrent abuse of limits (RACE-05).
- **CFG** owns server-wide hardening defaults, reliance on a WAF as the control (CFG-18) and vulnerable versions of validation/parser libraries.
- **DESIGN** owns missing trust-boundary analysis and business-workflow design (DESIGN-18 for business-flow abuse); VAL-15 owns the code-level rate, quota, cost and timeout limits on expensive non-login operations; **MOB** owns mobile-client-side checks (which never replace server validation).
