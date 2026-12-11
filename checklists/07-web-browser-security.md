---
id: WEB
title: Web Browser Security (CSRF, CORS, Security Headers, HTTPS, Redirects)
version: 1.1
partition: no            # cross-cutting: one auditor over the whole repo, also in partitioned runs
applies_when: Any project that serves HTTP responses to browsers or exposes HTTP endpoints callable from browser JavaScript (server-rendered web apps, SPAs and their REST/GraphQL APIs, BFFs, admin consoles).
course_refs: L03 K7 (s18); L04 P2 s36-38; L04 P3 s17-29, s36, s40-45; L04 App s3-5, s11, s40-47; L08 v01, v04, v05; L09 s11, s36, s43-57, s66; Lab 8 Ch8, Ch9; Lab 9 (Attack 3); Exam Q4d, Q4e
standards: OWASP A01:2025 Broken Access Control (A01:2021; CSRF and open redirect), A02:2025 Security Misconfiguration (A05:2021), A04:2025 Cryptographic Failures (A02:2021), A03:2025 Software Supply Chain Failures, A08:2025 Software or Data Integrity Failures (A08:2021); OWASP ASVS 5.0 V3 (Web Frontend Security: 3.3 cookies, 3.4 headers, 3.5 CSRF and origin separation, 3.6 SRI, 3.7 redirects), V4 (API and Web Service: 4.1 HTTP, 4.2 message parsing, 4.4 WebSocket), V14.2/V14.3 (caching, client-side data); CWE-352, CWE-942, CWE-346, CWE-601, CWE-1021, CWE-319, CWE-693, CWE-1275, CWE-650, CWE-1385, CWE-22, CWE-349, CWE-829, CWE-353, CWE-444
---

# Web Browser Security (CSRF, CORS, Security Headers, HTTPS, Redirects)

## Mindset
This module covers attacks that use standard browser behavior rather than a parsing bug:
- Browsers attach cookies to cross-site requests automatically. This is why CSRF works, and an application "is usually vulnerable to CSRF, unless explicit protection measures are employed" (L04 P3 s18).
- Cross-origin JavaScript calls are limited by the same-origin policy. CORS deliberately relaxes it and must be "only as open as needed" (L09 s66).
- Browsers act on response headers (transport, framing, sniffing, caching, referrer).

Before judging CSRF or CORS, first find out **how authentication travels**:
- **Ambient credentials** are sent automatically by the browser: session cookies, cookie-held JWTs, HTTP Basic, client certificates. They need anti-CSRF tokens.
- **Explicit tokens** are attached by JS in an `Authorization` header. They get CSRF protection "for free" (L09 s53-57).

Framework defaults are often secure (Spring Security CSRF and headers, Django middleware, Rails `protect_from_forgery`), so most findings are explicit opt-outs: `csrf.disable()`, `headers().disable()`, a `*`/reflected origin, `SameSite=None`. Headers and SameSite are a second line of defense. They never replace tokens, server-side authorization or output encoding.

## Hunting method
1. **Classify each entry point's authentication transport.** Look for: form login and server sessions, cookie-held tokens (`Set-Cookie: jwt=`), HTTP Basic in browsers, client certificates (all ambient), and `Authorization: Bearer` set by JS from web storage (explicit). Map the origins: SPA origin vs API origin (L09 s50). This determines whether WEB-01, -02, -04, -05 and -06 are relevant.
2. **Enumerate state-changing endpoints** from the route table: HTTP method, handler, side effects (DB writes, payments, settings, admin actions). Compare them with the CSRF middleware's coverage and exemptions, and with the accepted HTTP methods.
3. **Locate configuration.**
   - Framework security config: Spring `SecurityFilterChain`, Django `settings.py` MIDDLEWARE, Rails `ApplicationController`/initializers, ASP.NET `Program.cs`, Express/Fastify/Nest middleware, Laravel `bootstrap/app.php`/`Kernel.php`/`config/cors.php`.
   - Reverse proxy, CDN and hosting files: `nginx.conf`, `.htaccess`, `web.config`, Ingress annotations, Helm values, `vercel.json`, `netlify.toml`/`_headers`, `firebase.json`, CloudFront policies.
   - `<meta>` tags.

   Note framework defaults; see `reference/languages/<lang>.md#csrf--cors--security-headers`.
4. **Check SameSite** on session and auth cookies. SESS owns the other flags.
5. **Grep redirect and forward sinks, `postMessage` listeners, WebSocket handshakes and client-side `fetch`/`axios` path building.** Trace their parameters (WEB-09/10, WEB-17, WEB-18, WEB-19).
6. **Check HTTP listeners, the HTTP→HTTPS redirect and hard-coded `http://` URLs.** TLS protocol and cipher settings belong to CRYPTO. Then check proxy, cache and CDN config for Host/forwarded-header trust and cache keys (WEB-15, WEB-20, WEB-23), cross-origin isolation headers (WEB-21) and third-party script includes (WEB-22).
7. **Decide each check.** If a control is plausibly set outside the repository (ingress or CDN not in the repo), mark it `not_verified` with a note instead of `fail`. Evidence = file:line of the config or handler, plus the auth transport you determined in step 1.

## Checks

### WEB-01 — CSRF protection disabled or missing where authentication is ambient

- **Classification:** Kingdom K7 Encapsulation · STRIDE S, T, E · CWE-352 · OWASP A01:2025 (A01:2021) · typically a *flaw* (control missing by design) or a *bug* (disabled by config)
- **Tier:** P1 — CSRF disabled; CWE #3, ASVS L1
- **Course:**
  - L03 s18 (K7): CSRF "allows an attacker to make arbitrary HTTP requests in another user's authenticated web session unless this [is] explicitly prevented (e.g., by using a user-specific secret / token)".
  - L04 P3 s17-29: PoCs with an `<img>`, an auto-submitting form, and `fetch(…, {credentials: "include"})`. CSRF tokens are the preferred fix.
  - L04 P3 s36: ZAP reported "Absence of Anti-CSRF Tokens" as Medium.
  - L04 P3 s40-43: Fortify flagged `checkout.html:19`; SpotBugs flagged "Disabling Spring Security's CSRF protection is unsafe"; the LLM found it as well.
  - L08 v01-v04 shipped `.csrf(csrf -> csrf.disable())`. The PoC form deleted a purchase. The v05 fix removed the line: CSRF is on by default, adds a hidden `_csrf` field, and an attack gets 403.
  - L09 s36: `csrf.disable()` is acceptable for a stateless API whose token is in the `Authorization` header.
  - L09 s53-55: CSRF against unauthenticated endpoints is "not an issue". With cookie tokens HttpOnly does not help. Conclusion 1: "With REST APIs, don't use cookies for authentication tokens!".
- **Applies when:** At least one state-changing request is authenticated by ambient credentials (session cookie, cookie-held token, HTTP Basic/Digest in a browser, client certificates, integrated Windows auth).
- **Look for:**
  - The framework's CSRF protection disabled globally (see Language hints), or exempted for paths that use cookie auth. Example: `ignoringRequestMatchers("/api/**")` while the SPA calls `/api` with the session cookie.
  - Stacks with no built-in protection where nothing was added: raw servlets/JSP, Flask without Flask-WTF, Express/Fastify/Koa, Go `net/http`, plain PHP.
  - A cookie-authenticated SPA or BFF (Laravel Sanctum SPA mode, Next.js API routes with session cookies, `credentials: 'include'` / `withCredentials: true`) without an XSRF header check.
  - POST forms in templates without a token field, especially forms built with plain `action=` instead of Thymeleaf `th:action` (which inserts `_csrf` automatically) `[added]`.
  - GraphQL endpoints with cookie auth `[added]`.
  - Login and logout forms without tokens (login CSRF and logout CSRF; low impact) `[added]`.
- **Language hints:**
  - Spring Security: `csrf(csrf -> csrf.disable())`, `csrf(AbstractHttpConfigurer::disable)`, `csrf().disable()`, `ignoringRequestMatchers(…)`. CSRF is on by default; `_csrf` comes from `th:action`/`<form:form>`.
  - Django: `CsrfViewMiddleware` missing from `MIDDLEWARE`, `@csrf_exempt`. Templates use `{% csrf_token %}`.
  - Flask: Flask-WTF `CSRFProtect(app)` absent, `WTF_CSRF_ENABLED=False`, `@csrf.exempt`.
  - Express/Fastify: `csrf-csrf`, `csrf-sync`, `lusca.csrf`, `@fastify/csrf-protection` absent (`csurf` is deprecated).
  - Rails: `skip_before_action :verify_authenticity_token`, `protect_from_forgery with: :null_session` with cookie auth. `ActionController::API` has no CSRF protection.
  - Laravel: `VerifyCsrfToken::$except`, `validateCsrfTokens(except: […])`, Blade `@csrf`.
  - ASP.NET Core: `[IgnoreAntiforgeryToken]`, MVC without `AutoValidateAntiforgeryTokenAttribute`/`[ValidateAntiForgeryToken]`, Minimal APIs `.DisableAntiforgery()`. Razor Pages validate by default.
  - Go: `gorilla/csrf`, `http.CrossOriginProtection` (Go ≥1.25).
  - See `reference/languages/<lang>.md#csrf--cors--security-headers`.
- **Pass criteria:** Every state-changing request authenticated by ambient credentials needs an unpredictable, session-bound token that the server verifies (synchronizer token, or a signed double-submit header token). Alternatively, the application uses no ambient credentials at all: an explicit `Authorization` header token and stateless sessions (L09 s36).
- **Verify before reporting:**
  - Confirm that cookies actually carry authentication. A preferences or locale cookie does not count.
  - Unauthenticated endpoints → not an issue (L09 s53). Exceptions: login CSRF and anti-automation needs, which are Low at most.
  - Framework protection is on unless explicitly disabled. A missing config line is not a missing control (Spring, Django default settings, Rails `ActionController::Base`, Laravel `web` group, Razor Pages).
  - Test-only security configs (`@TestConfiguration`, `test` profile) → not a finding.
  - Pure GET or read-only endpoints belong to WEB-03.
- **Secure pattern:**
  - Keep the framework default on (the course fix: delete `.csrf(csrf -> csrf.disable())`) and use the template helper that injects the token.
  - For SPAs on cookies: Spring `CookieCsrfTokenRepository.withHttpOnlyFalse()` + an `X-XSRF-TOKEN` header, or Angular `HttpClientXsrfModule`.
  - For APIs: put the token in the `Authorization` header instead of a cookie (L09 Conclusion 1).
  - Add `SameSite=Lax` as the second line (WEB-06).
- **Insufficient fixes / anti-patterns:**
  - SameSite alone. "Does this fix CSRF issues? Right now NO (but it still can help)" (L04 P3 s29).
  - HttpOnly (L09 s55).
  - A strict CORS allowlist alone. Simple requests (forms, `text/plain` POSTs) are sent without a preflight (L09 s47; WEB-04).
  - Using POST instead of GET without a token.
  - Multi-step confirmation pages. These are also forgeable (L04 P3 s17).
  - Secret or obscure URLs.
- **Rating hints:**
  - Likelihood is Medium-High: the attack needs a logged-in victim visiting an attacker page, which is easy to deliver.
  - Impact depends on the action: payments, admin user creation, deleting purchases, changing e-mail or password → High; trivial preferences → Low.
  - ZAP's baseline rating is Medium.
- **Fix constraints (for remediation tasks):**
  - Turning CSRF on breaks every client that does not send the token. Update all forms (`th:action`, `{% csrf_token %}`, `@csrf`), every AJAX call (send the header), integration tests (Spring MockMvc `.with(csrf())`, Django `Client(enforce_csrf_checks=True)`), and external callers. Exempt only endpoints that are provably not cookie-authenticated (webhooks with signatures, header-token APIs).
  - Regression test: a POST without a token → 403; with a valid token → success.

### WEB-02 — CORS reflects arbitrary Origin (or null) together with credentials

- **Classification:** Kingdom K7 Encapsulation (origin boundary) · STRIDE I, S, T · CWE-942, CWE-346 · OWASP A02:2025 (A05:2021), A01:2025 (A01:2021) · typically a *bug* (configuration)
- **Tier:** P1 — reflected CORS with credentials; L1
- **Course:**
  - Lab 8 Ch9 (SCHOGGI): `/api/account` echoed any `Origin` into `Access-Control-Allow-Origin` with `Access-Control-Allow-Credentials: true`. `attack-cors.html` used `fetch(…, {credentials:"include"})` and read the victim's profile including the credit card. "Reflecting the origin is equivalent to `*` but still allowing credentials". Removing the headers made the browser report "CORS blocked", proving that the headers were the vulnerability.
  - L09 s54 notes: `setAllowCredentials(true)` lets JS read credentialed responses, which also gives them to CSRF attackers.
  - L09 s45-49: origin = scheme + host + port; simple vs non-simple requests; preflight.
- **Applies when:** The application sets CORS headers, and any endpoint authenticates with cookies or other ambient credentials.
- **Look for:**
  - Code or proxy config that copies the request `Origin` into `Access-Control-Allow-Origin`.
  - Library options that allow every origin together with credentials. Some libraries echo the Origin when "all origins" is combined with credentials (e.g. django-cors-headers, Laravel/fruitcake CORS); Spring `setAllowedOriginPatterns("*")` does too.
  - Origin predicates that always return true.
  - `null` in the allowlist. Sandboxed iframes, `file:` and some redirects send `Origin: null`.
  - Dynamic origins without `Vary: Origin` (cache poisoning; not a fix in itself).
- **Language hints:**
  - Spring: `setAllowedOriginPatterns(List.of("*"))` + `setAllowCredentials(true)`, custom `CorsFilter` echoing `getHeader("Origin")`. Note: `setAllowedOrigins("*")` + credentials throws at runtime.
  - Express/Nest: `cors({ origin: true, credentials: true })`, `origin: (o, cb) => cb(null, true)`, `res.header('Access-Control-Allow-Origin', req.headers.origin)`, `app.enableCors({ origin: true, credentials: true })`.
  - Django: `CORS_ALLOW_ALL_ORIGINS = True` + `CORS_ALLOW_CREDENTIALS = True`.
  - Flask-CORS: `CORS(app, supports_credentials=True)` with default origins.
  - ASP.NET Core: `SetIsOriginAllowed(_ => true).AllowCredentials()`.
  - Rails rack-cors: `origins /.*/` or a block returning true + `credentials: true`.
  - Laravel: `'allowed_origins' => ['*']` + `'supports_credentials' => true`.
  - Go rs/cors: `AllowOriginFunc: func(string) bool { return true }` + `AllowCredentials: true`.
  - PHP: `header('Access-Control-Allow-Origin: ' . $_SERVER['HTTP_ORIGIN'])`.
  - nginx: `add_header Access-Control-Allow-Origin $http_origin`.
- **Pass criteria:** `Access-Control-Allow-Origin` is sent only for origins on an exact allowlist (scheme + host + port). `Access-Control-Allow-Credentials: true` is sent only for those origins. `null` is never allowed. `Vary: Origin` is set when the value is dynamic.
- **Verify before reporting:**
  - Confirm that credentials are ambient (cookies). With header tokens from web storage, a reflected origin gives the attacker only responses that need no authentication → lower (L09 s53-57).
  - Confirm that the affected endpoints return non-public data.
  - Check which profile or environment is active in production. A dev-only `@Profile("dev")` CORS config is not a production finding.
  - Check the library version's actual behavior.
- **Secure pattern:** `config.setAllowedOrigins(List.of("https://app.example.com"))` (the course: only the SPA origin `https://localhost:8081`, L09 s52), credentials only if cookies are really required, and the configuration registered only on the API paths. Better still, avoid cookie auth for cross-origin APIs (L09 Conclusion 1).
- **Insufficient fixes / anti-patterns:**
  - Allowlisting by substring, prefix or suffix (`endsWith("example.com")` matches `evilexample.com`).
  - Unanchored regexes, or regexes with unescaped dots.
  - Adding `Vary: Origin` while still reflecting.
  - `ACAO: *` plus credentials: browsers block it, but people "fix" it by reflecting (Lab 8 Ch9).
- **Rating hints:** Cookie auth plus sensitive data: likelihood High (victim only visits a page), impact High (data theft; with state changes also CSRF with readable responses) → Critical/High. Header-token APIs: Low/Medium.
- **Fix constraints (for remediation tasks):**
  - List every legitimate front-end origin: production, staging, and `http://localhost:<port>` for development through a profile or environment variable, so local development keeps working. Keep credentials only for those origins.
  - Regression test: a preflight or GET with `Origin: https://evil.example` → no `Access-Control-Allow-Origin`; an allowed origin → exact echo plus `Access-Control-Allow-Credentials: true`; `Origin: null` → none.

### WEB-03 — State-changing actions reachable via GET (or via any HTTP method)

- **Classification:** Kingdom K7 Encapsulation · STRIDE T, S · CWE-650, CWE-352 · OWASP A01:2025 (A01:2021) · typically a *bug*
- **Tier:** P1 — GET state changes; ASVS 3.5.3 L1
- **Course:**
  - L08 v05: "both the CSRF protection of Spring Security and SameSite=lax won't protect GET requests from CSRF attacks → make sure that GET requests are never used for state-changing actions!". Logout must also be a POST.
  - L04 P3 s29 notes: SameSite needs correct GET/POST usage. "Some frameworks accept the GET equivalent of a POST".
  - L04 P3 s20: the GET CSRF PoC is a hidden 1×1 `<img src=…>`.
  - L08 v04: logout via `POST /logout`.
- **Applies when:** The application has server-side state changes and browser-reachable endpoints.
- **Look for:**
  - GET routes whose handlers write, delete, purchase, approve, log out or change settings.
  - Links like `<a href="/cart/delete?id=…">` or `/logout`.
  - Handlers that accept any method:
    - Spring `@RequestMapping` without `method`;
    - Django function views without `@require_POST`/`@require_http_methods` (Django's CSRF check skips GET);
    - Express `app.all`;
    - Laravel `Route::any` / `Route::match(['get','post'])`;
    - Rails `match … via: :all`;
    - ASP.NET MVC actions without `[HttpPost]` (conventional routing accepts any verb);
    - Flask `methods=['GET','POST']` where the state change does not check `request.method`.
  - Method override middleware configured to accept GET `[added]`.
  - GraphQL mutations over GET `[added]`.
- **Language hints:**
  - Spring: `@GetMapping("/…/delete…")`, `@RequestMapping("/x")`.
  - Django: `def delete(request): …` without decorators.
  - Express: `app.get('/logout', …)`, `router.all(…)`.
  - Rails: `get 'orders/:id/cancel'`.
  - Laravel: `Route::get('/delete/{id}', …)`.
  - ASP.NET: action without a verb attribute.
  - PHP: `if (isset($_GET['delete']))`.
  - Go: `mux.HandleFunc("/delete", h)` without a method check (Go ≥1.22 patterns: `"POST /delete"`).
- **Pass criteria:** No GET or HEAD handler changes security-relevant server state. State-changing handlers are restricted to POST, PUT, PATCH or DELETE, and other methods get 405.
- **Verify before reporting:**
  - The "state" is security- or business-relevant. View counters, analytics and harmless UI preferences are at most info.
  - Logout through GET is a valid but low-impact finding; the course requires POST.
  - E-mail one-click links (unsubscribe, confirm e-mail) often use GET by design. Check whether they use a single-use signed token. If so → pass/low.
- **Secure pattern:** `@PostMapping` / `@DeleteMapping` plus a token. A GET shows a confirmation page whose form POSTs the action. Use method-specific route declarations.
- **Insufficient fixes / anti-patterns:** Relying on SameSite=Lax (cross-site top-level GETs still send cookies). Checking the `Referer` only on GET.
- **Rating hints:** Likelihood High (an image tag is enough, even on third-party forums). Impact depends on the action → High for destructive or financial actions, Low for logout.
- **Fix constraints (for remediation tasks):**
  - Turn links into small POST forms with the CSRF token. Update JS callers, tests and any documented API clients.
  - E-mail links keep a GET landing page and POST from there.
  - Regression test: GET to the endpoint → 405 and no state change; POST with a token → works.

### WEB-04 — JSON/API CSRF via simple requests (Content-Type not enforced)

- **Classification:** Kingdom K7 Encapsulation · STRIDE S, T · CWE-352 · OWASP A01:2025 (A01:2021) · typically a *bug*
- **Tier:** P2 — content-type parsing knowledge needed
- **Course:**
  - Lab 8 Ch8 (SCHOGGI). The session cookie had `SameSite=None`, there was no CSRF token, and the API **ignored the request Content-Type**. `attack.html` sent `fetch(url, {method:"POST", credentials:"include", headers:{"Content-Type":"text/plain"}, body: JSON.stringify(data)})` and ordered 42 cakes. `text/plain` makes it a CORS "simple request", so there is no preflight. Fixes: SameSite Lax/Strict, a CSRF token, rejecting non-`application/json`, and/or validating Origin/Referer.
  - L09 s47: simple requests are GET/POST with limited content types (not `application/json`). They are sent cross-origin without a preflight.
- **Applies when:** Cookie or ambient-authenticated JSON, GraphQL or RPC endpoints are reachable from browsers.
- **Look for:**
  - JSON parsing that ignores Content-Type (see Language hints).
  - Endpoints that accept both form-encoded and JSON bodies.
  - CSRF exemptions justified by "it's a JSON API" while it is cookie-authenticated.
  - GraphQL servers accepting `application/x-www-form-urlencoded`, `multipart/form-data` or `text/plain` POSTs, or mutations over GET, with cookie auth (Apollo `csrfPrevention: false`) `[added]`.
- **Language hints:**
  - Express: `express.json({ type: '*/*' })`, `bodyParser.text()` + `JSON.parse`, `type: () => true`.
  - Flask: `request.get_json(force=True)`, `json.loads(request.data)`.
  - Django: `json.loads(request.body)`.
  - Go: `json.NewDecoder(r.Body).Decode(&v)` without a `Content-Type` check.
  - PHP: `json_decode(file_get_contents('php://input'))`.
  - Rails: `JSON.parse(request.raw_post)`.
  - Spring `@RequestBody` (Jackson rejects `text/plain` with 415) is safe unless a `String` body is parsed by hand or `consumes` is widened.
  - ASP.NET `[FromBody]` returns 415 for non-JSON, but `[FromForm]`/`[FromQuery]` accept simple requests.
- **Pass criteria:** Cookie-authenticated JSON endpoints verify a CSRF token. As additional layers they also reject non-`application/json` bodies (415), so a browser always sends a preflight that strict CORS denies, and they use SameSite Lax/Strict.
- **Verify before reporting:**
  - Only relevant with ambient credentials. Header-token APIs → na (L09 s53-57).
  - Confirm the handler really changes state.
  - Spring and ASP.NET `[FromBody]` reject wrong content types by default. Check for hand-parsing before reporting.
- **Secure pattern:** A CSRF token (header) plus `consumes = MediaType.APPLICATION_JSON_VALUE` (L09) or an explicit 415 for other types. Optionally check `Origin`/`Sec-Fetch-Site` against an allowlist.
- **Insufficient fixes / anti-patterns:**
  - Content-Type enforcement alone without a token. It relies on browser preflight behavior and breaks if CORS is permissive (WEB-02/07).
  - Loose Content-Type matching (`contains("json")` accepts `text/plain; x=json`).
  - SameSite=None with no token.
- **Rating hints:** Cookie sessions plus state-changing JSON endpoints: likelihood High (one-page PoC), impact Medium-High (orders, payments, settings) → High.
- **Fix constraints (for remediation tasks):**
  - Check legitimate clients that send `text/plain` (`navigator.sendBeacon` analytics, legacy integrations) before enforcing 415. Give the SPA the CSRF header through an interceptor.
  - Regression test: POST with `Content-Type: text/plain` and a JSON body plus the session cookie → 403/415; the proper JSON request with the token → 200.

### WEB-05 — CSRF token implementation flaws and exemptions

- **Classification:** Kingdom K7 Encapsulation · STRIDE S, T · CWE-352, CWE-330 · OWASP A01:2025 (A01:2021) · typically a *bug*
- **Tier:** P2 — token implementation details
- **Course:**
  - L04 P3 s28: the token must be user-specific, "random and long enough" to be unpredictable, stored in the session, included in every subsequent request and compared on the server. Common flaws: the token is not session-bound, is predictable or short, is not compared on the server, or is checked only on some requests (only POST, only after login).
  - L08 v05: Spring stores a base token in the session and derives a per-page token "mainly to protect against the BREACH attack". Tokens can alternatively be stored in cookies.
- **Applies when:** A custom or customized CSRF mechanism exists (any token scheme beyond an untouched framework default).
- **Look for:**
  - Tokens from non-CSPRNG sources (`Math.random`, `java.util.Random`, `rand()`, `uniqid`, timestamps, user ID hashes).
  - One global or static token shared by all users.
  - Checks that pass when the token is missing (`if (req.body._csrf && req.body._csrf !== req.session.csrf) reject`).
  - Validation only for some methods or paths.
  - Exemption lists covering cookie-authenticated state-changing routes (`$except = ['api/*']`, `ignoringRequestMatchers`, `@csrf_exempt` on views that use `request.user`).
  - Double-submit cookies without signing or session binding (vulnerable to cookie injection from sibling subdomains) `[added]`.
  - Tokens carried in GET URLs, which leak through Referer, logs and history `[added]` (the course allows "URL or POST parameter").
  - A token not rotated at login (login CSRF / token fixation) `[added]`.
  - Origin/Referer checks used as the mechanism that accept a missing header or match by substring.
  - Non-constant-time comparison (minor) `[added]`.
  - Spring's `CsrfTokenRequestAttributeHandler` (unmasked) instead of the default Xor (BREACH) handler `[added]`.
- **Language hints:**
  - Spring: custom `CsrfTokenRepository`, `requireCsrfProtectionMatcher(…)`. `CookieCsrfTokenRepository.withHttpOnlyFalse()` is fine for SPA header patterns.
  - Django: `CSRF_TRUSTED_ORIGINS` too broad (`https://*.example.com`).
  - Laravel: `VerifyCsrfToken::$except`.
  - Express: `csrf-csrf` without a secret / `getSessionIdentifier`.
  - Rails: `protect_from_forgery` placed after authentication callbacks without `prepend: true`.
  - Hand-written PHP/Go/servlet token checks.
- **Pass criteria:** Tokens have ≥128 bits from a CSPRNG and are bound to the user session. They are validated on every unsafe method, including when the token is absent, and are not exposed in URLs. Exemptions cover only endpoints without ambient authentication.
- **Verify before reporting:**
  - An unmodified framework default → pass. Do not re-derive the framework's internals.
  - Exempted endpoints that use their own strong authentication (signed webhooks, HMAC, mTLS between services) → pass.
- **Secure pattern:** Use the framework mechanism, or a vetted library (OWASP CSRFGuard is named by the course). Otherwise use a synchronizer token in the session, compared on every POST/PUT/PATCH/DELETE.
- **Insufficient fixes / anti-patterns:**
  - Referer checks that allow requests without a Referer.
  - A token sent in a cookie and "verified" by reading the same cookie. That verifies nothing.
  - Checking only on forms but not on AJAX endpoints.
- **Rating hints:** Rate like WEB-01 for the affected endpoints when the flaw is exploitable (missing-token bypass, global token) → High. When only partially weak (URL leakage) → Low/Medium.
- **Fix constraints (for remediation tasks):** Switching the token scheme invalidates cached forms and open tabs, so deploy with a grace period or a page reload. Update the client header name consistently. Regression tests: missing token → 403, another user's token → 403, valid token → 200.

### WEB-06 — SameSite attribute missing or None on session/auth cookies

- **Classification:** Kingdom K7 Encapsulation · STRIDE S, T · CWE-1275, CWE-352 · OWASP A01:2025 (A01:2021) · typically a *bug* (configuration)
- **Tier:** P2 — SameSite; ASVS 3.3.2 L2
- **Course:**
  - L04 P3 s29: `None` (all cross-site requests), `Lax` (only cross-site GET), `Strict` (never). Second line of defense only.
  - L08 v05: `server.servlet.session.cookie.same-site=lax`. Use both token and SameSite because "redundancy in security is always good", SameSite may be unsupported or disabled, and Lax is "reasonable in most cases".
  - Lab 8 Ch8: `SameSite=None` re-enabled JSON CSRF.
  - L09 s55 notes: SameSite "has no value in the context of REST APIs" if they use cookies. Lax still lets cross-site GETs read data, and Strict breaks the SPA, so the course concludes not to use cookies for APIs.
  - L04 P3 s36: ZAP reports "Cookie without SameSite Attribute" as Low (CWE-1275).
- **Applies when:** Session or authentication state is kept in cookies.
- **Look for:**
  - Session or auth cookies set with `SameSite=None`, or without the attribute.
  - Custom `Set-Cookie` header strings.
  - Different settings for the session cookie and the "remember-me" cookie.
  - Note: Chrome treats a missing attribute as Lax but allows top-level cross-site POSTs for 2 minutes after the cookie is set, and not all browsers default to Lax `[added]`.
- **Language hints:**
  - Spring Boot: `server.servlet.session.cookie.same-site=lax|strict` (no default); `ResponseCookie.from(…).sameSite("Lax")`.
  - Django: `SESSION_COOKIE_SAMESITE`, `CSRF_COOKIE_SAMESITE` (default `'Lax'`).
  - Flask: `SESSION_COOKIE_SAMESITE` (default `None` = attribute omitted).
  - express-session: `cookie.sameSite` (not set by default); `res.cookie(…, { sameSite: 'lax' })`.
  - ASP.NET Core: `CookieOptions.SameSite`, `CookiePolicyOptions.MinimumSameSitePolicy`; auth cookie default Lax.
  - Rails: `cookies_same_site_protection` (default `:lax`).
  - Laravel: `config/session.php` `'same_site' => 'lax'`.
  - PHP: `session.cookie_samesite`, `setcookie(…, ['samesite' => 'Lax'])`.
  - Go: `http.Cookie{SameSite: http.SameSiteLaxMode}`.
- **Pass criteria:** Session and auth cookies are `SameSite=Lax` or `Strict`, and token-based CSRF protection (WEB-01) is still in place.
- **Verify before reporting:**
  - Cross-site flows may legitimately need `None`: SAML POST binding, OIDC `form_post`, apps embedded in third-party iframes, payment-provider callbacks. If so, require WEB-01 tokens strictly and rate this check pass/info.
  - Non-authentication cookies are irrelevant.
  - Header-token APIs → na.
  - SameSite does not separate sibling subdomains of the same site `[added]`.
- **Secure pattern:** `Set-Cookie: JSESSIONID=…; Path=/; Secure; HttpOnly; SameSite=Lax` (L08 v05 blueprint).
- **Insufficient fixes / anti-patterns:** SameSite as the only CSRF defense ("Right now NO"). SameSite=Strict while state changes happen over GET.
- **Rating hints:**
  - Missing or None while tokens exist → Low (ZAP: Low).
  - `None` without tokens → rate with WEB-01/04 (High; Lab 8 Ch8).
- **Fix constraints (for remediation tasks):**
  - Changing to Lax or Strict can break SSO callbacks and iframe embedding. Test the login and federation flows. Strict also drops the session on links arriving from other sites (UX).
  - Regression test: assert `SameSite=Lax` on `Set-Cookie` after login.

### WEB-07 — Over-broad CORS policy (wildcard, weak origin matching, excessive scope)

- **Classification:** Kingdom K7 Encapsulation · STRIDE I, T · CWE-942, CWE-346 · OWASP A02:2025 (A05:2021) · typically a *bug* (configuration)
- **Tier:** P2 — over-broad CORS, lower impact
- **Course:**
  - L09 s50-52: the v07 and Lab 9 code shipped `config.setAllowedOrigins(Arrays.asList("*"))`, `setAllowedHeaders("*")` and methods `OPTIONS, GET, POST, DELETE` on `/rest/**`. "With CORS, cross-origin requests work – but at the same time, CSRF attacks are now possible". Fix: allow only the SPA origin (`https://localhost:8081`), which "renders CSRF almost impossible".
  - L09 s66: "Configure CORS only as open as needed".
  - L09 s49: Spring always permits preflight OPTIONS.
- **Applies when:** CORS headers are configured anywhere: code, framework, proxy or gateway.
- **Look for:**
  - `Access-Control-Allow-Origin: *` on endpoints that are not public.
  - `Access-Control-Allow-Headers: *` and more methods than needed (PUT/PATCH/DELETE).
  - The CORS config registered on `/**` instead of the API prefix.
  - Origin matching through `endsWith`, `startsWith`, `contains`/`indexOf`, unanchored regexes, regexes with unescaped `.` (`https://app.example.com` matching `https://appXexample.com`), or wildcard subdomains (`*.example.com` trusts every subdomain, including takeover-prone ones).
  - `http://` origins allowed for an HTTPS application.
  - `@CrossOrigin` without `origins` (Spring defaults to all origins).
  - Duplicate CORS headers from both the proxy and the app.
  - Custom preflight handlers that answer `OPTIONS` permissively for any path.
  - Route handlers mapped to all methods that execute business logic on `OPTIONS` `[added]`.
  - Internal or intranet APIs without authentication that rely on network location while sending `ACAO: *`. Any website can then read them through the victim's browser `[added]`.
  - CORS treated as access control. Non-browser clients ignore it, so the server must still authenticate and authorize.
- **Language hints:**
  - Spring: `setAllowedOrigins(List.of("*"))`, `addCorsMappings(r -> r.addMapping("/**").allowedOrigins("*"))`, `@CrossOrigin`.
  - Express: `cors()` with no options (= `*`).
  - Django: `CORS_ALLOWED_ORIGIN_REGEXES` unanchored.
  - Rails: `origins '*'`.
  - Laravel: `allowed_origins_patterns`.
  - ASP.NET: `AllowAnyOrigin()`, `AllowAnyHeader()`, `AllowAnyMethod()`.
  - Go: `cors.AllowAll()`.
  - nginx: `add_header Access-Control-Allow-Origin *`.
  - API gateways: CORS settings with `*`.
- **Pass criteria:** Origins are an exact allowlist of the front-end origins that need access (scheme + host + port). Methods and headers are restricted to those used. The config is scoped to the API paths. Matching is exact string comparison or anchored and escaped. Public, unauthenticated, intentionally open data APIs may use `*` without credentials.
- **Verify before reporting:**
  - Public read-only APIs designed for third-party browser use → pass.
  - With header tokens from web storage and no cookies, `*` lets an attacker call the API but not authenticate as the victim (L09 s53-57) → Low (hardening, as the course recommends restricting).
  - Development-profile CORS → check the production profile.
- **Secure pattern:** The L09 s52 fix: `config.setAllowedOrigins(Arrays.asList("https://localhost:8081"))` with the production origin from configuration. List methods and headers explicitly (`authorization`, `content-type`). Register on `/rest/**` only.
- **Insufficient fixes / anti-patterns:** Replacing `*` with reflection (WEB-02). Suffix matching. Thinking CORS protects the server (it only governs browsers' reading of responses).
- **Rating hints:**
  - Wildcard on authenticated header-token APIs: Low.
  - Weak matching combined with credentials: treat as WEB-02 (High).
  - Unauthenticated internal APIs that rely on network position with `*`: Medium/High `[added]`.
- **Fix constraints (for remediation tasks):** Collect all legitimate origins (production domains, staging, mobile WebView origins, localhost for development) through configuration per environment. Regression test: an allowed origin works, a foreign origin gets no ACAO, and preflights for unused methods are denied.

### WEB-08 — HTTPS not enforced (HTTP listener without redirect, http:// endpoints)

- **Classification:** Kingdom K* Environment (insecure transport) · STRIDE I, T · CWE-319, CWE-523 · OWASP A04:2025 (A02:2021), A02:2025 (A05:2021) · typically a *flaw* (configuration)
- **Tier:** P2 — often at infrastructure, needs context
- **Course:**
  - L04 App s3-4, s11: HTTPS whenever sensitive data is transmitted or protected areas are accessed. The same resources "must not be reachable via http://"; otherwise the attacker sends an HTTP login link.
  - L08 v01: `server.ssl.enabled=true`, `TLSv1.3` only, an additional HTTP `Connector` on 8080, and `.redirectToHttps(withDefaults())` ("all requests to HTTP are redirected to HTTPS"). "All [authentication] variants should only be used over HTTPS". `cookie.secure=true` is "only a reasonable setting in HTTPS-only applications".
  - L09 s11: the REST API exposes only the HTTPS port. "Redirection from HTTP to HTTPS does not make sense" for APIs called by the SPA.
  - Lab 9 Attack 3: `/admin/addproduct` over HTTP must redirect to HTTPS.
  - Exam Q4d: `<transport-guarantee>CONFIDENTIAL</transport-guarantee>` = TLS required. Exam Q4e: a missing `Secure` flag with an entry page served over HTTP.
- **Applies when:** The project serves browsers or API clients over HTTP(S).
- **Look for:**
  - Plain-HTTP listeners that serve the application rather than a redirect: `server.port=8080` without SSL, extra `Connector`s, `app.listen(80)`, `http.ListenAndServe(":80", appMux)`, nginx `listen 80` with `proxy_pass`.
  - Missing redirect configuration (see Language hints).
  - APIs that offer HTTP at all.
  - Hard-coded `http://` URLs for form actions, API base URLs (`environment.apiUrl = 'http://…'`), OAuth redirect URIs, WebSocket `ws://`, and script or style includes (mixed content).
  - Behind a TLS-terminating proxy:
    - forwarded headers not trusted, giving redirect loops or wrong `isSecure()`;
    - or `X-Forwarded-Proto` trusted from any client `[added]`.
  - `[added, ASVS 5.0 4.1.2 L2]` API routes covered by a global HTTP→HTTPS redirect middleware instead of failing on HTTP (matches the course: no redirect for APIs).
  - `[added, ASVS 5.0 4.4.1 L1]` WebSocket endpoints reachable via `ws://` (handshake security → WEB-18).
- **Language hints:**
  - Spring: `.redirectToHttps(withDefaults())` (Security ≥6.4) / `requiresChannel(c -> c.anyRequest().requiresSecure())`, `server.forward-headers-strategy=native|framework`.
  - Jakarta EE `web.xml`: `<transport-guarantee>CONFIDENTIAL</transport-guarantee>`.
  - Django: `SECURE_SSL_REDIRECT=True`, `SECURE_PROXY_SSL_HEADER`.
  - Flask-Talisman: `force_https=True`.
  - Express: redirect middleware on `req.secure` + `app.set('trust proxy', 1)`.
  - ASP.NET Core: `app.UseHttpsRedirection()`, `ForwardedHeadersOptions`.
  - Rails: `config.force_ssl = true`.
  - Laravel: `URL::forceScheme('https')` + a proxy redirect, `TrustProxies`.
  - nginx: `listen 80; return 301 https://$host$request_uri;`.
  - Kubernetes Ingress: `nginx.ingress.kubernetes.io/ssl-redirect: "true"`.
- **Pass criteria:** Browser-facing content is served only over HTTPS. HTTP endpoints only redirect (web) or do not exist or fail (API, no transparent redirect). WebSockets use `wss://` only. No sensitive URL in code or config uses `http://`.
- **Verify before reporting:**
  - TLS termination and redirects are often in an ingress, load balancer or CDN outside the repository. Search manifests, Helm charts and Terraform. If none are present → not_verified.
  - `localhost` and dev profiles, Docker-internal service-to-service HTTP inside a private network, and health or metrics ports not exposed publicly → not findings (internal plain HTTP may be noted for CRYPTO/DESIGN).
  - Test code → na.
- **Secure pattern:** The course setup: HTTPS connector + HTTP connector + `.redirectToHttps(withDefaults())` for the web app. HTTPS only, with no HTTP port, for the API. Add HSTS (WEB-11).
- **Insufficient fixes / anti-patterns:**
  - Switching to HTTPS only at login, while the session ID travels over HTTP before or after. The course notes that ID rotation at login mitigates only part of this.
  - An HTTP→HTTPS redirect for APIs (credentials are already sent in the first cleartext request; the course says it makes no sense).
  - Relying on users typing `https://`.
- **Rating hints:**
  - Login or session over HTTP: likelihood Medium (needs a network position, e.g. public Wi-Fi), impact High → High.
  - HTTPS available but no redirect: Medium.
  - Mixed content for passive resources: Low.
- **Fix constraints (for remediation tasks):**
  - Keep the HTTP port only as a redirector so old links still work. Configure proxy trust correctly to avoid redirect loops.
  - Update hard-coded URLs through environment configuration, not by hand in many places.
  - Regression test: a request to `http://…/admin/x` returns 301/302/308 to `https://…/admin/x` (Lab 9 Attack 3 style); the API port has no plain-HTTP listener.

### WEB-09 — Open redirects (unvalidated redirect targets)

- **Classification:** Kingdom K1 Input Validation and Representation · STRIDE S · CWE-601 · OWASP A01:2025 (A01:2021) · typically a *bug*
- **Tier:** P2 — open redirect; ASVS 3.7.2 L2
- **Course:**
  - L04 App s40-47: a redirect target from an unvalidated parameter sends users to an attacker's server (phishing, using the trusted domain in the link). Examples: `gotopartner?url=www.partnershop.com` → `url=www.evil.com`; Hacking-Lab's login `originalURL` replaced with `http://www.zhaw.ch`.
  - Detection: URLs in GET/POST parameters and 30x responses. The dork `inurl:"redirect.asp?url="`.
  - Fix: (1) avoid redirects; (2) store the target server-side in the session; (3) otherwise whitelist the value **and** verify that the user is authorized.
- **Applies when:** The application issues redirects (30x, `Location`, meta refresh, JS navigation) whose target can be influenced by request data.
- **Look for:**
  - Parameters named `url`, `redirect`, `redirect_uri`, `next`, `returnUrl`, `returnTo`, `continue`, `goto`, `target`, `originalURL`, `dest`, `callback` flowing into redirect sinks (see Language hints).
  - Login success handlers with a target parameter. Example: Spring `SimpleUrlAuthenticationSuccessHandler.setTargetUrlParameter(…)` or `setUseReferer(true)` `[added]`.
  - Weak validation:
    - `startsWith("/")` allows `//evil.com` and `/\evil.com`;
    - `contains("example.com")`, or `endsWith("example.com")` matching `evilexample.com`;
    - userinfo tricks (`https://example.com@evil.com`);
    - validation before URL-decoding;
    - regexes with unescaped dots.
  - Client-side redirects (`location.href = params.get('next')`). If `javascript:` is possible, that part belongs to XSS-08.
  - OAuth/OIDC `redirect_uri` not exactly matched against registered values `[added]` (see AUTHN).
- **Language hints:**
  - Java: `response.sendRedirect(request.getParameter("url"))`, `"redirect:" + url`, `new RedirectView(url)`.
  - Express: `res.redirect(req.query.next)`.
  - Django: `redirect(request.GET['next'])`. Safe: `url_has_allowed_host_and_scheme()`.
  - Flask: `redirect(request.args.get('next'))`.
  - ASP.NET: `Redirect(returnUrl)`. Safe: `LocalRedirect`, `Url.IsLocalUrl()`.
  - Rails: `redirect_to params[:url]`. Rails ≥7 raises `UnsafeRedirectError` unless `allow_other_host: true` or `raise_on_open_redirects = false`.
  - Laravel: `redirect()->away($request->input('url'))`, `redirect($request->url)`.
  - PHP: `header("Location: " . $_GET['url'])`.
  - Go: `http.Redirect(w, r, r.URL.Query().Get("next"), http.StatusFound)`.
- **Pass criteria:** No redirect target comes from request data. Where one does, it is stored server-side (session) or checked after normalization against an allowlist of exact destinations or same-origin relative paths (rejecting scheme-relative `//`, backslashes and other schemes). Forwarded resources are authorization-checked (WEB-10).
- **Verify before reporting:**
  - The target is a constant, comes from server config, or is a signed or HMAC'd value.
  - A framework helper is used correctly (`LocalRedirect`, `url_has_allowed_host_and_scheme` with `allowed_hosts`, Rails ≥7 default, Spring Security's `SavedRequest` mechanism).
  - Redirects only among internal services → na.
- **Secure pattern:** Store the post-login target in the session (Spring Security `SavedRequestAwareAuthenticationSuccessHandler`). Otherwise use an allowlist map (`?dest=orders` → `/orders`), or accept only paths that start with a single `/`, are not followed by `/` or `\`, and are parsed with a URL parser against the own origin.
- **Insufficient fixes / anti-patterns:**
  - Denylisting `http://` (bypassed with `//`, `https:`, case or encoding).
  - Substring or suffix domain checks.
  - Checking before decoding.
- **Rating hints:**
  - Usually likelihood Medium-High (a link on a trusted domain), impact Low-Medium (phishing) → Medium.
  - Higher if it leaks OAuth codes or tokens, or allows `javascript:` (XSS-08).
- **Fix constraints (for remediation tasks):**
  - Keep legitimate deep-link returns after login working by allowing same-origin relative paths.
  - Regression tests: `?next=https://evil.example`, `//evil.example`, `/\evil.example`, `https://app.example.com@evil.example` → default page; `?next=/orders/5` → `/orders/5`.

### WEB-10 — Unvalidated forwards to internal resources

- **Classification:** Kingdom K1 Input Validation and Representation / K3 Security Features (missing access control) · STRIDE E, I · CWE-601, CWE-285 · OWASP A01:2025 (A01:2021) · typically a *bug*
- **Tier:** P3 — rare, servlet-dispatch specific
- **Course:**
  - L04 App s40-42: a forward goes to another resource of the same application, e.g. `authentication_check?onsuccess=profile.jsp` → `onsuccess=admin.jsp` gives access to the admin page after authentication.
  - L04 App s44-46: in the Hacking-Lab, forwarding to the merchant area failed "because authz was checked correctly".
  - L04 App s47: fix by avoiding forwards, using a server-side target, or a whitelist plus an authorization check.
  - L08 v04 / L09 s36: `dispatcherTypeMatchers(DispatcherType.FORWARD, DispatcherType.ERROR).permitAll()`. Rules apply only to client requests, not internal forwards. `[added]` A forward to a protected path therefore bypasses URL rules.
- **Applies when:** The code performs server-side forwards, includes, transfers or internal re-dispatch whose target is influenced by request data, or protects resources only with URL-level filters.
- **Look for:**
  - Request-derived forward targets (see Language hints).
  - URL-level authorization that skips `FORWARD`/`INCLUDE` dispatches while the target controller has no method-level check.
  - Hand-written filters registered only for `REQUEST` dispatch.
- **Language hints:**
  - Java: `request.getRequestDispatcher(param).forward(…)`, `"forward:" + param`, `new ModelAndView("forward:" + x)`, a view name taken directly from input (also INJ: view manipulation), Spring Security `dispatcherTypeMatchers(FORWARD, …).permitAll()`, `<jsp:forward page="<%= … %>">`.
  - ASP.NET: `Server.Transfer(param)`.
  - Express: `res.render(req.query.view)`, `req.url = x; next()`.
  - Django: `resolve(param)` + call.
  - PHP: `include($_GET['page'])` (LFI → FILE/INJ).
- **Pass criteria:** Forward targets are constants or allowlisted, and every forwarded-to resource enforces authorization independently of the dispatch type (method-level security such as `@PreAuthorize` as defense in depth, L08 v05).
- **Verify before reporting:**
  - The target is fixed in code.
  - The target controller has its own role or ownership check.
  - Error forwards to error pages are fine.
- **Secure pattern:** A map from logical names to view paths (`Map.of("profile", "/profile")`), plus `@PreAuthorize` on sensitive handlers so forwards cannot bypass URL rules.
- **Insufficient fixes / anti-patterns:** Relying on URL patterns alone for resources reachable via forward. Denylisting `admin` in the parameter.
- **Rating hints:** If an exploitable forward reaches a privileged function: likelihood Medium, impact High → High. Otherwise Low.
- **Fix constraints (for remediation tasks):** Keep the existing post-authentication navigation by mapping the allowed targets. Regression test: `?onsuccess=/admin/…` as a normal user → 403 or the default page.

### WEB-11 — HSTS (Strict-Transport-Security) missing or disabled

- **Classification:** Kingdom K* Environment · STRIDE I, T · CWE-319, CWE-523 · OWASP A02:2025 (A05:2021), A04:2025 (A02:2021) · typically a *flaw* (configuration) `[added]`
- **Tier:** P2 — header config, low direct exploitability
- **Course:**
  - `[added]` The course covers HTTPS-only access and HTTP→HTTPS redirects (L04 App s11; L08 v01). It does not cover the HSTS header itself (L08 extract: "not covered").
  - The scanner comparison notes that "missing or insecure HTTP response headers" are detected well by dynamic tools (L04 P3 s45 notes). A source audit must find where they are set.
- **Applies when:** The application is served to browsers over HTTPS.
- **Look for:**
  - HSTS disabled in the framework (Spring Security sets it by default on HTTPS requests): `headers(h -> h.httpStrictTransportSecurity(hsts -> hsts.disable()))`, or `headers(h -> h.disable())`.
  - Frameworks without a default and no configuration: Django `SECURE_HSTS_SECONDS` (default 0), Express without helmet, ASP.NET without `app.UseHsts()` (templates enable it only outside Development), Flask without Talisman, Laravel, Go, PHP.
  - A small `max-age` (< 1 year for production).
  - `includeSubDomains` missing where all subdomains are HTTPS.
  - `[added, ASVS 5.0 3.4.1 L1, 3.7.4 L3]` HSTS sent only on some responses (only on HTML routes, not on API or error responses); `preload` absent where L3 assurance is required.
  - nginx `add_header` without `always`, or overridden in `location` blocks (`add_header` is not inherited once a block defines its own) `[added]`.
- **Language hints:**
  - Spring Security: `httpStrictTransportSecurity(h -> h.maxAgeInSeconds(31536000).includeSubDomains(true))`.
  - helmet: `hsts` (on by default).
  - Django: `SECURE_HSTS_SECONDS`, `SECURE_HSTS_INCLUDE_SUBDOMAINS`, `SECURE_HSTS_PRELOAD`.
  - Flask-Talisman: `strict_transport_security=True`.
  - ASP.NET Core: `app.UseHsts()` / `AddHsts(o => o.MaxAge = …)`.
  - Rails: `config.force_ssl = true` (adds HSTS; `ssl_options: { hsts: { subdomains: true } }`).
  - nginx: `add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;`.
- **Pass criteria:** All HTTPS responses carry `Strict-Transport-Security` with `max-age` ≥ 31536000 for production (shorter only during a staged rollout), set by the framework or the edge. `[added]` ASVS 5.0: `includeSubDomains` at L2, preload-list submission at L3.
- **Verify before reporting:**
  - Set at the CDN, load balancer or ingress outside the repository → not_verified, unless the infrastructure config is in the repository.
  - Development and localhost profiles → na.
  - HSTS on plain-HTTP responses is ignored by browsers (that is not a finding).
- **Secure pattern:** Keep the Spring Security or helmet default. Set it explicitly elsewhere. Consider `preload` only after verifying all subdomains.
- **Insufficient fixes / anti-patterns:** Relying on the HTTP→HTTPS redirect alone. The first request is still cleartext and can be SSL-stripped `[added]`.
- **Rating hints:** Likelihood Low-Medium (needs a MITM position and a user starting on HTTP), impact Medium-High (session theft) → Low/Medium.
- **Fix constraints (for remediation tasks):**
  - Long `max-age` with `includeSubDomains`/`preload` is hard to undo, and breaks subdomains that are HTTP-only. Inventory subdomains and start with a short max-age.
  - Regression test: assert the header on an HTTPS response.

### WEB-12 — Clickjacking protection (frame-ancestors / X-Frame-Options)

- **Classification:** Kingdom K* Environment · STRIDE T, S · CWE-1021 · OWASP A02:2025 (A05:2021) · typically a *flaw* (configuration) `[added]`
- **Tier:** P2 — frame-ancestors; ASVS 3.4.6 L2
- **Course:** `[added]` Clickjacking is explicitly not covered (L04 extract: "not covered as named classes"; L08 extract: X-Frame-Options not covered). It belongs to the course's theme that browsers' standard features can be abused, as with CSRF (L04 P3 s18).
- **Applies when:** The application serves HTML pages with authenticated or state-changing UI (buttons, forms, OAuth consent, settings).
- **Look for:**
  - No `X-Frame-Options` and no CSP `frame-ancestors` on HTML responses.
  - Framing protection disabled, often for the H2 console:
    - `headers(h -> h.frameOptions(f -> f.disable()))` (Spring sets `DENY` by default; prefer `sameOrigin()`);
    - Django `@xframe_options_exempt` or a missing `XFrameOptionsMiddleware`;
    - helmet `frameguard: false`;
    - Rails `default_headers.delete('X-Frame-Options')`.
  - `X-Frame-Options: ALLOW-FROM` (obsolete, ignored by modern browsers).
  - `frame-ancestors *`.
  - `frame-ancestors` delivered only through `<meta>` (ignored).
  - JavaScript frame-busting as the only defense.
- **Language hints:**
  - Spring Security: default `X-Frame-Options: DENY`.
  - helmet: default `X-Frame-Options: SAMEORIGIN` + CSP `frame-ancestors 'self'`.
  - Django: `X_FRAME_OPTIONS = 'DENY'` (default with middleware).
  - Rails: default `SAMEORIGIN`.
  - ASP.NET Core / Express without helmet / Flask / Go / PHP: none by default. Laravel: `FrameGuard` middleware.
  - nginx: `add_header Content-Security-Policy "frame-ancestors 'none'" always;`.
- **Pass criteria:** All HTML responses with sensitive UI send `frame-ancestors 'none'|'self'|<partner list>` and/or `X-Frame-Options: DENY|SAMEORIGIN`.
- **Verify before reporting:**
  - Widgets that are intentionally embeddable → expect a partner allowlist, not none.
  - JSON or API responses do not need it.
  - Headers may be set at the edge → not_verified if no infrastructure config is present.
- **Secure pattern:** Spring default, or `frameOptions(f -> f.sameOrigin())` when the app frames itself. CSP `frame-ancestors 'self'`.
- **Insufficient fixes / anti-patterns:** JS frame-busting (`if (top !== self)`), which can be bypassed with sandboxed iframes. `ALLOW-FROM`.
- **Rating hints:**
  - One-click sensitive actions (delete, transfer, grant access): likelihood Medium, impact Medium → Medium.
  - Read-only pages: Low.
- **Fix constraints (for remediation tasks):** Keep legitimate framing (own iframes → `SAMEORIGIN`/`'self'`; partners → explicit list). Disable framing protection only for the specific dev-console path, not globally. Regression test: assert the header on an HTML route.

### WEB-13 — Content-Security-Policy header missing, report-only, or not applied to all HTML responses

- **Classification:** Kingdom K* Environment · STRIDE T, I · CWE-693, CWE-1021 · OWASP A02:2025 (A05:2021) · typically a *flaw* (missing hardening)
- **Tier:** P2 — CSP presence; ASVS 3.4.3 L2
- **Course:**
  - L04 P2 s37-38: CSP header `Content-Security-Policy` "specifies allowed locations for content", mainly against XSS. Examples: `default-src 'self'`, `… img-src *; media-src …; script-src scripts.supersecure.com`. It can be set via Apache `Header`.
  - Second line of defense only: "no excuse to not implement an application in a secure way" (L04 P2 s36 notes).
  - The quality of `script-src` against injection is assessed in XSS-15.
  - `[added]` Delivery and coverage details, and the non-script directives.
- **Applies when:** The application serves HTML documents: SSR pages, or the SPA `index.html`.
- **Look for:**
  - No CSP anywhere. Spring Security does not add one by default; helmet does.
  - Only `Content-Security-Policy-Report-Only`.
  - CSP only in `<meta>`, which ignores `frame-ancestors`, `report-uri` and `sandbox`.
  - CSP added in one controller but not on error pages or static `index.html` served by nginx/CDN.
  - Multiple conflicting policies.
  - `default-src *` / `'unsafe-inline'`.
  - Missing `object-src 'none'`, `base-uri`, `form-action` and `frame-ancestors`.
  - nginx `add_header` inheritance pitfalls `[added]`.
  - `[added, ASVS 5.0 3.4.7 L3]` No violation reporting (`report-to` with `Reporting-Endpoints`, or legacy `report-uri`), so a rollout or a regression goes unnoticed.
- **Language hints:**
  - Spring Security: `headers(h -> h.contentSecurityPolicy(c -> c.policyDirectives(…)))`.
  - helmet: `contentSecurityPolicy` (default on).
  - Django: `django-csp` / `SECURE_CSP` (≥6.0).
  - Flask-Talisman: `content_security_policy`.
  - Rails: `content_security_policy` initializer (`report_only`).
  - Laravel: `spatie/laravel-csp`.
  - ASP.NET: middleware `context.Response.Headers.ContentSecurityPolicy` / NWebsec.
  - Next.js: `headers()` in `next.config.js` / middleware.
  - Hosting: `_headers`, `vercel.json`, `firebase.json`, CloudFront response-headers policy.
- **Pass criteria:** An enforced CSP is present on every HTML response (including error pages and the SPA shell), with at least a restrictive `default-src`/`script-src`, `object-src 'none'`, `base-uri 'self'|'none'` and `frame-ancestors`. Script-src strength is per XSS-15. `[added]` ASVS 5.0 3.4.3 names `object-src 'none'` and `base-uri 'none'` as the minimum; at L3 a reporting endpoint is configured (3.4.7).
- **Verify before reporting:**
  - Edge or hosting config outside the repository → not_verified.
  - JSON-only APIs: CSP is optional (a minimal `default-src 'none'; frame-ancestors 'none'` is a bonus).
  - Report-Only during a documented rollout → partial.
- **Secure pattern:** Put the policy in one central place (middleware or edge), apply it to all HTML responses, and use a nonce per response for scripts.
- **Insufficient fixes / anti-patterns:** A `<meta>`-only CSP. A policy with `'unsafe-inline' 'unsafe-eval' *`, which looks present but is ineffective. Treating the header as an XSS fix.
- **Rating hints:** Standalone: Low (defense in depth). Medium if XSS findings exist (see XSS-15).
- **Fix constraints (for remediation tasks):**
  - Roll out in Report-Only with reporting, and inventory inline scripts, styles and third-party hosts. Moving inline JS to files is the course's prerequisite.
  - Regression test: assert the header on HTML routes and on 404/500 pages.

### WEB-14 — X-Content-Type-Options: nosniff missing

- **Classification:** Kingdom K* Environment · STRIDE T · CWE-693, CWE-430 · OWASP A02:2025 (A05:2021) · typically a *flaw* (configuration)
- **Tier:** P2 — nosniff; ASVS 3.4.4 L2
- **Course:** Lab 8 Ch1: the fix is the correct `application/json` type. The lab extract adds `X-Content-Type-Options: nosniff` `[added]` and lists leaving it off as an insufficient fix. Content-Type correctness itself is XSS-11.
- **Applies when:** The application serves user-influenced content (API data, uploads, text) to browsers.
- **Look for:**
  - Responses without `X-Content-Type-Options: nosniff`, especially upload or download routes, API routes and static file handlers.
  - Header defaults disabled (`headers(h -> h.contentTypeOptions(c -> c.disable()))`, `headers().disable()`).
  - Frameworks without a default and no explicit setting.
- **Language hints:**
  - Spring Security: on by default.
  - helmet: on by default.
  - Django: `SECURE_CONTENT_TYPE_NOSNIFF` (default True).
  - Rails: default headers include it.
  - ASP.NET Core, Express without helmet, Flask, Laravel, Go, PHP: none by default → middleware or edge.
  - nginx: `add_header X-Content-Type-Options nosniff always;`.
- **Pass criteria:** All responses, and at minimum all API, upload and download responses, carry `nosniff`.
- **Verify before reporting:** Set at the edge → not_verified if no infrastructure config is in the repository. Static assets with correct types → minor.
- **Secure pattern:** Set it globally (Spring default, helmet, middleware or edge).
- **Insufficient fixes / anti-patterns:** Setting it only on HTML pages but not on API or upload routes.
- **Rating hints:** Standalone Low. Medium when uploads are served same-origin or API Content-Type issues exist (XSS-11/12).
- **Fix constraints (for remediation tasks):** Wrongly typed legacy resources (e.g. JS served as `text/plain`) stop loading. Fix their Content-Type first. Regression test: header assertion on an API route and an upload route.

### WEB-15 — Cache-Control for authenticated/sensitive responses

- **Classification:** Kingdom K* Environment / K7 Encapsulation (data leaking between users) · STRIDE I · CWE-524, CWE-525 · OWASP A06:2025 (A04:2021), A02:2025 (A05:2021) · typically a *flaw* `[added]`
- **Tier:** P2 — cache headers and deception, config knowledge
- **Course:** `[added]` Not covered explicitly. It belongs to the appendix theme "Sensitive Data Exposure" (L04 App s3) and K7 "one user of a web application cannot access the data of another current user" (L03 s18).
- **Applies when:** The application returns personal or sensitive data (account pages, purchases, admin views, API responses with PII) to browsers, possibly through proxies or a CDN.
- **Look for:**
  - Authenticated responses without `Cache-Control: no-store` (or at least `private`).
  - Explicit `Cache-Control: public` / `max-age` / `s-maxage` on user-specific routes.
  - Server-side page caching keyed only by URL for authenticated views (Django `@cache_page` without `Vary: Cookie`, reverse-proxy or CDN cache rules for `/api/*`, `/account/*`, Next.js ISR or `getStaticProps` for user data).
  - Web cache deception: path-confusion URLs such as `/account/profile.css` served dynamically but cached by extension rules `[added]`. Cache *poisoning* via unkeyed headers → WEB-20.
  - Spring Security's default cache headers disabled or overridden (`headers(h -> h.cacheControl(c -> c.disable()))`, `ResponseEntity.ok().cacheControl(CacheControl.maxAge(…))` on private data).
- **Language hints:**
  - Spring Security: default `Cache-Control: no-cache, no-store, max-age=0, must-revalidate`.
  - Django: `@never_cache`, `@cache_control(private=True, no_store=True)`; `@cache_page` is risky.
  - Express: `res.set('Cache-Control','no-store')`, `nocache`.
  - ASP.NET: `[ResponseCache(NoStore = true, Location = ResponseCacheLocation.None)]`; `ResponseCaching` middleware on authenticated routes is risky.
  - Rails: `no_store` / `expires_now`.
  - Laravel: `cache.headers` middleware.
  - CDN: Cloudflare, Fastly or CloudFront cache behaviors for dynamic paths.
- **Pass criteria:** User-specific or sensitive responses send `Cache-Control: no-store` (or `private, no-cache` where back-button caching is acceptable). No shared cache (CDN, proxy, server page cache) stores authenticated content without a per-user key.
- **Verify before reporting:**
  - Public content and static assets should be cacheable → pass.
  - CDN rules may live outside the repository → not_verified.
  - Check `Vary: Cookie`/`Authorization` handling before claiming cross-user leakage.
- **Secure pattern:** Keep the framework's no-store default for authenticated routes. Exclude authenticated paths from CDN caching explicitly.
- **Insufficient fixes / anti-patterns:** `Pragma: no-cache` alone. `no-cache` while a CDN ignores it for the path.
- **Rating hints:**
  - Browser-only caching on shared computers: likelihood Low, impact Medium → Low.
  - A shared cache serving one user's data to others: likelihood Medium, impact High → High.
- **Fix constraints (for remediation tasks):** Don't disable caching for static assets (performance). Scope `no-store` to authenticated or dynamic routes. Regression test: header assertion on an authenticated route; check that the CDN config excludes those paths.

### WEB-16 — Referrer leakage and secrets in URLs

- **Classification:** Kingdom K7 Encapsulation · STRIDE I · CWE-598, CWE-200 · OWASP A06:2025 (A04:2021), A02:2025 (A05:2021) · typically a *flaw* `[added]` (partially course)
- **Tier:** P2 — Referrer-Policy; ASVS 3.4.5 L2
- **Course:**
  - L08 v04: "GET should never be used for login requests as this includes the credentials in URL parameters — shoulder surfing, servers often log requested URLs, send URL to others".
  - L09 s24: a JWT "can be included in GET parameters" (compact, URL-safe). `[added]` This leaks through logs and Referer.
  - `Referrer-Policy` is `[added]`.
- **Applies when:** Pages or links carry secrets in URLs (reset tokens, magic-link tokens, API keys, access tokens, invitation codes), or pages load third-party resources.
- **Look for:**
  - Query parameters like `?token=`, `?access_token=`, `?jwt=`, `?api_key=`, `?reset=`, `?code=` that persist in the page URL.
  - Pages that keep such URLs loaded while including third-party scripts, images or analytics, or linking out.
  - Missing `Referrer-Policy`, or a weak explicit one: `unsafe-url`, `no-referrer-when-downgrade`, `<meta name="referrer" content="unsafe-url">`. Modern browsers default to `strict-origin-when-cross-origin`, so the risk mostly involves explicit weak policies and same-origin logs `[added]`.
  - Tokens appended to `window.location` by the SPA.
- **Language hints:**
  - helmet: `referrerPolicy` (default `no-referrer`).
  - Django: `SECURE_REFERRER_POLICY` (default `same-origin`).
  - Spring Security: `headers(h -> h.referrerPolicy(r -> r.policy(ReferrerPolicy.STRICT_ORIGIN_WHEN_CROSS_ORIGIN)))` (not set by default).
  - Rails: default `strict-origin-when-cross-origin`.
  - HTML: `<a rel="noreferrer">`.
  - JS: `history.replaceState` to strip tokens after reading them.
- **Pass criteria:** No long-lived secrets in URLs. Single-use tokens are consumed and stripped from the URL (redirect or `replaceState`) before third-party content loads. A `Referrer-Policy` of `strict-origin-when-cross-origin` or stricter is in effect.
- **Verify before reporting:**
  - Session IDs in URLs belong to SESS. Credentials in GET login requests belong to AUTHN; reference them, don't duplicate.
  - Single-use, short-lived tokens with no third-party resources on the landing page → Low/pass.
- **Secure pattern:** Use POST bodies or the `Authorization` header for tokens. For reset links, exchange the token server-side, then redirect to a clean URL. Set `Referrer-Policy: strict-origin-when-cross-origin` or `no-referrer`.
- **Insufficient fixes / anti-patterns:** Relying on browser defaults when the page explicitly sets `unsafe-url`. Masking tokens only in the UI.
- **Rating hints:**
  - Reset or magic-link tokens leaking to third-party analytics: likelihood Medium, impact High → High.
  - Generic missing header: Low.
- **Fix constraints (for remediation tasks):** Keep e-mail links working by having the landing endpoint consume the token and redirect. Check analytics that rely on full referrers. Regression test: after opening a reset link, the final URL contains no token; header assertion.

### WEB-17 — postMessage / cross-window messaging without origin validation

- **Classification:** Kingdom K7 Encapsulation (origin boundary) · STRIDE S, I, T · CWE-346, CWE-345 · OWASP A01:2025 (A01:2021) · typically a *bug* `[added]`
- **Tier:** P2 — postMessage origin; ASVS 3.5.5 L2
- **Course:**
  - `[added]` Not covered. It extends the course's origin model (L09 s45: origin = protocol + host + port) and its DOM-XSS source analysis (L04 P2 s39-47).
  - Data from `postMessage` reaching HTML sinks is reported under XSS-05.
- **Applies when:** First-party JS uses `window.postMessage`, `message` event listeners, popups (OAuth/payment), or embeds or is embedded in iframes.
- **Look for:**
  - `addEventListener('message', e => …)` without `e.origin` validation, or with weak checks (`indexOf`, `includes`, `startsWith`, `endsWith`, unanchored regexes), that act on `e.data` (navigation, state change, storing tokens, calling APIs).
  - `postMessage(sensitive, '*')`, e.g. `window.opener.postMessage({token}, '*')` in OAuth or SSO popups. Any opener origin receives the token.
  - `window.open(url)` of untrusted URLs while keeping `opener`. Modern browsers imply `noopener` for `target=_blank` links, but not for `window.open` without `'noopener'` `[added]`.
  - Libraries: iframe-resizer, OAuth popup helpers, payment widgets.
- **Language hints:**
  - JS/TS: `window.addEventListener('message', …)`, `@HostListener('window:message', ['$event'])` (Angular), a `useEffect` registering message listeners (React), `postMessage(…, '*')`, `window.open(x)` without `'noopener,noreferrer'`.
- **Pass criteria:** Every message handler checks `event.origin` against an exact allowlist (and ideally `event.source`) before using `event.data`, and treats the data as untrusted. Senders specify the exact `targetOrigin`.
- **Verify before reporting:**
  - Handlers that only log, or only process non-sensitive UI messages with schema validation → low.
  - Third-party SDK internals belong to dependency review.
- **Secure pattern:** `if (e.origin !== 'https://app.example.com') return;`, then validate the data shape. Use `targetWindow.postMessage(msg, 'https://app.example.com')`.
- **Insufficient fixes / anti-patterns:** `e.origin.indexOf('example.com') > -1`. Checking `e.source` without the origin.
- **Rating hints:**
  - Token handoff with `'*'`, or a handler performing authenticated actions: likelihood Medium, impact High → High.
  - Otherwise Low/Medium.
- **Fix constraints (for remediation tasks):** Collect all legitimate partner origins (iframes, popups, environments) into configuration. Regression test: dispatch a `MessageEvent` with a foreign origin and assert that it is ignored.

### WEB-18 — WebSocket handshake: Origin validation and authentication (CSWSH)

- **Classification:** Kingdom K7 Encapsulation (origin boundary) · STRIDE S, I, T · CWE-1385, CWE-352 · OWASP A01:2025 (A01:2021) · typically a *bug* (configuration) `[added]`
- **Tier:** P2 — grep-able and high impact, but conditional; ASVS 5.0 4.4.2-4.4.4 L2
- **Course:** `[added]` Not covered. It applies the course's CSRF reasoning (browsers attach cookies to cross-site requests, L04 P3 s18) and origin model (L09 s45) to WebSockets: the handshake is a GET that carries cookies, and the same-origin policy and CORS do **not** restrict it.
- **Applies when:** The application accepts WebSocket (or Socket.IO/SignalR/STOMP over WebSocket) connections from browsers.
- **Look for:**
  - Any-origin acceptance (see Language hints): an origin check that returns `true`, wildcard allowed origins, or no check at all.
  - Cookie-authenticated handshakes without an Origin allowlist or a CSRF-like token: a cross-site page can open the socket as the victim and read the replies (cross-site WebSocket hijacking).
  - Weak origin matching (`includes`, `endsWith`, unanchored regexes) — as in WEB-07.
  - Authentication only at connect time, so revoked or logged-out sessions keep their sockets; tokens in the WebSocket URL (→ SESS-08).
  - Messages trusting `userId`/`room` from the payload (→ AUTHZ-09); no frame-size or message-rate limits (→ VAL-05/VAL-15); `ws://` (→ WEB-08).
- **Language hints:**
  - Java/Spring: `registry.addEndpoint(...).setAllowedOrigins("*")`/`setAllowedOriginPatterns("*")`; STOMP without `ChannelInterceptor` authorization.
  - Node: `ws` `new WebSocketServer({...})` without `verifyClient` or an `upgrade` handler checking `req.headers.origin`; Socket.IO `cors: { origin: '*' }` or `origin: true` with `credentials: true`.
  - Python: Django Channels without `AllowedHostsOriginValidator`/`OriginValidator`; FastAPI/Starlette `websocket` routes without an Origin check.
  - PHP: Ratchet `OriginCheck` missing; Laravel Reverb `allowed_origins => ['*']`.
  - Go: gorilla/websocket `Upgrader{CheckOrigin: func(r *http.Request) bool { return true }}`; nhooyr/coder `websocket.AcceptOptions{InsecureSkipVerify: true}` or `OriginPatterns: []string{"*"}`.
  - C#: `UseWebSockets` without `WebSocketOptions.AllowedOrigins`; SignalR CORS `SetIsOriginAllowed(_ => true).AllowCredentials()`.
  - Ruby: Action Cable `config.action_cable.disable_request_forgery_protection = true` or `allowed_request_origins = /.*/`.
  - Elixir/Phoenix: `check_origin: false`.
- **Pass criteria:** The handshake checks `Origin` against an exact allowlist **and** authenticates the user via the session or a short-lived, single-use ticket bound to the HTTPS session. Every message action is authorized server-side, connections end when the session ends, and only `wss://` is offered.
- **Verify before reporting:**
  - Header-token-only sockets (token sent in the first message, no cookies) are not CSWSH-exposed → lower; check token handling instead.
  - Public, unauthenticated, read-only feeds → Low/na.
  - Library defaults: Django Channels and Action Cable check origins only when the validator or setting is in place; gorilla's default `CheckOrigin` rejects cross-origin requests when left `nil`.
- **Secure pattern:** `CheckOrigin: func(r) bool { return allowed[r.Header.Get("Origin")] }` (exact allowlist from configuration) plus session authentication in the upgrade handler, per-message authorization and disconnect on logout.
- **Insufficient fixes / anti-patterns:** Relying on CORS (it does not apply to WebSockets). SameSite alone (same-site sibling subdomains still connect). Checking the Origin only for some endpoints.
- **Rating hints:** Cookie-authenticated socket without Origin check that returns private data or accepts actions: likelihood Medium-High (victim visits a page), impact High → High. Read-only public data: Low.
- **Fix constraints (for remediation tasks):** Collect all legitimate front-end origins per environment (production, staging, localhost for development). Regression test: a handshake with `Origin: https://evil.example` and a valid session cookie is rejected (403); an allowed origin connects.

### WEB-19 — Client-side path traversal in browser API calls (CSPT)

- **Classification:** Kingdom K1 Input Validation and Representation · STRIDE T, E · CWE-22, CWE-352 (CSPT2CSRF) · OWASP A01:2025 (A01:2021) · typically a *bug* `[added]`
- **Tier:** P2 — needs client-side flow tracing; a newer attack class
- **Course:** `[added]` Not covered. It combines the course's DOM-source analysis (L04 P2 s39-47) and CSRF model (L04 P3 s18): a request that the app itself sends, with its own token, can be re-routed to another endpoint (Doyensec CSPT2CSRF, 2024; ASVS 5.0 1.2.2 L1).
- **Applies when:** Browser code (SPA, server-rendered JS) builds API request paths from route parameters, query strings, the hash, or stored data.
- **Look for:**
  - Dynamic path segments without `encodeURIComponent` or ID validation: `` fetch(`/api/items/${id}`) ``, `axios.post('/api/users/' + id + '/role')`, `` this.http.get(`/api/docs/${this.route.snapshot.params.id}`) ``.
  - Routers or helpers that decode parameters (`..%2f` → `../`), and IDs taken from other users' content (stored CSPT).
  - Requests that carry ambient or interceptor-added credentials (`credentials: 'include'`, bearer or CSRF-header interceptors): re-routing them is a CSRF that the token defense does not stop.
  - Responses of such requests rendered as HTML or used for navigation (→ XSS-06/08).
- **Language hints:**
  - JS/TS: template literals or `+` concatenation in `fetch`, `axios`, Angular `HttpClient`, `ky`, `$.ajax` URLs; React Router `useParams()`, Vue `route.params`, `URLSearchParams.get(...)`, `location.hash` as segment sources.
- **Pass criteria:** Every dynamic path segment is encoded with `encodeURIComponent` or validated against a strict ID pattern (`^[0-9a-f-]{36}$`, `^\d+$`) before the URL is built.
- **Verify before reporting:**
  - The value is attacker-influenced (link parameter, stored content of another user), not a server-provided constant.
  - A re-routed request reaches an endpoint with a useful effect (state change, data in a sink) using the victim's credentials.
  - Server-side path traversal is FILE-01/02.
- **Secure pattern:** A small URL-builder helper that encodes every segment (`` `/api/items/${encodeURIComponent(id)}` ``) and validates IDs against their format; no raw concatenation of user-influenced values into paths.
- **Insufficient fixes / anti-patterns:** Stripping only `../` (bypassed with `..%2f`, `%2e%2e/`, `..\`). Encoding on the server only. Relying on the CSRF token (the attacker reuses the app's own request).
- **Rating hints:** Re-routing to a state-changing endpoint (CSPT2CSRF) or into an HTML sink: likelihood Medium (victim follows a link), impact Medium-High → Medium/High. Read-only re-routing without a sink: Low.
- **Fix constraints (for remediation tasks):** Keep existing route and URL formats; encoding must not double-encode values that are already encoded. Regression test: navigating to a route with `id=..%2f..%2fadmin%2fdelete` issues a request whose path stays under the intended resource.

### WEB-20 — Host/forwarded headers in generated URLs; unkeyed inputs in cached responses

- **Classification:** Kingdom K1 Input Validation and Representation / K* Environment · STRIDE S, T, I · CWE-20, CWE-349, CWE-601, CWE-640 · OWASP A02:2025 (A05:2021), A01:2025 (A01:2021) · typically a *flaw* (trust configuration) `[added]`
- **Tier:** P2 — needs proxy and cache configuration knowledge
- **Course:** `[added]` Not covered as a class. The course's rule "never trust anything the client controls" and its spoofable-header lessons (L03 s11; Lab 8 Ch4) apply to `Host` and `X-Forwarded-*`. Reset links built from `Host` are in AUTHN-06 (ASVS 5.0 4.1.3 L2, 14.2.5 L3).
- **Applies when:** The application builds absolute URLs from request data, runs behind proxies, or its responses pass through a shared cache (CDN, Varnish, nginx `proxy_cache`, framework page cache).
- **Look for:**
  - Absolute URLs built from `Host`, `X-Forwarded-Host/Proto/Prefix`, `X-Original-URL` and used in e-mails, redirects, `<script src>`, canonical links, OAuth redirect URIs or generated links (see Language hints).
  - Over-broad host and proxy trust: wildcard allowed hosts, "trust every proxy" settings, forwarded-header strategies without proxy stripping.
  - Cache keys that omit headers or parameters that change the response (web cache poisoning): responses varying on `X-Forwarded-Host`, `Accept-Language`, a cookie or an unkeyed query parameter without `Vary` or key configuration.
  - `Cache-Control: public` on responses that reflect request headers.
- **Language hints:**
  - Java/Spring: `ServletUriComponentsBuilder.fromCurrentRequest()`, `request.getRequestURL()`, `server.forward-headers-strategy=framework` without proxy stripping.
  - Node: `req.get('host')`, `req.headers['x-forwarded-host']`, `app.set('trust proxy', true)`.
  - Python: Django `request.build_absolute_uri()`, `ALLOWED_HOSTS = ['*']`, `USE_X_FORWARDED_HOST = True`; Flask `url_for(..., _external=True)` without `SERVER_NAME`, `ProxyFix(x_host=…)` with too many hops.
  - PHP/Laravel: `$_SERVER['HTTP_HOST']`, `url()`/`route()` without `APP_URL`/`URL::forceRootUrl`, `TrustProxies` with `$proxies = '*'`, no `TrustHosts`.
  - Go: `r.Host` in links.
  - C#: `Request.Host` in links; `ForwardedHeadersOptions` with cleared `KnownProxies`/`KnownNetworks`; no `AllowedHosts`.
  - Ruby: `request.host`/`*_url` helpers without `default_url_options[:host]`; `config.hosts.clear`.
  - Proxies/CDN: nginx `proxy_cache_key` without the varying header; CDN cache policies that ignore headers the origin varies on.
- **Pass criteria:** Absolute URLs come from a configured base URL; `Host` is validated against an allowlist; forwarded headers are trusted only from known proxies that overwrite them; every cached response is keyed on, or `Vary`s on, every input that changes it.
- **Verify before reporting:**
  - The value is really attacker-controlled at the app (a proxy in the repo may overwrite `Host`).
  - The generated URL reaches a victim (e-mail, cached page, redirect) rather than only the requester's own response.
  - CDN configuration outside the repo → not_verified.
- **Secure pattern:** `APP_BASE_URL` from configuration for all absolute links; `ALLOWED_HOSTS`/`AllowedHosts`/`config.hosts` set; trusted-proxy lists by address; cache keys and `Vary` aligned with what the response depends on.
- **Insufficient fixes / anti-patterns:** Validating `Host` but still trusting `X-Forwarded-Host`. Adding `Vary: *` (disables caching instead of fixing keys). Fixing only the password-reset link while other mails still use the request host.
- **Rating hints:** Poisoned reset or magic links → account takeover (likelihood Medium, impact High → High). Cache poisoning of a script or page served to all users → High. A host-derived canonical link only → Low.
- **Fix constraints (for remediation tasks):** Multi-domain or white-label setups need a host allowlist mapped to base URLs, not a single constant. Regression tests: a request with `Host: evil.example` or `X-Forwarded-Host: evil.example` yields links with the configured host; responses that vary on a header are not served from cache to a request without it.

### WEB-21 — Cross-origin isolation: COOP, CORP, Fetch Metadata, XSSI

- **Classification:** Kingdom K7 Encapsulation (origin boundary) · STRIDE I · CWE-346, CWE-693, CWE-200 (XS-Leaks) · OWASP A02:2025 (A05:2021) · typically a *flaw* (missing hardening) `[added]`
- **Tier:** P3 — defense in depth; ASVS 5.0 L3 (3.4.8, 3.5.6-3.5.8), separate hostnames at L2 (3.5.4)
- **Course:** `[added]` Not covered. It extends the course's same-origin-policy model (L09 s45-49) to window references, subresource loads and script inclusion.
- **Applies when:** The application serves authenticated HTML documents or authenticated subresources (JSON, images, PDFs, generated JS) to browsers.
- **Look for:**
  - Sensitive documents without `Cross-Origin-Opener-Policy: same-origin` (or `same-origin-allow-popups` where OAuth or payment popups need `window.opener`).
  - Authenticated subresources without `Cross-Origin-Resource-Policy: same-origin` and without a Fetch-Metadata policy that rejects `Sec-Fetch-Site: cross-site` for non-navigation requests.
  - User data in generated JavaScript (`/config.js`, `var user = {…}`) or JSONP endpoints, which any site can include with `<script src>` (XSSI).
  - Separate applications (admin, user-generated content, docs) on one hostname, sharing cookies and DOM with the main app.
  - XS-Leak oracles (status-dependent responses, frame counting) — record as a note only.
- **Language hints:**
  - helmet: `crossOriginOpenerPolicy`, `crossOriginResourcePolicy` (on by default in recent versions).
  - Spring Security: `headers(h -> h.crossOriginOpenerPolicy(...).crossOriginResourcePolicy(...))`.
  - Django: `SECURE_CROSS_ORIGIN_OPENER_POLICY` (default `same-origin`).
  - ASP.NET Core, Flask, Laravel, Go, PHP: none by default → middleware or edge.
  - Fetch Metadata: middleware reading `Sec-Fetch-Site`/`Sec-Fetch-Mode`/`Sec-Fetch-Dest`; Go ≥1.25 `http.CrossOriginProtection` (state-changing requests).
  - JSONP: `res.jsonp(...)`, `callback=` parameters, Spring `MappingJackson2JsonView` JSONP support.
- **Pass criteria:** Authenticated documents send COOP; authenticated subresources are protected by CORP `same-origin` or a Fetch-Metadata resource-isolation policy; no authenticated data is served as script or JSONP; separate applications live on separate hostnames.
- **Verify before reporting:**
  - Public resources meant for embedding (images, widgets, public APIs) need `cross-origin` CORP or none.
  - Headers set at the edge outside the repo → not_verified.
  - XSSI matters only when the script contains user-specific data and is served with cookies.
- **Secure pattern:** `Cross-Origin-Opener-Policy: same-origin`, `Cross-Origin-Resource-Policy: same-origin` on authenticated responses, a Fetch-Metadata middleware (allow same-origin, same-site and top-level navigations; reject other cross-site requests), and user data delivered only as JSON via `fetch`.
- **Insufficient fixes / anti-patterns:** Setting COOP/CORP only on the login page. Relying on CORS (it governs reading responses, not including scripts or opening windows). JSONP "protected" by a callback-name filter.
- **Rating hints:** XSSI of user data or a JSONP endpoint with cookies: likelihood Medium, impact Medium-High → Medium. Missing COOP/CORP alone: Low (hardening).
- **Fix constraints (for remediation tasks):** COOP `same-origin` breaks popup flows that rely on `window.opener` (OAuth, payment) → use `same-origin-allow-popups` there; CORP breaks legitimate cross-origin embedding → allowlist those routes. Regression test: header assertions; a cross-site `Sec-Fetch-Site` request to an authenticated JSON route is rejected.

### WEB-22 — Third-party scripts and styles without Subresource Integrity

- **Classification:** Kingdom K* Environment (third-party code) · STRIDE T · CWE-829, CWE-353 · OWASP A03:2025 (A06:2021), A08:2025 (A08:2021) · typically a *flaw* `[added]`
- **Tier:** P3 — supply-chain hardening at ASVS 5.0 L3 (3.6.1); impact is high when it hits (polyfill.io, 2024)
- **Course:** `[added]` Not covered. It follows the course's principle of minimizing trust and attack surface (L06 S06-21) for code the browser loads from third parties.
- **Applies when:** HTML templates, the SPA shell or JS load scripts or stylesheets from origins other than the application's own.
- **Look for:**
  - `<script src="https://…">` and `<link rel="stylesheet" href="https://…">` to CDNs without `integrity="sha384-…"` and `crossorigin="anonymous"`.
  - Mutable or unversioned URLs (`@latest`, `@3`, dynamic polyfill or tag-manager services) that cannot carry SRI; scripts injected via `document.createElement('script')` with a remote `src`.
  - CSP `script-src` allowing whole CDN hosts (→ XSS-15); analytics, chat or A/B-testing widgets on authenticated, admin or payment pages.
- **Language hints:**
  - HTML/templates: grep `<script src="http`, `<link .*href="http` without `integrity=`.
  - Build tools: webpack `webpack-subresource-integrity`, Vite/Rollup SRI plugins; Next.js `experimental.sri`.
  - Rails: `javascript_include_tag ..., integrity: true`; Laravel Vite `useIntegrityKey`.
- **Pass criteria:** Third-party assets are self-hosted or pinned to an exact version with SRI and `crossorigin`; the remaining dynamic third-party scripts are documented, restricted by CSP and kept off authenticated, admin and payment pages.
- **Verify before reporting:**
  - Same-origin assets do not need SRI.
  - Fonts and images are out of scope for SRI.
  - A script that cannot carry SRI by design (tag manager) is a documented trade-off → note, not fail, when it is limited by CSP and kept off sensitive pages.
- **Secure pattern:** Self-host vendored assets from the build; otherwise `<script src="https://cdn.example/lib@1.2.3/lib.min.js" integrity="sha384-…" crossorigin="anonymous"></script>` with a pinned version.
- **Insufficient fixes / anti-patterns:** SRI on a mutable URL (breaks on every update, then gets removed). Allowing the whole CDN host in CSP instead of pinning. Loading third-party scripts only "after consent" without integrity.
- **Rating hints:** Standalone: Low (likelihood Low — needs a compromised CDN or provider; impact Very High — script runs in the app's origin) → Low/Medium; Medium on payment or admin pages.
- **Fix constraints (for remediation tasks):** Pin exact versions before adding hashes; regenerate hashes on each upgrade in the build. Regression test: template or HTML snapshot test asserting `integrity` on every external `<script>`/`<link rel=stylesheet>`.

### WEB-23 — HTTP request smuggling and desync

- **Classification:** Kingdom K1 Input Validation and Representation (inconsistent parsing) / K* Environment · STRIDE T, S, I · CWE-444, CWE-113 · OWASP A02:2025 (A05:2021) · typically a *bug* (custom framing) or misconfiguration `[added]`
- **Tier:** P3 — mostly infrastructure, rare in app code, an advanced attack
- **Course:** `[added]` Not covered. It is a parser differential between proxy and backend; the course's CRLF injection case (Lab 8 Ch4) is the closest relative (ASVS 5.0 4.2.1 L2, 4.2.2-4.2.4 L3).
- **Applies when:** The repository contains custom HTTP parsing or forwarding code, proxy or edge configuration, or server options that change HTTP parsing.
- **Look for:**
  - Custom HTTP parsing or forwarding (raw sockets, hand-written proxies, body-rewriting proxy middleware) that reads or forwards both `Content-Length` and `Transfer-Encoding`, or forwards client `Connection`/hop-by-hop headers.
  - Lenient parser switches: Node `insecureHTTPParser: true` / `--insecure-http-parser`, custom `llhttp` flags; outdated servers or proxies → CFG-10.
  - Edge configs that downgrade HTTP/2 to HTTP/1.1 with backend keep-alive reuse and pass through `content-length`/`transfer-encoding` headers or CR/LF in HTTP/2 header values.
  - Manually set `Content-Length` that can mismatch the body (after compression or rewriting).
- **Language hints:**
  - Node: `http.createServer({ insecureHTTPParser: true })`, `http-proxy` with `selfHandleResponse` rewriting bodies.
  - Go: hand-written `bufio.Reader` request parsing; `httputil.ReverseProxy` `Director` copying hop-by-hop headers.
  - Python: custom `asyncio` protocol parsers; gunicorn/uvicorn behind proxies with mismatched HTTP versions.
  - Java: custom servlet filters setting `Content-Length` after modifying the body.
  - nginx/HAProxy/Envoy: `proxy_http_version 1.1` + keep-alive with HTTP/2 front ends; `ignore_invalid_headers off`; `underscores_in_headers on`.
- **Pass criteria:** Maintained servers and proxies with strict parsing defaults; no custom request framing; requests with both `Content-Length` and `Transfer-Encoding` or with invalid header bytes are rejected; consistent HTTP versions or validated downgrades end to end.
- **Verify before reporting:**
  - Requires a front-end/back-end chain; a single maintained server with defaults → na.
  - Proxy versions and defaults: most current releases reject ambiguous framing; check the pinned versions.
  - Proxy config outside the repo → not_verified.
- **Secure pattern:** Use the framework's server and a maintained reverse proxy with default (strict) parsing; let the server compute `Content-Length`; strip hop-by-hop headers; reject ambiguous requests at the edge.
- **Insufficient fixes / anti-patterns:** A WAF rule for one smuggling payload. Disabling keep-alive only on the front end.
- **Rating hints:** Exploitable desync can bypass edge authorization, poison caches or capture other users' requests: likelihood Low (needs a specific chain), impact High → Medium. Lenient parser flag alone: Low/Medium.
- **Fix constraints (for remediation tasks):** Removing `insecureHTTPParser` can break legacy clients that send malformed headers; identify them first. Regression test: a request with both `Content-Length` and `Transfer-Encoding: chunked` is rejected with 400.

## Course lessons & pitfalls (quick reference)
- **CSRF uses standard browser behavior, not poor input validation.** An application "is usually vulnerable to CSRF, unless explicit protection measures are employed" (L04 P3 s18). The fix is a user-specific, random, session-bound token compared on the server (L03 s18; L04 P3 s28).
- **Spring Security turns CSRF on by default.** The Marketplace was vulnerable only because of `.csrf(csrf -> csrf.disable())`, and the fix was to delete that line. `th:action` forms get `_csrf` automatically, and an attack then gets 403 (L08 v05). SpotBugs flags the disable line (L04 P3 s41).
- **SameSite is only a second line.** "Does this fix CSRF? Right now NO (but it still can help)". Use both, for redundancy (L04 P3 s29; L08 v05).
- **GET must never change state.** Neither Spring's CSRF protection nor SameSite=Lax protects GET. Logout goes through POST (L08 v04/v05).
- **CSRF against unauthenticated endpoints is "not an issue"** (L09 s53).
- **For REST APIs, send the token in the `Authorization` header, not in cookies.** That gives CSRF protection for free, which is why the course's stateless API may use `csrf.disable()`. With cookies, neither HttpOnly nor SameSite helps (L09 s36, s53-57, s66).
- **Lab 8 Ch8:** `SameSite=None`, no token and an API that ignores `Content-Type` let a `text/plain` "simple request" carry JSON cross-site with cookies.
- **Lab 8 Ch9:** reflecting `Origin` together with `Access-Control-Allow-Credentials: true` lets any site read the victim's data. It is effectively `*` with credentials.
- **Simple requests vs preflight:** simple cross-origin requests (GET/POST, form content types, no `Authorization`) are sent without a preflight, and their responses cannot be read. Everything else needs a preflight (L09 s46-49).
- **CORS "only as open as needed".** The course moved from `setAllowedOrigins("*")` to the SPA origin only (L09 s52, s66).
- **Web apps keep HTTP only as a redirect to HTTPS (`redirectToHttps`); APIs offer no HTTP at all.** "Redirection from HTTP to HTTPS does not make sense" for an API (L08 v01; L09 s11; Lab 9 Attack 3). The same resources must not be reachable via `http://` (L04 App s11).
- **Redirects and forwards:** avoid them, keep the target server-side in the session, or allowlist it **and** check authorization. Forwards can reach admin pages (`onsuccess=admin.jsp`) (L04 App s40-47).
- **Headers are defense in depth.** "Understand your frameworks … and configure them correctly" (L04 App s16). Scanners detect missing headers well; a source audit must find where they are set, including proxies (L04 P3 s45).

## Boundaries
- **SESS** owns session cookie flags other than SameSite (Secure, HttpOnly, expiry), session ID entropy, rotation and timeouts. WEB-06 covers SameSite only as a CSRF defense.
- **XSS** covers Content-Type correctness of responses (XSS-11), inline-served uploads (XSS-12), `javascript:` URL sinks (XSS-08), CSP `script-src` strength (XSS-15) and JS-readable tokens (XSS-14).
- **CRYPTO** covers TLS protocol versions, cipher suites, certificates, keystores and certificate validation in clients. WEB-08 and WEB-11 cover only HTTPS enforcement and HSTS.
- **INJ** covers HTTP response splitting / CRLF injection into `Location` or `Set-Cookie` headers, and view-name or template injection.
- **AUTHZ** covers the correctness of authorization rules (URL rules, method security, ownership). WEB-10 covers only forward mechanisms that bypass them.
- **AUTHN** covers login, the credentials transport method (GET logins), OAuth `redirect_uri` registration and JWT handling.
- **FILE** covers LFI through include or forward parameters and upload handling.
- **CFG** covers general server hardening (banners, `X-Powered-By`, default apps, debug endpoints) and dependency versions.
- **DATA** covers data minimization and sensitive data at rest. WEB-15 covers only HTTP caching of responses.
- **MOB** covers mobile and WebView-specific origin handling.
- **AUTHZ** covers the authorization of each WebSocket message (AUTHZ-09); WEB-18 covers only the handshake (Origin and authentication).
- **FILE** covers server-side path traversal and server-side parameter pollution in URLs built for internal APIs; WEB-19 covers only client-side path traversal in browser API calls.
- **CFG** covers outdated servers and proxies; WEB-23 covers custom framing code and lenient parser switches.
