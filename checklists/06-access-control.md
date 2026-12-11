---
id: AUTHZ
title: Access Control (Authorization)
version: 1.1
applies_when: Any code that serves more than one user, role or tenant, e.g. web apps, REST/GraphQL/RPC APIs, admin consoles or multi-user daemons. Mark the module na only for single-user tools with no authorization boundary.
course_refs: L01 s.24 notes; L02 s.9, s.14; L03 K2 s.11, K3 s.12, K7 s.18; L04 P3 s.3-15, s.44-45 notes, App s.14, s.21-22; L06 S06-6, S06-12, S06-15..21, S06-27/28; L08 Marketplace v01/v04/v05; L09 s.12, s.17, s.30, s.35-37; L10 STRIDE E (slides 31-33); Lab 1 (1.2); Lab 5 (5.1-5.3); Lab 8 Ch4/Ch6; Lab 9 Task 1.1, Task 4; Exam Q3, Q4b, Q4d, Q4f
standards: OWASP A01:2025 Broken Access Control (A01:2021), A10:2025 Mishandling of Exceptional Conditions; OWASP API1:2023 BOLA, API3:2023 BOPLA, API5:2023 BFLA, API9:2023 Improper Inventory Management; OWASP ASVS 5.0 V8 (Authorization), V10.3 (OAuth resource server), V15.3 (mass assignment); CWE-284, CWE-285, CWE-639, CWE-862, CWE-863, CWE-915, CWE-602, CWE-350, CWE-250
---

# Access Control (Authorization)

## Mindset
The course defines broken access control as *"all vulnerabilities that allow an attacker to access data or execute actions for which he isn't authorized"* and splits it into **function-level** controls (may this user call this function or URL?) and **object-level** controls (may this user touch *this* record or file?) [L04 P3 s.3]. Object-level failures (IDOR/BOLA) are **more frequent**. Frameworks usually provide function-level protection centrally, but each handler has to code its own object checks, so those are *"more error prone and easily forgotten"* [L04 P3 s.14; Exam Q4f]. The security requirement is *"authorization must be checked with every single access"* [L02 s.9]. A program that does not check access **consistently** falls into Kingdom K3 [L03 s.12]. A design without a central mechanism is a **flaw**; a forgotten check in a sound design is a **bug** [L01 s.24 notes]. Never trust anything the client controls: hidden buttons, hidden fields, client-supplied roles, owner IDs or prices. *"Always assume the attacker knows all the URLs"* [L04 P3 s.5 notes]. Static tools miss most of these defects (the parameterized Flask invoice query is "syntactically perfect" and still an IDOR) [L04 P3 s.44 notes], so the auditor has to reason about the semantics of each check.

## Hunting method
1. **Establish the principal model.** Find how identity is established (session or security context, verified token) and where roles and permissions come from (DB lookup, token claim, header). Also find whether there are tenants or organisations. See `reference/languages/<lang>.md` → "Authentication & access control mechanisms".
2. **Build the route inventory** as a table of every endpoint × HTTP method: controllers and route files, annotations or decorators, GraphQL resolvers, websocket handlers, RPC methods, file-download and static handlers, framework default endpoints (login processing, actuator, admin sites), and every module that exposes the same services. One example is a REST module and an SSR module sharing one service layer (Marketplace v07).
3. **Build the authorization map.** Record global rules (Spring `SecurityFilterChain`, `web.xml` `<security-constraint>`, middleware and guard registration order, fallback policies), per-handler annotations, and in-code checks. **Diff it against the route inventory.** Every route needs an effective rule. Determine what happens to unmatched routes (deny, authenticated-only or allow).
4. **Evaluate matching semantics** (order, specificity, wildcard depth, HTTP-method coverage, path normalisation) for every rule that protects something privileged.
5. **IDOR pass (object level).** Enumerate every handler that takes an object identifier from the request: path, query, body or JSON, nested IDs (`items[].productId`), file names, account numbers, and `customer_id`. Follow each identifier to its first data access (ORM, SQL, file, downstream call). The lookup passes only if (a) the query is scoped to the current principal or tenant (`WHERE id=? AND owner_id=?`, `current_user.invoices.find(id)`), (b) the owner of the stored object is compared with the server-side identity **before any side effect**, or (c) a declarative per-object policy runs (`@PreAuthorize/@PostAuthorize`, Pundit `authorize`, DRF `get_object()`, ASP.NET resource-based `AuthorizeAsync`). Repeat the pass for read, update, delete, sub-resources (`/orders/{id}/items/{itemId}`), actions (`/cancel`, `/refund`), exports and downloads.
6. **Write pass (property level).** For every create or update handler, list which fields bind from the request. Flag server-controlled fields such as id, owner, role, price, status and tenant (mass assignment).
7. **Defense in depth.** Check method-level security, DB grants (least privilege), admin isolation and fail-closed behaviour.
8. Decide each check as pass, fail, partial, na or not_verified. Evidence must name the route (`file:line`), the data access (`file:line`) and the missing or present predicate. Authorization enforced outside the repo, e.g. an API gateway or ingress auth, is `not_verified` unless its config is in the repo.

## Checks

### AUTHZ-01 — Object-level authorization on every object identifier (IDOR/BOLA)

- **Classification:** Kingdom K3 Security Features (incomplete access control) and K7 Encapsulation ("one user ... cannot access the data of another") · STRIDE I, T, E · CWE-639, CWE-284, CWE-863 · OWASP A01:2025 (A01:2021), API1:2023 · typically a *bug*; a *flaw* if there is no ownership model at all.
- **Tier:** P1 — IDOR/BOLA; API1, CWE #24
- **Course:** Definition, testing and fix in L04 P3 s.8–15. The fix is to check authorization *"with every single request for the function AND the objects in the parameters"*: a seller may use "change price" **and** must own the product. Other course cases:
  - Flask `/invoice/<id>` with a parameterized query but no ownership check [P3 s.44 notes].
  - GlockenEmil `pid=2` [P3 s.12–14].
  - Lab 5.1: another customer's credit card + CVV by changing the ID in the URL.
  - Lab 5.2: admin notes reached by enumerating IDs.
  - Lab 9: product manager deletes only own products, otherwise 403.
  - Ownership via `@PreAuthorize("... #userId == authentication.principal.id")` [L08 v05].
  - Exam Q4b (`customer_id` tampering) and Q4f.
- **Applies when:** any handler receives an identifier of a stored object, file or account.
- **Look for:**
  - Path or query or body IDs (`{id}`, `:id`, `<int:pk>`, `?id=`, `acct`, `pid`, `file`, `revId`, `orderId`, `customer_id`) passed to `findById`, `get(id)`, `delete(id)`, `save(...)` or `SELECT ... WHERE id = ?` with **no** principal predicate and no subsequent owner comparison.
  - Owner checks that compare against a user ID taken **from the request** instead of from the session or security context.
  - Checks done **after** the side effect (update first, check later), or only on read but not on update/delete.
  - Ownership checked only in templates or the frontend (`th:if="${product.username == username}"`, `*ngIf`, `v-if`). That is UI convenience only.
  - Sub-resource IDs validated against the parent ID from the URL, while the parent itself is never checked against the user.
  - File-name identifiers (`downloadFile?file=salary_list.docx` [L04 P3 s.9]) served without checking that the file belongs to the user.
  - Downstream calls (`GET http://billing/invoices/{id}`) made with service credentials on behalf of the user without forwarding or enforcing the user's scope.
- **Language hints:**
  - Spring: `repo.findById(id)` → prefer `findByIdAndOwner(id, auth.getName())`, `@PostAuthorize("returnObject.owner == authentication.name")`, or `@PreAuthorize("@perm.owns(#id)")`. Course pattern: `if (!utilityService.getUsernameOfAuthenticatedUser().equals(product.getUsername())) throw new AccessDeniedException("")`.
  - Jakarta EE: `em.find(Order.class, id)` with no `request.getUserPrincipal()` comparison.
  - Django: `Invoice.objects.get(pk=pk)` → `get_object_or_404(Invoice, pk=pk, owner=request.user)`. In DRF, `has_object_permission` runs only via `self.get_object()`; a custom lookup in the view skips it.
  - Flask/FastAPI: `Invoice.query.get(id)` / `session.get(Invoice, id)` → `filter_by(id=id, owner_id=current_user.id)`.
  - Express/Mongoose/Prisma: `Model.findById(req.params.id)`, `findByIdAndDelete` → `findOne({_id: id, owner: req.user.id})`, `prisma.x.findFirst({ where: { id, userId: req.user.id } })`.
  - NestJS: service `findOne(id)` without passing `user`.
  - ASP.NET Core: `_db.Orders.FindAsync(id)` → `.Where(o => o.Id == id && o.UserId == userId)` or `await _authz.AuthorizeAsync(User, order, "OwnerPolicy")`.
  - Rails: `Invoice.find(params[:id])` → `current_user.invoices.find(params[:id])`, or Pundit `authorize @invoice`.
  - Laravel: `Post::findOrFail($id)` → `$request->user()->posts()->findOrFail($id)`, `$this->authorize('update', $post)`. Implicit route model binding without a policy or `can:` middleware is not a check.
  - Go/GORM: `db.First(&inv, id)` → `db.Where("id = ? AND user_id = ?", id, uid).First(&inv)`.
- **Pass criteria:** every handler that dereferences a client-supplied identifier enforces, server-side and before any side effect, that the authenticated principal (or tenant) may perform *this* operation on *this* object. Admin or "act on behalf" access is an explicit, separately authorized path. Objects that are public by design (product catalogue) are documented as such.
- **Verify before reporting:**
  - Look for scoping applied elsewhere: repository base classes, global query filters (EF `HasQueryFilter`, Hibernate `@Filter`, Django custom managers, Rails `default_scope`), DB row-level security (Postgres RLS), service-layer checks, aspects or policies.
  - Is the identifier really client-controlled? IDs derived from the session are safe.
  - Is the data public by design?
  - Unguessable IDs (UUIDs) lower the likelihood but do not make the check pass [Lab 5.2].
  - Is the handler routed at all (dead code, test profile)?
- **Secure pattern:** preferred is a query scoped by the principal (`WHERE id=:id AND owner=:me`), or a per-object policy enforced centrally. Acceptable is load, compare owner with the server-side identity, then throw 403 or 404 before any effect. *"Expose direct object identifiers only when necessary"*: for the user's own profile or account, derive the object from the session (`/me`) instead of taking an ID [L04 P3 s.15].
- **Insufficient fixes / anti-patterns:**
  - Hiding links or buttons [Lab 9 Task 1.1].
  - Random or obscure IDs as the only control.
  - Checking only that the user is logged in. Lab 5.1 is the course's "very typical example" of a function-level check with no object check.
  - Comparing against an owner ID sent by the client.
  - Validation annotations (`@Min/@Max`) on the ID. These are input validation, not authorization.
- **Rating hints:**
  - Sequential or numeric IDs and a plain HTTP replay give **high** likelihood (Lab 5.1, trivially enumerable). With unguessable IDs that leak nowhere, likelihood drops to medium.
  - Impact is **high** for PII, payment, health or credentials, or for modify/delete access. It is medium for low-value data.
  - Read plus write on financial data is typically critical.
- **Fix constraints (for remediation tasks):**
  - Owners and authorized roles (e.g. admin views) must keep working. Keep the existing error contract (course: 403 `Access denied` for a foreign object; a 404 hides existence, so change it only if asked).
  - Do not add a client-supplied owner parameter.
  - Regression tests: user A cannot read, modify or delete user B's object (403/404, and B's object unchanged in the DB); the owner gets 200/204; admin access works where intended; unauthenticated requests get 401 or a login redirect. Model them on the Lab 9 `Test.java` style of positive and negative cases.

### AUTHZ-02 — Function-level authorization on every privileged route and method

- **Classification:** Kingdom K3 Security Features · STRIDE E · CWE-862, CWE-285 · OWASP A01:2025 (A01:2021), API5:2023 · *bug*, or a *flaw* when there is no central mechanism.
- **Tier:** P1 — missing authorization; CWE-862 #4
- **Course:**
  - Broken function-level access control means calling `/admin/vieworders`, `/admin/showtransactions` or POST "create merchant" without the right role. It applies to **all request types** [L04 P3 s.3–7].
  - The fix is to authorize *"with every single request"* [P3 s.15].
  - Marketplace v04: the admin area was "available as intended, but unfortunately to every user" (`anyRequest().permitAll()`). The fix was RBAC via `requestMatchers(...).hasRole(...)` [L08].
  - Own implementations are discouraged: *"very easy to make security-relevant programming mistakes, e.g., forgetting to consistently check the access rights with every request"* [L08 v04].
  - REST API rules in L09 s.35–37.
  - Shop statistics visible to customers were rated **medium** [L06 S06-6].
  - Lab 5.3: a retailer discount method was callable by customers.
- **Applies when:** the application has privileged functions (admin, staff, merchant, moderator, internal APIs) or more than one role.
- **Look for:**
  - Diff the route inventory against the authorization map: handlers under `/admin`, `/manage`, `/internal`, `/api/admin`, plus state-changing endpoints with no role or permission rule anywhere.
  - Only GET protected while POST, PUT, PATCH or DELETE on the same function is not.
  - Privileged "API methods" reachable by any authenticated user (Lab 5.3).
  - Ad-hoc `if (user.isAdmin())` checks sprinkled per handler, with one sibling missing it. The course calls this "Keep Security Simple" violated: use a single `checkAccess()` [L06 S06-22..26].
  - Role checks that test the wrong thing (`isAuthenticated()` where a role is needed).
  - Business statistics, export or report endpoints open to every logged-in user.
- **Language hints:**
  - Spring: `requestMatchers("/admin/**").hasAnyRole(...)`, `@PreAuthorize("hasRole('SALES')")`, `@Secured`, `@RolesAllowed`.
  - Jakarta: `<security-constraint>` with `<auth-constraint><role-name>`, `@RolesAllowed`, `@ServletSecurity`, `request.isUserInRole()`.
  - Express: `router.delete('/x/:id', requireRole('admin'), h)`; a handler without the middleware.
  - NestJS: `@UseGuards(AuthGuard('jwt'), RolesGuard)` + `@Roles('admin')`.
  - Django: `@permission_required`, `PermissionRequiredMixin`, DRF `permission_classes = [IsAdminUser]`.
  - Flask: `@roles_required`, custom decorators.
  - FastAPI: `Depends(require_role("admin"))` / `Security(..., scopes=[...])`.
  - ASP.NET: `[Authorize(Roles="Admin")]`, `[Authorize(Policy="...")]`, `.RequireAuthorization("policy")`.
  - Rails: `before_action :require_admin`, Pundit/CanCanCan.
  - Laravel: `->middleware('can:manage-users')`, `Gate::authorize(...)`.
  - Go: `adminGroup := r.Group("/admin", RequireRole("admin"))`.
- **Pass criteria:** every privileged function × HTTP method has a server-side role or permission rule, defined through one consistent framework mechanism. Lower-privileged and unauthenticated principals are rejected (401/403/redirect).
- **Verify before reporting:**
  - Look for global middleware or filter chains registered elsewhere (`app.use(auth)` in a bootstrap file, a Spring `SecurityFilterChain` in another config class, Django middleware, gateway config).
  - Is the endpoint genuinely privileged or public by design?
  - Is it reachable (routed, profile active)?
- **Secure pattern:** central framework RBAC or permission policies (course: Spring Security), with method-level annotations added for defense in depth (AUTHZ-10). For high-security systems, put admin functionality in a separate application reachable only from the internal admin network or a VPN [L02 s.14; L06 S06-15]. Optional detect and respond: log authorization failures and log out or block repeat offenders [L04 App s.21–22].
- **Insufficient fixes / anti-patterns:**
  - Unguessable or unlinked admin URLs (security by obscurity [L04 P3 s.5 notes; L06 S06-27]).
  - Client-side route guards only.
  - Checking only on the page that shows the menu.
- **Rating hints:** likelihood is **high**, because URLs are guessable, open source or present in JS bundles. Impact follows the function: admin or user management or payments are high (critical with high likelihood), statistics are medium [L06 S06-6].
- **Fix constraints (for remediation tasks):**
  - Grant exactly the roles that legitimately use the function today (check templates, menus and frontend calls).
  - Do not break internal forwards or error dispatch. The course uses `dispatcherTypeMatchers(FORWARD, ERROR).permitAll()`.
  - Regression test: role matrix per endpoint, e.g. SALES gets 204, MARKETING gets 403, no token gets 401 (Lab 9 tests).

### AUTHZ-03 — Deny by default for unmatched routes and new endpoints

- **Classification:** Kingdom K3 · STRIDE E · CWE-862, CWE-276 · OWASP A01:2025 (A01:2021) · typically a *flaw* (insecure default configuration).
- **Tier:** P1 — no deny-by-default, config grep
- **Course:**
  - `.anyRequest().denyAll()`: *"All requests that didn't match so far are denied (secure default behavior, in case something was forgotten above)"* [L08 v04; L09 s.35–37].
  - Secure by Default [L06 S06-20]. Fail Securely [L06 S06-12].
  - The v01 anti-pattern `anyRequest().permitAll()` [L08].
- **Applies when:** a central routing or authorization configuration exists, or should exist.
- **Look for:**
  - Catch-all `permitAll()`, `AllowAnonymous`, `@PermitAll` or `public` route lists.
  - No terminal default rule.
  - A default of "authenticated" when the app has roles. Partial: any logged-in user reaches a forgotten admin endpoint.
  - Opt-in protection: decorators must be added per handler and nothing fails when one is missing.
  - New routers mounted outside the protected group.
- **Language hints:**
  - Spring: last rule `anyRequest().denyAll()` (course) vs `.permitAll()` (fail) vs `.authenticated()` (partial when roles exist).
  - web.xml: a `/*` constraint requiring a role plus explicit public patterns. An empty `<auth-constraint/>` denies all. A constraint **without** `<auth-constraint>` permits all. `[added]` `<deny-uncovered-http-methods/>` (Servlet 3.1).
  - ASP.NET: `options.FallbackPolicy = new AuthorizationPolicyBuilder().RequireAuthenticatedUser().Build()`.
  - DRF: `DEFAULT_PERMISSION_CLASSES` defaults to `AllowAny`. Set `IsAuthenticated` or stricter. `[added]` Django ≥5.1: `LoginRequiredMiddleware` + `@login_not_required`.
  - NestJS: global `APP_GUARD` with explicit `@Public()` opt-out.
  - Express/Go: `router.use(auth)` before all routes, with a public allow-list.
  - Rails: `before_action :authenticate_user!` in `ApplicationController` + Pundit `after_action :verify_authorized`.
  - Laravel: routes inside `Route::middleware('auth')` groups by default.
- **Pass criteria:** a request that matches no explicit rule is denied (or at least requires authentication, with every role-specific function covered by AUTHZ-02). Public endpoints are an explicit allow-list.
- **Verify before reporting:** whether framework defaults apply (Spring Boot without any `authorizeHttpRequests` requires authentication for everything; the course notes this). Whether a gateway enforces deny-by-default. If its config is absent from the repo, mark not_verified.
- **Secure pattern:** explicit public allow-list → role rules (specific before general) → `denyAll()` [L08/L09 SecurityConfig].
- **Insufficient fixes / anti-patterns:**
  - `permitAll()` "to make it work" during development and never reverted.
  - Relying on developers to remember an annotation.
- **Rating hints:** a finding on its own when it is the root cause of an AUTHZ-02 gap. Otherwise a hardening item (medium, or low when every route is currently covered).
- **Fix constraints (for remediation tasks):**
  - Before switching to deny-all, enumerate every currently public route (static assets, login, error page, health, public API) and allow-list it explicitly. Otherwise legitimate access breaks.
  - Regression test: an unknown path returns 403/401, and every public page still loads.

### AUTHZ-04 — Server-side enforcement, not hidden UI elements or client-side checks

- **Classification:** Kingdom K3 / K7 · STRIDE E · CWE-602, CWE-862 · OWASP A01:2025 (A01:2021) · *bug* (or a *flaw* if the design relies on the UI).
- **Tier:** P1 — UI-only enforcement; ASVS 8.3.1 L1
- **Course:**
  - Exam-style question: *"We have prevented that users with role MARKETING are getting the buttons — but maybe they can still delete a purchase by manually submitting the corresponding request?"* → **"Yes, of course"**, via `POST /admin/deletepurchase/1` [L08 v04].
  - Lab 9 Task 1.1: *"not including the corresponding Delete Product buttons ... is of course not enough as this can easily be circumvented by submitting the desired POST request manually"*.
  - Never rely on client-side checks (local proxy) [L04 P1 s.44 notes].
  - Security decisions made client-side are obscurity [L06 S06-28].
- **Applies when:** templates or frontend code conditionally render privileged actions.
- **Look for:**
  - Role or ownership conditions in views with no equivalent server check on the target handler: `sec:authorize="hasRole('SALES')"`, `th:if`, `{% if user.is_staff %}`, `@if (User.IsInRole(...))`, `v-if="isAdmin"`, `*ngIf="role==='ADMIN'"`, React `{isAdmin && <Button/>}`, Angular route guards (`canActivate`), Vue router `beforeEach`, `disabled` or `readonly` inputs.
  - SPA role from `sessionStorage.getItem('role')` used for UI only. That is fine, provided the API enforces the rule [L09 s.58].
- **Language hints:**
  - Thymeleaf `sec:authorize` ↔ Spring rule or `@PreAuthorize` on the action.
  - Django template `perms.app.change_x` ↔ `@permission_required` on the view.
  - Razor `User.IsInRole` ↔ `[Authorize(Roles=...)]` on the action.
  - Blade `@can` ↔ `$this->authorize()` or `can:` middleware.
  - ERB `if policy(@x).destroy?` ↔ `authorize @x` in the controller.
  - JS frameworks: any UI guard ↔ the API endpoint's guard.
- **Pass criteria:** for every action that the UI hides from some users, the target endpoint itself rejects those users (and, for objects, non-owners).
- **Verify before reporting:** the server rule may be in global config rather than on the handler. Check AUTHZ-02, AUTHZ-05 and AUTHZ-01 coverage before claiming a gap.
- **Secure pattern:** server-side rule on the endpoint (URL- and/or method-level), with the UI hiding as usability on top. The course places `/admin/deletepurchase/*` → `hasRole("SALES")` **above** `/admin/**`.
- **Insufficient fixes / anti-patterns:** hiding buttons, disabling inputs, client-side route guards, obfuscated JS.
- **Rating hints:** likelihood **high** (one replayed request with Burp). Impact as for the action.
- **Fix constraints (for remediation tasks):** add the server rule without removing the UI hiding. Test that the hidden action returns 403 for the excluded role and works for the permitted role.

### AUTHZ-05 — Rule order, pattern specificity and HTTP-method matching

- **Classification:** Kingdom K2 API Abuse (wrong assumptions about framework matcher semantics) / K3 · STRIDE E · CWE-863, CWE-284 · OWASP A01:2025 (A01:2021) · *bug*.
- **Tier:** P2 — matcher semantics need framework knowledge
- **Course:**
  - Spring rules are evaluated **top to bottom and the first match wins**. *"The order is critical ... otherwise access to /admin/deletepurchase/1 would still be possible with role MARKETING"* [L08 v04]. Lab 9: *"Be careful to insert this rule at the right position"*.
  - `/admin/*` covers one segment; `/admin/**` covers any depth [L08].
  - Jakarta `web.xml`: the **most specific (best-matching) url-pattern governs**. A broader `/faces/view/protected/*` customer constraint does not apply to `/faces/view/protected/managehotels/*` [Exam Q4d].
  - Method-specific rules: `requestMatchers(HttpMethod.DELETE, "/rest/admin/purchases/*")` [L09 s.36 notes].
  - `hasRole` adds the `ROLE_` prefix; `hasAuthority` does not [L09 extract].
- **Applies when:** authorization uses path patterns or ordered rule lists (Spring, web.xml, Express/Django URL lists, reverse-proxy `location` blocks).
- **Look for:**
  - A general matcher listed **before** a more specific stricter one, which makes the specific rule unreachable.
  - Single-segment wildcards (`/admin/*`) while controllers map deeper paths (`/admin/a/b`).
  - In web.xml, a **more specific, weaker** pattern that silently overrides a strict prefix, e.g. `/admin/*` admin-only but `/admin/public/*` without `<auth-constraint>`.
  - `<http-method>` listed in a web-resource-collection, which constrains **only** those methods. Other verbs (HEAD, PUT, arbitrary) stay unconstrained `[added: verb tampering]`.
  - Path-only rules on a URL that serves GET (read role) and DELETE (write role).
  - `[added]` Method override (`X-HTTP-Method-Override`, `_method` with Rails/Laravel/Express `method-override`) turning POST into DELETE after the rule was evaluated.
  - `[added]` Normalisation mismatches between the layer that authorizes and the layer that routes: case (Express routing is case-insensitive by default, a manual `req.path.startsWith('/admin')` check is not), trailing slash, `;jsessionid=`/matrix params, `%2e`/`//`, file suffixes (`.json`). Also proxy `location /admin` rules versus app routing.
  - `hasAuthority("SALES")` while authorities are stored as `ROLE_SALES`. This fails closed but signals that rules were never tested.
  - Rails `before_action :authorize, only: [:edit, :update]` missing `:destroy`. `except:` lists. `skip_before_action` in subclasses.
  - Laravel `$this->middleware('auth')->except([...])`.
  - ASP.NET `[AllowAnonymous]` on an action overriding the controller's `[Authorize]`.
  - Django `re_path(r'^admin')` order versus a broader earlier pattern.
  - `[added]` The app honours `X-Original-URL`/`X-Rewrite-URL` (e.g. legacy IIS/Symfony request handling) while the proxy authorizes on the request line; Tomcat `..;/` path parameters that the proxy and the app normalise differently; Spring trailing-slash or suffix-pattern matching (`/admin` vs `/admin/` vs `/admin.json`) on older versions.
- **Language hints:**
  - Spring: `requestMatchers`/legacy `antMatchers`/`mvcMatchers`. `anyRequest()` must be last. Check the framework version for historic `antMatchers` vs MVC matching differences `[added]`.
  - Jakarta: precedence is exact > longest path-prefix > extension (`*.jsp`). Constraints on the identical pattern combine. `[added]` `<http-method-omission>`, `<deny-uncovered-http-methods/>`.
  - Express: `app.use` order, `express.Router({ caseSensitive: true, strict: true })`.
  - Nginx/Apache: `location` precedence and `deny all` blocks versus app paths.
- **Pass criteria:** for every protected path, the rule that actually matches (given order or specificity) is the intended one, for every HTTP method. Path normalisation is consistent between the authorization and routing layers.
- **Verify before reporting:** simulate the matcher on concrete request paths (`/admin/deletepurchase/1`, `/ADMIN/...`, `/admin/a/b`, trailing slash). Confirm the target handler exists for the bypass path. Confirm that the framework version really behaves as assumed.
- **Secure pattern:**
  - Most specific rules first, generic after, then `denyAll()`.
  - Method-specific rules when one URL serves several methods.
  - Method-level annotations as order-independent defense in depth [L08 v05].
  - In web.xml, constrain without `<http-method>` lists (all methods) or use `<deny-uncovered-http-methods/>` `[added]`.
- **Insufficient fixes / anti-patterns:** adding the correct rule at the end of the list; adding a specific weaker rule under a strict prefix "for one page".
- **Rating hints:** like AUTHZ-02 for the exposed function. Likelihood high if the bypass path is a plain URL, medium if it needs normalisation tricks.
- **Fix constraints (for remediation tasks):** reordering can also *tighten* access for legitimate users. Re-run the full role × endpoint matrix and add tests for the edge paths (deeper paths, other methods, case and trailing-slash variants).

### AUTHZ-06 — Collection, search, export and aggregate queries scoped to the principal

- **Classification:** Kingdom K3 / K7 · STRIDE I · CWE-639, CWE-285 · OWASP A01:2025 (A01:2021), API1:2023 · *bug*.
- **Tier:** P1 — unscoped list/export queries, common
- **Course:**
  - This is object-level access control applied to many objects at once [L04 P3 s.8–15].
  - Business statistics visible to customers rated medium [L06 S06-6].
  - Encapsulation: *"make sure that one user of a web application cannot access the data of another current user"* [L03 s.18].
- **Applies when:** endpoints return lists, search results, counts, reports, exports, feeds or GraphQL connections of user-owned data.
- **Look for:**
  - `findAll()`, `Model.objects.all()`, `Model.find({})`, `SELECT * FROM orders` in user-facing list endpoints.
  - Owner or tenant filters taken from an **optional client parameter** (`?userId=`, GraphQL `orders(userId:)`) instead of the principal.
  - CSV or PDF export and "download all" jobs that ignore the user.
  - Counts and aggregates over all tenants.
  - Pagination cursors or `nextPage` tokens that can be pointed at other users.
  - Search indexes (Elasticsearch, Algolia) queried without an owner filter.
- **Language hints:**
  - DRF: `queryset = X.objects.all()` without a `get_queryset()` override. `has_object_permission` is **not** applied to list actions.
  - Rails: `Model.all` vs `policy_scope(Model)` / `accessible_by(current_ability)`.
  - Laravel: `Model::all()` vs `$user->models()`.
  - Spring Data: `findAll(pageable)` vs `findAllByOwner(user, pageable)`, `@PostFilter`.
  - EF: missing `HasQueryFilter`.
  - Prisma/Sequelize: `findMany()` without `where: { userId }`.
- **Pass criteria:** every collection endpoint derives its owner or tenant filter from the server-side principal. Cross-user listings exist only for explicitly authorized roles.
- **Verify before reporting:** global scopes or filters, DB RLS, and data that is public by design (product catalogue, public posts).
- **Secure pattern:** repository methods that require the principal (`findAllByOwner(me)`); `policy_scope`; tenant-aware base repository.
- **Insufficient fixes / anti-patterns:** filtering the list in the frontend; relying on the client to send its own `userId`.
- **Rating hints:** often **higher impact than single-object IDOR** (bulk disclosure in one request). Likelihood high.
- **Fix constraints (for remediation tasks):** keep the response shape and pagination. Admin listings must still return everything if that is intended. Test that user A's list contains none of B's records.

### AUTHZ-07 — Mass assignment and over-posting of server-controlled fields

- **Classification:** Kingdom K1 Input Validation and Representation (unrestricted binding) / K3 · STRIDE T, E · CWE-915, CWE-472 · OWASP API3:2023 (BOPLA), A01:2025 (A01:2021) / A06:2025 (A04:2021) · *bug* (a *flaw* if entities are the API contract by design).
- **Tier:** P1 — mass assignment grep-able; API3
- **Course:**
  - Lab 1.2 SCHOGGI mass assignment: an extra role or admin field in the profile update made `alice` an admin. The fix is to *"only process data the current user is allowed to change"*.
  - Lab 9: `Product` exposes `setProductID`, so `POST /rest/admin/products {"productID":2,...}` makes `save()` merge and overwrite another user's product. Only the **DB user without UPDATE right** blocked it [L09 extract].
  - Marketplace `@ModelAttribute Purchase` binds the entity incl. `purchaseID`, `totalPrice`. `totalPrice` is overwritten server-side [L08 extract].
  - Prices are taken from the DB, *"never from the client"* [L09 s.17].
  - The JSON injection `"account":"admin"` via duplicate keys [L04 P1 s.54].
  - Exam Q4b: `price` and `customer_id` tampering.
- **Applies when:** request data is bound automatically to objects that are persisted or used for decisions.
- **Look for:**
  - Request bodies or forms bound directly to ORM entities or domain models, then saved.
  - Generic copy (`Object.assign`, `{...req.body}`, `**payload`, `BeanUtils.copyProperties(req, entity)`, `mapper.map`) into entities.
  - Writable fields such as `id`, `owner`/`username`/`userId`, `role`, `isAdmin`, `permissions`, `tenantId`, `price`/`total`/`discount`, `status`/`approved`, `balance`, `emailVerified`, `createdBy`.
  - Upsert semantics (`save()` with a client-supplied ID → update of a foreign row).
  - Hidden form fields carrying price or owner [L03 s.18].
  - `[added, ASVS 5.0 15.3.3]` One allow-list shared by all actions although fields differ per action (create may set `email`, update may not); GraphQL input types and nested writes (`connect`, `upsert`, `accepts_nested_attributes_for`) that reach server-controlled fields of related objects. Read-side field exposure (ASVS 8.2.3) is DATA-06.
- **Language hints:**
  - Spring: `@RequestBody Entity` / `@ModelAttribute Entity` → `repo.save()`. Fix with an input DTO, `@JsonProperty(access = READ_ONLY)`, `@InitBinder binder.setAllowedFields(...)`. `[added]` `@JsonIgnore` does not protect `@ModelAttribute` form binding.
  - Django: `ModelForm`/DRF `ModelSerializer` with `fields='__all__'` or `exclude`; `read_only_fields`; `Model.objects.create(**request.data)`.
  - FastAPI: Pydantic input model containing `role`/`owner_id`. Use a separate `UserUpdate` schema.
  - Express: Mongoose `new User(req.body)`, `findByIdAndUpdate(id, req.body)`; Sequelize `create(req.body)` without `fields:`; Prisma `update({ data: req.body })`.
  - NestJS: `ValidationPipe({ whitelist: true, forbidNonWhitelisted: true })`.
  - ASP.NET: binding EF entities. Use view models, `[Bind("Name,Email")]`, `TryUpdateModelAsync(model, "", m => m.Name)`.
  - Rails: `params.permit!`, `permit(:role)`. Use `params.require(:user).permit(:name)`.
  - Laravel: `$guarded = []`, `Model::unguard()`, `create($request->all())`, `forceFill`. Use `$fillable`, `$request->validated()`.
  - Go: `json.Decode(&dbModel)` then `db.Save(&dbModel)`, GORM `Updates(map)` from the request.
- **Pass criteria:** each write endpoint binds an explicit allow-list (DTO or permitted fields) per controller action, including GraphQL inputs and nested writes `[added]`. Server-controlled fields (id, owner, role, tenant, price, status) are set by the server from the principal or the DB, never from input.
- **Verify before reporting:**
  - Does the server overwrite the field after binding? Course: `product.setUsername(currentUser)` is safe for `username`, but `productID` stayed bindable.
  - Is the field actually persisted or used?
  - Do DB constraints, grants or triggers block it? That is defense in depth: report as partial or lower likelihood, not as pass.
- **Secure pattern:** purpose-specific input DTOs (`Checkout`, `Credentials` in L09); server sets owner (`setUsername(utilityService.getUsernameOfAuthenticatedUser())`); server computes prices (`productService.findById(id).getPrice()`); reset IDs on create (`setProductID(0)`) or mark them read-only.
- **Insufficient fixes / anti-patterns:**
  - Hiding the field in the form.
  - Client-side validation.
  - Deny-lists of fields that miss new ones.
  - Relying on the DB grant alone (the course's "lucky" defense in depth).
- **Rating hints:** a role or admin flag is critical (vertical escalation, Lab 1.2). Overwriting another user's object via ID is high. Price or discount tampering is high (financial). Likelihood high once the field name is known (visible in GET responses or JS).
- **Fix constraints (for remediation tasks):**
  - Keep the request JSON or field names that clients send for legitimately editable fields. List the fields that become ignored or rejected.
  - Decide between silently ignoring and rejecting with 400 consistently with existing validation.
  - Tests: the extra field `role=admin` or `price=0.01` or `id=<other>` has no effect; legitimate updates still work.

### AUTHZ-08 — Identity, role and acting user taken from a trusted server-side source

- **Classification:** Kingdom K7 Encapsulation (hidden form fields) / K2 wrong security assumptions · STRIDE S, E · CWE-639, CWE-642, CWE-472, CWE-807 · OWASP A01:2025 (A01:2021) · typically a *flaw*.
- **Tier:** P1 — acting user from request params
- **Course:**
  - *"Don't use hidden fields in web forms to store important session information (such as the authorization of the user)"*; *"session state information should only be maintained on the server"* [L03 s.18].
  - The current user always comes from the security context, never from request data [L09 / Lab 9 `UtilityService`].
  - The role is looked up in the DB on every request instead of being baked into the JWT, so role changes take effect despite long-lived tokens [L09 s.30 notes].
  - Exam Q4b: `customer_id` in the purchase request.
  - Lab 8 Ch6/Ch7: identity from the `uid` claim.
  - Lab 8 Ch4: a WAF trusted `MOD_BUT_Username`/`LOGON=ok` cookies that the backend could be tricked into setting.
- **Applies when:** any authorization decision uses a user ID, role, permission or tenant value. Non-identity client state (price, total, status, workflow step) read from the request is VAL-06. Bound via automatic binding, it is AUTHZ-07.
- **Look for:**
  - Authorization reading `role`, `isAdmin`, `level`, `userId`, `accountId`, `tenantId` from hidden fields, query or body parameters, cookies, custom headers (`X-User-Id`, `X-Role`, `X-Forwarded-User`), or `localStorage`-derived request fields.
  - Handlers that accept the acting user's own ID (`/users/{id}/profile` for the self-service profile, `customer_id` in checkout) although the session already identifies them [L04 P3 s.15].
  - Roles taken from token claims with long token lifetimes and no revocation. Signature verification itself belongs to AUTHN/SESS.
  - Identity headers that an upstream gateway sets, while the app is also reachable directly or the edge does not strip client-supplied copies.
- **Language hints:**
  - Java: `request.getParameter("role")`, `@RequestHeader("X-User-Id")`, `@CookieValue("role")` vs `SecurityContextHolder.getContext().getAuthentication()`, `@AuthenticationPrincipal`.
  - Python: `request.POST['user_id']`, `request.headers['X-User']` vs `request.user` / `current_user` / `Depends(get_current_user)`.
  - JS: `req.body.userId`, `req.cookies.role`, `req.headers['x-user-id']` vs `req.user` (passport) / `req.auth`.
  - C#: `[FromHeader] string userId` vs `User.FindFirst(ClaimTypes.NameIdentifier)`.
  - Rails/Laravel: `params[:user_id]` vs `current_user` / `$request->user()`.
  - Go: `r.Header.Get("X-User")` vs a context value set by verified middleware.
- **Pass criteria:** the principal comes only from server-side session state or a verified token subject. Roles and permissions come from the server-side store (or a short-lived signed token). No client-supplied value selects the acting user, except in admin "act on behalf" functions that are separately authorized.
- **Verify before reporting:** is the header set by a trusted proxy *and* stripped from client input, with the app not reachable around the proxy? If proxy config is absent, mark not_verified and describe the assumption. Is the client-supplied ID only used as a *target* that is then ownership-checked (that is AUTHZ-01)?
- **Secure pattern:** `getUsernameOfAuthenticatedUser()` from the security context; DB lookup of the role per request; `/me`-style endpoints instead of user IDs.
- **Insufficient fixes / anti-patterns:**
  - Base64 or "encrypted" role cookies without integrity.
  - Signed but long-lived role claims without a revocation strategy.
  - Comparing a body `userId` with a header `userId` (both client-controlled).
- **Rating hints:** client-controlled role means critical (likelihood high, impact high). Client-controlled acting user ID means high.
- **Fix constraints (for remediation tasks):** keep accepting the parameter if old clients send it, but ignore it (or reject it if it mismatches) and use the principal. Test that sending another user's ID or `role=admin` changes nothing.

### AUTHZ-09 — Alternate entry paths reach the same protected operation

- **Classification:** Kingdom K3 (inconsistent access control) · STRIDE E · CWE-288, CWE-424, CWE-862 · OWASP A01:2025 (A01:2021) · *bug*, or a *flaw* when modules share services without a shared policy.
- **Tier:** P2 — needs complete entry-point inventory
- **Course:**
  - Lab 9 Task 2.1: validation added in the wrapper `/public/login-check`, but Spring's own `POST /public/login` stayed reachable. The lesson is *"importance of understanding the underlying framework"*. A control must be enforced on every path that reaches the operation.
  - Marketplace v07 shares `Marketplace-common` services between the SSR and REST modules, and *"the REST API should provide ... the same security level"* [L09 s.7].
  - Lab 2: *"there are multiple ways to the same goal; you must close all of them"*.
  - Underprotected APIs: *"Don't assume the attacker won't find out how the API works"* [L04 App s.27–31].
- **Applies when:** the same data or operation is reachable via more than one entry point (UI + API, v1 + v2, REST + GraphQL, websocket, jobs, message consumers, framework default endpoints, internal forwards, static file handlers).
- **Look for:**
  - The same service method called from several controllers, with only some of them protected.
  - Legacy versions (`/api/v1/...`) without the checks added to v2.
  - GraphQL resolvers or field resolvers that skip the REST-layer checks.
  - Websocket or SSE handlers trusting a `userId` in the message.
  - Message-queue consumers acting on `userId` from the payload.
  - Uploaded files served directly from a public static directory (`/uploads/<name>`) while the controller download checks ownership.
  - `forward:`/`RequestDispatcher.forward` to a protected path combined with `dispatcherTypeMatchers(FORWARD, ERROR).permitAll()` `[added]`.
  - Framework auto-endpoints (Spring Data REST repositories, Django admin, Rails scaffold routes, `resources :x` exposing `destroy`).
  - `[added, API9:2023]` Routes missing from the documented API: diff the OpenAPI/GraphQL schema against the router and look for undocumented, deprecated or beta routes that are still live and skip the current checks.
- **Language hints:**
  - Spring: `spring-boot-starter-data-rest` auto-exports repositories (`@RepositoryRestResource(exported=false)`) `[added]`. `"forward:/..."` returns.
  - Rails: `resources :users` (all 7 actions) vs `only:`.
  - Laravel: `Route::resource` vs `->only()`.
  - Express: `express.static('uploads')`.
  - Next.js `[added]`: Server Actions and route handlers in `app/api` need their own checks; `middleware.ts` matchers may not cover them.
- **Pass criteria:** every path that reaches a protected operation or object applies the same authorization, ideally enforced once in the service or policy layer that all paths share. Deprecated or undocumented routes are either removed or carry the same checks `[added]`.
- **Verify before reporting:** confirm the alternate path is actually routed and reachable by the attacker, and that it skips the check (not just goes through a different but equivalent check).
- **Secure pattern:** authorization in the shared service or policy layer (method-level, AUTHZ-10) plus URL rules; disable unused framework endpoints; serve protected files through an authorizing handler.
- **Insufficient fixes / anti-patterns:** protecting only the "official" UI route; checks only in the controller of one module.
- **Rating hints:** as for the bypassed control. Likelihood depends on discoverability (often high: predictable versions, framework defaults).
- **Fix constraints (for remediation tasks):** do not remove alternate paths that clients use. Add the check, or route through the protected path. Test each entry point separately.

### AUTHZ-10 — Method-level authorization activated and consistent

- **Classification:** Kingdom K2 API Abuse (annotations silently inert) / K3 · STRIDE E · CWE-862 · OWASP A01:2025 (A01:2021) · *bug*.
- **Tier:** P2 — inert annotations, framework knowledge
- **Course:**
  - `@EnableMethodSecurity` + `@PreAuthorize("hasRole('SALES')")` on `deletePurchase`. In v04 the annotation was **commented out**; v05 activated it together with the URL rule [L08].
  - URL-level rules are centralized and applied early. Method-level rules are fine-grained (can use parameters) and *"also work for internal forwards or background jobs"*. *"They can also be combined ... for defense in depth"* [L08 v05].
  - Ownership example `#userId == authentication.principal.id` [L08].
- **Applies when:** the code uses method or handler annotations or decorators for authorization.
- **Look for:**
  - Annotations present but the enabling switch missing, which leaves them silently ignored.
  - Commented-out annotations (`//@PreAuthorize`).
  - Annotations on methods the framework does not intercept.
  - Decorator order bugs.
  - Guards declared but not registered.
  - Per-view overrides that empty the permission list.
- **Language hints:**
  - Spring: `@PreAuthorize/@PostAuthorize/@PreFilter/@PostFilter` need `@EnableMethodSecurity` (legacy `@EnableGlobalMethodSecurity(prePostEnabled=true)`). `@Secured` needs `securedEnabled=true`. `@RolesAllowed` needs `jsr250Enabled=true`. `[added]` Proxy-based AOP does not intercept self-invocation (`this.delete(id)`) or private methods. SpEL `#id` needs parameter names (`-parameters` or `@P`).
  - Flask: `@app.route` must be the **outermost** decorator. `@login_required` placed above it is never applied `[added]`.
  - Django: CBV decorators need `@method_decorator(login_required, name='dispatch')` or mixins. DRF `permission_classes = []` on a view disables the defaults.
  - NestJS: `@Roles()` metadata without `RolesGuard` registered (globally or via `@UseGuards`).
  - ASP.NET: `[Authorize]` on Razor Page **handler methods** is not supported (must be on the PageModel or by convention) `[added]`. `[AllowAnonymous]` wins over `[Authorize]`.
  - Rails: `before_action` defined in a concern not included.
  - Laravel: policy not registered or auto-discovered (`Gate::policy`).
- **Pass criteria:** every authorization annotation in the codebase is actually enforced (enabling config present, intercepted call path). Security-critical services carry method-level checks where non-HTTP or internal paths exist.
- **Verify before reporting:** search for the enabling annotation or config in all configuration classes and modules (multi-module builds). Confirm the call path goes through the proxy or interceptor.
- **Secure pattern:** URL rules plus method-level annotations on controllers or services (course v05). One central authorization helper (`checkAccess()`) [L06 S06-22..26].
- **Insufficient fixes / anti-patterns:** annotations as documentation; relying on method-level checks while they are disabled.
- **Rating hints:** if the annotation is the only control, rate as the unprotected function (AUTHZ-02). If URL rules also cover it, it is a defense-in-depth gap (low or medium).
- **Fix constraints (for remediation tasks):** enabling method security globally can start enforcing previously inert annotations with wrong expressions (e.g. `hasAuthority` vs `ROLE_` prefix). Run the full role matrix after enabling.

### AUTHZ-11 — Vertical privilege escalation through role, permission and account management

- **Classification:** Kingdom K3 · STRIDE E · CWE-269, CWE-266, CWE-863 · OWASP A01:2025 (A01:2021) · *bug* or *flaw*.
- **Tier:** P1 — role-management escalation, high impact
- **Course:**
  - Elevation of privilege = *"Attacker gets more privileges than he is entitled to"*, e.g. *"circumventing poor access control"* [L10 slides 31–32].
  - New users get *minimal rights by default* [L06 S06-20].
  - Lab 1.2: profile update elevated alice to admin.
  - The INSERT SQL injection that added an admin row [L04 P1 s.31] shows the target: whoever can write the role column owns the system.
- **Applies when:** the app has registration, invitations, role or permission management, or user administration.
- **Look for:**
  - Registration accepting `role`/`is_staff`/`groups`.
  - Default role on creation higher than minimal.
  - Role-change and permission-grant endpoints callable by non-admins.
  - Admins able to grant roles above their own, or to modify super-admin accounts.
  - Users editing their own permission or group membership records.
  - Invitation tokens that carry the role in a client-modifiable form.
  - "Promote" or "approve" endpoints without a role check.
  - Seed scripts creating default admin accounts with known passwords (also DATA-03).
- **Language hints:**
  - Django: `is_staff`/`is_superuser` writable via a serializer.
  - Rails: `permit(:admin)`.
  - Laravel: `role` in `$fillable`.
  - Spring: `user.setRole(dto.getRole())`.
  - ASP.NET Identity: `AddToRoleAsync` reachable from a user-controlled request.
  - Express: `User.updateOne({_id}, req.body)`.
- **Pass criteria:** only authorized administrators can change roles or permissions, within their own level. Self-service flows cannot change privilege attributes. New accounts get the least privileged role.
- **Verify before reporting:** the field may be bound but ignored (cross-check with AUTHZ-07); the admin-only check may be global.
- **Secure pattern:** separate admin-only endpoint for role changes with an explicit permission; allow-list of assignable roles per actor; server-side default role.
- **Insufficient fixes / anti-patterns:** hiding the role dropdown; validating the role value against a list of *valid* roles (still lets a user pick `admin`).
- **Rating hints:** usually **critical** (full compromise from any account). Likelihood high once the parameter is known.
- **Fix constraints (for remediation tasks):** administrators must still be able to assign roles. Test that a normal user's attempts to set `role=admin` at registration, profile update and role endpoint all fail.

### AUTHZ-12 — Multi-tenant isolation [added]

- **Classification:** Kingdom K7 Encapsulation · STRIDE I, T · CWE-639, CWE-668 · OWASP A01:2025 (A01:2021), API1:2023 · typically a *flaw*.
- **Tier:** P2 — tenant isolation; ASVS 8.4.1 L2
- **Course:** not taught as a separate topic. It extends object-level access control [L04 P3 s.8–15] and Encapsulation (strict boundaries between users and data) [L03 s.18] to organisations or tenants.
- **Applies when:** the data model has `tenant_id`, `org_id`, `account_id`, `workspace_id`, a schema per tenant, or a database per tenant.
- **Look for:**
  - Queries on tenant-owned tables missing the tenant predicate.
  - Tenant taken from a request header, subdomain or body without checking the user's membership in that tenant.
  - Caches, search indexes, object-storage paths or message topics not partitioned by tenant (`cache.get("report:"+id)`).
  - Background jobs processing all tenants with one global context.
  - Admin "impersonate tenant" features without audit or permission.
  - Unique constraints or sequences leaking cross-tenant existence.
- **Language hints:**
  - EF Core: `HasQueryFilter(e => e.TenantId == _tenant)` and its `IgnoreQueryFilters()` escapes.
  - Hibernate: `@Filter`/`@TenantId` (Hibernate 6).
  - Django: `django-tenants`/custom managers.
  - Rails: `acts_as_tenant`, `ActsAsTenant.without_tenant`.
  - Laravel: global scopes and `withoutGlobalScopes()`.
  - Postgres: RLS policies with `current_setting('app.tenant')`.
  - Prisma: middleware or extensions adding `tenantId`.
- **Pass criteria:** the tenant context comes from the authenticated principal's verified membership, and every data access path (DB, cache, search, files, queues) is partitioned by it. Any escape hatch is restricted and audited.
- **Verify before reporting:** global filters or RLS, and whether the "tenant" header is only a selector that is validated against membership.
- **Secure pattern:** a tenant resolver bound to the principal; a default global filter or RLS; explicit, reviewed bypasses.
- **Insufficient fixes / anti-patterns:** trusting the subdomain or `X-Tenant-Id`; filtering in the frontend.
- **Rating hints:** a cross-tenant read is usually high or critical (every customer's data, contractual and regulatory impact).
- **Fix constraints (for remediation tasks):** keep platform-admin cross-tenant functions working via an explicit path. Test that a user of tenant A cannot see or modify tenant B's records through any endpoint, cache or export.

### AUTHZ-13 — No trust based on network location, hostnames or spoofable headers

- **Classification:** Kingdom K2 API Abuse, *wrong security assumptions* · STRIDE S, E · CWE-350, CWE-290, CWE-291, CWE-807 · OWASP A01:2025 (A01:2021) / A07:2025 (A07:2021) · typically a *flaw*.
- **Tier:** P2 — proxy trust configuration knowledge
- **Course:**
  - Reverse-DNS allow-list (`alice.zhaw.ch`): *"DNS is (usually) not secure"*. Java `getHostName`, C `gethostbyaddr` [L03 s.11].
  - Defense in depth: internal servers still need protection; *"a «trusted» internal network"* is a bad assumption [L06 S06-8/9].
  - Lab 3.5: the internal-only debug endpoint `127.0.0.1:8888/debug` was reached via XXE-SSRF and leaked the MySQL password and JWT key.
  - Lab 8 Ch4: the WAF trusted plaintext identity cookies that could be injected (CRLF).
  - Lab 1.3: per-IP limits bypassed via Tor (IP is not identity).
- **Applies when:** any access decision uses IPs, hostnames, `Referer`, forwarded headers or "internal only" network placement.
- **Look for:**
  - `getHostName()`, `getCanonicalHostName()`, `request.getRemoteHost()`, `gethostbyaddr`, `socket.gethostbyaddr`, `Dns.GetHostEntry` with `.equals`/`.endsWith(".corp")` in authorization.
  - IP allow-lists reading `X-Forwarded-For`, `X-Real-IP`, `Forwarded`, `CF-Connecting-IP` without a trusted-proxy configuration.
  - `Referer`/`Origin` used as authorization.
  - Identity or role headers from a gateway accepted without mTLS or a shared secret, or without the edge stripping client-supplied copies.
  - Internal-only services and loopback-bound debug endpoints that rely on network position (SSRF amplifiers) are **FILE-10**. Report them there; this check covers spoofable identity data inside the application's own authorization decisions.
- **Language hints:**
  - Express: `app.set('trust proxy', true)` makes `req.ip` the left-most (client-controlled) XFF entry; configure hop count or subnets.
  - Spring: `server.forward-headers-strategy` + Tomcat `RemoteIpValve` `internalProxies`.
  - Django: `request.META['HTTP_X_FORWARDED_FOR']` used directly.
  - ASP.NET: `ForwardedHeadersOptions.KnownProxies/KnownNetworks`.
  - Go: `r.Header.Get("X-Forwarded-For")`.
  - Rails: `request.remote_ip` with `trusted_proxies`.
- **Pass criteria:** no authentication or authorization decision relies on DNS names, client-supplied headers or source addresses alone. Forwarded headers are trusted only from configured proxies. Network restrictions exist only as an additional layer.
- **Verify before reporting:** a trusted proxy may overwrite the header and the app may be unreachable otherwise. That needs deployment config; otherwise mark not_verified. An IP check used only for rate limiting is not authorization (it belongs to AUTHN).
- **Secure pattern:** cryptographic client authentication (credentials, tokens, mutual TLS) `[added: concrete mechanisms; the course only identifies the wrong assumption]`, with IP allow-lists as defense in depth.
- **Insufficient fixes / anti-patterns:** forward-confirmed reverse DNS as the only control; trusting `X-Forwarded-For` from anywhere.
- **Rating hints:** header spoofing to reach admin functions is high/high. Reverse-DNS spoofing needs a network position: likelihood medium.
- **Fix constraints (for remediation tasks):** keep legitimate internal callers working by issuing them credentials before removing network-based trust. Test that a spoofed header no longer grants access.

### AUTHZ-14 — Admin, debug and management interfaces not exposed without authorization

- **Classification:** Kingdom K7 Encapsulation (leftover debug code) / K* Environment · STRIDE E, I · CWE-489, CWE-215, CWE-306, CWE-749 · OWASP A01:2025 (A01:2021) / A02:2025 (A05:2021) · *bug* (configuration).
- **Tier:** P1 — exposed admin/actuator endpoints, frequently exploited
- **Course:**
  - Remove sample and admin apps (Tomcat `manager`, `host-manager`, `examples`) and default accounts (`tomcat-users.xml` `admin/password`) [L04 App s.13–16].
  - Lab 8 Ch5: the writable Tomcat `examples` context executed a JSP web shell.
  - Lab 3.5: the hidden `/debug` endpoint leaked secrets.
  - Lab 5.3: the API disclosed a privileged discount method.
  - Minimize attack surface: *"unused, legacy, test or debug endpoints ... admin consoles"* [L06 S06-21].
  - Admin functionality as a separate app or VPN [L02 s.14; L06 S06-15].
- **Applies when:** the project includes frameworks with built-in consoles or diagnostics, or custom admin, debug or test routes, **reachable through the application's normal (public) listener**. Services that are bound only to loopback or an internal network and rely on that position are FILE-10.
- **Look for:**
  - Routes named `debug|test|dev|internal|admin|console|backup|phpinfo|actuator|swagger|graphiql|h2-console|metrics|pprof`.
  - Controllers active in production profiles; dev-only controllers without `@Profile("dev")`.
  - Feature flags defaulting to on.
  - Interactive debuggers in production.
  - API docs "try it out" exposing internal operations publicly.
- **Language hints:**
  - Spring Boot: `management.endpoints.web.exposure.include=*`, `/actuator/env|heapdump|jolokia|shutdown|loggers`, `spring.h2.console.enabled=true`, `management.endpoint.shutdown.enabled=true`. Actuator paths missing from the `SecurityFilterChain`.
  - Django: `DEBUG=True`, `django.contrib.admin` at the default `admin/` without extra protection.
  - Flask: `app.run(debug=True)` / Werkzeug debugger (RCE).
  - Rails: `config.consider_all_requests_local = true` in production, `/rails/info`.
  - Laravel: `APP_DEBUG=true`, Telescope or Debugbar enabled in production.
  - Express: `/debug`, `swagger-ui-express` unguarded.
  - Go: `import _ "net/http/pprof"` (registers `/debug/pprof` on `DefaultServeMux`), `expvar`.
  - PHP: `phpinfo.php`, `adminer.php`.
  - GraphQL: introspection or GraphiQL enabled in production `[added]`.
- **Pass criteria:** management, debug and admin interfaces are disabled in production, or authenticated and authorized (admin role), ideally bound to an internal interface. No default credentials.
- **Verify before reporting:** production profile or config (dev-only settings are info at most); whether the endpoint is covered by the security chain; whether it is bound to localhost and SSRF is impossible (still record as defense in depth).
- **Secure pattern:** expose only `health` (without details) publicly; require an admin role for the rest; separate management port on an internal network; remove sample apps.
- **Insufficient fixes / anti-patterns:** obscure paths; relying on "nobody knows the port"; IP restriction via spoofable headers (AUTHZ-13).
- **Rating hints:** RCE-capable consoles (Werkzeug, Jolokia, H2, Tomcat manager) are critical. `heapdump`/`env` are high (secrets, DATA-15). Read-only metrics are low or medium.
- **Fix constraints (for remediation tasks):** keep the health checks and metrics used by the platform (Kubernetes probes, Prometheus) working by allow-listing exactly those. Disable the rest per profile. Test that unauthenticated access returns 401/403/404.

### AUTHZ-15 — Authorization decisions fail closed

- **Classification:** Kingdom K5 Error Handling / K2 unchecked return values · STRIDE E · CWE-636, CWE-280, CWE-252, CWE-755 · OWASP A01:2025 (A01:2021), A10:2025 (fail-open) · *bug*.
- **Tier:** P2 — fail-open paths need exception tracing
- **Course:**
  - Fail Securely: `boolean isAdmin = true; try { isAdmin = doAdminLogin(); } catch (Exception ex) { log.write(ex.toString()); }` grants admin on any error [L06 S06-12].
  - Exam Q3: *"if the authz check or a backend service errors, deny"*.
  - Ignoring return values [L03 s.10].
- **Applies when:** authorization logic involves exceptions, external policy services, or helper functions returning booleans.
- **Look for:**
  - Permission flags initialised to allow (`(is|has|can)(Admin|Allowed|Permitted)\w*\s*=\s*true`).
  - `catch`/`except`/`rescue` blocks in authorization code that log and continue, or `return true`, or call `next()`.
  - Policy-service or IdP-unreachable fallbacks that allow.
  - `checkAccess(user, obj);` with the boolean result ignored.
  - `@PreAuthorize` delegating to a bean that returns `true` on null or exception.
  - Null role treated as a permitted default.
  - Feature flags whose default is "permission check off".
- **Language hints:**
  - Java: `catch (Exception e) { return true; }`.
  - Python: `except Exception: pass` around `has_perm`.
  - JS: `catch (e) { next() }` in auth middleware, `.catch(() => true)`.
  - Go: `if err != nil { log.Println(err) }` followed by the protected action.
  - C#: `catch { return AuthorizationResult.Success(); }`.
- **Pass criteria:** every authorization path defaults to deny, and errors deny, abort or propagate. Authorization results are always enforced.
- **Verify before reporting:** check that the exception path is reachable (e.g. an attacker-triggerable error such as malformed input or an unknown ID). The course stresses that failures are often attacker-inducible.
- **Secure pattern:** initialise to `false`/`DENY`; grant only on explicit success; on error return 403 or 500 without performing the action.
- **Insufficient fixes / anti-patterns:** "keep things running at all costs" fallbacks [L06 S06-13].
- **Rating hints:** fail-open on admin checks is critical if the error is attacker-triggerable, medium if it is only operational.
- **Fix constraints (for remediation tasks):** decide error status codes consistently with existing handlers. Test that a simulated exception or policy-service outage denies access.

### AUTHZ-16 — Least-privilege database accounts as second line of defense

- **Classification:** Kingdom K3 Security Features / K* Environment · STRIDE E, T · CWE-250, CWE-272 · OWASP A02:2025 (A05:2021) / A01:2025 (A01:2021) · typically a *flaw* (configuration or design). OS process and file privileges are FILE-11.
- **Tier:** P3 — least-privilege DB is defense in depth
- **Course:**
  - Marketplace DB user `marketplace` gets `GRANT SELECT ON marketplace.*` and `INSERT, DELETE` on `Product`/`Purchase` only: *"only the necessary rights ... (principle of least privilege)"* [L08 'Data Model (2)'].
  - In Lab 9, the missing `UPDATE` grant is what stopped the `productID` over-posting overwrite [L09 extract].
  - Least privilege: a full-rights DB user lets an SQL injection expose all tables [L06 S06-15/16; L04 P1 s.44].
  - Limits of the measure: `SELECT` on `marketplace.*` still exposed `User` hashes [L08 extract].
  - The same principle for OS processes (Lab 2.1 root server) is checked in FILE-11.
- **Applies when:** the project contains DB connection config, migration or grant scripts, or DB users defined in IaC or compose files.
- **Look for:**
  - Runtime connections as `root`, `sa`, `postgres`, `admin`, `dbo` or the schema owner.
  - `GRANT ALL`, `ALL PRIVILEGES`, `ON *.*`, `WITH GRANT OPTION`.
  - DDL rights at runtime (`spring.jpa.hibernate.ddl-auto=update|create`, ORM auto-migrate on startup with app credentials).
  - One DB account shared by the public app, admin tools and reporting.
  - Grants broader than the operations the code issues, e.g. `UPDATE`/`DELETE` on tables the app only reads. Write grants on tables where a mass-assignment upsert (AUTHZ-07) would otherwise be stopped.
- **Language hints:**
  - Config: `spring.datasource.username=`, `DATABASES['default']['USER']`, `DATABASE_URL=postgres://postgres:...`, `config/database.yml`, `appsettings.json` `ConnectionStrings`.
  - SQL: `*.sql` grant scripts; Flyway, Liquibase, Alembic or Rails migrations creating roles.
  - IaC and compose: DB user definitions.
- **Pass criteria:** the runtime DB user has only the statements and tables it needs (no DDL, no `GRANT`). Migrations run with a separate account.
- **Verify before reporting:** grants and deployment may live outside the repo. If so, mark not_verified and state the assumption. Docker-compose files for local development only are info.
- **Secure pattern:** the course's grant script; separate migration user; per-component accounts (Postfix model [L06 S06-16]).
- **Insufficient fixes / anti-patterns:** treating least privilege as the fix for SQLi or IDOR. It *limits damage*; the root cause still needs fixing.
- **Rating hints:** usually a hardening finding (medium/low). Raise it if it combines with a confirmed injection or IDOR (impact amplifier).
- **Fix constraints (for remediation tasks):** enumerate all statements the app issues, including ORM `save()` upserts that need `UPDATE`, before revoking. Test the full functional flow against the restricted account.

### AUTHZ-17 — Separation of privileges for high-value actions

- **Classification:** Kingdom K3 · STRIDE E, R · CWE-654, CWE-284 · OWASP A06:2025 (A04:2021) · typically a *flaw*.
- **Tier:** P3 — four-eyes; ASVS 2.3.5 L3
- **Course:**
  - Separation of Privileges (four-eyes) means *"a single user"* must not *"carry out and conceal"* an action. E-banking transfers ≥ 10'000 CHF are checked by a manager before execution, which *"can usually easily be integrated into the application code"* [L06 S06-17..19].
  - Exam Q3: dual control for high-value trades.
  - Course risk reduction "enforce the 4-eyes principle to modify critical data" [L11 slide 36].
- **Applies when:** the domain has approval workflows or high-value or destructive actions (payments, payouts, role grants, mass deletes, config changes).
- **Look for:**
  - Approval state machines without `approver_id != initiator_id`.
  - Execute endpoints callable without an `APPROVED` status check.
  - Approver role checked but not a *different person*.
  - Thresholds checked client-side or bypassable by splitting amounts `[added]`.
  - The acting user able to edit or delete the audit log of their own action.
- **Language hints:** look in domain services (`approve(`, `execute(`, `release(`), status enums, and audit-log repositories with update/delete methods exposed to the same role.
- **Pass criteria:** high-value actions require independent approval enforced server-side (different user IDs). Execution verifies approval state. Audit records cannot be altered by the actor.
- **Verify before reporting:** whether the requirement exists for this domain. If there is no high-value action, mark na. Whether the control lives in an external workflow system.
- **Secure pattern:** a two-step workflow with server-side state, `approver != initiator`, and a threshold check on the server; append-only audit log written by a separate identity.
- **Insufficient fixes / anti-patterns:** a UI-only confirmation dialog; the same user holding both roles without an identity check.
- **Rating hints:** impact high for financial actions. Likelihood depends on insider threat (L11: insiders are hard to grasp, so use OWASP RR factors).
- **Fix constraints (for remediation tasks):** introducing approval changes business processes, so propose it and do not silently enforce it. Tests: self-approval is rejected, and execution without approval is rejected.

### AUTHZ-18 — Delegated authorization: scopes, API-key permissions and client per operation [added]

- **Classification:** Kingdom K3 Security Features · STRIDE E · CWE-285, CWE-863 · OWASP A01:2025 (A01:2021), A07:2025 (A07:2021), API5:2023 · typically a *flaw* (no route-to-scope model) or *bug* (one route forgotten)
- **Tier:** P2 — needs protocol knowledge and a route-to-scope map
- **Course:** not covered as such. It applies the course rule *"authorization must be checked with every single access"* [L02 s.9] to delegated credentials. The OAuth scope and API-key permission model is [added] (ASVS 5.0 10.3.1-10.3.2 L2, 9.2.3; A07:2025 names a credential's "scope and intended audience").
- **Applies when:** the API accepts OAuth access tokens issued to third-party or first-party clients, personal access tokens, or API keys with a permission set.
- **Look for:**
  - Resource servers that only check that a token is valid (`authenticated()`, `passport.authenticate('jwt')`, `[Authorize]` without a policy) while no route checks `scope`/`scp`/`permissions`.
  - Scopes checked on reads but not on writes or deletes; default wildcard or `admin` scopes granted to every client.
  - Substring or prefix scope matching (`scopes.includes('read')`, `scope.startsWith('orders')`), or the space-separated `scope` string compared as a whole.
  - API keys or personal access tokens without a permission set, or with a set that is stored but never checked (every key acts as the full user).
  - The client (`azp`/`client_id`) ignored where third-party clients exist; downstream calls made with broader machine tokens instead of the caller's scope (→ AUTHZ-01).
  - Token audience at the resource server → SESS-10; user-level object checks still apply on top (AUTHZ-01/02).
- **Language hints:**
  - Java/Spring: `hasAuthority('SCOPE_orders:write')`, `@PreAuthorize("hasAuthority('SCOPE_x')")`; `JwtAuthenticationConverter` mapping `scp`.
  - Node: `express-oauth2-jwt-bearer` `requiredScopes('read:orders')`; custom checks on `req.auth.payload.scope`.
  - Python: FastAPI `Security(get_user, scopes=["orders:write"])` + `SecurityScopes`; DRF `TokenHasScope`/`required_scopes` (django-oauth-toolkit).
  - PHP/Laravel: Passport/Sanctum `tokenCan('x')`, `scopes:`/`scope:` or `abilities:`/`ability:` middleware.
  - Go: custom middleware on `claims.Scope`; check for `strings.Contains`.
  - C#: `[Authorize(Policy = "orders.write")]` with `RequireClaim("scope", …)`/`RequireScope(...)` (Microsoft.Identity.Web).
  - Ruby: Doorkeeper `doorkeeper_authorize! :write`.
- **Pass criteria:** each operation declares its required scope or permission; the resource server enforces it with exact matching on every method, on top of user-level authorization; API keys and personal access tokens carry an enforced permission set; the client is checked where it matters.
- **Verify before reporting:**
  - A gateway may enforce scopes; accept it only when its config is in the repo, otherwise `not_verified`.
  - First-party-only tokens with a single all-access scope and no third-party clients → lower severity (hardening).
  - Confirm that the token type really carries scopes and that a lower-scoped token can be obtained by an attacker.
- **Secure pattern:** a route-to-scope map enforced centrally (method-level policies such as `hasAuthority('SCOPE_orders:write')`), exact scope-set membership, deny when the scope is missing, and the user's own permissions still checked.
- **Insufficient fixes / anti-patterns:**
  - Checking scopes only in the client or in the consent screen.
  - "Read" scope enforced via HTTP method only.
  - Granting every client all scopes "for simplicity".
- **Rating hints:** A read-only or narrowly scoped token able to write or reach admin operations → privilege escalation for any token holder: likelihood Moderate (needs a token, often easy to get via a third-party app), impact High.
- **Fix constraints (for remediation tasks):**
  - Inventory which clients and keys use which operations before enforcing, so legitimate integrations keep working; issue missing scopes first.
  - Regression tests: a token without the required scope gets 403 on each protected operation; a token with it succeeds; a key without permissions cannot write.

## Course lessons & pitfalls (quick reference)
- Broken access control has two types: function level (URLs or functions) and object level (IDs of objects). Both need a check **on every request** [L04 P3 s.3, s.15].
- Object-level bugs are more frequent: the framework gives you function-level checks, but object checks are hand-written per handler and easily forgotten [L04 P3 s.14; Exam Q4f].
- *"Authorization must be checked with every single access"* through **one central framework mechanism**. Home-grown, scattered checks almost guarantee gaps [L02 s.9, s.14; L08 v04; L06 S06-22..26].
- Spring: rules evaluate top-down and the **first match wins**. Specific rules go before `/admin/**`, and `anyRequest().denyAll()` comes last. `/x/*` covers one segment, `/x/**` any depth [L08 v04; Lab 9].
- Jakarta `web.xml`: the **most specific url-pattern governs**, regardless of the order of constraints [Exam Q4d].
- Hiding the delete button does not stop `POST /admin/deletepurchase/1` [L08 v04; Lab 9 Task 1.1].
- Keep authorization state on the server. Hidden form fields and client-side roles can be manipulated [L03 s.18].
- Assume the attacker knows every URL and API method. Obscurity is not a control [L04 P3 s.5 notes; Lab 5.3].
- Do not expose direct object identifiers when the session already identifies the object (`/me`) [L04 P3 s.15].
- Mass assignment: an extra role field made alice admin [Lab 1.2]. Lab 9's bindable `productID` was stopped only by the DB user lacking `UPDATE`. Least privilege is the second line, not the fix [L08; L09].
- Combine URL-level and method-level authorization for defense in depth. Method-level also covers forwards and background jobs [L08 v05].
- Look the role up server-side on every request. A role inside a long-lived token cannot be revoked [L09 s.30 notes].
- Fail securely: `boolean isAdmin = true` plus a swallowed exception grants admin on error [L06 S06-12].
- Reverse DNS (and, by extension, any spoofable header) is not authentication [L03 s.11].
- Scanners and SAST miss missing-ownership bugs, so manual reasoning is required. In dynamic tests "object not found" is inconclusive [L04 P3 s.10, s.44–45 notes].

## Boundaries
- **In scope:** function-level and object-level authorization, scope and permission enforcement for delegated tokens and API keys (AUTHZ-18), deny-by-default, rule order and matching, complete mediation across entry points, UI-only enforcement, mass assignment and over-posting of server-controlled fields, privilege escalation, source of the role and principal, tenant isolation, header- or hostname-based trust in authorization decisions, admin and debug interfaces on the public listener, fail-closed authorization, DB-account least privilege, and separation of privileges.
- **WEB:** CSRF tokens, SameSite and CORS. A CORS misconfiguration that leaks data cross-origin belongs there, even though OWASP files it under A01.
- **AUTHN/SESS:** login, password storage, brute force, session fixation and cookie flags, plus JWT verification (signature, `alg`, `exp`, key strength). AUTHZ-08 only asks whether the *authorization decision* trusts client-controlled identity data.
- **DATA:** excessive data exposure (which *fields* a response reveals) is DATA-06. Write-side field control is AUTHZ-07. Secret *content* in diagnostic output is DATA-15. Reachability of those interfaces on the public listener is AUTHZ-14.
- **FILE:**
  - Path traversal (`../` in file names) is FILE-01/02. AUTHZ-01 only covers *legitimate* file identifiers used without an ownership check.
  - Internal-only or loopback services that trust network position (SSRF/XXE amplifiers) are FILE-10.
  - OS process and file-permission least privilege is FILE-11.
- **VAL:**
  - Trusting non-identity client state (price, totals, status) is VAL-06. Identity, role and acting-user values feeding authorization are AUTHZ-08.
  - Alternate paths that skip *validation* are VAL-11. Alternate paths that skip *authorization* are AUTHZ-09.
- **INJ:** SQL injection as a way to read other users' data. AUTHZ-16 only rates DB grants as damage limitation.
- **ERR:** error-message leakage, including 400-vs-403 existence oracles, unless the oracle itself enables the access bypass.
- **CRYPTO:** encryption of data at rest.
- **CFG:** cloud IAM and general hardening.
- **Report once:** when two checks fit, record the finding under the check that owns the root cause and reference the other check id.
