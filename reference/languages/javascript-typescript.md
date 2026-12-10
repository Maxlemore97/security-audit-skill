---
language: JavaScript & TypeScript (Node.js + browser)
aliases: [js, mjs, cjs, jsx, ts, mts, cts, tsx, vue, svelte, astro, ejs, pug, hbs, njk, package.json]
frameworks: [Node.js, Express, NestJS, Fastify, Koa, Next.js, React, Angular, Vue/Nuxt, Svelte/SvelteKit, EJS, Pug, Handlebars, Nunjucks, Prisma, Sequelize, TypeORM, Knex, Drizzle, Mongoose/MongoDB, jsonwebtoken, jose, Passport, helmet, cors]
---

# JavaScript & TypeScript - security profile

> **Note:** version-specific facts (defaults, API availability, support dates) were written without a live check — verify them against the project's dependency versions before relying on them.

Baseline (late 2026): Node 22/24 LTS (26 current); Express 5.x (4.x legacy); NestJS 11; Fastify 5; Next.js 15/16 (App Router,
Server Actions; `middleware.ts` renamed `proxy.ts` in 16); React 19.x; Angular 18+; Vue 3.5; Svelte 5 / SvelteKit 2.
TypeScript types are compile-time only: they never validate runtime input. Notation: `dangerous → safe (note)`.

## Conventions & tooling
- Package manager from lockfile: `package-lock.json` (npm), `yarn.lock` (+ `.yarnrc.yml` = Yarn Berry), `pnpm-lock.yaml`, `bun.lock(b)`. Monorepos: `workspaces`, `pnpm-workspace.yaml`, `turbo.json`, `nx.json`.
- Commands: read `package.json` `scripts`, e.g. `npm test`, `npm run lint`, `npm run build`, `npm run typecheck` (`tsc --noEmit`).
  - Runners: `vitest run`, `jest --ci`, `node --test`, `ng test --watch=false`, `playwright test`.
  - pnpm/yarn equivalents: `pnpm test`, `yarn test`.
- Layout:
  - Express/Koa/Fastify: `src/{routes,controllers,middleware,services,models}`, `app.(js|ts)`/`server.(js|ts)`.
  - NestJS: `main.ts` (global pipes/guards/CORS/helmet), `*.module.ts`, `*.controller.ts`, `*.guard.ts`, `*.dto.ts`.
  - Next.js: `app/**/page.tsx`, `app/**/route.ts`, files/functions marked `'use server'`, `pages/api/**`, `middleware.ts`/`proxy.ts`, `next.config.*` (headers, images, serverActions).
  - SvelteKit: `src/hooks.server.ts`, `+page.server.ts`, `+server.ts`, `svelte.config.js`.
  - Angular: `angular.json`, `src/environments/*`, `*.component.html`, interceptors. Vite: `vite.config.*`.
- Security config lives in: bootstrap middleware order (`app.use(...)`), `main.ts`, Fastify plugin registration, auth config (`passport`, Auth.js `auth.ts`), `helmet`/`cors` options, `.env*`, `next.config.*`.
- Linters/SAST: use only what is already installed; `npx` may download, so never run it for missing tools.
  - ESLint with `eslint-plugin-security` (`detect-child-process`, `detect-eval-with-expression`, `detect-non-literal-fs-filename`, `detect-non-literal-require`, `detect-unsafe-regex`, `detect-pseudoRandomBytes`, `detect-possible-timing-attacks`, `detect-object-injection` (noisy)).
  - Also `eslint-plugin-no-unsanitized`, `react/no-danger`, `@microsoft/eslint-plugin-sdl`.
  - Semgrep `p/javascript`, `p/typescript`, `p/react`, `p/nodejs` (offline: local rules).
- Dependency audit: `npm audit --omit=dev` (needs registry), `pnpm audit --prod`, `yarn npm audit` (Berry) / `yarn audit` (v1), `osv-scanner scan source -r .`. Locate transitive deps with `npm ls <pkg>`, `npm explain <pkg>`.

## Sources (untrusted input)
- Express/Koa/Fastify:
  - `req.query`, `req.params`, `req.body`, `req.headers`/`req.get()`, `req.cookies`/`req.signedCookies`.
  - `req.ip`/`req.hostname`/`req.protocol` (spoofable with `trust proxy`), multer `req.file(s)` (`originalname`, `mimetype`).
  - Koa `ctx.query|params|request.body|cookies`; Fastify `request.query|body|params|headers`.
- NestJS: `@Query()`, `@Param()`, `@Body()`, `@Headers()`, `@Req()`, `@UploadedFile()`, microservice `@MessagePattern`/`@EventPattern` payloads, WebSocket `@MessageBody()`.
- Next.js:
  - Route handlers: `request.json()|formData()`, `nextUrl.searchParams`; `params`/`searchParams` props; `cookies()`, `headers()`; `pages/api` `req`; `getServerSideProps` `context.query`.
  - Server Action arguments: every exported `'use server'` function is a public POST endpoint, even when the UI never calls it.
- Browser/SPA:
  - URL and DOM: `location.href|search|hash|pathname`, `document.URL`, `document.referrer`, `window.name`, `document.cookie`.
  - Messages and storage: `postMessage` `event.data` (check `event.origin`), `localStorage`/`sessionStorage`/IndexedDB, WebSocket messages.
  - Router params (`useParams`, `useSearchParams`, `ActivatedRoute`, `$route.query`); API responses (stored/"client" XSS).
- Process and other: `process.argv`, `process.env`, stdin, files, queues (`kafkajs`, `amqplib`, `bullmq` job data), GraphQL resolver `args`, DB reads (second order).
- Shape is untrusted too:
  - `req.query.x` may be `string | string[] | object` (qs "extended" parser; Express 5 defaults to `simple`).
  - JSON bodies may carry objects where strings are expected (`{"$ne": null}`, `{"__proto__": {...}}`).

## Input validation
- Unvalidated `req.body`/`req.query` → validate a schema at the boundary:
  - zod (`schema.strict().safeParse(req.body)`), valibot, joi, yup, ajv (`additionalProperties: false`).
  - express-validator (and check `validationResult(req)`); Fastify route `schema: { body, querystring, params }`.
  - NestJS `class-validator` DTOs + global `new ValidationPipe({ whitelist: true, forbidNonWhitelisted: true, transform: true })`.
- NestJS pitfalls:
  - `ValidationPipe` not registered (globally or per route).
  - DTO typed as an `interface`/`any`/`object` (no metadata → nothing validated).
  - Nested objects without `@ValidateNested()` + `@Type(() => Child)`; arrays without `@ArrayMaxSize`.
- Type confusion → check before use: `typeof x === 'string'`, `Array.isArray`, `Number.isSafeInteger(Number(x))`; cast DB filter values with `String(x)`.
- Regex: `re.test(s)` is a partial match → anchor `^...$`. `new RegExp(userInput)` → escape it or avoid it.
- ReDoS (event-loop DoS): nested quantifiers on user input → `safe-regex`-style review, `re2`, length limits.
- Body limits: `express.json({ limit })` (default 100kb), `express.urlencoded({ extended: false, parameterLimit })`, Fastify `bodyLimit`, multer `limits`.
- Decode/normalize (`decodeURIComponent`, `str.normalize('NFKC')`) before validating, not after.
- Mass assignment → pick allowed fields (`schema.pick(...)`, explicit object). Never accept `role`, `isAdmin`, `ownerId`, `price`, `id`. Patterns:
  - `Model.create(req.body)`, `Object.assign(entity, req.body)`, `{ ...req.body }`.
  - `prisma.user.update({ data: req.body })`, `findByIdAndUpdate(id, req.body)`.
- Grep: `req\.(body|query|params)|request\.(body|query)|@Body\(|safeParse|ValidationPipe|new RegExp\(`

## SQL / NoSQL
- Template literals or `+` into SQL (`db.query(\`SELECT ... ${id}\`)` with mysql/mysql2/pg/sqlite3/better-sqlite3) → placeholders: `query('... WHERE id = ?', [id])` (mysql), `$1` (pg), `db.prepare('... ?').get(id)`. Identifiers → allowlist, or `pg-format` `%I` / mysql `??`.
- mysql/mysql2 expand an object passed to `?` into `key = val` (auth-bypass class) → enforce primitives, or `stringifyObjects: true`.
- Sequelize `sequelize.query(str + x)` → `{ replacements: {...} }`/`bind`. `Sequelize.literal(x)`, `where: sequelize.literal(...)`, `order: [[req.query.sort, dir]]` → allowlist.
- Knex `knex.raw(\`...${x}\`)`, `whereRaw`, `orderByRaw`, `havingRaw` → `knex.raw('?? = ?', [col, val])` with an allowlisted `col`.
- TypeORM `manager.query(str)`, `createQueryBuilder().where(\`id = ${id}\`)`, `.orderBy(userInput)`, `.select(userInput)` → `.where('id = :id', { id })` and allowlisted sort keys. `find({ where: { id } })` is safe if `id` is a primitive.
- Prisma raw SQL:
  - `$queryRawUnsafe(str)`, `$executeRawUnsafe`, `Prisma.raw(x)`, or `$queryRaw(stringVar)` called as a function → tagged template `` prisma.$queryRaw`SELECT ... ${x}` `` or `Prisma.sql` (parameterized).
  - `where: req.body` or user-built filter objects → operator/relation filter leaks (`{ password: { startsWith: 'a' } }`) → build `where` from validated primitives.
- Drizzle `sql.raw(x)` / Kysely `sql.raw`/`sql.lit` → tagged `` sql`... ${x}` ``.
- MongoDB/Mongoose:
  - `findOne({ user: req.body.user, pass: req.body.pass })` with objects → operator injection (`$ne`, `$gt`, `$regex`) → type-check or `String(x)`; Mongoose `mongoose.set('sanitizeFilter', true)` (wrap trusted filters with `mongoose.trusted()`).
  - `$where`, `$function`, `$accumulator`, `mapReduce` with user JS → never.
  - `{ $regex: userInput }` → escape + length limit.
- Redis: Lua `eval` with interpolation, or commands built from user arrays → fixed commands with `KEYS`/`ARGV`. GraphQL: unbounded depth/complexity, prod introspection → limits, persisted queries.
- Grep: `` (query|execute|raw|whereRaw|orderByRaw|havingRaw|\$queryRawUnsafe|\$executeRawUnsafe|Prisma\.raw|sql\.raw|literal)\s*\(|`\s*(SELECT|INSERT|UPDATE|DELETE)[^`]*\$\{|\$where|\$function `` 

## OS command execution
- Shell-based execution → `execFile('git', ['log', '--', userArg])` or `spawn(file, argsArray)` without a shell, with allowlisted args and `--` before user args (option injection such as `--upload-pack`). `execa('cmd', [args])` and zx `` $`cmd ${arg}` `` quote args but still need review. Shell-based APIs:
  - `child_process.exec(cmd)`, `execSync`.
  - `spawn|spawnSync|execFile(..., { shell: true })`.
  - `shelljs.exec`, `execaCommand(str)`.
- Windows `.bat`/`.cmd` via `spawn` (BatBadBut, CVE-2024-27980): patched Node throws unless `shell: true` → don't run batch files with user args.
- Env injection (`spawn(cmd, args, { env: { ...process.env, ...req.body } })`, `NODE_OPTIONS`, `LD_PRELOAD`) → fixed env. Prototype pollution can inject `shell`/`env` options (see Deserialization).
- Grep: `child_process|exec(Sync)?\(|spawn(Sync)?\(|execFile|shell:\s*true|shelljs|execaCommand`

## Code evaluation / expression languages / templates (SSTI)
- Code evaluation → remove. Use `JSON.parse` for data, a restricted expression parser for formulas, `isolated-vm` or a separate process/container for real isolation. Dangerous APIs:
  - `eval(x)`, `new Function(x)`, `setTimeout|setInterval("string")`.
  - `vm.runInNewContext|runInContext|Script`: `vm` is not a security boundary.
  - `vm2`: abandoned, with sandbox escapes.
- Dynamic loading: `require(userPath)`, `import(userSpecifier)` → allowlist map.
- SSTI: compiling user-supplied templates (`ejs.render(userTpl)`, `pug.compile|render(userTpl)`, `Handlebars.compile(userTpl)`, `nunjucks.renderString(userTpl)`, `_.template(userTpl)`, `doT`) → fixed template files, user data only as context.
- `res.render('view', req.query|req.body)` lets attackers set engine options (EJS `outputFunctionName`, `escapeFunction`, `client`, `settings`) → pass an explicit object (`{ name: req.query.name }`); keep EJS ≥ 3.1.10.
- Client-side template injection → escape `{{`, `ngNonBindable`/`v-pre`, AOT only. Cases:
  - AngularJS 1.x `ng-app` over server-rendered user text containing `{{ }}`.
  - Vue mounted on server HTML with user data, or `template: userString`.
  - Angular JIT compiling user templates.
- Grep: `eval\(|new Function\(|setTimeout\(\s*['"\`]|vm\.(run|Script)|vm2|require\(\s*[a-zA-Z_]|import\(\s*[a-zA-Z_]|(compile|render|renderString)\(\s*(req|user|body)|res\.render\([^,]+,\s*req\.`

## Deserialization
- `node-serialize`/`serialize-to-js`/`funcster` `unserialize(x)` (functions execute) → `JSON.parse` + schema.
- js-yaml 3.x `yaml.load(x)` (`!!js/function`) → `safeLoad`, or 4.x `load` (safe). The `yaml` package is safe by default (review `customTags`). `v8.deserialize` on untrusted bytes → avoid.
- React Server Components / Next.js App Router: Flight deserialization RCE "React2Shell" (CVE-2025-55182, Dec 2025; `react-server-dom-*` 19.0.0–19.2.0, fixed 19.0.1/19.1.2/19.2.1, with follow-up DoS/source-exposure CVEs) → verify patched `react-server-dom-webpack|turbopack|parcel` and `next` in the lockfile.
- Prototype pollution: recursive merge/clone/set with user-controlled keys. Sources:
  - `lodash.merge|mergeWith|defaultsDeep|set|setWith|zipObjectDeep` (old versions), `deepmerge`, `$.extend(true, ...)`.
  - Hand-written `for (k in src) t[k] = ...`; `obj[a][b] = v`; unflatten/dot-path libs.
- Prototype pollution fixes:
  - Reject `__proto__`, `constructor`, `prototype` keys; schema with `additionalProperties: false`.
  - `Map` or `Object.create(null)`; `Object.hasOwn` in permission checks (inherited `isAdmin`).
  - Node `--disable-proto=delete`.
  - Gadgets that make it exploitable: `child_process` options, template engine options, `res.render` settings.
- Fastify keeps `onProtoPoisoning: 'error'` (default) → don't relax it; manual parsing → `secure-json-parse`.
- Grep: `unserialize|node-serialize|yaml\.load\(|v8\.deserialize|__proto__|constructor\]|merge\(|defaultsDeep|setWith|extend\(true|Object\.assign\([^)]*req\.`

## XML parsing (XXE)
- libxmljs/libxmljs2 `parseXml(x, { noent: true })` or `dtdload: true` → defaults (`noent: false`).
- `xml2js`, `fast-xml-parser`, `@xmldom/xmldom`, `sax` don't fetch external entities; still review entity expansion (`processEntities`) and keep them patched. Unscoped `xmldom` → `@xmldom/xmldom`.
- User-supplied XSLT (`xslt-processor`, libxslt bindings) → never. SVG uploads rendered inline = XSS → DOMPurify (`USE_PROFILES: { svg: true }`) or serve as attachment.
- SAML (`@node-saml/node-saml`, `xml-crypto`): signature-wrapping CVEs 2024–2025 → current versions, require signed assertions.
- Grep: `parseXml|libxmljs|noent|xml2js|fast-xml-parser|xmldom|xslt|saml`

## Output encoding / XSS
- Server-built HTML (`res.send(\`<p>${req.query.q}</p>\`)`, `res.write(userHtml)`) → a template engine with autoescape or `escape-html`. Use `res.json()` for data and set the right `Content-Type`.
- Template engines (raw → escaped):
  - EJS `<%- x %>` → `<%= x %>`.
  - Pug `!{x}`, `!=` → `#{x}`, `=`.
  - Handlebars `{{{x}}}`, `new Handlebars.SafeString(user)`, `noEscape: true` → `{{x}}`.
  - Nunjucks `| safe`, `autoescape: false` → `autoescape: true` (default). Mustache `{{{x}}}`/`{{& x}}` are raw.
  - All engines: unquoted attributes and `href="{{url}}"` with `javascript:` remain risky.
- Data inside `<script>` → JSON with `<` escaped (`serialize-javascript`, `JSON.stringify(x).replace(/</g, '\\u003c')`).
- React:
  - `dangerouslySetInnerHTML={{ __html: x }}` → render as text, or `DOMPurify.sanitize(x)`.
  - `href|src|action={userUrl}` → allow only `https:`/relative. React 19 blocks `javascript:` URLs; older versions only warn, and `data:` and open redirects stay possible.
  - `<div {...userProps}>` can inject `dangerouslySetInnerHTML` or handlers; `ref.current.innerHTML = ...`; SSR state injection `window.__STATE__ = ${JSON.stringify(s)}`.
- Angular: interpolation and `[innerHTML]` are sanitized by default → flag `DomSanitizer.bypassSecurityTrustHtml|Script|Style|Url|ResourceUrl(userData)` (e.g. a generic `safe` pipe), `nativeElement.innerHTML =`, `Renderer2.setProperty(el, 'innerHTML', ...)`. Enable Trusted Types (`require-trusted-types-for 'script'`).
- Vue `v-html="x"` → `{{ x }}` or sanitize; `:href` with `javascript:`. Svelte `{@html x}` → `{x}`. Lit `unsafeHTML(x)`, Solid `innerHTML=`.
- DOM sinks → `textContent`, `createElement` + validated `setAttribute`, DOMPurify, Trusted Types, `Element.setHTML()` where supported. Sinks:
  - `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write(ln)`, `Range.createContextualFragment`, `iframe.srcdoc`.
  - `setAttribute('on...'|'href'|'src', x)`, `location = x`, `location.assign|replace`, `window.open(x)`.
  - jQuery `$(userInput)`, `.html()`, `.append(html)`.
- Blocking only `<script>` is insufficient (`<img onerror>`). URL fragments (`#...`) never reach the server, so DOM XSS can't be fixed server-side.
- Markdown: `marked.parse(x)` → `DOMPurify.sanitize(marked.parse(x))`; `markdown-it` with `html: false`; `react-markdown` without `rehype-raw`.
- `message` listeners without an `event.origin` check feeding sinks → strict origin allowlist. `postMessage(secret, '*')` → explicit `targetOrigin`.
- Grep: `innerHTML|outerHTML|insertAdjacentHTML|document\.write|dangerouslySetInnerHTML|bypassSecurityTrust|v-html|\{@html|unsafeHTML|<%-|!\{|\{\{\{|SafeString|autoescape:\s*false|\|\s*safe|\.html\(|srcdoc|addEventListener\(['"]message`

## Files & paths (traversal, upload)
- `fs.*(path.join(base, userName))` → `const p = path.resolve(base, userName); if (!p.startsWith(path.resolve(base) + path.sep)) reject;` plus `fs.realpath` for symlinks. `path.join` does not stop `..`, and `path.resolve` with an absolute input drops the base.
- `res.sendFile(userPath)`/`res.download(userPath)` → `res.sendFile(name, { root: dir, dotfiles: 'deny' })`. `express.static`/`serve-static`, `koa-send` with `root`, and `@fastify/static` are fine.
- Uploads:
  - multer `diskStorage` named from `file.originalname` → random name (`crypto.randomUUID()`) + extension allowlist.
  - `limits: { fileSize, files, fields }`. `mimetype` is client-controlled → sniff magic bytes (`file-type`).
  - Store outside webroot (never Next.js `public/`); serve with `Content-Disposition: attachment` + `nosniff`.
- Archives: `adm-zip` `extractAllTo`, `unzipper`, `decompress`, `tar` (keep ≥ 6.2.1/7.x), manual `yauzl` loops → check each entry stays inside the target; cap total size and entry count.
- Grep: `(readFile|createReadStream|writeFile|unlink|readdir|sendFile|download)\w*\(|path\.join\(|originalname|extractAllTo|unzipper|tar\.x`

## Outbound requests (SSRF)
- User-controlled URLs in HTTP clients (`fetch(userUrl)` (undici), `axios`, `got`, `node-fetch`, `http(s).request`, `needle`, `superagent`), headless browsers (`page.goto(userUrl)`, which also opens `file://`), PDF/screenshot services and webhooks:
  - Allowlist scheme + host.
  - Resolve DNS, block private/loopback/link-local/metadata (`ipaddr.js` `.range()`), and pin the IP (custom `lookup`/agent, e.g. `request-filtering-agent`).
  - `redirect: 'manual'` / axios `maxRedirects: 0`, timeouts, response size caps.
- axios `baseURL` + user path: an absolute URL in the path overrides `baseURL` (CVE-2025-27152) → axios ≥ 1.8.2 with `allowAbsoluteUrls: false`; encode path segments with `encodeURIComponent`.
- Next.js:
  - `images.remotePatterns` with `hostname: '**'` makes the image optimizer an open proxy → explicit hosts.
  - Server Action Host-header SSRF (CVE-2024-34351, fixed 14.1.1).
  - `fetch(userUrl)` in server components.
- Open redirect: `res.redirect(req.query.next)`, `NextResponse.redirect(new URL(param))`, `router.push(param)` → relative paths that start with exactly one `/` (reject `//` and `/\`), or an allowlist; compare `new URL(x, base).origin`.
- Grep: `fetch\(|axios|got\(|node-fetch|https?\.(get|request)\(|page\.goto|remotePatterns|res\.redirect\(|NextResponse\.redirect|location\.(href|assign|replace)`

## Cryptography & randomness
- `Math.random()` for tokens/IDs/OTPs/reset links, `shortid`, timestamps → `crypto.randomBytes(32).toString('base64url')`, `crypto.randomUUID()`, `crypto.randomInt()`, `crypto.getRandomValues()`. `uuid` v4 and `nanoid` are fine.
- `crypto.createCipher|createDecipher` (no IV, MD5 KDF; removed in Node 22) → `createCipheriv('aes-256-gcm', key32, iv12)` + `getAuthTag()`/`setAuthTag()` with `authTagLength: 16`.
- `aes-*-ecb`, `des*`, `rc4`, `bf`, static/zero IV, or `aes-*-cbc` without HMAC → AEAD (`aes-256-gcm`, `chacha20-poly1305`).
- `createHash('md5'|'sha1')` for integrity/tokens/signatures → `sha256`/`sha512`; keyed → `createHmac('sha256', key)`.
- Secret comparison with `===` → `crypto.timingSafeEqual` (check lengths first).
- Password-derived keys (`createHash('sha256').update(pw)`) → `crypto.scrypt(pw, salt, 32)` or `pbkdf2(pw, salt, 600000, 32, 'sha256')`. Hard-coded keys → env/KMS.
- `crypto-js` (discontinued; passphrase mode uses an MD5-based KDF) → Node `crypto` / WebCrypto `crypto.subtle`. `publicEncrypt` with `RSA_PKCS1_PADDING` → OAEP (default).
- TLS: verification disabled → defaults (TLS 1.2+), or a custom CA via `ca:`/`NODE_EXTRA_CA_CERTS`. Flag:
  - `rejectUnauthorized: false`, `NODE_TLS_REJECT_UNAUTHORIZED=0`, `new https.Agent({ rejectUnauthorized: false })`.
  - `checkServerIdentity: () => undefined`, `minVersion: 'TLSv1'`, weak `ciphers`.
  - DB clients: `ssl: { rejectUnauthorized: false }` (pg, mysql2), Mongo `tlsAllowInvalidCertificates`.
- Grep: `Math\.random|createCipher\(|createDecipher\(|-ecb|'des|rc4|createHash\(['"](md5|sha1)|rejectUnauthorized:\s*false|NODE_TLS_REJECT_UNAUTHORIZED|checkServerIdentity|crypto-js|===\s*(token|signature|hmac|hash)`

## Password hashing
- `createHash('sha256'|'md5').update(password)`, unsalted fast hashes, `===` comparison → `argon2.hash(pw)` (argon2id) + `argon2.verify`, `bcrypt`/`bcryptjs` `hash(pw, 12)` + `compare`, or `crypto.scrypt` with a random salt + `timingSafeEqual`.
- bcrypt ignores bytes beyond 72 → cap length or use Argon2.
- `hashSync`/`compareSync`/`pbkdf2Sync` in request handlers block the event loop → async variants.
- Passport `LocalStrategy` callbacks and Auth.js credentials `authorize()` contain hand-written comparisons → review them.
- Grep: `createHash\([^)]*\)\.update\(\s*(pass|pwd)|bcrypt|argon2|scrypt|pbkdf2|hashSync|compareSync`

## Sessions, cookies & tokens (JWT)
- `express-session`:
  - Hard-coded `secret: 'keyboard cat'` → env secret(s) (array for rotation).
  - Default `MemoryStore` (not for production) → Redis/DB store.
  - `cookie: { secure: true, httpOnly: true, sameSite: 'lax', maxAge }` (`secure` defaults to false); `app.set('trust proxy', 1)` behind a TLS proxy; `saveUninitialized: false`.
  - IDs are not rotated automatically → `req.session.regenerate()` on login and privilege change (Passport ≥ 0.6 regenerates in `req.login`); `req.session.destroy()` on logout.
- Signed cookies (`cookie-session`, `cookie-parser(secret)`) are signed, not encrypted, and can't be revoked server-side → no secrets inside.
- Auth cookies (`res.cookie`, Next.js `cookies().set`, `reply.setCookie`) → `{ httpOnly: true, secure: true, sameSite: 'lax', path: '/' }`, ideally with the `__Host-` prefix.
- jsonwebtoken:
  - `jwt.decode(token)` used for auth decisions → `jwt.verify(token, key, { algorithms: ['RS256'], issuer, audience })` (v9+; one algorithm family per key).
  - Flag `ignoreExpiration: true` and `jwt.sign(...)` without `expiresIn`.
  - Literal or weak secrets (`process.env.JWT_SECRET || 'dev'`) → ≥ 256-bit random value from a secret store.
- jose `jwtVerify(token, key|createRemoteJWKSet(url), { algorithms, issuer, audience })`; `decodeJwt`/`decodeProtectedHeader` do not verify. `express-jwt` needs `algorithms`; `passport-jwt` needs `algorithms`/`issuer`/`audience`.
- Auth.js/NextAuth: `AUTH_SECRET` set; `jwt`/`session` callbacks must not copy user-controlled fields into roles.
- Token storage: `localStorage` persists and is readable by any XSS → memory/`sessionStorage`, or an HttpOnly cookie + CSRF defense (trade-off). Clear on logout; never put tokens in URLs. `jwt-decode` on the client is for UI only; the server never trusts a client-sent role.
- Grep: `express-session|secret:\s*['"]|MemoryStore|regenerate\(|res\.cookie\(|cookies\(\)\.set|jwt\.decode|jwt\.verify|ignoreExpiration|decodeJwt|algorithms|localStorage\.setItem`

## Authentication & access control mechanisms
- Express/Koa:
  - Routers mounted before `app.use(auth)` are unprotected → global or router-level auth with an explicit public allowlist.
  - String path checks (`if (req.path === '/admin')`) can be bypassed by case, trailing slash or encoding (Express matching is case-insensitive and non-strict) → mount the middleware on the router.
  - `method-override` can bypass method-specific checks.
- NestJS:
  - Deny by default: global `APP_GUARD` (e.g. `AuthGuard('jwt')`) + `@Public()` opt-out.
  - `@Roles()`/`@SetMetadata` without a guard reading them is a no-op.
  - Guards must read metadata with `reflector.getAllAndOverride(key, [handler, class])`.
  - Microservice and WebSocket handlers need their own guards.
- Fastify: auth hooks (`onRequest`/`preHandler`, `@fastify/auth`) registered inside an encapsulated plugin don't cover sibling plugins → register at root (`fastify-plugin`) or per route.
- Next.js:
  - `middleware.ts`/`proxy.ts` is not sufficient: matcher gaps, and CVE-2025-29927 (`x-middleware-subrequest` bypass; fixed 12.3.5/13.5.9/14.2.25/15.2.3).
  - Re-check the session in every Route Handler, Server Action and data-access function (Data Access Layer). Use `import 'server-only'` for secret-bearing modules.
- SvelteKit: guards in `hooks.server.ts` `handle`, plus `locals.user` checks in every `+page.server.ts` load/action and every `+server.ts`.
- Object level (IDOR/BOLA): `findById(req.params.id)`, `prisma.x.findUnique({ where: { id } })`, `repo.delete(id)` → scope by owner/tenant (`{ id, userId: req.user.id }`) or a policy check (CASL).
- Client guards (Angular `canActivate`, React Router loaders, Vue `beforeEach`) and hidden buttons are UX only → enforce in the API.
- Brute force: `express-rate-limit`, `rate-limiter-flexible`, `@nestjs/throttler`, `@fastify/rate-limit` on login/OTP/reset, keyed per account (not only per IP, and never on a spoofable `req.ip`).
- API keys compared with `timingSafeEqual`; reset tokens random, single-use, expiring.
- Grep: `app\.use\(|router\.use\(|UseGuards|APP_GUARD|@Public|@Roles|canActivate|addHook\(['"](onRequest|preHandler)|middleware\.ts|proxy\.ts|'use server'|findById\(|findUnique\(`

## CSRF / CORS / security headers
- Cookie-authenticated state-changing routes without a CSRF defense:
  - `csurf` (deprecated 2022) → `csrf-csrf` (signed double-submit), `csrf-sync` (synchronizer), `@fastify/csrf-protection`.
  - Or verify `Origin`/`Sec-Fetch-Site` + `SameSite=Lax|Strict` cookies.
  - State-changing GET routes (`app.get('/delete/:id')`) → POST/DELETE.
- Built-in protections:
  - Next.js Server Actions compare `Origin` with `Host` (keep `serverActions.allowedOrigins` minimal), but POST Route Handlers have no CSRF protection.
  - SvelteKit `csrf.checkOrigin` (default on; don't disable).
  - Angular `HttpClient` XSRF (`XSRF-TOKEN` cookie → `X-XSRF-TOKEN` header, relative URLs only; the server must verify it).
  - axios `withXSRFToken` (≥ 1.6, CVE-2023-45857).
- CORS:
  - `app.use(cors())` sends `Access-Control-Allow-Origin: *`, which is fine only for public, credential-less APIs.
  - Exact allowlist (`origin: ['https://app.example.com']`) instead of `cors({ origin: true, credentials: true })`, `origin: (o, cb) => cb(null, true)`, echoing `req.headers.origin`, unanchored regexes, or `'null'`.
  - Same rule for Nest `app.enableCors({ origin: true })`, `@fastify/cors` `origin: true`, and wildcard entries in Next.js `headers()`.
- Headers:
  - `helmet()` sets CSP, HSTS, `nosniff`, `X-Frame-Options: SAMEORIGIN`, `Referrer-Policy: no-referrer`, COOP/CORP, `X-XSS-Protection: 0` and removes `X-Powered-By`.
  - Flag `helmet({ contentSecurityPolicy: false })`, `frameguard: false`, and `'unsafe-inline'`/`'unsafe-eval'` in `script-src` → nonces/hashes.
  - Next.js: `poweredByHeader: false`; CSP via `headers()` or a nonce in middleware/proxy. Use `@fastify/helmet` / Nest `app.use(helmet())`.
- Dev servers (`vite --host`, broadened `server.fs.allow`, webpack-dev-server `allowedHosts: 'all'`) → never in production images.
- Grep: `csurf|csrf|Sec-Fetch-Site|sameSite|cors\(|enableCors|Access-Control-Allow-Origin|credentials:\s*true|origin:\s*(true|['"]\*)|helmet|contentSecurityPolicy|unsafe-inline|unsafe-eval|app\.get\([^)]*(delete|remove|update)`

## Error handling & logging
- Errors sent to clients:
  - Express's default handler prints stacks unless `NODE_ENV=production` → set it and add a final `app.use((err, req, res, next) => res.status(500).json({ error: 'Internal error' }))`.
  - Flag `res.status(500).send(err)`, `res.json({ error: err.message, stack: err.stack })`, `reply.send(err)`.
- Rejected promises in Express 4 async handlers are not caught → Express 5 (native) or a wrapper. An unhandled rejection terminates Node (DoS) → log + supervisor, not silent swallowing.
- Framework-specific leaks:
  - NestJS custom exception filters returning `exception.message`/`stack` for non-`HttpException`s.
  - Next.js Server Actions returning `error.message`.
  - Apollo `includeStacktraceInErrorResponses` (must be false in prod) and `formatError` leaks.
- Fail-open: `try { jwt.verify(...) } catch { next() }` → reject on error.
- Logs:
  - `console.log(req.body)` or logging whole `req` objects (passwords, tokens, cookies) → pino `redact: ['req.headers.authorization', 'req.headers.cookie', '*.password']` or winston formats.
  - morgan logs query strings (tokens in URLs). Plain-text logs allow `\n` injection → structured JSON logs.
- Public source maps (`productionBrowserSourceMaps: true`, `devtool: 'source-map'`, Vite `build.sourcemap: true`) and `node --inspect=0.0.0.0` in prod → hidden maps / disabled.
- Grep: `err\.stack|err\.message|\.send\(err|NODE_ENV|unhandledRejection|catch\s*(\([^)]*\))?\s*\{\s*(next\(\)|return next)|console\.log\(req|productionBrowserSourceMaps|sourcemap`

## Secrets & configuration
- Client bundles are public. Anything in `NEXT_PUBLIC_*`, `VITE_*`, `REACT_APP_*`, SvelteKit `$env/static/public`, Angular `environment*.ts`, or modules imported by client components ships to the browser → keep secrets server-side (`process.env` in server-only code, `$env/static/private`, `import 'server-only'`).
- Hard-coded secrets (`jwtSecret: '...'`, API keys), committed `.env*`, `.npmrc` with `_authToken`, service-role keys (Supabase/Firebase admin) in front-end code → secret store. Public anon keys then depend on correct RLS/security rules.
- `process.env.SECRET || 'changeme'` fallbacks → fail fast when missing.
- `NODE_ENV` not `production`; public GraphQL introspection/playground; public Swagger (`SwaggerModule.setup`) → decide deliberately.
- `app.set('trust proxy', true)` trusts every hop (spoofed `X-Forwarded-For` → `req.ip`, rate limits, `req.protocol`) → hop count or known proxy subnets.
- Grep: `NEXT_PUBLIC_|VITE_|REACT_APP_|_authToken|(secret|password|apiKey|token)\s*[:=]\s*['"][^'"]{6,}|\|\|\s*['"][^'"]+['"]|trust proxy`

## Concurrency
- Check-then-act across `await` (balance/stock/coupon/uniqueness checks, then write) → atomic updates (`UPDATE ... WHERE balance >= $1`, Mongo `findOneAndUpdate` with a condition + `$inc`), transactions with locking (`prisma.$transaction`, `SELECT ... FOR UPDATE`), unique indexes, idempotency keys.
- Module-level mutable state shared across requests (`let currentUser`, singleton caches, Next.js server module scope, Nest default-singleton providers holding request data) → cross-user leaks → `AsyncLocalStorage`, Nest `Scope.REQUEST`, function parameters.
- Event-loop blocking = DoS: sync crypto (`pbkdf2Sync`, `scryptSync`, `bcrypt.hashSync`), `fs.*Sync` in handlers, ReDoS, huge `JSON.parse` → async APIs, `worker_threads`, input limits.
- File TOCTOU (`fs.existsSync` then `writeFile`) → `fs.open(p, 'wx')`. Serverless parallel invocations need DB-level atomicity, not in-memory locks.

## Memory safety / native interop
- JS is memory-safe. Native risk: addons (`binding.gyp`, `*.node`, `node-gyp`, `prebuild`), `ffi-napi`/`koffi`, WASM modules (memory bugs inside the module), `process.binding`.
- `Buffer.allocUnsafe(n)`, `allocUnsafeSlow`, deprecated `new Buffer(n)` (uninitialized memory disclosure) → `Buffer.alloc(n)`; `Buffer.from(userValue)` with a number → type-check.
- The Node permission model (`--permission`, `--allow-fs-read`, `--allow-child-process`) limits fs/child_process access but is not a sandbox for malicious code.
- Resource limits: body sizes, multipart `limits`, `qs` `depth`/`arrayLimit`, `ws` `maxPayload`, GraphQL cost, image/zip bombs (`sharp` `limitInputPixels`).
- Grep: `allocUnsafe|new Buffer\(|ffi-napi|koffi|\.node['"]|binding\.gyp|WebAssembly\.instantiate`

## Dependency & build security
- Enforce the lockfile: `npm ci`, `pnpm install --frozen-lockfile`, `yarn install --immutable`. Flag:
  - `"*"`/`"latest"` ranges; `git+`/`http:`/tarball URLs; `github:user/repo` without a commit.
  - `overrides`/`resolutions` that pin vulnerable versions.
- Lifecycle scripts (`preinstall`/`install`/`postinstall`/`prepare`) in our package or its deps → `npm ci --ignore-scripts` where possible. pnpm ≥ 10 blocks dependency scripts unless listed in `onlyBuiltDependencies`. Flag `curl | sh` in scripts.
- Dependency confusion: unscoped internal names, or `.npmrc` without `@scope:registry=` → scoped packages + registry mapping. Typosquats.
- Abandoned packages: `request`, `vm2`, `csurf`, `node-serialize`, `crypto-js`, unscoped `xmldom`.
- Compromised releases (Sept 2025 `chalk`/`debug` maintainer takeover, Shai-Hulud worm 2025) → compare lockfile versions with advisories; `npm audit signatures`.
- Known-vulnerable to look for:
  - `jsonwebtoken` < 9, `ejs` < 3.1.10, `axios` < 1.8.2.
  - `express` < 4.20 (`res.redirect` XSS/open redirect), `path-to-regexp` < 0.1.12 (ReDoS), `ws` < 8.17.1, `semver` < 7.5.2.
  - `tar` < 6.2.1, `minimist` < 1.2.6, old `lodash`.
  - `next` (middleware bypass, RSC CVEs), `react-server-dom-*` 19.0.0–19.2.0.
- CI and images: `.env` or dev `node_modules` copied into images; running as root; GitHub Actions `pull_request_target` checking out PR code.
