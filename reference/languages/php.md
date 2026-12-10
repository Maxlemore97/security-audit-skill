---
language: PHP
aliases: [PHP, Twig, .php, .phtml, .php5, .phar, .inc, .twig, .blade.php, composer.json, composer.lock, php.ini, .user.ini, wp-config.php]
frameworks: [Laravel, Symfony, WordPress, Twig, Blade, Doctrine, Eloquent, Slim, CodeIgniter, Laminas, Drupal]
---

# PHP - security profile

> **Note:** version-specific facts (defaults, API availability, support dates) were written without a live check — verify them against the project's dependency versions before relying on them.

## Conventions & tooling
- Manifests: `composer.json` (`require`, `autoload`, `scripts` → e.g. `composer test`, `composer lint`, `composer analyse`), `composer.lock`, `php.ini`/`.user.ini`/`.htaccess` (`php_flag`), `phpunit.xml(.dist)`, `phpstan.neon(.dist)`, `psalm.xml`, `phpcs.xml(.dist)`, `rector.php`.
- PHP versions: ≤ 8.1 are EOL (8.1 ended Dec 2025, 8.2 security-only until end of 2026); 8.3/8.4/8.5 supported. Several defaults below changed in 8.0/8.1/8.4.
- Laravel: `routes/web.php`, `routes/api.php`, `app/Http/Controllers`, `app/Http/Middleware`, `app/Http/Requests` (FormRequests), `app/Models`, `app/Policies`, `resources/views/**/*.blade.php`, `config/{app,auth,session,cors,hashing,filesystems}.php`, `.env`, middleware in `bootstrap/app.php` (`->withMiddleware()`, Laravel 11+) or `app/Http/Kernel.php` (≤ 10). `php artisan route:list -v` shows routes + middleware.
- Symfony: `config/packages/security.yaml` (firewalls, `access_control`, `password_hashers`), `config/packages/framework.yaml` (session, csrf), `config/routes*`, `src/Controller`, `templates/*.html.twig`, `.env`/`.env.local`, `config/secrets/`; `bin/console debug:router`, `debug:firewall`, `debug:config framework`.
- WordPress: `wp-config.php`, `wp-content/plugins/<p>/`, `wp-content/themes/<t>/`; entry points `add_action('wp_ajax_*')`, `wp_ajax_nopriv_*`, `admin_post_*`, `admin_post_nopriv_*`, `register_rest_route`, shortcodes, `init` hooks reading `$_REQUEST`.
- Tests/lint: `vendor/bin/phpunit`, `vendor/bin/pest`, `php artisan test`, `php -l`. Offline SAST (mention only): `vendor/bin/psalm --taint-analysis` (security taint), `vendor/bin/phpstan analyse` (+ strict rules), `vendor/bin/phpcs --standard=WordPress` (sniffs `WordPress.Security.EscapeOutput`, `.NonceVerification`, `.ValidatedSanitizedInput`, `WordPress.DB.PreparedSQL`), semgrep PHP rules. Dependency audit: `composer audit` (Composer 2.4+, queries advisory DB → online), `symfony check:security`, `roave/security-advisories`.

## Sources (untrusted input)
- Superglobals: `$_GET`, `$_POST`, `$_REQUEST`, `$_COOKIE`, `$_FILES` (`name`, `type` client-controlled), `$_SERVER['HTTP_*']`, `REQUEST_URI`, `QUERY_STRING`, `PHP_SELF`/`PATH_INFO` (attacker-appendable), `HTTP_HOST`/`SERVER_NAME` (Host header → reset-link poisoning), `php://input`, `getallheaders()`, `$argv`, `getenv()`.
- Laravel: `$request->input()/all()/query()/post()/json()/header()/cookie()/file()/route('p')`, `request()` helper, route parameters, `$request->ip()` (depends on `TrustProxies`).
- Symfony: `$request->query`, `->request`, `->attributes`, `->headers`, `->cookies`, `->files`, `->getContent()`, `#[MapRequestPayload]`, `#[MapQueryString]`, route params.
- WordPress: `$_GET/$_POST` in hooks, `WP_REST_Request::get_param()`, `get_query_var()`, shortcode `$atts`, post meta/options/comments written by lower-privileged users (second-order).
- Variable-creating sinks: `extract($_REQUEST)`, `parse_str($s)` one-arg (removed 8.0), `$$name`, legacy `register_globals`.

## Input validation
- Laravel: `$request->validate([...])` / FormRequest `rules()`; then use `$request->validated()` or `$request->safe()->only([...])`, not `$request->all()`. Symfony: Validator constraints (`#[Assert\Email]`, `#[Assert\Length]`) with `MapRequestPayload`/Forms. Raw: `filter_var($x, FILTER_VALIDATE_INT|FILTER_VALIDATE_EMAIL)`; `FILTER_VALIDATE_URL` accepts `javascript:`/`file:` → also check scheme.
- Loose comparison/type juggling: `==` with user strings (`"0e…"` hashes, `"abc" == 0` before PHP 8), `in_array($x, $list)`, `array_search`, `switch` → `===`, `in_array($x, $list, true)`, `hash_equals()`; `declare(strict_types=1);`.
- Array injection (`?id[]=1`, `?pw[]=`): `strcmp(array, …)` returns `null` (`== 0` true), `md5(array)` null → `is_string()` checks / validation rules `string`.
- `parse_str($qs)` without result arg (PHP ≤ 7 overwrote local variables) → `parse_str($qs, $out)`; `extract($userArray)` → explicit assignments or `EXTR_SKIP` with allowlist; variable variables `$$k` from input → arrays.
- Regex anchors `/^…$/` (`$` allows trailing `\n`) → `/\A…\z/` or `D` modifier; `preg_*` backtracking → check `preg_last_error()`.
- `is_numeric` accepts `" 1e3"`/`"0x"`-like forms; `intval` truncates → `filter_var(..., FILTER_VALIDATE_INT, ['options' => ['min_range' => …]])`.

## SQL / NoSQL
- `mysqli_query($c, "… '$x'")`, `$pdo->query("…" . $x)`, `$pdo->exec(…)`, `mysql_*` (removed in 7.0) → PDO `prepare()` + `execute([$x])`/`bindValue()`; mysqli `prepare()` + `bind_param('s', $x)` or `mysqli_execute_query($sql, [$x])` (8.2+).
- `addslashes`, `mysqli_real_escape_string`, `PDO::quote` used instead of binding (esp. unquoted numeric `WHERE id = $id`) → prepared statements. PDO: set charset in DSN (`charset=utf8mb4`), `PDO::ATTR_ERRMODE => ERRMODE_EXCEPTION` (default since 8.0); emulated prepares are safe only with correct DSN charset.
- Identifiers (`ORDER BY`, column/table names) can't be bound → allowlist.
- Laravel: `DB::raw($x)`, `DB::select("… $x")`, `DB::statement`, `DB::unprepared`, `whereRaw`, `selectRaw`, `orderByRaw`, `havingRaw`, `groupByRaw`, `->orderBy($request->sort)`, `->where($request->col, …)` (column from input) → bindings `whereRaw('a = ?', [$x])` + column allowlist.
- Doctrine: `$em->createQuery("… '$x'")` (DQL injection), `$conn->executeQuery("…" . $x)`, `$qb->where("u.name = '$x'")`, `->orderBy($x)` → `setParameter('name', $x)`, `executeQuery($sql, [$x])`, `$conn->quoteIdentifier()` + allowlist.
- WordPress: `$wpdb->query/get_results/get_row/get_var("… {$_GET['id']}")` → `$wpdb->prepare('… WHERE id = %d AND name = %s', $id, $name)`, `%i` for identifiers (WP 6.2+), `$wpdb->esc_like()` + prepare for LIKE; `esc_sql()` only inside quoted strings; `WP_Query` `orderby` from input → allowlist.
- MongoDB (`mongodb/mongodb`): `find(['user' => $_GET['u']])` where `u` can be an array (`['$ne' => '']`) → cast `(string)`; avoid `$where`.

## OS command execution
- `exec`, `system`, `passthru`, `shell_exec`, backticks, `popen`, `proc_open($string, …)`, `pcntl_exec` with input → no shell: `proc_open([$bin, $arg1, …], …)` (array form, 7.4+), Symfony `new Process(['convert', $in, $out])` (not `Process::fromShellCommandline`), Laravel `Process::run(['git', 'log', '--', $path])` (string form uses a shell). grep: `\b(exec|system|passthru|shell_exec|popen|proc_open|pcntl_exec)\s*\(` and `` `[^`]*\$ ``.
- If a shell is unavoidable: `escapeshellarg()` on every argument + `--`; `escapeshellcmd()` alone allows argument injection.
- `mail($to, $subj, $msg, $headers, $params)` 5th parameter (sendmail flags) / headers with CR/LF from input → Symfony Mailer/PHPMailer with validated addresses.
- ImageMagick/Ghostscript (`Imagick`) on untrusted files → restrictive `policy.xml`, process in sandbox.

## Code evaluation / expression languages / templates (SSTI)
- `eval()`, `assert($string)` (string eval removed in 8.0), `create_function` (removed 8.0), `preg_replace('/…/e')` (removed 7.0) → `preg_replace_callback`; no code generation from input.
- Dynamic calls: `call_user_func($_GET['f'])`, `call_user_func_array`, `$fn()`, `new $class()`, `$obj->$method()`, `array_map($userFn, …)`, `usort($a, $userFn)` → allowlist (`match`).
- File inclusion: `include`/`require`/`include_once`/`require_once` with input (LFI/RFI; wrappers `php://filter`, `data://`, `phar://`, `zip://`, `expect://`) → map keys to fixed files (`match ($page) { 'home' => __DIR__.'/home.php', … }`); keep `allow_url_include=Off`.
- SSTI: Twig `$twig->createTemplate($userString)`, Blade `Blade::render($userString)`, Smarty `fetch('string:' . $x)`/`{php}`, Symfony `ExpressionLanguage::evaluate($userExpr)` → never compile user input; if users must author templates, Twig `SandboxExtension` with a strict `SecurityPolicy`.
- XSLT `XSLTProcessor::registerPHPFunctions()` with untrusted stylesheets → don't.

## Deserialization
- `unserialize($userData)` (object injection via `__wakeup`, `__destruct`, `__toString`, `__unserialize` gadget chains in Laravel/Monolog/Guzzle/Doctrine) → `json_decode($x, true, 512, JSON_THROW_ON_ERROR)`; if unavoidable `unserialize($x, ['allowed_classes' => false])` + HMAC-verify (`hash_hmac` + `hash_equals`) before decoding.
- `phar://` paths reaching filesystem functions (`file_exists`, `is_file`, `fopen`, `filesize`, `getimagesize`, `md5_file`, …) unserialized metadata in PHP < 8.0 → reject stream wrappers in user paths; PHP 8.0+ only unserializes on `Phar::getMetadata()`.
- Laravel `Crypt::decrypt($v)`/`decrypt($v)` (`$unserialize = true` default) on user input → `Crypt::decryptString()`; leaked `APP_KEY` + unserialize = RCE (CVE-2018-15133 class) → rotate key.
- WordPress `maybe_unserialize()`/`unserialize()` of user-writable meta/options/cookies → JSON.
- Symfony Serializer denormalizing into arbitrary types / Messenger `PhpSerializer` on untrusted transports → explicit types, JSON serializer. YAML: Symfony `Yaml::parse($x, Yaml::PARSE_OBJECT)` or pecl `yaml_parse` with callbacks → plain parse.

## XML parsing (XXE)
- With libxml2 ≥ 2.9 external entities are off unless flags enable them: `LIBXML_NOENT`, `LIBXML_DTDLOAD`, `LIBXML_DTDATTR` in `simplexml_load_string()`, `DOMDocument::loadXML()/load()`, `XMLReader::open/xml()` (`setParserProperty(XMLReader::SUBST_ENTITIES, true)`) → never on untrusted XML; add `LIBXML_NONET`; avoid `LIBXML_PARSEHUGE`.
- `libxml_disable_entity_loader()` deprecated (no-op) in PHP 8.0 → remove; on PHP < 8 with old libxml it was required.
- `XSLTProcessor` with user stylesheets; `SoapClient`/`SoapServer` with user-supplied WSDL URL → fixed WSDL.

## Output encoding / XSS
- `echo $x`, `print`, `<?= $x ?>`, `printf` of input → `htmlspecialchars($x, ENT_QUOTES | ENT_SUBSTITUTE | ENT_HTML5, 'UTF-8')` (8.1+ defaults to `ENT_QUOTES | ENT_SUBSTITUTE | ENT_HTML401`; before 8.1 single quotes were not escaped); always quote attributes; `strip_tags` is not XSS protection.
- Contexts: JS → `json_encode($x, JSON_HEX_TAG | JSON_HEX_APOS | JSON_HEX_QUOT | JSON_HEX_AMP)`; URL parameter → `rawurlencode`; `href`/`src` → scheme allowlist (`javascript:`); `$_SERVER['PHP_SELF']` in form `action` → escape or `action=""`.
- Blade: `{{ $x }}` escapes; `{!! $x !!}`, `@php echo $x`, `new HtmlString($x)`, `Str::markdown($x)` (use `['html_input' => 'strip', 'allow_unsafe_links' => false]`) → only sanitized HTML (HTMLPurifier/`mews/purifier`, `symfony/html-sanitizer`); data in `<script>`/event handlers → `@json($x)` / `Js::from($x)`.
- Twig: autoescape on for `.html.twig`; `|raw`, `{% autoescape false %}`, custom filters with `is_safe => ['html']` → audit; contextual `|e('js')`, `|e('html_attr')`, `|e('url')`.
- WordPress (escape late): `esc_html()`, `esc_attr()`, `esc_url()`, `esc_js()`, `esc_textarea()`, `wp_kses_post()`, `wp_kses($x, $allowed)`; `_e()`/`__()` output unescaped → `esc_html_e()`/`esc_html__()`; `echo $_GET[…]`.
- Open redirect: `header('Location: ' . $_GET['next'])`, Laravel `redirect($request->next)`/`redirect()->to(...)`, Symfony `$this->redirect($url)` → relative-path/host allowlist (`redirect()->intended()` only with validated stored URL); always `exit` after `header('Location: …')` in raw PHP.

## Files & paths (traversal, upload)
- `file_get_contents`, `readfile`, `fopen`, `file`, `include`, `unlink`, `copy`, `rename`, `file_put_contents`, `SplFileObject`, `response()->download($path)`, Symfony `BinaryFileResponse`/`$this->file($path)` with input → `basename()` + allowlist, or `realpath()` + `str_starts_with($real, $base . DIRECTORY_SEPARATOR)`; reject wrappers (`php://`, `phar://`, `data://`, `zip://`, `http://`).
- Uploads: trusting `$_FILES['f']['name']`/`['type']`, `getClientOriginalName()`, `getClientOriginalExtension()`, `getClientMimeType()` → random name (`$file->hashName()`/`store()`), extension allowlist, content check `finfo_file(finfo_open(FILEINFO_MIME_TYPE), $tmp)` / Laravel `mimes:`/`mimetypes:` + `max:` rules / Symfony `#[Assert\File(mimeTypes: …)]`; only `move_uploaded_file`; block `.php*`, `.phtml`, `.phar`, `.htaccess`, `.user.ini`, `.svg` (XSS).
- Upload storage inside docroot with PHP execution → store outside docroot (Laravel `storage/app/private`), or disable execution (`php_flag engine off`, nginx `location` rule); `cgi.fix_pathinfo=0` with nginx + PHP-FPM.
- WordPress: `wp_handle_upload()` + `wp_check_filetype_and_ext()`; `ALLOW_UNFILTERED_UPLOADS` → false.
- Archives `ZipArchive::extractTo()`/`PharData::extractTo()` → validate entry names (`..`, absolute) and total size first.
- Permissions `mkdir($d, 0777)`, `chmod 0777`, `umask(0)` → `0750`/`0640`; `open_basedir` as defense in depth only.

## Outbound requests (SSRF)
- `file_get_contents($url)`/`fopen($url)` (`allow_url_fopen=On` default), `curl_init($url)`, Guzzle `$client->request('GET', $url)`, Laravel `Http::get($url)`, Symfony `HttpClient::request()`, `getimagesize($url)`, `simplexml_load_file($url)`, WordPress `wp_remote_get($url)` → scheme/host allowlist, resolve and block private/loopback/link-local/metadata IPs, pin the IP (`CURLOPT_RESOLVE`), no or re-validated redirects (`CURLOPT_FOLLOWLOCATION => false`), `CURLOPT_PROTOCOLS_STR => 'http,https'` (or `CURLOPT_PROTOCOLS`), timeouts; Symfony `NoPrivateNetworkHttpClient`; WordPress `wp_safe_remote_get()`.
- `parse_url()` vs cURL parsing differences → validate the URL object that is actually requested.
- TLS disabled: `CURLOPT_SSL_VERIFYPEER => false`, `CURLOPT_SSL_VERIFYHOST => 0`, Guzzle `'verify' => false`, Laravel `Http::withoutVerifying()`, stream context `'ssl' => ['verify_peer' => false, 'verify_peer_name' => false, 'allow_self_signed' => true]`, Symfony `'verify_peer' => false` → remove; use `cafile`/`verify => '/path/ca.pem'`.

## Cryptography & randomness
- `rand()`, `mt_rand()`, `mt_srand()`, `uniqid()`, `lcg_value()`, `str_shuffle()`, `shuffle()`, `array_rand()`, `md5(time())`/`microtime()` for tokens/IDs/reset codes → `random_bytes(32)` + `bin2hex()`, `random_int()`, 8.2+ `new Random\Randomizer()` (default secure engine); Laravel `Str::random()`, Symfony `ByteString::fromRandom()`, WordPress `wp_generate_password()`.
- `md5()`/`sha1()`/`crc32()` for integrity/signatures → `hash_hmac('sha256', $msg, $key)`; compare with `hash_equals($known, $user)` (not `==`/`===`/`strcmp`).
- `openssl_encrypt($d, 'aes-256-ecb'|'des-*'|'rc4'|'bf-*', …)`, CBC without MAC, static/zero IV, `mcrypt_*` (removed 7.2) → `sodium_crypto_aead_xchacha20poly1305_ietf_encrypt()`/`sodium_crypto_secretbox()` with `random_bytes(SODIUM_…_NPUBBYTES)` nonce, or `openssl_encrypt($d, 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $iv, $tag)` with random IV; Laravel `Crypt::encryptString()`.
- `openssl_public_encrypt()` default `OPENSSL_PKCS1_PADDING` → `OPENSSL_PKCS1_OAEP_PADDING`; `openssl_verify()` returns `1/0/-1/false` → check `=== 1`.
- Key wiping: `sodium_memzero()`; secret comparison `sodium_compare()`/`hash_equals()`.

## Password hashing
- `md5($pw)`, `sha1($pw)`, `hash('sha256', $pw . $salt)`, `crypt()` with weak salts → `password_hash($pw, PASSWORD_DEFAULT)` (bcrypt; default cost 12 since 8.4, 10 before) or `PASSWORD_ARGON2ID`; `password_verify()`; `password_needs_rehash()` on login. bcrypt uses only the first 72 bytes.
- Laravel `Hash::make()`/`Hash::check()` (`config/hashing.php`: bcrypt rounds ≥ 12 or `argon2id`); Symfony `password_hashers: { PasswordAuthenticatedUserInterface: 'auto' }` + `UserPasswordHasherInterface`; WordPress `wp_hash_password()` (bcrypt since WP 6.8; phpass before).

## Sessions, cookies & tokens (JWT)
- php.ini / `ini_set`: `session.use_strict_mode=1` (default 0), `session.cookie_httponly=1`, `session.cookie_secure=1`, `session.cookie_samesite=Lax`, `session.use_only_cookies=1`, `session.use_trans_sid=0`, sane `session.gc_maxlifetime`; or `session_set_cookie_params(['secure'=>true,'httponly'=>true,'samesite'=>'Lax'])` before `session_start()`. (`session.sid_length`/`sid_bits_per_character` deprecated in 8.4 — keep defaults.)
- Fixation: no `session_regenerate_id(true)` after login/privilege change → add; logout → `$_SESSION = []`, `session_destroy()`, expire cookie.
- `setcookie($n, $v)` without options → `setcookie($n, $v, ['expires'=>…, 'path'=>'/', 'secure'=>true, 'httponly'=>true, 'samesite'=>'Lax'])` (7.3+).
- Laravel `config/session.php`: `secure` (`SESSION_SECURE_COOKIE=true`), `http_only => true`, `same_site => 'lax'`; `$request->session()->regenerate()` after `Auth::attempt()`, `invalidate()` + `regenerateToken()` on logout; review `EncryptCookies::except`.
- Symfony: `framework.session.cookie_secure: auto`, `cookie_samesite: lax`; `security.firewalls.*.session_fixation_strategy` not `none`.
- JWT: `firebase/php-jwt` v6+ `JWT::decode($jwt, new Key($key, 'RS256'))` (v5 `JWT::decode($jwt, $key, ['HS256','RS256'])` → algorithm confusion; upgrade); `lcobucci/jwt` → `$validator->assert($token, new SignedWith($signer, $key), new StrictValidAt($clock), new IssuedBy(…), new PermittedFor(…))` (parsing alone verifies nothing); weak/hard-coded `JWT_SECRET`.
- Password reset/remember-me tokens from `md5(email . time())` → `random_bytes`, stored hashed, expiring; reset URLs built from `HTTP_HOST` → configured `APP_URL`/trusted hosts.

## Authentication & access control mechanisms
- Raw PHP: auth check missing on some scripts, or `header('Location: /login');` without `exit;` (script keeps executing) → central bootstrap/front controller check + `exit`. grep: `header\(\s*['"]Location` lines not followed by `exit|die`.
- Laravel: routes outside `Route::middleware(['auth'])->group(…)` / `auth:sanctum`; authorization via Policies/Gates (`$this->authorize('update', $post)`, `Gate::allows`, `can:` middleware, `@can`); FormRequest `authorize()` returning `true` blindly; IDOR `Post::find($id)` → `$request->user()->posts()->findOrFail($id)` or policy; scoped route bindings (`->scopeBindings()`).
- Mass assignment: `Model::create($request->all())`, `->fill($request->all())`, `->update($request->all())`, `$guarded = []`, `Model::unguard()` → `$fillable` without `is_admin`/`role`/`user_id` + `$request->validated()`.
- Symfony: `access_control` (first match wins; regex anchors `^/admin`), `#[IsGranted('ROLE_ADMIN')]`, `denyAccessUnlessGranted('EDIT', $obj)` + Voters; firewalls with `security: false`; `PUBLIC_ACCESS` scope.
- WordPress: `is_admin()` used as authorization (only means "admin screen") → `current_user_can('capability', $id)`; `wp_ajax_nopriv_*`/`admin_post_nopriv_*` handlers are unauthenticated; `admin_init` also fires for unauthenticated `admin-ajax.php`; `register_rest_route` with `'permission_callback' => '__return_true'` or missing → real capability check.
- Brute force: Laravel `throttle:` middleware/`RateLimiter`, Symfony `login_throttling`; generic login error messages.

## CSRF / CORS / security headers
- Laravel: `ValidateCsrfToken` (11+) / `VerifyCsrfToken` in `web` group, `@csrf` in forms; review `$except`/`validateCsrfTokens(except: …)`; state changes on GET routes; `config/cors.php` `allowed_origins => ['*']` with `supports_credentials => true` → explicit origins.
- Symfony: `framework.csrf_protection: true`, form `csrf_protection` option not disabled, manual `$this->isCsrfTokenValid('delete'.$id, $request->request->get('_token'))`; stateless CSRF (7.2+) configured for the right routes; `nelmio/cors-bundle` `allow_origin: ['*']` + `allow_credentials: true` → allowlist; headers via `nelmio/security-bundle`.
- WordPress: `wp_nonce_field()`/`check_admin_referer()`/`check_ajax_referer()`; `wp_verify_nonce()` result unchecked (returns false, doesn't die) → check; nonces are not authorization → also `current_user_can()`.
- Raw PHP: synchronizer token (`bin2hex(random_bytes(32))` in session, `hash_equals`) + `SameSite` cookies.
- Headers: CSP, HSTS, `X-Content-Type-Options: nosniff`, `frame-ancestors`/`X-Frame-Options`; `expose_php=Off` / `header_remove('X-Powered-By')`.

## Error handling & logging
- `display_errors=On`, `display_startup_errors=On`, `ini_set('display_errors', '1')`, `error_reporting(0)` hiding problems → production: `display_errors=Off`, `log_errors=On`, `error_reporting=E_ALL`, `html_errors=Off`.
- Laravel `APP_DEBUG=true` in production (Ignition/stack pages leak env and secrets; old Ignition CVE-2021-3129) → `APP_DEBUG=false`, `APP_ENV=production`; Symfony `APP_ENV=dev`/`APP_DEBUG=1` exposes `/_profiler` → prod env, profiler bundle dev-only; WordPress `WP_DEBUG_DISPLAY`/`WP_DEBUG_LOG` → `wp-content/debug.log` is web-readable → custom log path.
- Leftover `phpinfo()`, `var_dump()`, `print_r()`, `dd()`, `dump()`; `@` error suppression around security checks; empty `catch (\Throwable $e) {}`; `$e->getMessage()` returned to clients.
- Logging secrets: `Log::info($request->all())` → `$request->except(['password', 'token'])`; model `$hidden` for serialization; Monolog processors for redaction; keep `LineFormatter` without inline line breaks (log injection).

## Secrets & configuration
- `.env`, `.git/`, `composer.*`, `vendor/`, `storage/logs`, `*.sql`, `*.bak` reachable because docroot is the project root → docroot = `public/`; deny dotfiles.
- Committed `.env`/`.env.local`, real keys in `.env.example`; leaked/weak `APP_KEY` (Laravel), `APP_SECRET` (Symfony), Symfony vault decrypt key `config/secrets/prod/prod.decrypt.private.php` committed, WordPress `AUTH_KEY…NONCE_SALT` left as `put your unique phrase here` → rotate and store outside VCS.
- Hard-coded credentials in `config/*.php`; `env()` called outside config files (returns `null` after `config:cache` → fail-open checks) → `config('x')`.
- php.ini hardening: `allow_url_include=Off`, `allow_url_fopen=Off` if unused, `expose_php=Off`, `disable_functions` (defense in depth), `open_basedir`, `upload_max_filesize`/`post_max_size`, `cgi.fix_pathinfo=0`, `session.*` above.

## Concurrency
- Parallel requests (PHP-FPM workers) racing on balances/coupons/stock/rate limits: read-check-write → `DB::transaction()` + `->lockForUpdate()`, Doctrine `LockMode::PESSIMISTIC_WRITE` or `#[ORM\Version]` optimistic locking, atomic `UPDATE … SET stock = stock - 1 WHERE stock > 0`, unique constraints; Laravel `Cache::lock()`, Symfony Lock component.
- Laravel non-file session drivers don't lock → session races (`->block()` on routes).
- Files: `file_exists()` then `fopen()` → `fopen($f, 'x')`; `file_put_contents($f, $d, LOCK_EX)`/`flock()`.
- Persistent runtimes (Octane/Swoole/RoadRunner/FrankenPHP worker mode): static properties/singletons holding request or user data leak across requests → reset per request, don't inject `Request` into singletons.

## Memory safety / native interop
- PHP code is memory-safe; memory bugs live in the engine and extensions (unserialize, phar, mbstring, GD/Imagick, libxml) → keep PHP and extensions patched.
- `FFI` (`FFI::cdef`, `FFI::load`) reachable from web requests (`ffi.enable=true`) → keep default `ffi.enable=preload`; native code under c-cpp profile; custom extensions (`config.m4`, `*.c`) → c-cpp profile.
- DoS: catastrophic regex (`pcre.backtrack_limit`, check `preg_last_error()`), `str_repeat`/`range` with user sizes, `json_decode` depth, `max_input_vars`, `memory_limit`, `max_execution_time`.

## Dependency & build security
- `composer audit` (runs advisories check; also after `update`/`require`), `composer outdated --direct`; `roave/security-advisories: dev-latest` in `require-dev` to block known-vulnerable versions; abandoned packages flagged by Composer.
- `composer.lock` not committed for applications → commit; `"minimum-stability": "dev"` without `"prefer-stable": true`; custom `repositories` (`vcs`, `path`, `artifact`, `package`) and `"secure-http": false` → HTTPS + trusted sources (dependency confusion).
- `config.allow-plugins` set to `true` for all → explicit allowlist (plugins run code); `scripts` (`post-install-cmd`, `post-update-cmd`) executing remote code.
- Deploy with `composer install --no-dev --optimize-autoloader`; `vendor/` must not be web-accessible (e.g. old PHPUnit `eval-stdin.php`, CVE-2017-9841).
- WordPress core/plugins/themes outdated or nulled (pirated) plugins; abandoned plugins → update/remove.
- EOL PHP runtime (≤ 8.1) in Dockerfile/`composer.json` `"php"` constraint/platform config → upgrade.
