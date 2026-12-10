---
language: Generic (fallback for languages without a profile)
aliases: ["*"]
frameworks: [any]
---

# Generic - security profile (fallback)

> **Note:** version-specific facts (defaults, API availability, support dates) were written without a live check — verify them against the project's dependency versions before relying on them.

Use this file when no language profile matches: Go, Rust, PHP, Ruby, C/C++, Elixir, Scala, Swift, Dart, Lua, shell, etc.
It tells you how to derive the dangerous-sink list for an unknown stack, and gives cross-language API name patterns.
Notation: `dangerous → safe (note)`. All regexes are case-insensitive ERE starting points: confirm every hit by reading the code.

## Conventions & tooling
- Identify the stack:
  - Count file extensions, then read manifests and lockfiles: `go.mod`, `Cargo.toml`/`Cargo.lock`, `composer.json`/`composer.lock`, `Gemfile`/`Gemfile.lock`, `mix.exs`, `build.sbt`, `pubspec.yaml`, `Package.swift`, `CMakeLists.txt`, `Makefile`, `meson.build`, `*.cabal`/`stack.yaml`, `deno.json`, `*.tf`, `Dockerfile`, `.github/workflows/*.yml`.
  - CI files usually contain the real build/test commands.
- Typical commands (only run them if the toolchain is present):

  | Ecosystem | Test / lint |
  |---|---|
  | Go | `go test ./...`, `go vet ./...` |
  | Rust | `cargo test`, `cargo clippy` |
  | PHP | `composer test`, `vendor/bin/phpunit` |
  | Ruby | `bundle exec rspec`, `bundle exec rake test` |
  | Elixir | `mix test` |
  | Scala | `sbt test` |
  | Dart/Flutter | `dart test`, `flutter test` |
  | Swift | `swift test` |
  | C/C++ | `ctest`, `make test`, `meson test` |
- Offline security tools: use only if installed; never install.
  - Go: `gosec ./...`, `govulncheck ./...` (needs the vuln DB).
  - Ruby: `brakeman`, `bundle audit check`.
  - PHP: `composer audit`, `phpstan`/`psalm --taint-analysis`.
  - Rust: `cargo audit`, `cargo geiger`.
  - Elixir: `mix sobelow`, `mix deps.audit`.
  - C/C++: `cppcheck`, `clang-tidy`, `flawfinder`, `-fsanitize=address,undefined` test builds.
  - Any language: `semgrep` (local rules), `gitleaks`, `trufflehog`, `osv-scanner scan source -r .`, `trivy fs .`, `hadolint`, `checkov`/`tfsec`.
- Recipe for deriving the sink list of an unknown stack:
  1. List imports and dependencies: `grep -rhoE '^\s*(import|from|require|use|using|include|#include|extern crate|alias)\b.*' | sort | uniq -c | sort -rn`, plus the manifest dependency lists.
  2. Classify each library as an interpreter or a boundary: DB driver/ORM, shell/process, eval/reflection/dynamic loading, template engine, serializer (XML/YAML/binary/typed JSON), filesystem, HTTP client, crypto/TLS, auth/session/JWT, logging, IPC/FFI.
  3. For each library, find the APIs that take code, queries, paths, URLs or type names as strings. Note their safe variant (parameters, argv arrays, allowlists) and insecure defaults (autoescape off, entity resolution on, cert verification off). Read vendored or installed sources (`vendor/`, `node_modules/`, `~/.cargo/registry`, `~/go/pkg/mod`, `site-packages`) or bundled docs; don't fetch anything.
  4. Treat project-internal wrappers (`db.run(sql)`, `exec_cmd(s)`, `render(tpl)`) as sinks and trace their callers.
  5. Trace sources to sinks across layers. Record each sanitizer/validator and whether it fits the sink context.
  6. Grep the opt-out vocabulary: `unsafe|insecure|dangerous|raw|bypass|disable|skip|exempt|trust_?all|no_?verify|allow_?all|permit_?all|debug|noescape|safe\(|html_safe|verify\s*=\s*(false|0)`.
- Cross-language sink categories:

| Category | Typical API names (examples across languages) | Safe pattern |
|---|---|---|
| OS command | `system`, `exec*`, `popen`, `spawn`, `shell_exec`, `passthru`, `proc_open`, backticks, `Process`, `ProcessBuilder`, `Command::new`, `exec.Command`, `Open3`, `os.system`, `subprocess` | argv array, no shell, fixed binary, `--`, allowlist |
| SQL | `query`, `execute`, `exec`, `raw`, `rawQuery`, `prepare` with concatenation, `whereRaw`, `DB::raw`, `fragment`, `sqlx::query(&format!)`, `Sprintf` + `db.Query` | placeholders/bind params, ORM query builder, identifier allowlist |
| NoSQL / LDAP / XPath | `find`, `aggregate`, `$where`, `$ne`, `BsonDocument.Parse`, `ldap_search`, `xpath(` with concatenation | typed filters, primitives only, filter escaping, XPath variables |
| Code eval | `eval`, `exec`, `Function`, `compile`, `instance_eval`, `send`, `constantize`, `Code.eval_string`, `loadstring`, `create_function`, `assert` (PHP < 8), `include $var` | remove; dispatch maps; allowlisted names |
| Template (SSTI) | `render_template_string`, `Template(user)`, `Liquid::Template.parse(user)`, `twig createTemplate`, `text/template` with user templates, `ERB.new(user)` | fixed template files, user data only in context |
| Raw HTML output | `innerHTML`, `html_safe`, `raw`, `\|safe`, `\|raw`, `{!! !!}`, `<%==`, `{{{ }}}`, `template.HTML(x)`, `PreEscaped`, `Phoenix.HTML.raw`, `echo $_GET` | auto-escaping templates, context-aware encoders, HTML sanitizer |
| Deserialization | `unserialize`, `Marshal.load`, `YAML.load`/`unsafe_load`, `pickle.loads`, `readObject`, `binary_to_term`, `gob`/`bincode` into trait objects, `Oj.load` (object mode), `phar://` | JSON + schema, safe loaders, class allowlists |
| XML (XXE) | `LIBXML_NOENT`, `XML_PARSE_NOENT`, `XML_PARSE_DTDLOAD`, `simplexml_load_string`, `DOMDocument::loadXML`, `Nokogiri::XML` + `noent`, `REXML` | DTD off, no external entities, entity limits |
| Files / paths | `open`, `fopen`, `File.read`, `file_get_contents`, `include`/`require`, `send_file`, `filepath.Join`, `Path::join`, `os.Open`, `extract`/`unzip` | base dir + canonicalize + prefix check, random names, `os.Root`/`openat2` |
| SSRF | `http.Get`, `curl_exec`, `file_get_contents($url)`, `URI.open`, `Net::HTTP`, `reqwest::get`, `HTTPoison.get`, `URLSession` | host/scheme allowlist, IP check after DNS, no redirects |
| TLS verify off | `InsecureSkipVerify`, `CURLOPT_SSL_VERIFYPEER => false`, `verify_peer => false`, `VERIFY_NONE`, `danger_accept_invalid_certs`, `SSL_VERIFY_NONE`, `-k`/`--insecure` | default verification, custom CA bundle |
| Weak crypto / RNG | `md5`, `sha1`, `DES`, `RC4`, `ECB`, static IV, `rand()`, `mt_rand`, `math/rand`, `Random`, `srand(time)` | AEAD (AES-GCM/ChaCha20-Poly1305), CSPRNG |
| Password storage | `md5($pw)`, `sha1`, `sha256(pw)`, plaintext compare with `==` | argon2id/bcrypt/scrypt/PBKDF2 + constant-time verify |
| AuthN/Z opt-outs | `skip_before_action`, `withoutMiddleware`, `permit_all`, `AllowAnonymous`, `public` route lists, missing middleware on a router group | deny by default + explicit public list |
| CSRF/CORS | `protect_from_forgery` missing, `VerifyCsrfToken::$except`, `Access-Control-Allow-Origin: *` + credentials, reflected `Origin` | framework CSRF on, exact origin allowlist |
| Debug / errors | `APP_DEBUG=true`, `display_errors=On`, `consider_all_requests_local`, `gin.DebugMode`, `debug_errors: true`, stack traces in responses | prod config, generic errors |
| Memory (native) | `gets`, `strcpy`, `strcat`, `sprintf`, `scanf("%s")`, `memcpy` with unchecked length, `alloca`, `printf(user)`, Rust `unsafe`, Go `unsafe.Pointer`/cgo | bounded APIs, checked arithmetic, safe abstractions |

- Ready-to-use grep patterns (`grep -rnEi` or `rg -n -i`; tune per codebase):
```
os_command    \b(system|exec[lv]?[pe]?|popen|proc_open|shell_exec|passthru|spawn|execFile|ProcessBuilder|Process\.Start|subprocess|os\.system|Command::new|exec\.Command|Open3|IO\.popen|Kernel\.(system|exec)|`[^`]*\$)
sql_concat    (select|insert|update|delete|where|order by)[^;\n]*("|')\s*(\+|\.|\|\||<>)|(sprintf|format|Sprintf|format!)\s*\(\s*["'](select|insert|update|delete)|\b(raw|whereRaw|DB::raw|fragment|rawQuery|query|execute|exec)\s*\(\s*[^"'),]*(\+|\$\{|#\{|%s|\{\}|\.\s*\$)
nosql_ldap    \$where|\$ne|\$gt|\$regex|\$function|BsonDocument\.Parse|ldap_search|ldap\.search|DirectorySearcher|xpath\(
code_eval     \b(eval|exec|instance_eval|class_eval|module_eval|constantize|safe_constantize|public_send|send|create_function|loadstring|dofile|Code\.eval_string|Function)\s*\(|\binclude(_once)?\s*\(?\s*\$|\brequire(_once)?\s*\(?\s*\$
ssti          render_template_string|from_string|Template\.parse|createTemplate|ERB\.new|Liquid::Template|template\.New\([^)]*\)\.Parse\(\s*[a-z]|Handlebars\.compile|renderString
raw_html      innerHTML|outerHTML|document\.write|html_safe|\braw\(|\|\s*(safe|raw)\b|\{!!|<%==|\{\{\{|template\.(HTML|JS|URL)\(|PreEscaped|dangerouslySetInnerHTML|v-html|echo\s+\$_(GET|POST|REQUEST|COOKIE)|print\s+\$_(GET|POST)
deserialize   unserialize|Marshal\.load|YAML\.(load|unsafe_load)|yaml\.load|unsafe_load|pickle\.loads?|readObject|ObjectInputStream|BinaryFormatter|TypeNameHandling|binary_to_term|Oj\.load|phar://|jsonpickle|node-serialize
xml_xxe       LIBXML_NOENT|XML_PARSE_NOENT|XML_PARSE_DTDLOAD|loadXML|simplexml_load|Nokogiri::XML|REXML|DocumentBuilderFactory|XmlReader|lxml|etree|DtdProcessing|noent
file_path     \b(fopen|open|readFile|writeFile|file_get_contents|file_put_contents|File\.(read|open|write)|os\.(Open|Create|ReadFile)|ioutil\.ReadFile|send_file|sendFile|filepath\.Join|Path::new|unlink|rmdir|extractall|ZipFile|tar\.extract)\b
ssrf          \b(http\.(Get|Post|NewRequest)|curl_exec|curl_init|file_get_contents\s*\(\s*\$|URI\.open|open-uri|Net::HTTP|reqwest::|HTTPoison|Req\.get|URLSession|fetch|axios|requests\.(get|post)|urlopen|HttpClient)\b
tls_off       InsecureSkipVerify|SSL_VERIFYPEER|SSL_VERIFYHOST|verify_peer|VERIFY_NONE|SSL_VERIFY_NONE|danger_accept_invalid|rejectUnauthorized\s*:\s*false|verify\s*=\s*False|CERT_NONE|TrustAll|HostnameVerifier|ServerCertificateCustomValidationCallback|--insecure|\bcurl\b[^\n]*\s-k\b
weak_crypto   \b(md5|sha1|des|3des|rc4|blowfish)\b|ECB|createCipher\(|mcrypt_|openssl_encrypt\([^)]*ecb|iv\s*=\s*["'0]
weak_random   \b(rand|srand|mt_rand|lcg_value|uniqid|Math\.random|math/rand|random\.(random|randint|choice)|new Random\(|Random\.new|rand::random)\b
secrets       (password|passwd|pwd|secret|api[_-]?key|access[_-]?key|private[_-]?key|client[_-]?secret|token)\s*[:=]\s*["'][^"']{6,}|-----BEGIN [A-Z ]*PRIVATE KEY-----|AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{36}|xox[abprs]-|sk_live_|AIza[0-9A-Za-z_-]{35}
jwt           jwt\.decode|ParseUnverified|parseUnsecured|verify_signature|alg["']?\s*:\s*["']none|ignoreExpiration|JWT\.decode\([^)]*(nil|false)|decode\([^)]*verify\s*=\s*False
authz_optout  permitAll|AllowAnonymous|skip_before_action|skip_authorization|withoutMiddleware|csrf_exempt|login_not_required|@Public|AllowAny|auth\s*[:=]\s*false
csrf_cors     csrf[^\n]*(disable|false|exempt|skip)|verify_authenticity_token|VerifyCsrfToken|Access-Control-Allow-Origin|AllowAnyOrigin|allow_origins|origin:\s*(true|\*)|Allow-Credentials
debug_errors  DEBUG\s*=\s*True|APP_DEBUG\s*=\s*true|display_errors|consider_all_requests_local\s*=\s*true|gin\.DebugMode|debug_errors:\s*true|printStackTrace|err\.stack|traceback|stack_trace|phpinfo\(
native_mem    \b(gets|strcpy|strcat|sprintf|vsprintf|scanf|sscanf|strncpy|memcpy|memmove|alloca|realpath)\s*\(|printf\s*\(\s*[a-z_]+\s*\)|\bunsafe\s*\{|unsafe\.Pointer|import "C"|from_raw_parts|transmute|get_unchecked
redirect      redirect(_to)?\s*\(\s*(params|request|\$_GET|req\.)|header\s*\(\s*["']Location:\s*["']?\s*\.\s*\$|http\.Redirect\([^)]*r\.(URL|Form)|Location:\s*\$
```

## Sources (untrusted input)
- HTTP request data: query, path params, body (form/JSON/XML/multipart), headers (incl. `Host`, `X-Forwarded-*`, `Referer`), cookies, uploaded file names and content.
  - PHP: `$_GET`, `$_POST`, `$_REQUEST`, `$_COOKIE`, `$_FILES`, `$_SERVER['HTTP_*']`, `php://input`.
  - Ruby/Rails: `params`, `request.*`, `cookies`.
  - Go: `r.URL.Query()`, `r.FormValue`, `r.PathValue`, `r.Header`, `json.NewDecoder(r.Body)`; gin `c.Query|Param|PostForm|ShouldBind`.
  - Rust: axum/actix extractors `Query<T>`, `Path<T>`, `Json<T>`, `Form<T>`, `HeaderMap`.
  - Elixir/Phoenix: `conn.params`, `conn.req_headers`.
- Find entry points: `route|router|Route\(|@(Get|Post|Put|Delete|Patch)|HandleFunc|Handle\(|\.(get|post|put|delete|patch)\(|get\s+['"]/|post\s+['"]/|scope\s+"/|resources\s+:|#\[(get|post|put|delete)\(|web::(get|post)|Router::new`.
- Other inputs: CLI args/argv, env vars, config files writable by others, stdin, sockets/RPC/gRPC, message queues, webhooks, scheduled jobs reading external data, file imports (CSV/XML/archives), IPC/intents, DB rows written by other users (second order), third-party API responses, deserialized blobs (cookies, caches).

## Input validation
- Locate the validation layer: schema/struct validators (Go `go-playground/validator` tags, Rust `serde` + `validator`, Laravel `$request->validate([...])`/FormRequest, Rails strong params `params.require(:x).permit(...)`, Phoenix `Ecto.Changeset.cast/validate_*`).
- Rules:
  - Validate server-side at entry with allowlists (type, length, range, charset/format), reject on failure, and canonicalize/decode first.
  - Validation never replaces sink-specific defenses (parameterization, encoding).
- Regex semantics differ by language:
  - Partial match by default: JS `test`, Go `MatchString`, PHP `preg_match` without anchors, Python `re.match` (start only).
  - Ruby `^`/`$` are line anchors → `\A...\z`.
  - Backtracking engines (PCRE, Ruby, Java, .NET, JS) can ReDoS; RE2-style engines (Go `regexp`, Rust `regex`) cannot.
- Mass assignment → explicit permit lists: Rails `permit!`, Laravel `$guarded = []`/`Model::unguard()`/`$request->all()` into `create`/`fill`, Go binding into DB structs, `serde` structs that include `is_admin`/`owner_id`.
- Type juggling: PHP `==` (`"0e123" == "0"`, `0 == "abc"` before PHP 8) → `===`, `hash_equals`; JSON numbers/arrays where strings are expected → strict decoding (`DisallowUnknownFields` in Go).

## SQL / NoSQL
- Go `db.Query(fmt.Sprintf("... %s", x))` / `"..." + x` → `db.Query("... WHERE id = $1", x)` (`?` for MySQL/SQLite); GORM `db.Where(fmt.Sprintf(...))`, `db.Raw(concat)`, `Order(userInput)` → `db.Where("name = ?", x)`, allowlisted order columns.
- Rust `sqlx::query(&format!(...))` → `sqlx::query!("... $1", x)` / `.bind(x)`; Diesel `sql_query(format!)` → `.bind::<Text, _>(x)`.
- PHP:
  - `mysqli_query($c, "..." . $x)`, `$pdo->query("... $x")` → `$pdo->prepare('... ?')` + `execute([$x])` with `PDO::ATTR_EMULATE_PREPARES => false`.
  - Laravel `DB::raw($x)`, `whereRaw("... $x")`, `orderByRaw` → bindings array.
  - Doctrine DQL concatenation → `setParameter`.
- Ruby/Rails: `where("name = '#{x}'")`, `find_by_sql("...#{x}")`, `order(params[:sort])`, `pluck(params[:col])`, `Arel.sql(user)` → `where(name: x)`, `where("name = ?", x)`, `sanitize_sql_*`, allowlisted sort keys.
- Elixir/Ecto: `Ecto.Adapters.SQL.query(Repo, "..." <> x)`, `fragment("... #{x}")` → `fragment("lower(?)", ^x)`, pinned `^x` params.
- C/C++: `sqlite3_exec` with `sprintf`-built SQL → `sqlite3_prepare_v2` + `sqlite3_bind_*`; libpq `PQexec(concat)` → `PQexecParams`.
- NoSQL operator injection: user objects merged into Mongo filters (`$ne`, `$gt`, `$regex`, `$where`) → cast to primitives. LDAP filters → RFC 4515 escaping. XPath → variables.
- Least-privilege DB accounts (no DDL/superuser at runtime).

## OS command execution
- Shell invocation with interpolation → argv arrays without a shell, fixed executable, `--` before user args, allowlisted values:
  - Go `exec.Command("sh", "-c", x)` → `exec.Command("git", "log", "--", x)`.
  - Rust `Command::new("sh").arg("-c").arg(x)` → `Command::new("git").args(["log", "--", &x])`.
  - PHP `system/exec/shell_exec/passthru/popen/proc_open`, backticks → `proc_open([...array...])` (PHP 7.4+), else `escapeshellarg` per argument (never `escapeshellcmd` alone).
  - Ruby `system("cmd #{x}")`, backticks, `%x{}`, `Open3.capture2("cmd #{x}")`, `IO.popen(str)`, `Kernel#open("|...")` → `system("cmd", x)`, `Open3.capture2("cmd", x)`.
  - C `system()`/`popen()` → `posix_spawn`/`execve` with argv.
  - Shell scripts: unquoted `$var`, `eval "$x"` → quote `"$var"`, no `eval`.
- Option injection (`-o`, `--upload-pack=`), env injection (`LD_PRELOAD`, `PATH`), and argument files (`@file`) also matter.

## Code evaluation / expression languages / templates (SSTI)
- Dynamic code → dispatch tables/allowlists; never evaluate input:
  - PHP `eval`, `assert($str)` (PHP < 8), `create_function`, `preg_replace` `/e` (old), `include`/`require` with variables (LFI/RFI; `allow_url_include`), variable functions `$f()`, `call_user_func($user)`.
  - Ruby `eval`, `instance_eval`, `send(params[:m])`, `public_send`, `constantize`, `Object.const_get(user)`.
  - Elixir `Code.eval_string`; Lua `load`/`loadstring`/`dofile`; shell `eval`; Go `plugin.Open(user)`.
- Templates from user input → fixed template files, user data only as context; sandboxed engines (Liquid) only for intended user templating, kept patched. Engines: Twig `createTemplate($user)`, ERB `ERB.new(user).result`, Go `template.New(...).Parse(userString)` (exposes methods of passed data), Liquid with custom filters, Jinja-like engines.

## Deserialization
- Native object deserializers on untrusted data → JSON + schema/struct decoding, safe loaders, class allowlists:
  - PHP `unserialize($x)` → `json_decode`, or `unserialize($x, ['allowed_classes' => false])`. `phar://` stream wrappers in file functions trigger metadata deserialization (PHP < 8) → block wrappers.
  - Ruby `Marshal.load`, `YAML.load` (Psych < 4), `YAML.unsafe_load`, `Oj.load` (object mode) → `YAML.safe_load`, `JSON.parse`.
  - Elixir/Erlang `:erlang.binary_to_term(x)` → `binary_to_term(x, [:safe])`, and still avoid it on untrusted data.
  - Rust `serde` with closed types is fine; `typetag`/`erased_serde` registries need review. Go `encoding/gob`/`json` into concrete types is fine; `interface{}` + type registries need review.
- Signed blobs (cookies, cache) must be verified (HMAC) before deserialization, with a secret key that is not hard-coded.

## XML parsing (XXE)
- PHP: `LIBXML_NOENT`, `LIBXML_DTDLOAD` flags with `simplexml_load_string`/`DOMDocument::loadXML` → omit the flags (libxml ≥ 2.9 doesn't load external entities by default); `libxml_disable_entity_loader` is deprecated in PHP 8.
- C libxml2: `XML_PARSE_NOENT|XML_PARSE_DTDLOAD|XML_PARSE_HUGE` → omit; use `xmlCtxtReadMemory` with safe options.
- Ruby: Nokogiri `Nokogiri::XML(x) { |c| c.noent }` / `DTDLOAD` → default (`NONET`); REXML → entity expansion limits (keep current).
- Go `encoding/xml` and Rust `quick-xml`/`roxmltree` don't process external entities (safe from XXE); still cap input size.
- XSLT from users → never. SVG/Office files (XML inside zip) → same parser hardening.

## Output encoding / XSS
- Raw output constructs → auto-escaping engines, context-specific encoding (HTML body, attribute, JS string, URL, CSS), and a real HTML sanitizer for rich text:
  - PHP `echo $x` → `htmlspecialchars($x, ENT_QUOTES | ENT_HTML5, 'UTF-8')`; Twig `|raw`, Blade `{!! !!}` → `{{ }}`.
  - Rails: `html_safe`, `raw`, `<%== %>` → `<%= %>` (auto-escaped) / `sanitize` with an allowlist; `link_to user_url` with `javascript:` → scheme check.
  - Go: `text/template` for HTML (no escaping) → `html/template`; `template.HTML(x)`/`template.JS(x)` casts bypass escaping.
  - Rust: askama/tera `|safe`, maud `PreEscaped(x)`, manual `format!` HTML. Phoenix: `raw/1`, `Phoenix.HTML.raw`.
- `Content-Type` must match: JSON responses as `application/json`, plus `X-Content-Type-Options: nosniff`.
- Open redirects (`redirect_to params[:url]`, `header("Location: " . $_GET['u'])`, `http.Redirect(w, r, r.FormValue("next"), ...)`) → relative-path or host allowlist.

## Files & paths (traversal, upload)
- Path joining with input → canonicalize, then check the prefix:
  - Go `filepath.Join(base, x)` → `os.Root`/`os.OpenInRoot` (Go 1.24+), or `filepath.Rel` + reject `..`; `http.ServeFile(w, r, userPath)` → `http.FileServer(http.Dir(root))`.
  - Rust `base.join(x)` (absolute `x` replaces base) → `canonicalize()` + `starts_with(base)`.
  - PHP `file_get_contents($x)` (also `php://`, `phar://`, `http://` wrappers) → `realpath` + prefix check + no wrappers; `include $x` → allowlist.
  - Ruby `File.join(base, params[:f])`, `send_file params[:f]` → `File.expand_path` + `start_with?`, `ActiveStorage`.
  - C: `realpath()` + prefix check, or `openat2(..., RESOLVE_BENEATH)`; beware TOCTOU between check and open.
- Uploads: server-generated names, size limits, magic-byte type checks, storage outside webroot and non-executable (no `.php` in upload dirs), `Content-Disposition: attachment`.
- Archives: Zip Slip and symlink entries → validate each entry path, reject links, cap sizes and entry counts.

## Outbound requests (SSRF)
- User-controlled URLs (Go `http.Get(u)`, PHP `curl_exec`/`file_get_contents($url)`, Ruby `URI.open(u)`/`Net::HTTP`, Rust `reqwest::get(u)`, Elixir `HTTPoison`/`Req`, Swift `URLSession`):
  - Allowlist scheme + host.
  - Resolve and block loopback/private/link-local/metadata IPs (`169.254.169.254`, `fd00::/8`), checking at connect time: Go `net.Dialer{Control: ...}`, curl `CURLOPT_OPENSOCKETFUNCTION`/`CURLOPT_RESOLVE` pinning.
  - Disable redirects (Go `CheckRedirect`, `CURLOPT_FOLLOWLOCATION` off, reqwest `redirect::Policy::none()`); restrict protocols (`CURLOPT_PROTOCOLS_STR "https"`).
- Ruby `Kernel#open(user)` and old `URI.open` accept `|cmd` (command execution) → `URI.parse(u).open` with validation, or `Net::HTTP`.
- Renderers (HTML→PDF, image processing, XML entities, SVG) fetch URLs implicitly.

## Cryptography & randomness
- Non-CSPRNG for secrets (Go `math/rand`, PHP `rand/mt_rand/uniqid/lcg_value`, Ruby `rand`/`Random`, C `rand()/srand(time(NULL))`) → Go `crypto/rand`, PHP `random_bytes/random_int`, Ruby `SecureRandom`, Rust `rand::rngs::OsRng`/`getrandom`, C `getrandom()`/`arc4random_buf`.
- Weak or misused ciphers (ECB, DES/3DES/RC4/Blowfish, static/reused IVs or nonces, CBC without MAC, `openssl_encrypt` without IV, PHP `mcrypt_*`) → AEAD (AES-256-GCM, ChaCha20-Poly1305) via high-level APIs: libsodium (`sodium_crypto_secretbox`, `crypto_aead_*`), Go `crypto/cipher.NewGCM`, Rust `aes-gcm`/`ring`, Ruby `OpenSSL::Cipher.new('aes-256-gcm')` + `auth_tag`.
- MD5/SHA-1 for integrity/signatures → SHA-256+. Secret comparison → constant-time: Go `subtle.ConstantTimeCompare`, PHP `hash_equals`, Ruby `ActiveSupport::SecurityUtils.secure_compare`, Rust `subtle`/`constant_time_eq`, C `CRYPTO_memcmp`.
- TLS verification off → default verification (TLS 1.2+), custom CA bundles instead of disabling:
  - Go `InsecureSkipVerify: true`, `MinVersion: tls.VersionTLS10`.
  - PHP `CURLOPT_SSL_VERIFYPEER => false`, `CURLOPT_SSL_VERIFYHOST => 0`, stream context `verify_peer => false`.
  - Ruby `verify_mode = OpenSSL::SSL::VERIFY_NONE`; Rust `danger_accept_invalid_certs(true)`.
  - C OpenSSL `SSL_VERIFY_NONE`, or a missing `SSL_set1_host`/`X509_VERIFY_PARAM_set1_host` (no hostname check).
  - Shell: `curl -k`, `wget --no-check-certificate`.

## Password hashing
- `md5($pw)`, `sha1`, unsalted `sha256`, custom schemes, `==` comparisons → argon2id/bcrypt/scrypt/PBKDF2 via:
  - PHP `password_hash($pw, PASSWORD_ARGON2ID|PASSWORD_DEFAULT)` + `password_verify`/`password_needs_rehash`.
  - Go `golang.org/x/crypto/bcrypt` / `argon2.IDKey`; Rust `argon2`/`password-hash` crates.
  - Ruby `bcrypt` (Rails `has_secure_password`); Elixir `Argon2`/`Bcrypt` (comeonin).
- Mind bcrypt's 72-byte limit, adequate cost (bcrypt ≥ 10–12; Argon2id memory ≥ 19 MiB), login throttling per account, and generic failure messages.

## Sessions, cookies & tokens (JWT)
- Session IDs from the framework (≥ 128-bit CSPRNG); cookies `Secure`, `HttpOnly`, `SameSite=Lax|Strict`, no `Expires` for session cookies; ID rotated on login/privilege change (PHP `session_regenerate_id(true)`, Rails `reset_session`, Phoenix `configure_session(renew: true)`); server-side invalidation on logout; idle/absolute timeouts.
- PHP ini: `session.cookie_secure=1`, `session.cookie_httponly=1`, `session.cookie_samesite=Lax`, `session.use_strict_mode=1`, `session.use_only_cookies=1`.
- Signed-cookie stores (Rails `CookieStore`, Phoenix, Go `securecookie`) need strong secrets that are not committed (`secret_key_base`, `config/master.key`); they can't be revoked → short lifetimes.
- JWT:
  - Verify the signature with a fixed algorithm allowlist and check `exp`/`iss`/`aud`. Flag `decode` without verification, `alg: none`, HS/RS confusion, `kid`/`jku` used to fetch arbitrary keys.
  - Go `jwt.ParseUnverified`, or a keyfunc that doesn't check `token.Method` → `jwt.Parse(t, kf, jwt.WithValidMethods([]string{"RS256"}))`.
  - PHP `firebase/php-jwt` → `JWT::decode($t, new Key($k, 'HS256'))`. Ruby `JWT.decode(t, nil, false)` → `JWT.decode(t, key, true, algorithm: 'RS256')`.
  - Store tokens in memory/sessionStorage or HttpOnly cookies + CSRF defense; keep them out of URLs.

## Authentication & access control mechanisms
- Build a route → guard matrix: list every route/handler, then the middleware/decorator/policy applied to it (router groups, inheritance, filters). Unguarded non-public routes are findings.
- Prefer deny by default with an explicit public list; check middleware order (auth before handlers, after body parsing as needed).
- Framework hooks:
  - Rails `before_action :authenticate_user!` + `skip_before_action` exceptions, Pundit `authorize`/`verify_authorized`, CanCanCan `load_and_authorize_resource`.
  - Laravel `->middleware('auth')`, `Gate`/`Policy` + `$this->authorize()`.
  - Go router groups (`r.Group(...).Use(auth)`, chi `r.With(auth)`).
  - Phoenix `pipe_through [:browser, :require_authenticated_user]`; Rust axum `route_layer(from_fn(auth))`.
- Object level (IDOR/BOLA): every handler taking an object ID must check owner/tenant against the server-side identity, or scope the query (`current_user.orders.find(id)`).
- Function level: admin routes need role checks server-side; UI hiding is not access control.
- Alternate paths: the same operation reachable via another route, API version, GraphQL resolver, websocket, or job must carry the same checks.
- Brute force: per-account throttling on login/OTP/reset (Rack::Attack, Laravel `throttle`, Go rate limiters).

## CSRF / CORS / security headers
- Cookie-authenticated state changes need CSRF protection:
  - Rails `protect_from_forgery with: :exception` (default in `ActionController::Base`); flag `skip_forgery_protection`/`skip_before_action :verify_authenticity_token`.
  - Laravel `VerifyCsrfToken` (`$except`); Phoenix `:protect_from_forgery` plug.
  - Go `gorilla/csrf`, `filippo.io/csrf`, or Go 1.25 `http.CrossOriginProtection` (Sec-Fetch-Site/Origin).
  - Generic: synchronizer/double-submit token + `SameSite`; GET never changes state.
- CORS: exact origin allowlist; never reflect `Origin` or allow `null` with credentials; anchored origin regexes; minimal methods/headers.
- Headers: CSP (no `unsafe-inline`/`unsafe-eval`), HSTS, `X-Content-Type-Options: nosniff`, `frame-ancestors`/`X-Frame-Options`, `Referrer-Policy`; strip version banners (`X-Powered-By`, `Server`). Also check reverse-proxy configs (nginx `add_header`, Apache `Header set`).

## Error handling & logging
- Debug modes in prod: PHP `display_errors=On`, `error_reporting` shown to users, `phpinfo()`; Laravel `APP_DEBUG=true` (Ignition); Rails `config.consider_all_requests_local = true` in `production.rb`; gin `gin.SetMode(gin.DebugMode)`, Go `net/http/pprof` exposed; Phoenix `debug_errors: true`; Rust `RUST_BACKTRACE` output returned to clients.
- Leaks: exception messages/stack traces/SQL in responses → generic messages + correlation IDs.
- Fail-closed: error paths in auth/crypto checks must deny (C/Go: ignored return values, `if err != nil { log; }` then continue; PHP `@` error suppression).
- Logs: no passwords/tokens/PII; neutralize CR/LF (log injection) or use structured logging; log security events (login failures, access denials).

## Secrets & configuration
- Grep the `secrets` pattern above plus files: `.env*`, `*.pem`, `*.key`, `*.p12`, `*.pfx`, `*.jks`, `id_rsa*`, `config/master.key`, `config/credentials*.yml.enc` + key, `wp-config.php`, `settings.php`, `docker-compose*.yml`, `*.tfvars`, `*.tfstate`, CI variables in YAML, notebook outputs.
- Patterns: hard-coded credentials and default fallbacks (`getenv("X") ?: "changeme"`, `os.Getenv` with defaults), secrets in client bundles/mobile apps, world-readable config files, debug endpoints, admin panels (`/admin`, `/phpmyadmin`, `/actuator`, `/debug/pprof`), sample/default accounts.
- Infra-as-code: public buckets, `0.0.0.0/0` ingress on admin ports, containers as root/privileged, `latest` tags.

## Concurrency
- Shared mutable state across requests/goroutines/threads:
  - Go maps without a mutex (fatal) and data races → `sync.Mutex`/`sync.Map`, `go test -race`.
  - Rust `unsafe impl Send/Sync`, `static mut`.
  - C pthreads without locks; PHP-FPM/Ruby shared caches.
- Check-then-act on DB rows → transactions with row locks (`SELECT ... FOR UPDATE`), atomic conditional updates, unique constraints, idempotency keys.
- File TOCTOU (`access()`/`stat()` then `open()`, `/tmp` predictable names) → `O_CREAT|O_EXCL`, `mkstemp`, `openat`, fd-based operations.
- Signal handlers calling non-async-signal-safe functions (C); goroutine leaks / unbounded worker pools (DoS).

## Memory safety / native interop
- C/C++: unsafe calls → bounded APIs:
  - `gets` → `fgets`; `strcpy`/`strcat` → `strlcpy`/`snprintf`; `sprintf`/`vsprintf` → `snprintf`; `scanf("%s")` → width-limited formats.
  - `strncpy` (may not NUL-terminate), `memcpy`/`memmove` with attacker lengths, `alloca`/VLAs with input sizes → bounds checks.
  - `printf(user)` (format string) → `printf("%s", user)`.
- C/C++ arithmetic and lifetime bugs:
  - `malloc(n * size)` overflow → `calloc`/checked multiply (`__builtin_mul_overflow`); signed/unsigned comparisons; off-by-one in loops.
  - Use-after-free/double free (pointer reused after `free`, missing `= NULL`), uninitialized reads, missing `realloc` failure handling.
- C/C++ hardening flags: `-D_FORTIFY_SOURCE=3 -fstack-protector-strong -fPIE -pie -Wl,-z,relro,-z,now -fstack-clash-protection`, `-Wall -Wextra -Wformat=2 -Wconversion`; test with ASan/UBSan/fuzzing (libFuzzer/AFL++). Prefer C++ RAII, `std::string`, `std::vector::at`, `std::span`, smart pointers.
- Rust: `unsafe` blocks need justification; review `from_raw_parts`, `transmute`, `get_unchecked`, `set_len`, `MaybeUninit`, FFI `extern "C"`, `Send`/`Sync` impls. Tools: `cargo geiger`, Miri. `panic!`/`unwrap()` on input → DoS.
- Go: `unsafe.Pointer`, `reflect.SliceHeader`, cgo (`import "C"`). Swift: `UnsafeMutablePointer`, `unsafeBitCast`. Zig: `@ptrCast`, disabled safety in ReleaseFast.
- Managed languages: memory risk sits in native extensions and FFI (PHP/Ruby C extensions, Python `ctypes`, JNI) and in resource exhaustion (unbounded allocations from input sizes, decompression bombs).

## Dependency & build security
- Audit with ecosystem tools when present (network may be required):
  - Go: `govulncheck ./...`; Rust: `cargo audit`; PHP: `composer audit`.
  - Ruby: `bundle audit check --update`; Elixir: `mix deps.audit`/`mix hex.audit`.
  - Any: `osv-scanner scan source -r .`, `trivy fs .`, `grype dir:.`.
- Lockfiles committed and enforced (`go.sum`, `Cargo.lock`, `composer.lock`, `Gemfile.lock`, `mix.lock`); pinned versions (no `*`, `latest`, branch refs, or git deps without commit hashes); `GOFLAGS=-mod=mod` or `replace` directives pointing to forks → review.
- Registries over `http://`, extra/private registries without scoping (dependency confusion), vendored copies of libraries with known CVEs (`vendor/`, `third_party/`, copied `.c`/`.js` files) → https, scoped sources, update vendored code.
- Build-time code execution (`build.rs`, `go generate`, Composer scripts, gem native extensions, Makefile `curl | sh`, Dockerfile `ADD <url>`) → review; CI secrets exposure (`pull_request_target`, untrusted inputs in `run:` steps).
- EOL runtimes (PHP < 8.2, Ruby < 3.3, Go older than the last two releases, distro base images past EOL) → flag as findings.
