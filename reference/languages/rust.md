---
language: Rust
aliases: [Rust, .rs, Cargo.toml, Cargo.lock, rust-toolchain.toml, build.rs]
frameworks: [Axum, Actix Web, Rocket, Warp, Poem, tower/tower-http, hyper, tonic, reqwest, sqlx, Diesel, SeaORM, rusqlite, tokio, serde, rustls, ring, aws-lc-rs, RustCrypto, jsonwebtoken, Askama, Tera, minijinja]
---

# Rust - security profile

> **Note:** version-specific facts (defaults, API availability, support dates) were written without a live check — verify them against the project's dependency versions before relying on them.

## Conventions & tooling
- Manifests: `Cargo.toml` (`[dependencies]`, `[features]`, `[profile.release]` — `overflow-checks`, `panic`, `debug-assertions`; `[lints]` table, Cargo 1.74+), `Cargo.lock` (commit for binaries), workspace `[workspace] members`, `rust-toolchain.toml`, `.cargo/config.toml` (`rustflags`, registries, `[source]` replacement), `build.rs` (runs at build time), `deny.toml` (cargo-deny), `clippy.toml`.
- Layout: `src/main.rs`/`src/lib.rs`/`src/bin/`, `tests/` (integration), `benches/`, `examples/`, `fuzz/` (cargo-fuzz), `migrations/` (sqlx/diesel), `.sqlx/` (offline query metadata).
- Commands: `cargo build`, `cargo test`, `cargo clippy --all-targets --all-features -- -D warnings`, `cargo fmt --check`, `cargo tree -d` / `cargo tree -i <crate>`. Offline-capable security tools (mention only): `cargo audit` (RustSec DB; `--no-fetch` with cached DB), `cargo deny check advisories bans sources licenses`, `cargo geiger` (unsafe usage), `cargo +nightly miri test` (UB in unsafe), `cargo fuzz run <target>`, `cargo vet`, `cargo auditable build`, nightly `-Zsanitizer=address|thread`.
- Security-relevant clippy lints: `unwrap_used`, `expect_used`, `panic`, `indexing_slicing`, `arithmetic_side_effects`, `cast_possible_truncation`, `cast_sign_loss`, `undocumented_unsafe_blocks`, `multiple_unsafe_ops_per_block`, `mem_forget`; crate-level `#![forbid(unsafe_code)]` or `[lints.rust] unsafe_code = "forbid"`.
- Edition 2024 (Rust 1.85+): `unsafe extern` blocks, `#[unsafe(no_mangle)]`, `unsafe_op_in_unsafe_fn` warns, `std::env::set_var`/`remove_var` are `unsafe`, references to `static mut` denied.

## Sources (untrusted input)
- Axum extractors: `Path<T>`, `Query<T>`, `Json<T>`, `Form<T>`, `HeaderMap`, `TypedHeader`, `Multipart`, `Bytes`/`String` body, `ConnectInfo<SocketAddr>`, `axum_extra` `CookieJar`.
- Actix: `web::Path`, `web::Query`, `web::Json`, `web::Form`, `web::Payload`/`Bytes`, `HttpRequest::headers()`, `req.cookie()`, `connection_info().realip_remote_addr()` (spoofable `Forwarded`/`X-Forwarded-For`), `actix_multipart::Multipart`.
- Rocket: route params `<id>`, `<path..>`, `Form<T>`, `Json<T>`, `&CookieJar`, custom `FromRequest` guards; Warp `warp::path::param`, `warp::query`, `warp::body::json`; tonic `Request<T>` + `metadata()`.
- Other: `std::env::args`, `std::env::var`, `std::io::stdin`, files, sockets (`TcpStream`, `UdpSocket`), message queues, DB rows (second-order), FFI callbacks, WASM host calls.

## Input validation
- Serde gives shape, not semantics → `validator` (`#[derive(Validate)]`, `#[validate(email, length(min = 1, max = 100))]`, call `.validate()` — Axum/Actix don't auto-run it; `axum-valid`, `actix-web-validator`), `garde`, or newtypes with `TryFrom` ("parse, don't validate").
- `#[serde(deny_unknown_fields)]` for strict DTOs; `#[serde(default)]` hiding missing required data.
- Body limits: Axum default 2 MB (`DefaultBodyLimit`) → flag `DefaultBodyLimit::disable()`/huge `max`; Actix `web::JsonConfig::default().limit(n)`, `PayloadConfig`; Rocket `limits` in `Rocket.toml`; raw hyper bodies → `http_body_util::Limited`; tower-http `RequestBodyLimitLayer`.
- `as` casts silently truncate/wrap (`len as u16`, `i64 as usize`) → `u16::try_from(x)?`, `checked_*`.
- `String::from_utf8_lossy` before security decisions (U+FFFD collisions) → strict `std::str::from_utf8`/`String::from_utf8`; Unicode normalization (`unicode-normalization`) before comparisons.
- `regex` crate is linear-time (no ReDoS) but set `RegexBuilder::size_limit` for user patterns; `fancy-regex` backtracks → `backtrack_limit`.

## SQL / NoSQL
- sqlx: `sqlx::query(&format!("… {}", x))`, `query_as(&format!(…))`, `sqlx::raw_sql(…)`, `QueryBuilder::push(user_str)` → `sqlx::query!("… WHERE id = $1", id)` (compile-time checked), `sqlx::query("… $1").bind(x)`, `QueryBuilder::push_bind(x)`; `AssertSqlSafe(…)` (sqlx ≥ 0.9 marker for dynamic SQL) → audit every use.
- Diesel: `diesel::sql_query(format!(…))`, `dsl::sql::<T>(&user)`, `.order(sql(…))` → typed DSL (`users.filter(name.eq(x))`) or `sql_query("… $1").bind::<Text, _>(x)`.
- SeaORM: `Statement::from_string(db, format!(…))`, `Expr::cust(format!(…))` → `Statement::from_sql_and_values(db, sql, [x.into()])`, `Expr::cust_with_values`.
- rusqlite: `conn.execute(&format!(…), [])`, `execute_batch(user)` → `conn.execute("… ?1", params![x])`; tokio-postgres `simple_query(user)`/`query(&format!(…), &[])` → `client.query("… $1", &[&x])`.
- Identifiers/ORDER BY → allowlist enum mapped to static strings.
- MongoDB: filters built from untrusted `serde_json::Value`/`Bson` (operator injection `$ne`, `$where`) → typed fields in `doc! { "user": name_string }`.

## OS command execution
- `Command::new("sh").arg("-c").arg(format!("… {x}"))`, `Command::new("cmd").args(["/C", …])`, `Command::new(user_program)` → `Command::new("/usr/bin/tool").arg("--").arg(x)` (argv, no shell), program allowlist; `env_clear()` + explicit `env()` in privileged code.
- Windows `.bat`/`.cmd` argument injection (BatBadBut, CVE-2024-24576) → toolchain ≥ 1.77.2 (`Command` now errors on unsafe args); avoid batch files with user arguments.
- Argument/option injection (`git`, `ssh`, `tar`, `curl` options) → `--` and value validation.
- `CommandExt::pre_exec` is `unsafe` (only async-signal-safe ops); shell-string crates (`run_script`, `sh -c` via `duct::cmd!("sh", "-c", …)`) → argv form (`xshell::cmd!` interpolates as separate args).

## Code evaluation / expression languages / templates (SSTI)
- No `eval`, but embedded engines run user code: `rhai`, `mlua` (`Lua::unsafe_new`, full `StdLib`), `rquickjs`/`boa`/`deno_core`, `evalexpr`, `wasmtime`/`wasmer` → sandbox: limited stdlib, `Engine::set_max_operations`/`set_max_call_levels`, WASM fuel/epoch + memory limits, no host functions with side effects.
- User-supplied templates: `Tera::one_off(user_tpl, …)`, `tera.add_raw_template(…, user)`, `handlebars.render_template(user_str, …)`, `minijinja::Environment::template_from_str(user)`/`render_str` → never compile user input; if required, minimal context + fuel (`minijinja` `set_fuel`).
- `libloading::Library::new(user_path)` (unsafe) → fixed, trusted paths.

## Deserialization
- Serde is data-only (no gadget chains) but enables DoS: `bincode` without size limit (`config::standard().with_limit::<N>()` in 2.x; `options().with_limit(n)` in 1.x), `rmp-serde`, `ciborium`, `postcard` length-prefix preallocation; `serde_json` recursion limit (128) disabled via `disable_recursion_limit` → keep; cap input bytes first.
- Deriving `Deserialize` directly on domain structs with privileged fields (`is_admin`, `owner_id`, enum variants like `Role::Admin`) → separate request DTOs (mass-assignment analogue); beware `#[serde(flatten)]`/`untagged` ambiguities.
- Zero-copy/raw: `rkyv::archived_root` (unchecked) / `access_unchecked` on untrusted bytes → `rkyv::access` with bytecheck validation; `mem::transmute`/`bytemuck::from_bytes` on network data → `bytemuck::try_from_bytes`, `zerocopy::FromBytes::read_from_bytes`.
- YAML: `serde_yaml` is archived/unmaintained (2024) and `serde_yml` has a RustSec advisory → maintained alternative vetted via `cargo deny`; cap size.
- Protobuf `prost::Message::decode` fine; tonic `max_decoding_message_size` (default 4 MB) — don't raise blindly.

## XML parsing (XXE)
- `quick-xml`, `roxmltree`, `xml-rs`, `xmlparser` do not fetch external entities → no XXE by default; `roxmltree::ParsingOptions { allow_dtd: true }` (internal entity expansion, bounded) only if needed; quick-xml custom entity resolvers must not read files/URLs.
- libxml2 bindings (`libxml`, `xmlsec`, `samael`) → c-cpp libxml2 rules (`XML_PARSE_NOENT`/DTDLOAD off).
- Cap document size/depth for all parsers.

## Output encoding / XSS
- Askama (auto-escapes `.html` templates; `|safe`, `escape = "none"` → flag), Maud (`(x)` escapes; `PreEscaped(x)` raw), Tera (autoescape for `.html/.htm/.xml`; `| safe`, `{% autoescape false %}`, `tera.autoescape_on(vec![])` disables), Handlebars (`{{x}}` escaped, `{{{x}}}` raw; `register_escape_fn(no_escape)` → flag), minijinja (`|safe`, auto-escape callback), Leptos `inner_html`, Yew/Dioxus `dangerous_inner_html` → sanitize with `ammonia::clean(x)`.
- `Html(format!("<p>{user}</p>"))` (Axum), `HttpResponse::Ok().content_type("text/html").body(format!(…))` → template engine with escaping or `html_escape::encode_text`/`encode_double_quoted_attribute`.
- Content types set explicitly; `X-Content-Type-Options: nosniff`.
- Open redirect: `Redirect::to(&user_url)` (Axum/Rocket), `HttpResponse::Found().insert_header((LOCATION, user))` → relative-path/host allowlist.
- Header injection: `HeaderValue::from_str` rejects CR/LF; `from_maybe_shared_unchecked` with user data → checked constructors.

## Files & paths (traversal, upload)
- `Path::new(base).join(user)` (absolute `user` replaces base; `..` kept) → require all components `Component::Normal` (`p.components().all(|c| matches!(c, Component::Normal(_)))`), then `canonicalize()` + `starts_with(&canonical_base)`; or capability-based `cap-std` (`Dir::open_ambient_dir(base)?.open(rel)`), `rustix` `openat2` with `RESOLVE_BENEATH`.
- Static serving: `actix_files::Files` (`.show_files_listing()`, `.use_hidden_files()` → flag), `NamedFile::open(user_path)` → validate; tower-http `ServeDir` (traversal-safe, follows symlinks inside dir); Rocket `FileServer`; Rocket `PathBuf` segment guards reject `..`, but `String` params joined manually don't.
- Uploads (`axum::extract::Multipart`, `actix_multipart`): `field.file_name()` client-controlled → random name (`Uuid::new_v4()`), extension allowlist, content sniffing (`infer`), per-field size limits, store outside served dirs.
- Archives: `zip` `ZipFile::name()`/`mangled_name()` → `enclosed_name()` (returns `None` for unsafe paths); keep `zip` current (2025 symlink-extraction advisory); `tar` `Entry::unpack(path)` → `Entry::unpack_in(dst)`; `tokio-tar` is unmaintained (2025 "TARmageddon") → maintained fork; cap decompressed size (`Read::take`).
- TOCTOU: `path.exists()` then `File::create` → `OpenOptions::new().write(true).create_new(true)`; `std::fs::remove_dir_all` symlink race fixed in 1.58.1 (CVE-2022-21658).
- Permissions: `fs::set_permissions` after creation (race) → `OpenOptionsExt::mode(0o600)` at open; temp files via `tempfile::NamedTempFile`/`tempdir()`.

## Outbound requests (SSRF)
- `reqwest::get(user_url)`, `Client::get(user)`, `ureq::get(user)`, hyper client, `surf`, `isahc` → `url::Url::parse` + scheme/host allowlist; resolve and reject loopback/private/link-local/unspecified/multicast (`IpAddr::is_loopback`, `Ipv4Addr::is_private`, `is_link_local`, IPv6 ULA and `to_ipv4_mapped()`), then pin with `ClientBuilder::resolve(host, addr)` or a custom `dns_resolver` (prevents DNS rebinding); `redirect(Policy::none())` or re-validating policy; `timeout()`/`connect_timeout()` (reqwest has no default total timeout); cap response size.
- TLS disabled: `ClientBuilder::danger_accept_invalid_certs(true)`, `danger_accept_invalid_hostnames(true)`, rustls `ClientConfig::builder().dangerous().with_custom_certificate_verifier(…)` returning `ServerCertVerified::assertion()` unconditionally, `native_tls::TlsConnector::builder().danger_accept_invalid_certs(true)`, openssl `set_verify(SslVerifyMode::NONE)`, `tls_built_in_root_certs(false)` without own roots → defaults; private CAs via `add_root_certificate`/`RootCertStore`; `min_tls_version(Version::TLS_1_2)`.

## Cryptography & randomness
- Non-crypto RNGs for secrets: `SmallRng`, `StdRng::seed_from_u64(const)`, `rand_pcg`, `rand_xorshift`, `fastrand`, `oorandom` → `rand::rngs::OsRng`/`getrandom::fill(&mut buf)` (getrandom 0.3; 0.2 `getrandom::getrandom`), `ring::rand::SystemRandom`, `aws_lc_rs::rand::fill`; `rand::rng()`/`thread_rng()` (ChaCha12, OS-seeded) is acceptable for tokens.
- `md5`, `sha1` crates for integrity/signatures → `sha2`, `sha3`, `blake3`; HMAC tag compare with `==` on raw bytes → `mac.verify_slice(&tag)` (constant-time), `subtle::ConstantTimeEq`, `constant_time_eq`.
- Raw `aes` block cipher loops (ECB), `cbc` without MAC, fixed/zero nonce (`Nonce::from_slice(&[0u8; 12])`), nonce counters reset per process → `aes-gcm`/`chacha20poly1305` with `Aes256Gcm::generate_nonce(&mut OsRng)`, `XChaCha20Poly1305` for random nonces, `ring::aead`/`aws-lc-rs` with a `NonceSequence`; high-level `age`, `orion`, `dryoc`; `sodiumoxide` is deprecated.
- `rsa` crate (Marvin timing side channel, RUSTSEC-2023-0071) for decryption with attacker-observable timing → `aws-lc-rs`/`ring` or ECC (`ed25519-dalek` ≥ 2, `p256`); `Pkcs1v15Encrypt` → `Oaep`.
- Key material without zeroization / with `Debug` → `zeroize` (`Zeroizing<Vec<u8>>`, `#[derive(Zeroize, ZeroizeOnDrop)]`), `secrecy::SecretBox`/`SecretString`.
- `openssl` crate: same pitfalls as C (unchecked verify modes, legacy ciphers); prefer `SslConnector::builder(SslMethod::tls())` defaults.

## Password hashing
- `Sha256::digest(pw)`, MD5, unsalted/fast hashes → `argon2` crate (`Argon2::default()` = Argon2id, m=19 MiB, t=2, p=1) with `SaltString::generate(&mut OsRng)` + `hash_password(…)` (PHC string) and `verify_password(pw, &PasswordHash::new(&stored)?)`; or `bcrypt::hash(pw, 12)`/`bcrypt::verify` (72-byte limit), `scrypt`, `pbkdf2` (≥ 600 000 iterations SHA-256) via `password-hash` traits.
- Hashing on the async executor (blocks worker threads → DoS) → `tokio::task::spawn_blocking`.

## Sessions, cookies & tokens (JWT)
- Cookies: `Cookie::build(("sid", v)).http_only(true).secure(true).same_site(SameSite::Lax).path("/")` (cookie 0.18 builder); `axum_extra` `PrivateCookieJar`/`SignedCookieJar` with `Key::from(&64_random_bytes)` — hard-coded or `Key::generate()` per process (sessions break across instances) → key from secret config.
- Sessions: `actix-session` `SessionMiddleware::builder(store, key).cookie_secure(true).cookie_http_only(true).cookie_same_site(SameSite::Lax)`, `session.renew()` after login, `session.purge()` on logout; `tower-sessions` `session.cycle_id()` after login, `flush()` on logout; Rocket private cookies need a configured `secret_key` (not committed in `Rocket.toml`).
- `jsonwebtoken`: `decode::<Claims>(&t, &DecodingKey::from_secret(s), &Validation::new(Algorithm::HS256))` validates `exp` by default; add `set_issuer`, `set_audience`, `set_required_spec_claims(&["exp", "iss", "aud"])`; `insecure_disable_signature_validation()` / any `dangerous`/`insecure_decode` API → never for auth; choosing `Validation` from `decode_header(&t)?.alg` → fixed algorithm list; v10 requires selecting a crypto backend feature (`aws_lc_rs`/`rust_crypto`).
- Weak/hard-coded HMAC secrets (`b"secret"`) → ≥ 256-bit random from secret store.

## Authentication & access control mechanisms
- Axum: auth as extractor (`impl FromRequestParts for AuthUser`) — handlers lacking the extractor are public → audit each route; middleware via `route_layer(middleware::from_fn(require_auth))`; `Router::layer`/`route_layer` only wrap routes added *before* the call → check ordering; nested routers/`merge` without the layer.
- Actix: `web::scope("/admin").wrap(HttpAuthentication::bearer(validator))` (`actix-web-httpauth`), `actix-identity`; `wrap` order runs last-registered first → verify auth precedes handlers; guards (`guard::fn_guard`) are routing, not authorization.
- Rocket: request guards (`impl<'r> FromRequest<'r> for AdminUser`) in handler signatures; `Outcome::Forward` on auth failure may fall through to another (lower-rank) route → return `Outcome::Error((Status::Unauthorized, …))`.
- Object-level authorization: `WHERE id = $1` without owner → `AND owner_id = $2`; policy engines `casbin`, `cedar-policy`.
- API keys/tokens compared with `==` → `subtle::ConstantTimeEq`/`constant_time_eq`.
- Client IP from `X-Forwarded-For` (`realip_remote_addr`) for allowlists/rate limits → trusted-proxy configuration (`axum-client-ip` with explicit source); brute-force limits via `tower_governor`/`actix-governor`.

## CSRF / CORS / security headers
- No built-in CSRF in Axum/Actix/Rocket: cookie-authenticated state-changing routes → `SameSite=Lax/Strict` + CSRF token (`axum_csrf`, `actix-csrf`) or `Origin`/`Sec-Fetch-Site` check middleware; bearer-token APIs are not CSRF-prone.
- CORS: tower-http `CorsLayer::very_permissive()` (mirrors origin + credentials), `CorsLayer::permissive()`, `allow_origin(Any)`; Actix `Cors::permissive()`, `allow_any_origin().supports_credentials()`; `rocket_cors` `AllowedOrigins::all()` → `AllowOrigin::list([...])` / `Cors::default().allowed_origin("https://app.example")`.
- Headers: tower-http `SetResponseHeaderLayer` (CSP, HSTS, `X-Content-Type-Options`, `frame-ancestors`), Actix `middleware::DefaultHeaders`, Rocket `Shield` (default nosniff/frame/permissions-policy; add HSTS/CSP).
- Timeouts (Slowloris/slow handlers): tower-http `TimeoutLayer`, hyper `header_read_timeout`, Actix `client_request_timeout`.

## Error handling & logging
- Panics as DoS in request paths: `.unwrap()`, `.expect()`, `panic!`, `unreachable!`, `v[i]`, `&s[a..b]` (incl. non-char-boundary on `str`), division by zero, `RefCell` double borrow, debug-mode overflow → `?`, `.get()`, `checked_*`, typed errors.
- Panic containment: tokio isolates a panicking task (connection), but `panic = "abort"` kills the whole server; a panic while holding `std::sync::Mutex` poisons it (later `.lock().unwrap()` cascades) → `CatchPanicLayer` (tower-http), handle `PoisonError`, `parking_lot` mutexes.
- Error responses leaking internals: `format!("{err:?}")`, `err.to_string()` of sqlx/IO errors (SQL, paths) → app error enum implementing `IntoResponse`/`ResponseError` with generic messages, details logged server-side.
- Ignored results for security-relevant ops (`let _ = …`, `.ok();`) → handle; `#[must_use]`.
- Logging secrets: `#[tracing::instrument]` records all arguments by default → `skip(password, token)`/`skip_all`; `#[derive(Debug)]` on secret-bearing structs → manual `Debug` or `secrecy` types; user strings in text logs (CR/LF) → `tracing_subscriber::fmt().json()`.

## Secrets & configuration
- Hard-coded secrets (`const SECRET: &[u8] = b"…"`, `Key::from(b"…")`), `include_str!(".env")`/`include_bytes!("key.pem")` baking secrets into the binary → runtime config (`std::env::var`, `figment`, `config`), secret managers; `dotenvy` only for development.
- Committed `Rocket.toml` `secret_key`, `.cargo/credentials.toml` registry tokens, `.env`.
- `std::env::set_var` at runtime in multithreaded programs (unsound; `unsafe` in edition 2024) → set before threads start or pass config explicitly.
- Debug builds deployed (`cargo build` without `--release`), verbose `RUST_LOG=trace` in production logging request bodies → release builds, sane log levels.

## Concurrency
- Safe Rust prevents data races, not logic races: check-then-act across separate lock acquisitions or across `.await` points (balance read, unlock, write) → single critical section, DB transaction with `SELECT … FOR UPDATE`, or atomic `UPDATE … WHERE balance >= $1`.
- `std::sync::Mutex` guard held across `.await` → restructure or `tokio::sync::Mutex`; blocking I/O/CPU (`std::fs`, password hashing, `thread::sleep`) inside async tasks → `spawn_blocking` (executor starvation).
- Unbounded `mpsc::unbounded_channel`, `tokio::spawn` per request without limits → bounded channels, `Semaphore`, `tower::limit::ConcurrencyLimitLayer`.
- `unsafe impl Send/Sync` on types with interior mutability or raw pointers → remove/justify; `static mut` → `OnceLock`, `LazyLock` (1.80+), atomics, `Mutex`.
- Atomics with `Ordering::Relaxed` used to publish data → `Release`/`Acquire` or `SeqCst`; test with `loom`.

## Memory safety / native interop
- `unsafe` is the audit hotspot: grep `unsafe\s*(\{|fn|impl|extern|trait)`, `#[allow(unsafe_code)]`; every block needs a `// SAFETY:` justification. Typical bugs: `get_unchecked`, `Vec::set_len` before init, `slice::from_raw_parts` with untrusted/unchecked len or misaligned/dangling pointers, `mem::transmute` (lifetimes, invalid enum/bool values, `&T`→`&mut T`), `mem::zeroed`/`mem::uninitialized` → `MaybeUninit`, `str::from_utf8_unchecked` on unvalidated bytes, `Box::from_raw`/`ptr::read` causing double drop, `Vec::from_raw_parts` with wrong capacity, unsound `Pin` projections, panic-unsafe invariants inside unsafe code.
- Integer overflow: debug panics, release wraps silently (`overflow-checks = false` default) → `checked_add`/`checked_mul` for size/length/offset math (esp. feeding allocation or `unsafe` indexing), explicit `wrapping_*`/`saturating_*`; consider `[profile.release] overflow-checks = true`.
- FFI: hand-written `extern "C"` signatures mismatching C → `bindgen`; `CString::new(x).unwrap()` (interior NUL panics), `CStr::from_ptr` on non-terminated/invalid pointers, unclear ownership (`CString::into_raw` must pair with `from_raw`), unwinding across `extern "C"` (aborts since 1.81) → `catch_unwind` at boundaries; C libraries and `-sys` crates with vendored C sources (`openssl-src`, `libsqlite3-sys` bundled, `libgit2-sys`) → c-cpp profile + version check.
- Edition 2024 `#[unsafe(no_mangle)]`/`#[unsafe(export_name)]` (symbol clobbering) → review.

## Dependency & build security
- `cargo audit`/`cargo deny check advisories` (vulnerable, unmaintained, unsound, yanked); `Cargo.lock` committed for applications; `cargo update` cadence.
- `build.rs` and proc-macro crates execute arbitrary code at build time; malicious/typosquatted crates on crates.io (several removed in 2025) → review new deps, `cargo vet`/`cargo crev`, minimal features (`default-features = false`).
- `deny.toml`: `[sources] unknown-registry = "deny"`, `unknown-git = "deny"`; `[bans]` duplicates/forbidden crates; `[advisories] yanked = "deny"`.
- `git = "…"` deps without `rev`, `[patch.crates-io]`/`[replace]` overrides, alternative registries over HTTP → pin `rev`, trusted sources only.
- Toolchain pinned in `rust-toolchain.toml` and recent (std fixes: 1.77.2 BatBadBut, 1.58.1 `remove_dir_all`); release profile choices (`overflow-checks`, `panic`, `strip`, `lto`) documented; `cargo auditable` for SBOM-in-binary.
