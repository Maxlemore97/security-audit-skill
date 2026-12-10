---
language: Go
aliases: [Go, .go, go.mod, go.sum, go.work]
frameworks: [net/http, Gin, Echo, Fiber, chi, gorilla/mux, gRPC-Go, database/sql, sqlx, GORM, pgx, ent, html/template, golang-jwt, go-jose, gorilla/sessions, scs]
---

# Go - security profile

> **Note:** version-specific facts (defaults, API availability, support dates) were written without a live check — verify them against the project's dependency versions before relying on them.

## Conventions & tooling
- Layout: `go.mod` (module path, `go` directive, optional `toolchain` and `godebug` lines), `go.sum`, `cmd/<app>/main.go`, `internal/`, `pkg/`, `api/` (OpenAPI/proto), `vendor/` (if vendored), `*_test.go`, `Makefile`/`Taskfile.yml`/`magefile.go`, `.golangci.yml`, `Dockerfile` (`FROM golang:1.xx`).
- Commands: `go build ./...`, `go test ./...`, `go test -race ./...`, `go vet ./...`, `golangci-lint run` (enable `gosec`, `staticcheck`, `errcheck`, `bodyclose`, `noctx`, `sqlclosecheck`, `rowserrcheck`), `gosec ./...`, `staticcheck ./...`, `govulncheck ./...` (needs the vuln DB; offline via `-db file:///path`), `go mod verify`, `go list -m all`, fuzzing `go test -fuzz=FuzzX`.
- Security config lives in: `main.go`/`server.go` (`http.Server{…}`, TLS config), router setup (`r.Use(…)`, groups), `internal/middleware`, `config/` (envconfig/viper/koanf), Kubernetes/Docker manifests.
- Version-dependent behaviour: only the two newest Go minor releases get security fixes (check `go`/`toolchain` lines and Docker base image). Go 1.22: per-iteration loop variables, ServeMux patterns (`"GET /items/{id}"`, `r.PathValue`), server default min TLS 1.2. Go 1.24: `os.Root`, `crypto/rand.Text`, `crypto/hkdf`, `crypto/pbkdf2`, `crypto/mlkem`, `cipher.NewGCMWithRandomNonce`, RSA < 1024 bits rejected. Go 1.25: `http.CrossOriginProtection`.
- `godebug` lines in go.mod or `//go:debug` directives that restore insecure legacy behaviour (`tlsrsakex=1`, `tls10server=1`, `tls3des=1`, `x509sha1=1`, `rsa1024min=0`, `zipinsecurepath=1`, `execerrdot=0`, `httplaxcontentlength=1`, `httpmuxgo121=1`) → remove or justify.

## Sources (untrusted input)
- net/http: `r.URL.Query()`, `r.FormValue`, `r.PostFormValue`, `r.Form`, `r.PathValue` (1.22+), `r.Header.Get`, `r.Cookie`, `r.Body`, `r.Host`, `r.URL.Path`/`RawPath`, `r.FormFile`/`r.MultipartForm`, `r.RemoteAddr` (proxy) / `X-Forwarded-For`.
- Gin: `c.Query`, `c.Param`, `c.PostForm`, `c.ShouldBind*`, `c.GetHeader`, `c.Cookie`, `c.FormFile`, `c.ClientIP()`; Echo: `c.QueryParam`, `c.Param`, `c.FormValue`, `c.Bind`, `c.RealIP()`; Fiber: `c.Query`, `c.Params`, `c.Body`, `c.BodyParser` (v2) / `c.Bind()` (v3), `c.Get`, `c.IP()`/`c.IPs()`; chi: `chi.URLParam(r, "id")`; gorilla/mux: `mux.Vars(r)`.
- gRPC request messages and `metadata.FromIncomingContext`; `os.Args`, `flag`, `os.Getenv`, files, Kafka/NATS/SQS messages, webhooks, DB rows (second-order), cgo callbacks.

## Input validation
- Struct binding without validation → `go-playground/validator` tags (`binding:"required,email"` in Gin; Echo needs `e.Validator` registered and `c.Validate(&req)` — `c.Bind` alone does not validate).
- Unbounded bodies → `http.MaxBytesReader(w, r.Body, n)` (Gin/chi have no default limit), `r.ParseMultipartForm(maxMem)` + MaxBytesReader; Fiber `fiber.Config{BodyLimit: …}` (default 4 MB); gRPC `grpc.MaxRecvMsgSize`.
- Lenient JSON → `dec := json.NewDecoder(r.Body); dec.DisallowUnknownFields()`; note `encoding/json` matches field names case-insensitively and takes the last duplicate key (parser differentials); `encoding/json/v2` (experimental, `GOEXPERIMENT=jsonv2`) is stricter.
- Binding requests straight into GORM/DB models (mass assignment of `Role`, `IsAdmin`, `OwnerID`) → separate request DTO structs; `db.Model(&u).Updates(userMap)` → `Select("name","email")`.
- `strconv.Atoi` without range checks; `int64`→`int32`/`int` conversions truncate (gosec G115) → `strconv.ParseInt(s, 10, 32)` + explicit bounds.
- Go `regexp` (RE2) is linear-time (no ReDoS), but cap input length.
- Unicode normalization before comparisons → `golang.org/x/text/unicode/norm`; case-folding with `strings.EqualFold` for identifiers.

## SQL / NoSQL
- `db.Query(fmt.Sprintf("… WHERE name = '%s'", x))`, `db.Exec("…" + x)`, `QueryRowContext` with concatenation → placeholders: `db.QueryContext(ctx, "… WHERE id = $1", id)` (pgx/lib/pq `$1`, MySQL/SQLite `?`, sqlserver `@p1`).
- sqlx: `db.Select(&out, "…" + x)` → `db.Select(&out, "… = ?", x)`, `sqlx.In` + `db.Rebind`, `NamedExec`/`NamedQuery` (bound).
- GORM: unsafe `db.Where(fmt.Sprintf("name = '%s'", x))`, `db.Raw(fmt.Sprintf(…))`, `db.Exec(…+x)`, `db.First(&u, idString)` (string inline condition is raw SQL), `Order(userInput)`, `Select(userInput)`, `Group`, `Having`, `Table`, `Joins`, `Distinct`, `gorm.Expr(x)`, `clause.Expr{SQL: x}` → `db.Where("name = ?", x)`, `db.Where(&User{Name: x})`, `db.First(&u, "id = ?", id)`, `clause.OrderByColumn{Column: clause.Column{Name: col}}` with column allowlist.
- pgx: `conn.Query(ctx, sql, args...)`; identifiers via `pgx.Identifier{name}.Sanitize()` + allowlist. ent: `sql.ExprP`/`sql.Raw` with formatted input → predicates.
- MongoDB driver: decoding a client JSON body into `bson.M`/`map[string]any` and using it as filter (operator injection `$ne`, `$where`) → decode into typed struct, build `bson.D{{"user", req.User}}` explicitly; avoid `$where`.
- Redis: Lua via `EVAL` built with string concatenation → pass `KEYS`/`ARGV`.

## OS command execution
- `exec.Command("sh", "-c", cmd)`, `exec.Command("bash", "-c", …)`, `exec.Command("cmd", "/C", …)` with input → `exec.CommandContext(ctx, "/usr/bin/tool", "--", arg)` (argv, no shell, timeout).
- `exec.Command(userBinary)` → allowlist of programs; user values starting with `-` → `--` separator and validation (git/ssh/tar/curl option injection).
- `exec.LookPath` returning `exec.ErrDot` (1.19+ refuses binaries from cwd) → don't suppress via `GODEBUG=execerrdot=0` or `cmd.Err = nil`.
- `syscall.Exec`, `os.StartProcess` → same rules; set `cmd.Env` explicitly in privileged contexts (don't inherit secrets).

## Code evaluation / expression languages / templates (SSTI)
- `template.New("x").Parse(userString)` (text/template or html/template) → never parse user-controlled templates (method calls on data, `FuncMap` exposure); use fixed templates with data only.
- `text/template` used for HTML → `html/template` (contextual escaping); watch files importing both.
- Expression/script engines with user input (`expr-lang/expr`, `govaluate`, `goja`, `otto`, `yaegi`, `gopher-lua`) → restricted env, no host functions, timeouts/step limits.
- `reflect.Value.MethodByName(userInput)`, `plugin.Open(userPath)` → allowlist.

## Deserialization
- `encoding/gob` from untrusted peers (resource exhaustion, type confusion) → JSON/protobuf with limits.
- `encoding/json` into `interface{}` loses types (`float64` precision → `dec.UseNumber()`); limit size with `MaxBytesReader`; nesting depth is capped (10 000).
- YAML (`gopkg.in/yaml.v2`/`v3`, `go.yaml.in/yaml/v3`, `goccy/go-yaml`, `sigs.k8s.io/yaml`): no code execution, but alias expansion/size DoS on old versions → keep updated (yaml.v3 repo archived in 2025; maintained continuation at `go.yaml.in/yaml/v3`), cap input size.
- `binary.Read`/custom `UnmarshalBinary` with length prefixes → bound lengths before `make([]byte, n)`.
- protobuf `proto.Unmarshal` OK; gRPC default 4 MB receive limit — don't raise blindly.
- Archives `archive/zip`, `archive/tar`, `compress/gzip`/`zlib` bombs → `io.LimitReader`/`io.CopyN` caps.

## XML parsing (XXE)
- `encoding/xml` does not process DTDs or external entities → no XXE by default; custom `Decoder.Entity` maps are static strings (fine). Cap input with `io.LimitReader` (depth limits since 1.19).
- XXE only via cgo libxml2 bindings (`lestrrat-go/libxml2`, `jbussdieker/golibxml`, gokogiri) with `XML_PARSE_NOENT`/DTD loading → don't enable (see c-cpp profile).
- XML signatures/SAML (`russellhaering/goxmldsig`, `crewjam/saml`): `encoding/xml` round-trip/namespace issues historically enabled signature bypasses → keep current; validate with `mattermost/xml-roundtrip-validator` where applicable.

## Output encoding / XSS
- `fmt.Fprintf(w, "<p>%s</p>", x)`, `w.Write([]byte(x))`, `io.WriteString(w, x)` with HTML content → `html/template`; ad-hoc `html.EscapeString` only for element text/quoted attributes (not JS/URL/CSS contexts).
- html/template bypass types from user data: `template.HTML(x)`, `template.JS`, `template.JSStr`, `template.URL`, `template.HTMLAttr`, `template.CSS`, `template.Srcset` → only for trusted constants or `bluemonday.UGCPolicy().Sanitize(x)` output.
- Gin `c.Data(200, "text/html", b)`, `c.String` with HTML content type; Echo `c.HTML(code, userString)`/`c.HTMLBlob`; Fiber `c.SendString` + `c.Type("html")` → render templates with escaping.
- Missing `Content-Type` (Go sniffs via `http.DetectContentType` → user files may be served as `text/html`) → set explicitly + `X-Content-Type-Options: nosniff`.
- Open redirect `http.Redirect(w, r, r.URL.Query().Get("next"), 302)`, `c.Redirect(302, userURL)` → allowlist or relative-path check (`url.Parse`; no scheme/host; reject `//` and `/\` prefixes).
- `json.NewEncoder` escapes `<>&` by default; `SetEscapeHTML(false)` + embedding JSON in HTML → keep escaping.

## Files & paths (traversal, upload)
- `filepath.Join(base, userPath)` / `path.Join` (cleans but `../` still escapes base; absolute parts are appended) → Go 1.24+ `root, _ := os.OpenRoot(base); root.Open(name)` (traversal- and symlink-escape-resistant), or `filepath.IsLocal(name)` (1.20+) before joining, or `filepath.Rel`/prefix check with `base + string(os.PathSeparator)`; `filepath.Localize` (1.23) for slash paths.
- `http.ServeFile(w, r, userPath)` (checks `r.URL.Path`, not the argument), `c.File(path)`, `c.FileAttachment`, Echo `c.File`, Fiber `c.SendFile` → resolve inside a root; prefer `http.FileServerFS(root.FS())`/`http.FileServer(http.Dir(dir))` (symlinks inside dir are followed; directory listing on by default → wrap to disable; dotfiles like `.git`/`.env` served → filter).
- Uploads: `header.Filename` is client-controlled → random server-side name, extension allowlist, `http.DetectContentType(first512)` check, size limit, store outside static/web root.
- Zip Slip: `archive/zip`/`archive/tar` entry names with `..` or absolute paths (`zipinsecurepath` default allows them) → `filepath.IsLocal(f.Name)`; reject `tar.TypeSymlink`/`TypeLink` or validate targets.
- Permissions `os.WriteFile(p, secret, 0644)`, `os.MkdirAll(p, 0777)` → `0600`/`0750` (gosec G301/G302/G306); temp files via `os.CreateTemp`/`os.MkdirTemp`.
- TOCTOU `os.Stat` then `os.Open`/`os.Remove` → open then `f.Stat()`; `os.OpenFile(p, O_CREATE|O_EXCL, 0600)`.

## Outbound requests (SSRF)
- `http.Get(userURL)`, `http.NewRequestWithContext(ctx, m, userURL, …)`, `http.DefaultClient` → scheme/host allowlist on `u.Hostname()` (not string prefix); block private/loopback/link-local/metadata IPs after DNS via `net.Dialer{Control: …}` checking `netip.Addr.IsPrivate/IsLoopback/IsLinkLocalUnicast/IsUnspecified/IsMulticast` (also stops DNS rebinding); `CheckRedirect` to re-validate or stop redirects.
- `http.DefaultClient` / `&http.Client{}` without `Timeout` (hang/DoS) → `&http.Client{Timeout: 10 * time.Second}`; cap responses with `io.LimitReader(resp.Body, max)`; always `resp.Body.Close()` (bodyclose).
- `httputil.NewSingleHostReverseProxy(userURL)` / `Director` rewriting to user target → fixed upstreams; prefer `ReverseProxy.Rewrite` (1.20+) with `SetXForwarded`.
- TLS: `tls.Config{InsecureSkipVerify: true}` → remove (custom CAs via `RootCAs`); `VerifyPeerCertificate`/`VerifyConnection` callbacks returning nil without checks; `MinVersion` below `tls.VersionTLS12`; weak `CipherSuites`; gRPC `grpc.WithInsecure()`/`insecure.NewCredentials()` in production → `credentials.NewTLS(cfg)`; SSH `ssh.InsecureIgnoreHostKey()` → `knownhosts.New(path)` / `ssh.FixedHostKey`.

## Cryptography & randomness
- `math/rand` / `math/rand/v2` for tokens, keys, nonces, IDs, password-reset codes (gosec G404; auto-seeded since 1.20 but predictable) → `crypto/rand` (`rand.Read`, `rand.Int(rand.Reader, max)`, Go 1.24+ `rand.Text()`); watch import aliases where `rand` is `math/rand`.
- `crypto/md5`, `crypto/sha1` for integrity/signatures, `crypto/des`, `crypto/rc4` → SHA-256/SHA-3, AES-GCM (`cipher.NewGCM`, 1.24+ `cipher.NewGCMWithRandomNonce`), `golang.org/x/crypto/chacha20poly1305` (XChaCha for random nonces).
- Manual per-block `block.Encrypt` loops (= ECB), `cipher.NewCBCEncrypter` without MAC, static IV/nonce, nonce reuse → AEAD with unique nonces.
- `rsa.EncryptPKCS1v15`/`DecryptPKCS1v15` → `rsa.EncryptOAEP`; signatures `rsa.SignPSS` or `ed25519`; RSA ≥ 2048.
- MAC/token comparison with `==`/`bytes.Equal` → `hmac.Equal`, `subtle.ConstantTimeCompare`.
- Key derivation ad hoc (`sha256(password)`) → `crypto/hkdf` (1.24+, or `x/crypto/hkdf`) for key material, password KDFs below.

## Password hashing
- `sha256.Sum256(pw)`, `md5`, unsalted or single-iteration hashes → `golang.org/x/crypto/argon2` `argon2.IDKey(pw, salt, 2, 19*1024, 1, 32)` with random salt and encoded parameters, or `golang.org/x/crypto/bcrypt` `GenerateFromPassword(pw, 12)` + `CompareHashAndPassword` (inputs > 72 bytes return `ErrPasswordTooLong`); `x/crypto/scrypt`; `crypto/pbkdf2` (1.24+) only where FIPS requires (≥ 600 000 iterations SHA-256).

## Sessions, cookies & tokens (JWT)
- `http.SetCookie(w, &http.Cookie{Name: "sid", Value: v})` without flags → `HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode, Path: "/"`, bounded `MaxAge`.
- gorilla/sessions `sessions.NewCookieStore([]byte("secret"))` (hard-coded/short key, no encryption key) → 32/64-byte random auth key + 32-byte encryption key from config; `Options{HttpOnly, Secure, SameSite}`.
- Session fixation: no ID rotation at login → scs `sessionManager.RenewToken(ctx)`; destroy server-side on logout (`Destroy`).
- golang-jwt v5: `jwt.Parse(tok, func(t *jwt.Token) (any, error) { return key, nil })` without algorithm check → `jwt.ParseWithClaims(tok, &claims, keyFunc, jwt.WithValidMethods([]string{"RS256"}), jwt.WithExpirationRequired(), jwt.WithIssuer(iss), jwt.WithAudience(aud))`; `Parser.ParseUnverified` never for auth; `jwt.UnsafeAllowNoneSignatureType` → never.
- `github.com/dgrijalva/jwt-go` (unmaintained, CVE-2020-26160) and golang-jwt v3/v4 → migrate to `github.com/golang-jwt/jwt/v5`.
- go-jose v4: `jwt.ParseSigned(tok, []jose.SignatureAlgorithm{jose.RS256})` + `Claims(key, &c)` + `c.Validate(expected)`; `UnsafeClaimsWithoutVerification` → never for auth. lestrrat-go/jwx: `jwt.WithVerify(false)`, `jws.WithInsecureNoSignature` → never; use `jwt.WithKey`/`jwt.WithKeySet` and `jwt.WithValidate(true)`.
- HMAC secrets hard-coded/short (`[]byte("secret")`) → ≥ 256-bit random from secret store.

## Authentication & access control mechanisms
- No built-in auth: verify every route group carries auth middleware (`r.Group("/admin", authMW)`, `e.Group("/api", echojwt.WithConfig(…))`, chi `r.With(auth)`/`r.Route`, Fiber `app.Group("/api", auth)`); handlers registered on the root router or before `Use` bypass it.
- Middleware that writes 401/403 but continues: Gin without `c.AbortWithStatus(…)` + `return`; net/http middleware missing `return` before `next.ServeHTTP`; Echo middleware returning `nil` after writing an error.
- Path-prefix auth checks (`strings.HasPrefix(r.URL.Path, "/admin")`) vs encoded/`RawPath`/case/trailing-slash variants → enforce through router groups, not string matching.
- IDOR: loading `{id}` without ownership (`db.First(&o, id)`) → `db.Where("id = ? AND user_id = ?", id, uid).First(&o)`; authorization libs `casbin` (`e.Enforce(sub, obj, act)`), OPA.
- Client IP trust: Gin trusts all proxies by default → `engine.SetTrustedProxies([]string{…})`; Echo `e.IPExtractor = echo.ExtractIPFromXFFHeader(echo.TrustIPRange(…))`; Fiber `ProxyHeader` with trusted-proxy check (`EnableTrustedProxyCheck` v2 / `TrustProxy` v3); IP allowlists/rate limits on spoofable headers.
- API keys/basic auth compared with `==` → `subtle.ConstantTimeCompare`; `r.BasicAuth()` + constant-time compare.
- gRPC: unary interceptor only (`grpc.UnaryInterceptor`) → also `grpc.ChainStreamInterceptor`; reflection service exposed in production.
- Login brute force → `golang.org/x/time/rate`, `ulule/limiter`, `httprate`.

## CSRF / CORS / security headers
- Cookie-authenticated state-changing routes without CSRF → Go 1.25+ `http.NewCrossOriginProtection().Handler(h)` (Fetch-metadata/Origin based), `gorilla/csrf` (keep current), Echo `middleware.CSRFWithConfig`, Fiber `csrf.New()`; Gin has none built in (third-party middleware); `SameSite=Lax/Strict` as defense in depth.
- CORS: `rs/cors` `AllowedOrigins: []string{"*"}` + `AllowCredentials: true` or `AllowOriginFunc: func(string) bool { return true }`, gin-contrib/cors `AllowAllOrigins: true`, Echo `CORSWithConfig{AllowOrigins: []string{"*"}, AllowCredentials: true}`, Fiber `cors.Config{AllowOrigins: "*", AllowCredentials: true}`, manual reflection of `Origin` into `Access-Control-Allow-Origin` → explicit origin allowlist.
- Headers: `unrolled/secure`, Echo `middleware.SecureWithConfig`, Fiber `helmet.New()`, gin-contrib/secure → CSP, HSTS, `X-Content-Type-Options`, `frame-ancestors`.
- Slowloris/DoS: `http.ListenAndServe(addr, h)` (no timeouts; gosec G114) → `&http.Server{ReadHeaderTimeout: 5*time.Second, ReadTimeout, WriteTimeout, IdleTimeout, MaxHeaderBytes}` (gosec G112).
- `import _ "net/http/pprof"` registers `/debug/pprof` on `DefaultServeMux`; `expvar` `/debug/vars` → separate internal-only listener.

## Error handling & logging
- Ignored errors (`_ = f()`, unchecked `err`, missing `rows.Err()`, `defer f.Close()` on writes) → handle (errcheck).
- Panics: net/http recovers per request, but panics in goroutines started by handlers crash the process → `defer recover()` in goroutines; Gin `gin.Recovery()`, Echo `middleware.Recover()`, Fiber `recover.New()` (not enabled by default).
- `http.Error(w, err.Error(), 500)`, `c.JSON(500, gin.H{"error": err.Error()})` (DB/SQL/path details) → generic message + server-side log with request ID.
- Debug modes in production: Gin `GIN_MODE` unset/debug → `gin.SetMode(gin.ReleaseMode)`; Echo `e.Debug = true`.
- Logging secrets/PII (`log.Printf("%+v", req)`, logging `r.Header` with `Authorization`/`Cookie`) → `log/slog` with redaction (`slog.LogValuer` on secret types), zap/zerolog field filters; text logs with raw user input (CR/LF injection) → JSON handlers.
- `log.Fatal`/`os.Exit` in library/handler code → return errors.

## Secrets & configuration
- Hard-coded secrets (`var jwtKey = []byte("…")`, DSNs with passwords, API keys in `const`) → env/secret manager/mounted files; `-ldflags "-X main.apiKey=…"` embeds secrets in the binary.
- `//go:embed` patterns pulling in `.env`, keys, or whole config dirs → narrow patterns.
- Committed `config.yaml`/`.env` with real credentials; viper defaults with production secrets.
- Insecure `godebug` settings (see Conventions); debug endpoints (`pprof`, `expvar`, gRPC reflection) enabled by config flags defaulting to on.

## Concurrency
- Data races on shared maps/structs (concurrent map write = fatal, unrecoverable crash) → `sync.Mutex`/`sync.RWMutex`, `sync.Map`, `atomic.Int64`; run `go test -race ./...`.
- Loop-variable capture in goroutines/closures with `go` directive < 1.22 → upgrade module `go` version or copy (`v := v`).
- Check-then-act races in business logic (balance, coupons, quotas) → DB transaction + `SELECT … FOR UPDATE`, `sql.TxOptions{Isolation: sql.LevelSerializable}`, or atomic `UPDATE … WHERE balance >= $1`.
- Using `*gin.Context`/`*http.Request` in goroutines after the handler returns → `c.Copy()` / copy needed values; unbounded goroutine spawning per request → worker pools, `errgroup.SetLimit`, `semaphore.Weighted`; propagate `r.Context()` cancellation and timeouts.
- Closing channels twice / sending on closed channel → panic; `sync.WaitGroup` reuse bugs; slices sharing backing arrays across goroutines (`append` aliasing).

## Memory safety / native interop
- `unsafe` (gosec G103): `unsafe.Pointer` arithmetic, `(*T)(unsafe.Pointer(&b[0]))` casts, `unsafe.Slice`/`unsafe.String` with untrusted lengths, deprecated `reflect.SliceHeader`/`StringHeader` → avoid or validate bounds/alignment; `go vet` unsafeptr.
- cgo: `C.CString` without `C.free`, `C.GoBytes(p, n)` with untrusted `n`, Go pointers retained by C (cgocheck) → follow cgo pointer rules; the C side follows the c-cpp profile.
- Panic-based DoS: `make([]T, n)` with untrusted `n`, out-of-range indexing/slicing, nil map writes, nil pointer dereference, type assertions without `, ok` → bounds/`ok` checks.
- `CGO_ENABLED=0` static builds reduce native attack surface.

## Dependency & build security
- `govulncheck ./...` (call-graph aware; `-mode=binary` for built artifacts); `go list -m -u all`; keep `go.sum` committed; `go mod verify`; CI with `-mod=readonly`.
- Checksum DB/proxy bypass: `GOSUMDB=off`, `GONOSUMDB=*`, `GONOSUMCHECK`, `GOINSECURE`, `GOFLAGS=-insecure`, overly broad `GOPRIVATE` → restrict to private module paths.
- `replace` directives to forks/local paths, `retract`ed versions, abandoned modules (`dgrijalva/jwt-go`, `satori/go.uuid`, old `gopkg.in/yaml.v2`), typosquats of popular modules → pin to maintained upstreams.
- Outdated toolchain (stdlib CVEs in `net/http`, `crypto/x509`, `html/template`, `archive/*`, `encoding/*`) → bump `go`/`toolchain` lines and Docker `golang:` image.
- `//go:generate` and Makefile steps running downloaded tools/scripts; `//go:linkname` into runtime internals.
- Build flags: `-trimpath`, `-buildmode=pie`, `-ldflags="-s -w"`; distroless/scratch images with non-root user.
