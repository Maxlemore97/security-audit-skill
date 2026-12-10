---
language: C / C++ / Objective-C
aliases: [C, C++, C/C++ Header, Objective-C, Objective-C++, .c, .h, .cc, .cpp, .cxx, .hpp, .hh, .m, .mm, CMakeLists.txt, Makefile, meson.build, configure.ac, conanfile.txt, vcpkg.json]
frameworks: [POSIX libc, glibc, musl, Win32, C++ STL, Qt, Boost, OpenSSL, libsodium, libcurl, libxml2, Expat, SQLite, Drogon, Crow, cpp-httplib, civetweb, Foundation/Cocoa]
---

# C / C++ / Objective-C - security profile

> **Note:** version-specific facts (defaults, API availability, support dates) were written without a live check — verify them against the project's dependency versions before relying on them.

## Conventions & tooling
- Build detection: `CMakeLists.txt`/`CMakePresets.json` (`cmake -S . -B build -DCMAKE_BUILD_TYPE=RelWithDebInfo -DCMAKE_EXPORT_COMPILE_COMMANDS=ON && cmake --build build && ctest --test-dir build`), `Makefile` (`make`, `make check|test`), `meson.build` (`meson setup build && meson test -C build`), `configure.ac` (`./configure && make check`), Bazel (`MODULE.bazel`/`BUILD`), MSBuild `*.vcxproj`/`*.sln`, Xcode `*.xcodeproj` (ObjC). Deps: `conanfile.*`, `vcpkg.json`, git submodules (`.gitmodules`), vendored `third_party/`, `external/`, `deps/`, `vendor/`.
- Layout: `include/` (public headers), `src/`, `lib/`, `tests/`, `fuzz/`, `tools/`. Security-relevant build config lives in `CMakeLists.txt` (`target_compile_options`, `add_compile_options`, `CMAKE_C_FLAGS*`, `CMAKE_POSITION_INDEPENDENT_CODE`), toolchain files, Makefile `CFLAGS/CXXFLAGS/LDFLAGS`, meson options (`b_sanitize`, `b_pie`, `b_staticpic`), `.clang-tidy`.
- Hardening flags to expect in release builds (OpenSSF Compiler Options Hardening Guide): `-O2 -D_FORTIFY_SOURCE=3` (GCC 12+/Clang 9+, glibc 2.33+; else `=2`; needs optimization), `-fstack-protector-strong`, `-fstack-clash-protection`, `-fcf-protection=full` (x86 CET) / `-mbranch-protection=standard` (AArch64), `-fPIE -pie`, `-Wl,-z,relro,-z,now`, `-Wl,-z,noexecstack`, `-D_GLIBCXX_ASSERTIONS` (libstdc++ bounds checks) / `-D_LIBCPP_HARDENING_MODE=_LIBCPP_HARDENING_MODE_FAST` (LLVM 18+), `-ftrivial-auto-var-init=zero`, `-fstrict-flex-arrays=3`, `-fno-delete-null-pointer-checks`, `-fno-strict-overflow`; GCC 14+ umbrella `-fhardened`. MSVC: `/GS /sdl /guard:cf /DYNAMICBASE /NXCOMPAT /CETCOMPAT /Qspectre`.
- Warnings: `-Wall -Wextra -Wformat=2 -Werror=format-security -Wconversion -Wsign-conversion -Wimplicit-fallthrough -Wvla -Werror=implicit -Werror=incompatible-pointer-types -Werror=int-conversion`.
- Offline tools (mention only; do not install): `clang-tidy -p build` (checks `bugprone-*,cert-*,clang-analyzer-security.*,clang-analyzer-unix.*,cppcoreguidelines-*`), `cppcheck --enable=warning,portability --project=build/compile_commands.json`, `scan-build cmake --build build` / `scan-build make`, `flawfinder` (pattern-based), `semgrep` C rules, CodeQL if present; runtime: `-fsanitize=address,undefined`, `-fsanitize=thread`, `-fsanitize=memory` (clang), Valgrind memcheck, libFuzzer/AFL++ (`-fsanitize=fuzzer`); binary check: `checksec --file=bin`, `readelf -d -l` (BIND_NOW, GNU_STACK), `otool -hv` (macOS PIE).

## Sources (untrusted input)
- `argv`, `getenv` (setuid: `secure_getenv`), `stdin` (`fgets`, `getline`, `scanf`, `read(0, …)`), sockets (`recv`, `recvfrom`, `recvmsg`, `read`, `SSL_read`), files and parsed file formats (length/offset/count fields!), `mmap`'d files, pipes, shared memory, message queues, D-Bus, CGI env (`QUERY_STRING`, `CONTENT_LENGTH`, `HTTP_*`), kernel `ioctl`/`copy_from_user`, USB/Bluetooth/serial frames.
- ObjC/Apple: `NSURLSession` responses, URL-scheme handlers, `NSUserDefaults`, `UIPasteboard`, XPC/Mach messages (`NSXPCConnection`), `NSFileManager` contents from shared/App Group containers.
- Embedded HTTP servers (Drogon `req->getParameter`, Crow `req.url_params`, cpp-httplib `req.get_param_value`, civetweb `mg_get_var`): params, headers, bodies, cookies.

## Input validation
- `atoi`/`atol`/`atof`/`sscanf("%d")` (no error detection, UB on overflow) → `strtol`/`strtoul`/`strtoll` with `errno = 0`, `endptr` and range checks; C++17 `std::from_chars`.
- Signed length from input (`int len`) checked only `len < MAX` → reject negatives; use `size_t`, check both `len <= sizeof dst` and `len <= remaining_input`.
- Size math overflow `malloc(n * size)`, `malloc(len + 1)`, `hdr_len - off` underflow → `calloc(n, size)`, `reallocarray` (glibc 2.26+, BSD), `__builtin_mul_overflow`/`__builtin_add_overflow`, C23 `<stdckdint.h>` `ckd_mul`/`ckd_add`; C++ containers with checked sizes.
- Narrowing `size_t`→`int`/`uint16_t` truncation → explicit range checks; enable `-Wconversion -Wsign-conversion`.
- Path canonicalization: `realpath(p, NULL)` then prefix-check against base + `/`; C++17 `std::filesystem::weakly_canonical` + `lexically_relative` check.
- Multibyte/wide conversions (`mbstowcs`, `MultiByteToWideChar`) → check return values and buffer sizes in characters vs bytes.

## SQL / NoSQL
- SQLite: `sqlite3_exec(db, sql_built_with_sprintf, …)`, `sqlite3_mprintf("%s")` → `sqlite3_prepare_v2` + `sqlite3_bind_text/int` (`%q`/`%Q` escaping only as fallback).
- libpq: `PQexec(conn, concatenated)` → `PQexecParams` / `PQprepare` + `PQexecPrepared`; identifiers via `PQescapeIdentifier`.
- MySQL C API: `mysql_query`/`mysql_real_query` with concatenation → `mysql_stmt_prepare` + `mysql_stmt_bind_param` (`mysql_real_escape_string` is charset-dependent; last resort).
- ODBC: `SQLExecDirect(concat)` → `SQLPrepare` + `SQLBindParameter`. Qt: `QSqlQuery::exec(QString("…%1").arg(x))` → `prepare()` + `bindValue()`. SOCI: `sql << "…" + x` → `use(x)`.
- ObjC: FMDB `executeQuery:[NSString stringWithFormat:…]` → `executeQuery:@"… WHERE id = ?", x`; Core Data `[NSPredicate predicateWithFormat:userString]` → constant format with `%@` arguments (format strings from input allow key-path evaluation).
- Identifiers/ORDER BY cannot be bound → allowlist.

## OS command execution
- `system()`, `popen()` (run `/bin/sh -c`), `_wsystem`/`_popen`, `ShellExecute` with untrusted parts → `posix_spawn`/`fork`+`execve` with an argv array (no shell); put `--` before operands to stop option injection.
- `execlp`/`execvp`/`posix_spawnp` (PATH search) in privileged code → absolute path + controlled `envp` (`clearenv()` or explicit env; `PATH`, `IFS`, `LD_*`, `BASH_ENV` matter for helpers).
- Windows `CreateProcess(NULL, cmdline, …)` with unquoted path containing spaces → set `lpApplicationName` / quote; `.bat`/`.cmd` with user args (cmd.exe re-parses, "BatBadBut") → avoid batch files.
- Boost.Process `bp::system("tool " + x)` (shell string) → `bp::child(exe_path, args_vector)`; Qt `QProcess::startCommand`/`start("sh", {"-c", s})` → `QProcess::start(program, QStringList{args})`.
- ObjC `NSTask` with `/bin/sh -c` → `NSTask.executableURL` + `arguments` array; `system()` unavailable on iOS.
- Privilege drop: `setuid` before `setgid`, unchecked return values → `setgroups(0,NULL)`, `setresgid`, `setresuid`, verify with `getresuid`; close inherited fds (`O_CLOEXEC`, `close_range`).

## Code evaluation / expression languages / templates (SSTI)
- `dlopen(user_path)` / relative library paths → absolute path in root-owned dir; Windows `LoadLibrary("x.dll")` search-order hijack → `LoadLibraryExW(…, LOAD_LIBRARY_SEARCH_SYSTEM32)` / `SetDefaultDllDirectories`.
- Embedded interpreters with untrusted scripts: `luaL_dostring`/`luaL_loadstring` (full stdlib), `PyRun_SimpleString`, QuickJS `JS_Eval`, V8 → don't, or sandbox (Lua env without `os`, `io`, `load`, `require`, `debug`; instruction/memory limits).
- ObjC: `[NSExpression expressionWithFormat:userStr]`, `predicateWithFormat:userStr`, `valueForKeyPath:userKey`, `NSClassFromString`/`NSSelectorFromString`/`performSelector:` with input → allowlist.
- Template libs: inja/mustache-style renderers — never compile user-supplied templates; inja does not auto-escape HTML (see XSS).

## Deserialization
- `fread(&hdr, sizeof hdr, 1, f)` / `memcpy(&s, pkt, sizeof s)` then trusting `hdr.len`/`count`/`offset` → validate every field against buffer bounds; handle endianness (`ntohl`/`be32toh`) and packing.
- Boost.Serialization on untrusted archives (not designed for hostile input) → protobuf (with size limits), FlatBuffers with `flatbuffers::Verifier`/`Verify<Root>Buffer`, Cap'n Proto with traversal limits.
- JSON: nlohmann::json throws `parse_error` (catch; use `json::accept` or `parse(…, nullptr, false)`), RapidJSON (`kParseValidateEncodingFlag`, check `HasParseError()`), cJSON (check NULL; keep updated); limit size and depth.
- ObjC: `[NSKeyedUnarchiver unarchiveObjectWithData:]` (deprecated, insecure) → `unarchivedObjectOfClass:fromData:error:` with `requiresSecureCoding = YES`; `NSCoding` → `NSSecureCoding` + `decodeObjectOfClass:forKey:`.

## XML parsing (XXE)
- libxml2: options `XML_PARSE_NOENT`, `XML_PARSE_DTDLOAD`, `XML_PARSE_DTDATTR`, `XML_PARSE_HUGE`, legacy `xmlSubstituteEntitiesDefault(1)` / `xmlLoadExtDtdDefaultValue` on untrusted XML → omit them; add `XML_PARSE_NONET` and `XML_PARSE_NO_XXE` (libxml2 2.13+). External entities are not loaded by default without NOENT/DTDLOAD (2.9+). Keep libxml2 current (frequent CVEs).
- Expat: external entities only via `XML_SetExternalEntityRefHandler` → don't install a loader that fetches files/URLs; `XML_SetParamEntityParsing(p, XML_PARAM_ENTITY_PARSING_NEVER)`; Expat ≥ 2.4 has billion-laughs protection (`XML_SetBillionLaughsAttackProtection*`).
- Xerces-C: `setDisableDefaultEntityResolution(true)`, `setLoadExternalDTD(false)`, `setSecurityManager(...)`, no `setCreateEntityReferenceNodes` with external DTDs.
- pugixml, tinyxml2, Qt `QXmlStreamReader`: no external entity resolution (no XXE); still cap input size.
- ObjC: `NSXMLParser.shouldResolveExternalEntities = YES` → keep default `NO`; `NSXMLDocument` (macOS) without `NSXMLNodeLoadExternalEntitiesNever`.

## Output encoding / XSS
- Format strings: `printf(s)`, `fprintf(f, s)`, `sprintf(b, s)`, `snprintf(b, n, s)`, `syslog(p, s)`, `err/warn(s)`, `NSLog(s)`, `[NSString stringWithFormat:s]` with non-literal `s` → `printf("%s", s)`, `NSLog(@"%@", s)`; annotate own variadic wrappers `__attribute__((format(printf, N, M)))`; compile with `-Wformat=2 -Werror=format-security`. grep: `\b(v?s?n?printf|syslog|NSLog|stringWithFormat)\s*\(\s*[a-zA-Z_]`.
- Embedded web servers (Drogon, Crow, cpp-httplib, civetweb, mongoose, Boost.Beast): HTML assembled by string concatenation → central `html_escape()` for `& < > " '`; JSON via a library, not `sprintf`; Crow mustache `{{x}}` escapes, `{{{x}}}` raw.
- Always set `Content-Type` with charset and `X-Content-Type-Options: nosniff`; strip CR/LF from values placed into headers (response splitting) and logs.
- Terminal output of untrusted data (ANSI escape injection) → filter control characters.

## Files & paths (traversal, upload)
- TOCTOU `access()`/`stat()`/`lstat()` then `open()` → `open()` first, then `fstat()` on the fd; for setuid code drop privileges (`seteuid`) before opening instead of `access()`.
- Symlink following → `open(path, O_NOFOLLOW | O_CLOEXEC)`, `openat(dirfd, name, O_NOFOLLOW)`, Linux 5.6+ `openat2` with `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS`; new files `O_CREAT | O_EXCL`.
- Temp files `tmpnam`, `tempnam`, `mktemp`, `std::tmpnam` → `mkstemp`/`mkostemp(…, O_CLOEXEC)`, `mkdtemp`, Linux `O_TMPFILE`; set `umask(077)`.
- Permissions `open(p, O_CREAT, 0666/0777)`, `chmod` after create (race) → `0600`/`0700` at creation, `fchmod(fd)`.
- Traversal: `snprintf(path, …, "%s/%s", base, name)` with user `name` → reject `/`, `..`, NUL, absolute; or `realpath()` + prefix check with trailing `/`. C++17 `base / user` replaces `base` when `user` is absolute → check `has_root_path()`; ObjC `stringByAppendingPathComponent:` does not normalize → `stringByStandardizingPath` + `URLByResolvingSymlinksInPath` + prefix check.
- `readlink()` doesn't NUL-terminate; `realpath(p, buf)` with small buf → `realpath(p, NULL)`; `chroot()` without `chdir("/")`.
- Archives (libarchive, minizip, zlib): Zip Slip → libarchive `ARCHIVE_EXTRACT_SECURE_NODOTDOT | ARCHIVE_EXTRACT_SECURE_SYMLINKS | ARCHIVE_EXTRACT_SECURE_NOABSOLUTEPATHS`; decompression bombs → cap total output.

## Outbound requests (SSRF)
- libcurl `CURLOPT_URL` from input → validate scheme/host allowlist; `CURLOPT_PROTOCOLS_STR "http,https"` and `CURLOPT_REDIR_PROTOCOLS_STR` (7.85+; older `CURLOPT_PROTOCOLS`), `CURLOPT_FOLLOWLOCATION 0` or `CURLOPT_MAXREDIRS`; pin the vetted IP with `CURLOPT_RESOLVE` or check in `CURLOPT_OPENSOCKETFUNCTION` (blocks private/loopback/link-local/metadata after resolution, prevents DNS rebinding); `CURLOPT_TIMEOUT`, `CURLOPT_MAXFILESIZE_LARGE`.
- libcurl TLS `CURLOPT_SSL_VERIFYPEER 0` / `CURLOPT_SSL_VERIFYHOST 0|1` → keep defaults (`1` / `2`).
- Raw `getaddrinfo` + `connect` to user host → check every resolved address, connect to the checked one.
- ObjC `[NSData dataWithContentsOfURL:]`/`NSURLSession` with user URL (`file://` accepted) → scheme/host allowlist.

## Cryptography & randomness
- `rand()`, `random()`, `drand48`, `srand(time(NULL))`, `std::rand`, `std::mt19937`, `std::default_random_engine` for keys/tokens/nonces → `getrandom()` (Linux, glibc 2.25+), `getentropy()` (≤256 B), `arc4random_buf` (BSD/macOS, glibc 2.36+), `RAND_bytes` (check `== 1`), `randombytes_buf` (libsodium), `BCryptGenRandom` (Windows), `SecRandomCopyBytes` (Apple).
- OpenSSL return checks: `if (X509_verify_cert(ctx))`, `EVP_VerifyFinal`, `EVP_DigestVerifyFinal`, `ECDSA_verify`, `DSA_verify` (return -1 on error → truthy) → compare `== 1`; check every `EVP_*` call.
- Deprecated low-level APIs (`AES_encrypt`, `MD5()`, `SHA1()`, `RSA_public_encrypt`, `DES_*`) → EVP (`EVP_EncryptInit_ex2`, `EVP_PKEY_encrypt` with `RSA_PKCS1_OAEP_PADDING`).
- Modes: `EVP_aes_*_ecb`, CBC without MAC, static/zero IV, GCM nonce reuse → `EVP_aes_256_gcm`/`EVP_chacha20_poly1305` with unique 96-bit nonce, set tag via `EVP_CTRL_AEAD_SET_TAG` and check `EVP_DecryptFinal_ex` result.
- Weak: `EVP_md5`/`EVP_sha1` for signatures, `EVP_des_*`, `EVP_rc4`, RSA < 2048, `EVP_BytesToKey` → SHA-256+, `PKCS5_PBKDF2_HMAC` / `EVP_KDF` (HKDF).
- Secret comparison `memcmp`/`strcmp` → `CRYPTO_memcmp`, `sodium_memcmp`, `timingsafe_bcmp`. Key wiping `memset` (optimized away) → `OPENSSL_cleanse`, `sodium_memzero`, `explicit_bzero`, `memset_s`, `SecureZeroMemory`.
- libsodium: check `sodium_init() < 0`; prefer `crypto_secretbox_easy`, `crypto_box_easy`, `crypto_aead_xchacha20poly1305_ietf_*`; check `*_open`/`*_decrypt` return `-1` (forgery).
- TLS (OpenSSL): `SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, …)` or callback that always returns 1 → `SSL_VERIFY_PEER` + `SSL_CTX_set_default_verify_paths` + hostname check `SSL_set1_host` (or `X509_VERIFY_PARAM_set1_host`) + SNI `SSL_set_tlsext_host_name`; `SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION)`; no `SSLv3_method`/`TLSv1_method`.
- Versions: OpenSSL 1.0.x/1.1.x EOL; 3.0 LTS EOL Sep 2026 → 3.5 LTS. Apple: `SecTrustEvaluate` → `SecTrustEvaluateWithError`; CommonCrypto `kCCOptionECBMode` / `CCCrypt` with NULL IV → CryptoKit AES-GCM (Swift) or CBC+HMAC with random IV.

## Password hashing
- `crypt()` with DES/MD5 (`$1$`), plain/unsalted `SHA256(pwd)`/`MD5` → libsodium `crypto_pwhash_str` (Argon2id) + `crypto_pwhash_str_verify` + `crypto_pwhash_str_needs_rehash`; libargon2 `argon2id_hash_encoded`; OpenSSL 3.2+ `EVP_KDF "ARGON2ID"`; libxcrypt `crypt_gensalt_rn` with yescrypt (`$y$`) / bcrypt (`$2b$`); fallback `PKCS5_PBKDF2_HMAC` SHA-256 ≥ 600 000 iterations + random salt.
- Wipe plaintext buffers after use; compare hashes in constant time.

## Sessions, cookies & tokens (JWT)
- Embedded servers: session IDs from `rand()`/counters/time → ≥128-bit CSPRNG; cookies `HttpOnly; Secure; SameSite=Lax; Path=/`; regenerate ID on login, invalidate server-side on logout.
- jwt-cpp: `jwt::decode(token)` alone does not verify → `jwt::verify().allow_algorithm(jwt::algorithm::rs256{pub}).with_issuer(…).with_audience(…).verify(decoded)`; never allow `none`.
- libjwt: older `jwt_decode(&jwt, token, NULL, 0)` (NULL key → signature unchecked) → pass key and enforce algorithm (`jwt_get_alg`); libjwt ≥ 3 uses `jwt_checker_*`; validate `exp`/`nbf`/`iss`/`aud`.

## Authentication & access control mechanisms
- setuid/setgid binaries: `getenv` → `secure_getenv`; check `setuid`/`setgid` returns (`__wur`), drop permanently, sanitize env/fds/umask; prefer small privileged helper.
- Local IPC: trusting a uid sent in the message → `SO_PEERCRED`/`getpeereid`/`audit_token` (XPC); restrictive socket file permissions.
- PAM: only `pam_authenticate` → also `pam_acct_mgmt`; check every return.
- `strcmp(pw, secret)` / `strncmp(input, secret, strlen(input))` (empty/prefix match passes) → constant-time full-length comparison.
- Web frameworks: Drogon filters/middleware, Crow middleware, Oat++ interceptors must cover every route; object-level checks in handlers.
- ObjC: `LAContext evaluatePolicy` used as the only gate (hookable) → Keychain item protected by `SecAccessControlCreateWithFlags(…, kSecAccessControlBiometryCurrentSet, …)`.

## CSRF / CORS / security headers
- Embedded servers have no built-in CSRF → per-session token for state-changing methods + `SameSite` cookies; `Access-Control-Allow-Origin: *` with credentials or reflected `Origin` → allowlist.
- Local HTTP/WebSocket daemons bound to `0.0.0.0` → `127.0.0.1`; validate `Host`/`Origin` (DNS rebinding, drive-by from browsers).
- Headers: `Content-Security-Policy`, `Strict-Transport-Security`, `X-Content-Type-Options: nosniff`, `frame-ancestors`/`X-Frame-Options`.

## Error handling & logging
- Unchecked returns (`malloc`, `realloc`, `read`, `write`, `fgets`, `fopen`, `setuid`, `snprintf` truncation ≥ size) → check; `[[nodiscard]]`, `__attribute__((warn_unused_result))`, clang-tidy `bugprone-unused-return-value`, `cert-err33-c`.
- `assert()` as a security check (removed with `NDEBUG`) → explicit check + error path.
- Uncaught C++ exceptions → `std::terminate` (DoS); exceptions crossing C/ObjC boundaries.
- Signal handlers calling `printf`/`malloc`/`syslog`/`free` (non-async-signal-safe; regreSSHion CVE-2024-6387 class) → set `volatile sig_atomic_t` flag only.
- Error text with `strerror`, paths, memory addresses sent to peers → generic messages; logging passwords/keys; format-string misuse in `syslog`.
- Core dumps with secrets → `setrlimit(RLIMIT_CORE, 0)`, `prctl(PR_SET_DUMPABLE, 0)`, `madvise(MADV_DONTDUMP)`, `mlock` key pages.

## Secrets & configuration
- Hard-coded keys/passwords in sources/headers (`static const char *API_KEY = "…"`; visible with `strings`) → load from env/secret store/0600 file, Keychain (Apple), DPAPI `CryptProtectData` (Windows).
- Secrets lingering in memory (`std::string` copies, realloc'd buffers) → `sodium_malloc`/`sodium_mlock`, explicit wipe.
- Secrets on command line (visible in `ps`, `/proc/<pid>/cmdline`) or env (`/proc/<pid>/environ`) → stdin/fd/file.
- `#ifdef DEBUG` backdoors, test credentials, debug ports compiled into release; world-readable config files (`umask`).

## Concurrency
- Data races on shared state → `pthread_mutex_*`, `std::mutex`/`std::scoped_lock`, `std::atomic`; verify with `-fsanitize=thread`.
- Non-reentrant libc in threads: `strtok`, `localtime`, `gmtime`, `ctime`, `asctime`, `getpwnam`, `getpwuid`, `gethostbyname`, `strerror`, `rand` → `strtok_r`, `localtime_r`, `gmtime_r`, `getpwnam_r`, `getaddrinfo`, `strerror_r`.
- Double-checked locking without atomics → `pthread_once`/`std::call_once`/function-local static.
- Refcount/lifetime races → UAF (`std::shared_ptr` control block is atomic, the pointee is not).
- `fork()` in multithreaded process → only async-signal-safe calls until `exec`; kernel/driver double-fetch of user memory → copy once, validate the copy.
- ObjC/GCD: mutable state captured by `dispatch_async` blocks; `atomic` properties do not make compound operations safe → serial queue/locks.

## Memory safety / native interop
- `gets` (removed C11) → `fgets(buf, sizeof buf, stdin)`.
- `strcpy`, `strcat`, `wcscpy`, `lstrcpy`, `StrCpy`, `_mbscpy` → `snprintf(dst, sizeof dst, "%s", src)`, `strlcpy`/`strlcat` (BSD/macOS, glibc 2.38+; check truncation), Windows `StringCchCopy`/`StringCchCat` (strsafe.h), Annex K `strcpy_s` (MSVC only); C++ `std::string`.
- `strncpy` (no NUL when src ≥ n) / `strncat(dst, src, sizeof dst)` (n is remaining space − 1) → `strlcpy`/`strlcat` or explicit termination.
- `sprintf`, `vsprintf`, `wsprintf` → `snprintf`/`vsnprintf` (check `ret < 0 || ret >= size`).
- `scanf("%s")`, `sscanf("%s")`, `%[…]` without width → width (`%63s`) or `fgets` + parsing.
- `memcpy`/`memmove`/`read` with input-derived length → validate against destination and source bounds; `read()`/`recv()` don't NUL-terminate.
- `alloca` / VLAs with untrusted size → bounded heap allocation (`-Wvla`).
- Off-by-one (`buf[sizeof buf] = 0`, `<=` loops, missing NUL space).
- Signed overflow is UB (`if (a + b < a)` optimized away) → `__builtin_add_overflow`/`ckd_add`; UBSan `-fsanitize=signed-integer-overflow` (clang `-fsanitize=integer` for unsigned too).
- Heap lifetime: UAF, double free, `p = realloc(p, n)` (leak on failure), `free` of non-heap, `new[]`/`delete` mismatch → NULL after free, single owner; C++ RAII `std::unique_ptr`/`std::make_unique`, `std::vector`, `std::string`, `std::span` (C++20), `.at()`; avoid raw `new`/`delete`.
- C++ dangling: returning references/`string_view`/`span` to temporaries or locals, iterator invalidation (`push_back`/`erase` while iterating), lambda captures by reference outliving scope → own data or re-acquire iterators.
- Uninitialized memory / struct padding sent over network → `calloc`, `= {0}`, `memset`, `-ftrivial-auto-var-init=zero`; MSan.
- Type confusion: C-style casts, `reinterpret_cast`, unchecked `static_cast` downcasts, union punning → `dynamic_cast`, `std::variant`, `std::bit_cast`.
- ObjC: MRC code (`retain`/`release`) → ARC (`-fobjc-arc`); `__unsafe_unretained`, `__bridge` casts with CF objects (`CFBridgingRelease`/`CFBridgingRetain`); `[data bytes]` with mismatched `length`; `UTF8String` pointer lifetime.
- Interop boundaries (JNI `GetStringUTFChars`/`GetByteArrayElements`, Python C-API refcounts, exported C APIs) → validate lengths/NULL at the boundary, release resources on all paths.

## Dependency & build security
- Vendored/submodule libraries (OpenSSL, zlib, libxml2, Expat, libpng, libjpeg-turbo, libwebp, curl, SQLite, xz) → record exact versions and compare with advisories (xz/liblzma 5.6.0–5.6.1 backdoor, CVE-2024-3094).
- CMake `FetchContent_Declare`/`ExternalProject_Add` with `GIT_TAG main|master` or URL without hash → pin commit + `URL_HASH SHA256=…`; `file(DOWNLOAD … EXPECTED_HASH …)`; Conan lockfiles (`conan.lock`), vcpkg `builtin-baseline`/overrides; `curl | sh` in build scripts/CI.
- Release config missing hardening, or containing `-fno-stack-protector`, `-z execstack`, `-Wl,-z,norelro`, `-U_FORTIFY_SOURCE`, `-w`, `-O0` → see Conventions; `CMAKE_POSITION_INDEPENDENT_CODE ON`.
- RPATH/RUNPATH to relative or writable dirs (`.`, `$ORIGIN/../lib` if writable) → system or root-owned paths; Windows DLL search order.
- Apple: Hardened Runtime; release entitlements `com.apple.security.cs.disable-library-validation`, `com.apple.security.cs.allow-unsigned-executable-memory`, `get-task-allow` → remove unless justified.
